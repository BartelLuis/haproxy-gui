import logging
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

from .. import db as dbmod
from . import alerting, certs as certsvc
from . import runtime, sshclient
from .configgen import generate_config
from . import validate as v

logger = logging.getLogger(__name__)

MASTER_PID = "/run/haproxy/master.pid"
# Kurze Beruhigungsphase nach SIGUSR2: der neue Worker braucht einen Moment,
# damit ein Health-Check nicht den noch drainenden alten Worker als Erfolg meldet.
RELOAD_SETTLE_SECONDS = float(os.environ.get("DEPLOY_RELOAD_SETTLE", "2"))


def _local_master_running():
    """True, wenn der eingebettete HAProxy-Master (PID-Datei) noch lebt."""
    try:
        with open(MASTER_PID) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def _start_local_haproxy(path, log):
    """Startet den eingebetteten HAProxy neu (wie der Entry-Point)."""
    log_dir = os.path.join(dbmod.DATA_DIR, "haproxy")
    os.makedirs(log_dir, exist_ok=True)
    os.makedirs(os.path.dirname(MASTER_PID), exist_ok=True)
    log_path = os.path.join(log_dir, "haproxy.log")
    with open(log_path, "ab") as sink:
        proc = subprocess.Popen(
            ["haproxy", "-W", "-f", path, "-p", MASTER_PID],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    log.append(f"Eingebetteten HAProxy neu gestartet (PID {proc.pid})")
    return proc.poll() is None


def fetch_live_config(node):
    """Liest die aktuell aktive Konfiguration eines Nodes (für Pre-Deploy-Diffs)."""
    path = v.clean_path(node["config_path"], "config_path")
    if node.get("is_local"):
        with open(path, encoding="utf-8") as f:
            return f.read()
    rc, out, err = sshclient.run_ssh(node, f"cat {shlex.quote(path)}", timeout=15)
    if rc != 0:
        raise RuntimeError(
            "Config konnte nicht gelesen werden: "
            + ((err or out).strip() or "Datei nicht gefunden")
        )
    return out


def _group_cert_files(cert_files):
    grouped = {}
    for name, data in cert_files.items():
        base, suffix = os.path.splitext(name)
        base = v.clean_name(base)
        if suffix not in (".crt", ".key") or not isinstance(data, bytes) or not data.strip():
            raise ValueError(f"Ungültige oder leere Zertifikatsdatei: {name}")
        grouped.setdefault(base, {})[suffix[1:]] = data
    for base, payloads in grouped.items():
        if "crt" not in payloads or "key" not in payloads:
            raise ValueError(f"Zertifikat oder privater Schlüssel fehlt: {base}")
    return grouped


def _write_cert_files(cert_dir, cert_files):
    grouped = _group_cert_files(cert_files)
    os.makedirs(cert_dir, exist_ok=True)
    for base, payloads in grouped.items():
        for suffix, data in _cert_payloads(payloads).items():
            target = os.path.join(cert_dir, base + "." + suffix)
            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(dir=cert_dir, prefix=".cert-", delete=False) as f:
                    temp_path = f.name
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(temp_path, 0o600)
                os.replace(temp_path, target)
            finally:
                if temp_path and os.path.exists(temp_path):
                    os.remove(temp_path)
    return len(grouped) * 3


def _cert_payloads(payloads):
    """PEM zuletzt schreiben, damit bestehende Konfigurationen weiter funktionieren."""
    crt = payloads["crt"]
    if not crt.endswith(b"\n"):
        crt += b"\n"
    return {"crt": payloads["crt"], "key": payloads["key"], "pem": crt + payloads["key"]}


def install_cert_files(node, cert_files, log=None):
    """Installiert Zertifikat/Key-Paare und PEM für bestehende Konfigurationen."""
    if node.get("is_local"):
        return _write_cert_files(node["cert_dir"], cert_files)
    cert_dir = v.clean_path(node["cert_dir"], "cert_dir")
    grouped = _group_cert_files(cert_files)
    if log is not None:
        log.append(f"Zertifikatsverzeichnis {cert_dir} vorbereiten")
    rc, out, err = sshclient.run_ssh(node, f"mkdir -p {shlex.quote(cert_dir)}")
    if rc != 0:
        raise RuntimeError("Zertifikats-Verzeichnis konnte nicht angelegt werden: " + (err or out).strip())
    for base, payloads in grouped.items():
        for suffix, data in _cert_payloads(payloads).items():
            target = f"{cert_dir.rstrip('/')}/{base}.{suffix}"
            if log is not None:
                log.append(f"Übertrage {target} ({len(data)} Bytes) über SSH")
            sshclient.ssh_write(node, target, data, mode=0o600)
            if log is not None:
                log.append(f"{target}: Inhalt geprüft und Datei aktiviert")
    return len(grouped) * 3


def _local(argv, timeout=60):
    """Lokale Ausführung OHNE Shell (Argv-Liste, kein shell=True)."""
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def reload_node(node):
    if node.get("is_local"):
        # Ohne laufenden Master bewirkt SIGUSR2 nichts -> explizit melden
        if not _local_master_running():
            return False, "Eingebetteter HAProxy-Master läuft nicht"
        with open(MASTER_PID) as f:
            pid = int(f.read().strip())
        os.kill(pid, signal.SIGUSR2)
        return True, "Reload via SIGUSR2 (master-worker)"
    cmd = (node.get("reload_cmd") or "").strip()
    if cmd == "sigusr2":
        cmd = "kill -USR2 $(cat /run/haproxy/master.pid)"
    if not cmd:
        cmd = (
            "systemctl reload haproxy 2>/dev/null || "
            f"haproxy -D -f {shlex.quote(node['config_path'])} -sf $(pidof haproxy)"
        )
    rc, out, err = sshclient.run_ssh(node, cmd)
    text = (out + err).strip()
    return rc == 0, text or "Reload ausgeführt"


def _rollback_local(path, node, log):
    backup = path + ".bak"
    if not os.path.isfile(backup):
        log.append("Rollback fehlgeschlagen: keine vorherige Config-Sicherung vorhanden")
        return False
    try:
        shutil.copy2(backup, path)
    except OSError:
        log.append("Rollback fehlgeschlagen")
        return False
    if not _local_master_running():
        # Master fehlt (z. B. nach Absturz): Neustart mit wiederhergestellter Config
        try:
            return _start_local_haproxy(path, log)
        except OSError:
            log.append("Rollback ausgeführt, Neustart des HAProxy fehlgeschlagen")
            return False
    success, message = reload_node(node)
    log.append("Vorherige Config wiederhergestellt; " + message)
    return success


def _rollback_remote(node, path, log):
    backup = path + ".bak"
    q_backup, q_path = shlex.quote(backup), shlex.quote(path)
    rc, out, err = sshclient.run_ssh(
        node,
        f"test -f {q_backup} && cp -p {q_backup} {q_path}",
    )
    if rc != 0:
        log.append("Rollback fehlgeschlagen: " + ((err or out).strip() or "keine Config-Sicherung vorhanden"))
        return False
    success, message = reload_node(node)
    log.append("Vorherige Config wiederhergestellt; " + message)
    return success


def _verify_online(node, attempts=5, delay=2):
    """Wartet auf eine gültige Runtime-Antwort.

    Antwortet der Socket mit keinen erkennbaren HAProxy-Feldern (z. B. leere
    Antwort beim Schließen), gilt das als Fehlschlag und wird erneut versucht.
    Geschlafen wird nur zwischen den Versuchen, nie nach dem letzten.
    """
    for attempt in range(attempts):
        try:
            info = runtime.show_info(node)
        except Exception:
            info = None
        if isinstance(info, dict) and (info.get("Version") or info.get("Pid")):
            return info
        if attempt + 1 < attempts:
            time.sleep(delay)
    return None


def _ensure_online_after_reload(node, log, rollback, was_online):
    """Verifiziert den Runtime-Socket nach dem Reload.

    War der Node vor dem Deploy per Runtime-Socket erreichbar und antwortet er
    nach dem Reload nicht mehr, wird die vorherige Config automatisch
    wiederhergestellt (Auto-Rollback). War er auch vorher nicht erreichbar,
    kann der Reload selbst nicht die Ursache sein – dann wird wie bisher nur
    protokolliert und nicht wiederholt getestet.
    Rückgabe: (Fehlermeldung oder None, safe_error). Sichere Meldungen sind
    selbst formulierte Texte ohne Node-/SSH-Interna und dürfen unverändert
    an Aufrufer und UI durchgereicht werden.
    """
    info = _verify_online(
        node, attempts=5 if was_online else 1
    )
    if info is not None:
        log.append(
            f"Node online – HAProxy {info.get('Version', '?')}, "
            f"Uptime {info.get('Uptime', '?')}"
        )
        return None, False
    if not was_online:
        log.append(
            "Runtime-Check fehlgeschlagen (Socket war vor dem Deploy"
            " ebenfalls nicht erreichbar – kein Rollback)"
        )
        return None, False
    log.append("Node nach dem Reload nicht erreichbar – automatischer Rollback")
    if not rollback():
        return (
            "Node nach dem Deploy nicht erreichbar und Rollback fehlgeschlagen"
            " – bitte manuell prüfen", True,
        )
    if _verify_online(node):
        return (
            "Node nach dem Deploy nicht erreichbar – automatischer Rollback auf"
            " die vorherige Config wurde durchgeführt", True,
        )
    return (
        "Rollback auf die vorherige Config durchgeführt, Node bleibt aber"
        " unerreichbar (Netzwerk-/Reload-Problem?) – bitte manuell prüfen", True,
    )


def deploy_node(cluster, node, validate_only=False, content=None,
                user="system", note=""):
    log = []

    def fail(msg, safe=False):
        if not validate_only:
            try:
                alerting.notify_deploy_failure(cluster, node, msg)
            except Exception:
                pass
        return {
            "node": node["name"], "ok": False, "error": msg,
            "safe_error": safe, "log": log,
        }

    def ok():
        if not validate_only:
            try:
                dbmod.execute(
                    "INSERT INTO config_versions"
                    " (cluster_id, node_id, node_name, content, user, note)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (cluster["id"], node["id"], node["name"], cfg, user, note),
                )
                dbmod.execute(
                    "DELETE FROM config_versions WHERE node_id = ? AND id NOT IN"
                    " (SELECT id FROM config_versions WHERE node_id = ?"
                    " ORDER BY id DESC LIMIT 30)",
                    (node["id"], node["id"]),
                )
            except Exception:
                pass
        return {"node": node["name"], "ok": True, "error": "", "log": log}

    try:
        # Eingaben validieren (Command-Injection-Schutz)
        path = v.clean_path(node["config_path"], "config_path")
        v.clean_path(node["cert_dir"], "cert_dir")
        v.clean_name(node["name"], "Node-Name")
        # Preflight: War der Node vor dem Deploy per Runtime-Socket erreichbar?
        # (Entscheidet nach dem Reload zwischen Auto-Rollback und reinem Log.)
        was_online = not validate_only and _verify_online(node, attempts=1) is not None
        if not validate_only:
            log.append(
                "Preflight: Node per Runtime-Socket erreichbar"
                if was_online else
                "Preflight: Runtime-Socket nicht erreichbar"
            )

        if content is not None:
            cfg = content
            log.append(f"Version übernommen ({len(cfg.splitlines())} Zeilen)")
        else:
            cfg = generate_config(cluster, node)
            log.append(f"Konfiguration erzeugt ({len(cfg.splitlines())} Zeilen)")
        cert_files, warnings = certsvc.cluster_cert_files(cluster["id"])
        for w in warnings:
            log.append("WARNUNG: " + w)
        new_path = path + ".new"
        q_new, q_path = shlex.quote(new_path), shlex.quote(path)

        installed = install_cert_files(node, cert_files, log=log)
        log.append(f"{installed} Zertifikatsdatei(en) übertragen und geprüft")

        if node.get("is_local"):
            with open(new_path, "w") as f:
                f.write(cfg)
            rc, out, err = _local(["haproxy", "-c", "-f", new_path])
            if (out + err).strip():
                log.append((out + err).strip())
            if rc != 0:
                os.remove(new_path)
                return fail(
                    "Validierung fehlgeschlagen – alte Config bleibt aktiv", safe=True
                )
            log.append("haproxy -c: Konfiguration valide")
            if validate_only:
                os.remove(new_path)
                return ok()
            shutil.copy2(path, path + ".bak")
            os.replace(new_path, path)
            log.append(f"Konfiguration aktiviert (Backup: {path}.bak)")
            success, msg = reload_node(node)
            log.append(msg)
            if not success:
                _rollback_local(path, node, log)
                return fail("Reload fehlgeschlagen: " + msg)
            if RELOAD_SETTLE_SECONDS:
                # SIGUSR2 ist asynchron: kurze Phase, damit der neue Worker
                # Fehler zeigen kann, bevor der Health-Check antwortet.
                time.sleep(RELOAD_SETTLE_SECONDS)
            error, safe = _ensure_online_after_reload(
                node, log, lambda: _rollback_local(path, node, log), was_online
            )
            if error:
                return fail(error, safe=safe)
        else:
            sshclient.ssh_write(node, new_path, cfg.encode())
            log.append(f"Konfiguration nach {new_path} hochgeladen")
            rc, out, err = sshclient.run_ssh(node, f"haproxy -c -f {q_new}")
            if (out + err).strip():
                log.append((out + err).strip())
            if rc != 0:
                sshclient.run_ssh(node, f"rm -f {q_new}")
                return fail(
                    "Validierung auf dem Node fehlgeschlagen – alte Config bleibt aktiv",
                    safe=True,
                )
            log.append("haproxy -c: Konfiguration valide")
            if validate_only:
                sshclient.run_ssh(node, f"rm -f {q_new}")
                return ok()
            q_backup = shlex.quote(path + ".bak")
            rc, out, err = sshclient.run_ssh(
                node,
                f"if [ -f {q_path} ]; then cp -p {q_path} {q_backup} || exit; "
                f"else rm -f {q_backup}; fi && mv {q_new} {q_path}",
            )
            if rc != 0:
                return fail(
                    "Aktivierung fehlgeschlagen: "
                    + ((err or out).strip() or "Config-Datei konnte nicht ersetzt werden")
                )
            log.append(f"Konfiguration aktiviert (Backup: {path}.bak)")
            success, msg = reload_node(node)
            log.append(msg)
            if not success:
                _rollback_remote(node, path, log)
                return fail("Reload fehlgeschlagen: " + msg)
            error, safe = _ensure_online_after_reload(
                node, log, lambda: _rollback_remote(node, path, log), was_online
            )
            if error:
                return fail(error, safe=safe)

        return ok()
    except Exception:
        logger.exception("Deployment fehlgeschlagen für Node '%s'", node.get("name"))
        return fail("Deployment fehlgeschlagen")
