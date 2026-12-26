import asyncio
import json
import re
import smtplib
import ssl as ssl_mod
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.message import EmailMessage

from .. import db as dbmod
from . import runtime as runtimesvc
from .validate import clean_webhook_url

DEFAULTS = {
    "enabled": 0,
    "webhook_url": "",
    "webhook_type": "generic",
    "webhook_channel": "",
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_pass": "",
    "smtp_from": "",
    "smtp_to": "",
    "alert_node_down": 1,
    "alert_server_down": 1,
    "alert_cert_expiry": 1,
    "alert_deploy_fail": 1,
}

WEBHOOK_TYPES = ("generic", "slack", "telegram")
RE_TELEGRAM_CHAT = re.compile(r"-?\d{1,20}|@[A-Za-z0-9_]{4,64}")
RE_SLACK_CHANNEL = re.compile(r"[#@]?[A-Za-z0-9._\-]{1,80}")


def get_settings():
    from .. import auth

    row = dbmod.one("SELECT * FROM alert_settings WHERE id = 1")
    if row:
        data = dict(DEFAULTS)
        data.update(row)
        data["smtp_pass"] = auth.decrypt_secret(data.get("smtp_pass") or "")
        return data
    return dict(DEFAULTS)


def _clean_webhook_settings(data):
    """Webhook-Typ und Kanal/Chat-ID validieren. Gibt (Typ, Kanal) zurück."""
    wtype = (data.get("webhook_type") or "generic").strip().lower() or "generic"
    if wtype not in WEBHOOK_TYPES:
        raise ValueError(f"Webhook-Typ muss einer von {', '.join(WEBHOOK_TYPES)} sein")
    channel = (data.get("webhook_channel") or "").strip()
    if channel:
        pattern = RE_TELEGRAM_CHAT if wtype == "telegram" else RE_SLACK_CHANNEL
        if not pattern.fullmatch(channel):
            if wtype == "telegram":
                raise ValueError(
                    "Telegram-Chat-ID: numerische ID oder @kanalname erwartet"
                )
            raise ValueError("Webhook-Kanal: nur Buchstaben, Ziffern und ._- erlaubt")
    elif wtype == "telegram":
        raise ValueError("Telegram-Webhooks benötigen eine Chat-ID (webhook_channel)")
    return wtype, channel


def save_settings(data):
    from .. import auth

    current = get_settings()
    if not data.get("smtp_pass"):
        data["smtp_pass"] = current.get("smtp_pass", "")
    if data["smtp_pass"]:
        data["smtp_pass"] = auth.encrypt_secret(data["smtp_pass"])
    data["webhook_url"] = clean_webhook_url(data.get("webhook_url", ""))
    data["webhook_type"], data["webhook_channel"] = _clean_webhook_settings(data)
    dbmod.execute(
        "INSERT INTO alert_settings (id, enabled, webhook_url, webhook_type,"
        " webhook_channel, smtp_host, smtp_port, smtp_user, smtp_pass, smtp_from,"
        " smtp_to, alert_node_down, alert_server_down, alert_cert_expiry,"
        " alert_deploy_fail)"
        " VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,"
        " webhook_url=excluded.webhook_url, webhook_type=excluded.webhook_type,"
        " webhook_channel=excluded.webhook_channel, smtp_host=excluded.smtp_host,"
        " smtp_port=excluded.smtp_port, smtp_user=excluded.smtp_user,"
        " smtp_pass=excluded.smtp_pass, smtp_from=excluded.smtp_from,"
        " smtp_to=excluded.smtp_to, alert_node_down=excluded.alert_node_down,"
        " alert_server_down=excluded.alert_server_down,"
        " alert_cert_expiry=excluded.alert_cert_expiry,"
        " alert_deploy_fail=excluded.alert_deploy_fail",
        (
            int(bool(data.get("enabled"))),
            data.get("webhook_url", ""),
            data["webhook_type"],
            data["webhook_channel"],
            data.get("smtp_host", ""),
            int(data.get("smtp_port") or 587),
            data.get("smtp_user", ""),
            data["smtp_pass"],
            data.get("smtp_from", ""),
            data.get("smtp_to", ""),
            int(bool(data.get("alert_node_down"))),
            int(bool(data.get("alert_server_down"))),
            int(bool(data.get("alert_cert_expiry"))),
            int(bool(data.get("alert_deploy_fail"))),
        ),
    )


def _state_get(key):
    row = dbmod.one("SELECT value FROM alert_state WHERE key = ?", (key,))
    return row["value"] if row else None


def _state_set(key, value):
    dbmod.execute(
        "INSERT INTO alert_state (key, value) VALUES (?, ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def _webhook_payload(st, message):
    """JSON-Payload passend zum konfigurierten Webhook-Typ."""
    wtype = (st.get("webhook_type") or "generic").lower()
    channel = st.get("webhook_channel") or ""
    if wtype == "telegram":
        return json.dumps({"chat_id": channel, "text": message}).encode()
    if wtype == "slack":
        payload = {"text": message}
        if channel:
            payload["channel"] = channel
        return json.dumps(payload).encode()
    return json.dumps({"text": message}).encode()


def send(message):
    """Sendet eine Benachrichtigung über alle konfigurierten Kanäle."""
    st = get_settings()
    if not st.get("enabled"):
        return ["Alerts sind deaktiviert"]
    errors = []
    if st.get("webhook_url"):
        url = st["webhook_url"]
        # SSRF-Schutz: nur http/https; file:// und ftp:// sind nicht erlaubt.
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            errors.append("Webhook: nur http/https-URLs werden unterstützt")
        else:
            try:
                req = urllib.request.Request(
                    url, data=_webhook_payload(st, message),
                    headers={"Content-Type": "application/json"},
                )
                urllib.request.urlopen(req, timeout=10)
            except Exception:
                errors.append("Webhook: Versand fehlgeschlagen")
    if st.get("smtp_host") and st.get("smtp_to"):
        try:
            msg = EmailMessage()
            msg["Subject"] = "HAProxy-GUI Alert"
            msg["From"] = st.get("smtp_from") or st.get("smtp_user") or "haproxy-gui@local"
            msg["To"] = st["smtp_to"]
            msg.set_content(message)
            with smtplib.SMTP(st["smtp_host"], int(st.get("smtp_port") or 587), timeout=15) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ssl_mod.create_default_context())
                if st.get("smtp_user"):
                    smtp.login(st["smtp_user"], st.get("smtp_pass") or "")
                smtp.send_message(msg)
        except Exception:
            errors.append("SMTP: Versand fehlgeschlagen")
    return errors


def notify_deploy_failure(cluster, node, message):
    st = get_settings()
    if st.get("enabled") and st.get("alert_deploy_fail"):
        try:
            send(
                f"❌ Deploy fehlgeschlagen: {cluster['name']}/{node['name']}\n"
                f"{message[:400]}"
            )
        except Exception:
            pass


def _probe(node):
    try:
        runtimesvc.show_info(node)
        return True, ""
    except Exception as exc:
        return False, str(exc)


def _stat_rows(node):
    """Server-Zeilen der Runtime-Statistik (leer bei Fehlern/Offline)."""
    try:
        return [r for r in runtimesvc.show_stat(node) if r.get("type_name") == "server"]
    except Exception:
        return []


def _check_servers(online_nodes):
    """Meldet DOWN-/UP-Übergänge einzelner Backend-Server."""
    if not online_nodes:
        return
    with ThreadPoolExecutor(max_workers=8) as pool:
        stats = list(pool.map(_stat_rows, online_nodes))
    for node, rows in zip(online_nodes, stats):
        for r in rows:
            status = str(r.get("status") or "").strip().upper()
            head = status.split(None, 1)[0].split("(", 1)[0] if status else ""
            key = f"server_down:{node['id']}:{r['pxname']}/{r['svname']}"
            is_down = head == "DOWN"
            was_down = _state_get(key) == "1"
            if is_down and not was_down:
                _state_set(key, "1")
                send(
                    f"🔴 Server DOWN: {node['cluster_name']}/{node['name']} – "
                    f"{r['pxname']}/{r['svname']}"
                    f" (Status: {r.get('status') or '?'},"
                    f" Check: {r.get('check_status') or '-'})"
                )
            elif not is_down and was_down:
                _state_set(key, "0")
                if head == "UP":
                    send(
                        f"✅ Server wieder UP: {node['cluster_name']}/{node['name']}"
                        f" – {r['pxname']}/{r['svname']}"
                    )


def _check_once():
    st = get_settings()
    if not st.get("enabled"):
        return
    nodes = dbmod.q(
        "SELECT n.*, c.name AS cluster_name FROM nodes n"
        " JOIN clusters c ON c.id = n.cluster_id"
    )
    online_nodes = []
    if nodes:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_probe, nodes))
        for node, (ok, err) in zip(nodes, results):
            if ok:
                online_nodes.append(node)
            key = f"node_down:{node['id']}"
            was_down = _state_get(key) == "1"
            if not ok and not was_down:
                _state_set(key, "1")
                if st.get("alert_node_down"):
                    send(
                        f"🔴 Node OFFLINE: {node['cluster_name']}/{node['name']}"
                        f" ({node['host']})\n{err[:300]}"
                    )
            elif ok and was_down:
                _state_set(key, "0")
                if st.get("alert_node_down"):
                    send(
                        f"✅ Node wieder ONLINE: {node['cluster_name']}/{node['name']}"
                    )
    if st.get("alert_server_down"):
        _check_servers(online_nodes)
    if st.get("alert_cert_expiry"):
        today = datetime.now(timezone.utc).date().isoformat()
        for cert in dbmod.q(
            "SELECT * FROM certificates WHERE status = 'active' AND not_after != ''"
        ):
            try:
                expiry = datetime.fromisoformat(cert["not_after"])
                days = (expiry - datetime.now(timezone.utc)).days
            except Exception:
                continue
            key = f"cert_warn:{cert['id']}:{today}"
            if days < 14 and _state_get(key) is None:
                _state_set(key, "1")
                send(
                    f"⚠️ Zertifikat '{cert['name']}' läuft in {days} Tagen ab "
                    f"({cert['not_after'][:10]})"
                )


async def alert_loop():
    """Prüft periodisch Node-Verfügbarkeit und Zertifikatslaufzeiten."""
    await asyncio.sleep(20)
    while True:
        try:
            await asyncio.to_thread(_check_once)
        except Exception:
            pass
        await asyncio.sleep(60)
