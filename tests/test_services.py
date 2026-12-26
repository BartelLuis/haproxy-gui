import importlib
import ipaddress
import json
import smtplib
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture()
def services(env):
    import app.services.keepalived as ksvc
    import app.services.metrics as msvc
    import app.services.alerting as alertsvc
    import app.services.logs as logsvc
    import app.services.ldapsvc as ldapsvc

    for mod in (ksvc, msvc, alertsvc, logsvc, ldapsvc):
        importlib.reload(mod)
    return {
        "ksvc": ksvc,
        "msvc": msvc,
        "alerting": alertsvc,
        "logs": logsvc,
        "ldap": ldapsvc,
    }


def test_keepalived_generate(env, cluster, services):
    ksvc = services["ksvc"]
    ksvc.save_cluster_config(
        cluster["cluster"]["id"],
        {"vip": "10.0.0.10/24", "iface": "eth0", "vr_id": 51, "auth_pass": "geheim"},
        [{"node_id": cluster["node"]["id"], "state": "MASTER", "priority": 101}],
    )
    cfg = ksvc.generate(cluster["cluster"], cluster["node"])
    assert "vrrp_instance" in cfg
    assert "state MASTER" in cfg
    assert "priority 101" in cfg
    assert "10.0.0.10/24" in cfg
    assert "auth_pass geheim" in cfg
    assert "virtual_router_id 51" in cfg


def test_keepalived_generates_dual_stack_vips(env, cluster, services):
    ksvc = services["ksvc"]
    ksvc.save_cluster_config(
        cluster["cluster"]["id"],
        {
            "vip": "10.0.0.10/24\n2001:db8::10/64",
            "iface": "eth0",
            "vr_id": 51,
            "auth_pass": "geheim",
        },
        [],
    )
    cfg = ksvc.generate(cluster["cluster"], cluster["node"])
    assert "virtual_ipaddress {" in cfg
    assert "10.0.0.10/24" in cfg
    assert "virtual_ipaddress_excluded {" in cfg
    assert "2001:db8::10/64" in cfg
    assert "auth_pass geheim" in cfg


def test_keepalived_ipv6_omits_unsupported_auth(env, cluster, services):
    ksvc = services["ksvc"]
    ksvc.save_cluster_config(
        cluster["cluster"]["id"],
        {
            "vip": "2001:db8::10/64",
            "iface": "eth0",
            "vr_id": 51,
            "auth_pass": "geheim",
        },
        [],
    )
    cfg = ksvc.generate(cluster["cluster"], cluster["node"])
    assert "2001:db8::10/64" in cfg
    assert "authentication {" not in cfg


def test_keepalived_unicast_peer_and_haproxy_tracking(env, cluster, services):
    ksvc = services["ksvc"]
    db = env["db"]
    cluster_id = cluster["cluster"]["id"]
    first_node = cluster["node"]
    second_node_id = db.execute(
        "INSERT INTO nodes (cluster_id, name, host) VALUES (?, 'peer', '10.0.0.2')",
        (cluster_id,),
    )
    ksvc.save_cluster_config(
        cluster_id,
        {
            "vip": "10.0.0.10/24",
            "iface": "eth0",
            "vr_id": 51,
            "track_haproxy": True,
        },
        [
            {"node_id": first_node["id"], "peer_ip": "10.0.0.1"},
            {"node_id": second_node_id, "peer_ip": "10.0.0.2"},
        ],
    )
    cfg = ksvc.generate(cluster["cluster"], first_node)
    assert 'script "pidof haproxy"' in cfg
    assert "track_script {" in cfg
    assert "unicast_peer {" in cfg
    assert "10.0.0.2" in cfg
    assert "\n        10.0.0.1\n" not in cfg


def test_keepalived_requires_vip(env, cluster, services):
    with pytest.raises(ValueError, match="VIP"):
        services["ksvc"].generate(cluster["cluster"], cluster["node"])


def test_alert_settings_roundtrip(services):
    svc = services["alerting"]
    svc.save_settings({"enabled": True, "webhook_url": "", "alert_node_down": True})
    st = svc.get_settings()
    assert st["enabled"] == 1
    assert st["alert_node_down"] == 1
    # Aktiviert, aber ohne Kanäle konfiguriert → kein Fehler, keine Empfänger
    assert svc.send("test") == []
    # Deaktiviert → Hinweis zurückgeben
    svc.save_settings({"enabled": False})
    assert svc.send("test") == ["Alerts sind deaktiviert"]


def test_smtp_does_not_authenticate_when_starttls_fails(services, monkeypatch):
    svc = services["alerting"]
    svc.save_settings({
        "enabled": True,
        "smtp_host": "mail.example.test",
        "smtp_user": "user",
        "smtp_pass": "password",
        "smtp_to": "alerts@example.test",
    })

    class SMTP:
        login_calls = []

        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def ehlo(self):
            pass

        def starttls(self):
            raise smtplib.SMTPException("STARTTLS unavailable")

        def login(self, *args):
            self.login_calls.append(args)

        def send_message(self, *args):
            raise AssertionError("Message must not be sent")

    monkeypatch.setattr(svc.smtplib, "SMTP", SMTP)
    assert svc.send("test") == ["SMTP: Versand fehlgeschlagen"]
    assert SMTP.login_calls == []


def test_metrics_parser(services):
    sample = (
        "cpu  1 2 3 90 4 0 0 0 0 0\n--MEM--\nMemTotal: 1048576 kB\n"
        "MemAvailable: 524288 kB\n--LOAD--\n0.10 0.20 0.30 1/100 123\n"
        "--DISK--\noverlay 10485760 5242880 0 50% /\ncpu  2 3 4 95 5 0 0 0 0 0"
    )
    r = services["msvc"]._parse_output(sample)
    assert r["mem"]["percent"] == 50.0
    assert r["mem"]["total_mb"] == 1024
    assert r["cpu_percent"] is not None
    assert r["load"].startswith("0.10")
    assert r["disk"]["percent"] == 50


def test_local_log_missing_file(env, cluster, services):
    txt = services["logs"].get_node_log(cluster["node"])
    assert isinstance(txt, str) and len(txt) > 0


def test_ldap_disabled_returns_none(env, services):
    assert services["ldap"].authenticate("user", "pw") is None
    ok, msg = services["ldap"].test_connection()
    assert ok is False


def test_ldap_settings_roundtrip(env, services):
    svc = services["ldap"]
    svc.save_settings(
        {"enabled": True, "server_uri": "ldaps://dc.example.com", "base_dn": "dc=example,dc=com"}
    )
    st = svc.get_settings()
    assert st["enabled"] == 1
    assert st["server_uri"] == "ldaps://dc.example.com"


def test_ldap_role_mapping(services):
    svc = services["ldap"]
    st = {
        "group_admin": "cn=admins,dc=x",
        "group_operator": "cn=ops,dc=x",
        "default_role": "viewer",
    }
    assert svc._role_from_groups(["CN=admins,DC=x"], st) == "admin"
    assert svc._role_from_groups(["cn=ops,dc=x"], st) == "operator"
    assert svc._role_from_groups(["cn=other,dc=x"], st) is None
    st2 = {"group_admin": "", "group_operator": "", "default_role": "operator"}
    assert svc._role_from_groups([], st2) == "operator"


def test_totp_roundtrip(env):
    import importlib
    import app.services.totp as totp
    importlib.reload(totp)
    db = env["db"]
    uid = db.one("SELECT id FROM users WHERE username='admin'")["id"]
    secret = totp.start_setup(uid)
    assert not totp.is_enabled(uid)
    code = totp._totp(secret)
    ok, msg = totp.confirm_setup(uid, code)
    assert ok, msg
    assert totp.is_enabled(uid)
    assert totp.verify(uid, totp._totp(secret))
    assert not totp.verify(uid, "000000")
    # Deaktivieren erfordert gültigen Code
    assert totp.verify(uid, totp._totp(secret))
    totp.disable(uid)
    assert not totp.is_enabled(uid)


def test_validate_module(env):
    from app.services import validate as v
    assert v.clean_name("lb-01.example_com") == "lb-01.example_com"
    assert v.clean_path("/etc/haproxy/haproxy.cfg")
    assert v.clean_domain("*.example.com")
    assert v.clean_host("2001:db8::1") == "2001:db8::1"
    assert v.clean_host("[2001:db8::1]") == "2001:db8::1"
    assert v.clean_vip("192.0.2.10/24\n2001:db8::10/64").count("\n") == 1
    for bad in ["bad;name", "../etc", "a b", "x;rm -rf /", "$(evil)"]:
        for fn in (v.clean_name, v.clean_path, v.clean_domain, v.clean_host):
            try:
                fn(bad)
                raise AssertionError(f"{fn.__name__} akzeptierte {bad!r}")
            except ValueError:
                pass
    import pytest
    with pytest.raises(ValueError):
        v.no_newline("zeile1\nzeile2")


def test_tcp_runtime_uses_same_default_host_as_generated_socket(env, monkeypatch):
    from app.services import runtime

    captured = {}

    def fake_tcp_cmd(host, port, cmd):
        captured.update(host=host, port=port, cmd=cmd)
        return "ok"

    monkeypatch.setattr(runtime, "_tcp_cmd", fake_tcp_cmd)
    node = {"socket_type": "tcp", "host": "2001:db8::10", "socket_host": ""}
    assert runtime.runtime_cmd(node, "show info") == "ok"
    assert captured["host"] == "2001:db8::10"
    assert captured["port"] == 9999


def test_secret_encryption(env):
    auth = env["auth"]
    enc = auth.encrypt_secret("geheim-token-123")
    assert enc.startswith("enc:")
    assert enc != "geheim-token-123"
    assert auth.decrypt_secret(enc) == "geheim-token-123"
    # Klartext-Altbestand bleibt lesbar
    assert auth.decrypt_secret("plain") == "plain"


def test_login_rate_limit(env):
    auth = env["auth"]
    key = "1.2.3.4|admin"
    for _ in range(auth.LOGIN_MAX):
        assert auth.login_rate_check(key)
        auth.login_failed(key)
    assert not auth.login_rate_check(key)  # jetzt gesperrt
    auth.login_succeeded(key)
    assert auth.login_rate_check(key)  # nach Erfolg wieder frei


def test_providers_include_cloudns_with_env_order(env):
    from app.services import certs as certsvc

    providers = certsvc.providers_public()
    assert "cloudns" in providers
    assert providers["cloudns"]["label"] == "ClouDNS"
    assert [k for k, _ in providers["cloudns"]["env"]][:3] == [
        "CLOUDNS_AUTH_ID", "CLOUDNS_SUB_AUTH_ID", "CLOUDNS_AUTH_PASSWORD",
    ]
    assert {k for k, _ in providers["cloudns"]["env"][3:]} == {
        "CLOUDNS_PROPAGATION_TIMEOUT", "CLOUDNS_POLLING_INTERVAL",
    }


def test_validate_provider_config_cloudns_requires_id_and_password(env):
    from app.services import certs as certsvc

    with pytest.raises(ValueError, match="CLOUDNS_AUTH_ID oder CLOUDNS_SUB_AUTH_ID"):
        certsvc.validate_provider_config("cloudns", {"CLOUDNS_AUTH_PASSWORD": "pw"})
    with pytest.raises(ValueError, match="CLOUDNS_AUTH_PASSWORD"):
        certsvc.validate_provider_config("cloudns", {"CLOUDNS_AUTH_ID": "1"})
    with pytest.raises(ValueError, match="Unbekannter Konfigurationsschlüssel"):
        certsvc.validate_provider_config("cloudns", {"CLOUDNS_EVIL": "x"})

    # Sub-Auth-ID statt Auth-ID (Reseller-Konten) ist ausreichend
    cfg = certsvc.validate_provider_config(
        "cloudns",
        {"CLOUDNS_SUB_AUTH_ID": "sub-1", "CLOUDNS_AUTH_PASSWORD": "pw"},
    )
    assert cfg == {"CLOUDNS_SUB_AUTH_ID": "sub-1", "CLOUDNS_AUTH_PASSWORD": "pw"}

    # Beide IDs gleichzeitig sind mehrdeutig (lego ignoriert die Sub-ID)
    # und werden abgelehnt.
    with pytest.raises(ValueError, match="nicht beide"):
        certsvc.validate_provider_config(
            "cloudns",
            {"CLOUDNS_AUTH_ID": "1", "CLOUDNS_SUB_AUTH_ID": "2",
             "CLOUDNS_AUTH_PASSWORD": "pw"},
        )

    # Optionale Sync-Tuning-Keys werden als Sekundenwerte validiert und
    # durchgereicht.
    cfg = certsvc.validate_provider_config(
        "cloudns",
        {"CLOUDNS_AUTH_ID": "1", "CLOUDNS_AUTH_PASSWORD": "pw",
         "CLOUDNS_PROPAGATION_TIMEOUT": "600", "CLOUDNS_POLLING_INTERVAL": "15"},
    )
    assert cfg["CLOUDNS_PROPAGATION_TIMEOUT"] == "600"
    assert cfg["CLOUDNS_POLLING_INTERVAL"] == "15"


@pytest.mark.parametrize(("key", "value"), [
    ("CLOUDNS_PROPAGATION_TIMEOUT", "9000"),
    ("CLOUDNS_PROPAGATION_TIMEOUT", "abc"),
    ("CLOUDNS_PROPAGATION_TIMEOUT", "5"),
    ("CLOUDNS_PROPAGATION_TIMEOUT", "١٥"),
    ("CLOUDNS_POLLING_INTERVAL", "0"),
    ("CLOUDNS_POLLING_INTERVAL", "1;2"),
    ("CLOUDNS_POLLING_INTERVAL", "𝟏𝟓"),
])
def test_validate_provider_config_cloudns_rejects_bad_sync_values(env, key, value):
    from app.services import certs as certsvc

    with pytest.raises(ValueError, match=key):
        certsvc.validate_provider_config(
            "cloudns",
            {"CLOUDNS_AUTH_ID": "1", "CLOUDNS_AUTH_PASSWORD": "pw", key: value},
        )


def test_lego_version_probe_detects_v4_and_v5(env, monkeypatch):
    import app.services.certs as certsvc

    def fake_run(cmd, **kwargs):
        if "--version" in cmd or "version" in cmd:
            out = fake_run.output
            return SimpleNamespace(returncode=0, stdout=out, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    for output, expected in (
        ("lego version v5.1.0 linux/amd64", True),
        ("lego version 4.23.1 linux/amd64", False),
        ("", False),
    ):
        monkeypatch.setattr(certsvc, "_lego_major", None)
        fake_run.output = output
        monkeypatch.setattr(certsvc.subprocess, "run", fake_run)
        assert certsvc._lego_v5() is expected


def test_lego_v5_puts_flags_after_run_command(env, acme, monkeypatch):
    """v5: 'lego run --flags -d domain' – globale Flags gibt es nicht mehr
    und 'renew' existiert nicht (run erneuert selbst)."""
    monkeypatch.setattr(acme, "_lego_major", 5)
    monkeypatch.setattr(acme, "_lego_migrated", True)
    db = env["db"]
    cid = db.execute(
        "INSERT INTO certificates (name, domains, email, dns_provider, provider_config)"
        " VALUES (?, ?, ?, ?, ?)",
        ("lego-v5", '["example.com", "*.example.com"]', "admin@example.com",
         "cloudflare", json.dumps({"CLOUDFLARE_DNS_API_TOKEN": "t"})),
    )
    cert = db.one("SELECT * FROM certificates WHERE id = ?", (cid,))
    crt = Path(acme.cert_paths(cert)[0])
    crt.parent.mkdir(parents=True, exist_ok=True)
    crt.write_bytes(b"existing certificate")  # Erneuerungs-Fall

    calls = []
    monkeypatch.setattr(
        acme.subprocess, "run",
        lambda cmd, **kwargs: (
            calls.append(cmd),
            crt.write_bytes(b"issued certificate"),
            SimpleNamespace(returncode=0, stdout="", stderr=""),
        )[-1],
    )
    monkeypatch.setattr(acme, "deploy_cert", lambda cert_id: None)
    acme.issue(cid, renew=True)

    assert len(calls) == 1
    cmd = calls[0]
    assert cmd[:2] == ["lego", "run"]
    assert "renew" not in cmd
    run_index = cmd.index("run")
    assert cmd.index("--accept-tos") > run_index
    assert cmd.index("--dns") > run_index
    assert cmd[cmd.index("--dns") + 1] == "cloudflare"
    # Domains via -d hinter dem Kommando
    domains = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-d"]
    assert domains == ["example.com", "*.example.com"]
    assert "--domains" not in cmd
    assert cmd.index("example.com") > run_index


def test_lego_v5_migrates_legacy_account_layout_once(env, acme, monkeypatch):
    monkeypatch.setattr(acme, "_lego_major", 5)
    monkeypatch.setattr(acme, "_lego_migrated", False)

    legacy_dir = Path(acme.ACME_DIR) / "accounts" / "acme.example.com" / "admin"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    (legacy_dir / "account.json").write_text("{}")

    db = env["db"]
    cid = db.execute(
        "INSERT INTO certificates (name, domains, email, dns_provider, provider_config)"
        " VALUES (?, ?, ?, ?, ?)",
        ("lego-v5-migrate", '["example.com"]', "admin@example.com",
         "cloudflare", json.dumps({"CLOUDFLARE_DNS_API_TOKEN": "t"})),
    )
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(acme.subprocess, "run", fake_run)
    monkeypatch.setattr(
        acme.x509, "load_pem_x509_certificate",
        lambda data: SimpleNamespace(
            not_valid_after_utc=datetime(2030, 1, 1, tzinfo=timezone.utc)
        ),
    )
    acme.issue(cid)
    migrate_cmd, migrate_kwargs = calls[0]
    assert migrate_cmd[:2] == ["lego", "migrate"]
    assert migrate_cmd[migrate_cmd.index("--path") + 1] == acme.ACME_DIR
    # lego v5 fragt interaktiv "Continue?" – die Bestätigung muss per stdin kommen
    assert migrate_kwargs["input"] == "y\n"
    # lego v5 globbt das certificates-Verzeichnis; die App legt es vorher an
    assert (Path(acme.ACME_DIR) / "certificates").is_dir()
    assert calls[1][0][:2] == ["lego", "run"]

    # Migration läuft nur einmal pro Prozess
    calls.clear()
    acme.issue(cid)
    assert all(c[0][1] != "migrate" for c in calls)
    assert calls[0][0][:2] == ["lego", "run"]


def test_lego_v5_migration_failure_surfaces_fatal_tail(env, acme, monkeypatch):
    """Schlägt 'lego migrate' fehl, landet der Fehler in der Zertifikatsmeldung;
    lego darf nicht ohne Migration weiterlaufen."""
    monkeypatch.setattr(acme, "_lego_major", 5)
    monkeypatch.setattr(acme, "_lego_migrated", False)

    legacy_dir = Path(acme.ACME_DIR) / "accounts" / "acme.example.com" / "admin"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    (legacy_dir / "account.json").write_text("{}")

    db = env["db"]
    cid = db.execute(
        "INSERT INTO certificates (name, domains, email, dns_provider, provider_config)"
        " VALUES (?, ?, ?, ?, ?)",
        ("lego-v5-migrate-fail", '["example.com"]', "admin@example.com",
         "cloudflare", json.dumps({"CLOUDFLARE_DNS_API_TOKEN": "t"})),
    )

    def fake_run(cmd, **kwargs):
        assert cmd[1] == "migrate", "lego run darf ohne Migration nicht starten"
        return SimpleNamespace(
            returncode=1, stdout="",
            stderr='WARN Please create a backup of "/data/acme" before the migration.\n'
                   "FATAL Could not read from the console",
        )

    monkeypatch.setattr(acme.subprocess, "run", fake_run)
    acme.issue(cid)
    cert = db.one("SELECT * FROM certificates WHERE id = ?", (cid,))
    assert cert["status"] == "error"
    assert "lego migrate fehlgeschlagen" in cert["message"]
    assert "Could not read from the console" in cert["message"]


def test_cloudns_issuance_rejects_legacy_entries_with_both_ids(env, acme, monkeypatch):
    """Legacy-DB-Einträge mit beiden IDs werden beim Ausstellen laut abgewiesen,
    statt stillschweigend am falschen Konto zu agieren."""
    db = env["db"]
    cid = db.execute(
        "INSERT INTO certificates (name, domains, dns_provider, provider_config)"
        " VALUES (?, ?, ?, ?)",
        ("cloudns-legacy", '["example.com"]', "cloudns",
         json.dumps({
             "CLOUDNS_AUTH_ID": "1", "CLOUDNS_SUB_AUTH_ID": "2",
             "CLOUDNS_AUTH_PASSWORD": "pw",
         })),
    )

    def unexpected_process(*args, **kwargs):
        pytest.fail("lego must not start with ambiguous ClouDNS credentials")

    monkeypatch.setattr(acme.subprocess, "run", unexpected_process)
    monkeypatch.setattr(acme.subprocess, "Popen", unexpected_process)

    acme.issue(cid)
    cert = db.one("SELECT * FROM certificates WHERE id = ?", (cid,))
    assert cert["status"] == "error"
    assert "nur eine Auth-ID" in cert["message"]


def test_providers_include_technitium_and_manual(env):
    import importlib
    import app.services.certs as certsvc
    importlib.reload(certsvc)
    providers = certsvc.providers_public()
    assert "technitium" in providers
    assert "manual" in providers
    assert providers["technitium"]["env"][0][0] == "TECHNITIUM_SERVER"
    assert providers["manual"]["env"] == []


def test_technitium_env_validation(env):
    import importlib
    import app.services.certs as certsvc
    importlib.reload(certsvc)
    with pytest.raises(ValueError, match="TECHNITIUM"):
        certsvc._technitium_env({})
    env_map = certsvc._technitium_env(
        {"TECHNITIUM_SERVER": "http://10.0.0.5:5380/", "TECHNITIUM_TOKEN": "abc"}
    )
    assert env_map["TECHNITIUM_SERVER"] == "http://10.0.0.5:5380"
    assert env_map["TECHNITIUM_TOKEN"] == "abc"
    assert env_map["EXEC_PATH"].endswith("technitium_hook.sh")
    import os
    assert os.path.exists(env_map["EXEC_PATH"])


def test_pem_bytes_includes_issuer_chain(env):
    import importlib
    import app.services.certs as certsvc
    importlib.reload(certsvc)
    cert_dir = certsvc.ACME_DIR
    import os
    os.makedirs(cert_dir, exist_ok=True)
    cert = {"name": "wildcard.bartel.sh", "domains": '["*.bartel.sh"]'}
    base = certsvc._base(cert)
    crt = os.path.join(cert_dir, "certificates", base + ".crt")
    issuer = os.path.join(cert_dir, "certificates", base + ".issuer.crt")
    key = os.path.join(cert_dir, "certificates", base + ".key")
    os.makedirs(os.path.dirname(crt), exist_ok=True)
    with open(crt, "wb") as f:
        f.write(b"-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n")
    with open(issuer, "wb") as f:
        f.write(b"-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----\n")
    with open(key, "wb") as f:
        f.write(b"-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n")
    bundle = certsvc.pem_bytes(cert)
    key = certsvc.key_bytes(cert)
    assert b"LEAF" in bundle
    assert b"INTERMEDIATE" in bundle
    assert b"KEY" in key
    assert bundle.index(b"LEAF") < bundle.index(b"INTERMEDIATE")


def test_write_cert_files_updates_compatible_pem_and_split_files(tmp_path):
    import app.services.deploy as deploysvc

    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    legacy = cert_dir / "demo.example.com.pem"
    legacy.write_bytes(b"old pem")

    cert_files = {
        "demo.example.com.crt": b"-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n",
        "demo.example.com.key": b"-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n",
    }

    count = deploysvc._write_cert_files(str(cert_dir), cert_files)
    assert count == 3
    assert (cert_dir / "demo.example.com.crt").read_bytes() == cert_files["demo.example.com.crt"]
    assert (cert_dir / "demo.example.com.key").read_bytes() == cert_files["demo.example.com.key"]
    assert legacy.read_bytes() == cert_files["demo.example.com.crt"] + cert_files["demo.example.com.key"]


def test_manual_challenge_flow(env):
    import importlib
    import app.services.certs as certsvc
    importlib.reload(certsvc)
    db = env["db"]
    cid = db.execute(
        "INSERT INTO certificates (name, domains, dns_provider) VALUES (?, ?, ?)",
        ("manual-test", '["example.com"]', "manual"),
    )
    cert = db.one("SELECT * FROM certificates WHERE id = ?", (cid,))
    # Keine Challenge → None
    assert certsvc.get_pending_challenge(cert) is None
    # Records-Datei simulieren
    records_file, confirm_file = certsvc._manual_paths(cert)
    with open(records_file, "w") as f:
        f.write("_acme-challenge.example.com TOKEN123\n")
    pending = certsvc.get_pending_challenge(cert)
    assert pending == [{"domain": "_acme-challenge.example.com", "value": "TOKEN123"}]
    # Bestätigen
    ok, msg = certsvc.confirm_manual(cid)
    assert ok
    assert certsvc.get_pending_challenge(cert) is None  # Confirm-Datei existiert → fertig
    certsvc._cleanup_manual(cert)


@pytest.fixture()
def acme(env, monkeypatch):
    import app.services.certs as certsvc

    importlib.reload(certsvc)
    # lego-Version-Cache für deterministische Tests festpinnen
    monkeypatch.setattr(certsvc, "_lego_major", 4)
    monkeypatch.setattr(certsvc, "_lego_migrated", True)
    return certsvc


@pytest.mark.parametrize(("value", "expected"), [
    ("9.9.9.9", "9.9.9.9:53"),
    (" 1.1.1.1:5353 ", "1.1.1.1:5353"),
    ("9.9.9.9:1", "9.9.9.9:1"),
    ("9.9.9.9:65535", "9.9.9.9:65535"),
    ("2620:FE:0:0:0:0:0:FE", "[2620:fe::fe]:53"),
    ("[2620:fe::fe]", "[2620:fe::fe]:53"),
    ("[2620:fe::fe]:5353", "[2620:fe::fe]:5353"),
    ("[2620:fe::fe]:1", "[2620:fe::fe]:1"),
    ("[2620:fe::fe]:65535", "[2620:fe::fe]:65535"),
    ("[2620:fe::fe]:00053", "[2620:fe::fe]:53"),
    ("9.9.9.9:00053", "9.9.9.9:53"),
    ("[::ffff:192.0.2.53]:5353", f"[{ipaddress.IPv6Address('::ffff:192.0.2.53')}]:5353"),
])
def test_dns_resolver_validation(value, expected):
    from app.services import validate

    assert validate.clean_dns_resolvers([value]) == [expected]


@pytest.mark.parametrize("values", [
    None, "9.9.9.9", [None], [53], [""], ["dns.example.com"],
    ["999.9.9.9"], ["https://9.9.9.9"], ["9.9.9.9:0"],
    ["9.9.9.9:65536"], ["9.9.9.9:"], ["9.9.9.9:abc"],
    ["[2620:fe::fe"], ["[9.9.9.9]:53"], ["[2620:fe::fe]:0"],
    ["[]"], ["[[2620:fe::fe]]"], ["[2620:fe::fe]]:53"],
    ["[2620:fe::fe]53"], ["[2620:fe::fe]extra"], ["[2620:fe::fe]:"],
    ["[2620:fe::fe]:53:53"], ["[2620:fe::fe]:65536"],
    ["[2620:fe::fe]:+53"], ["[2620:fe::fe]:5 3"],
    ["[2620:fe::fe]:\u0665\u0663"], ["9.9.9.9:\uff15\uff13"],
    ["[fe80::1%eth0]:53"], ["9.9.9.9;touch /tmp/x"], ["--dns.disable-cp"],
])
def test_dns_resolver_validation_rejects_invalid_values(values):
    from app.services import validate

    with pytest.raises(ValueError, match="DNS-Server"):
        validate.clean_dns_resolvers(values)


@pytest.mark.parametrize("suffix", ["", "]", "]:53"])
def test_dns_resolver_rejects_long_bracket_input(suffix):
    from app.services import validate

    resolver = "[" + "[\\" * 50_000 + suffix
    with pytest.raises(ValueError, match="DNS-Server"):
        validate.clean_dns_resolvers([resolver])


def test_acme_settings_defaults_and_persistence(env, acme):
    defaults = {"dns_resolvers": ["9.9.9.9:53", "1.1.1.1:53"]}
    assert acme.get_acme_settings() == defaults
    acme.get_acme_settings()["dns_resolvers"].clear()
    assert acme.get_acme_settings() == defaults

    acme.save_acme_settings(["1.1.1.1", "1.1.1.1:53", "2620:fe::fe", "9.9.9.9:5353"])
    expected = {"dns_resolvers": ["1.1.1.1:53", "[2620:fe::fe]:53", "9.9.9.9:5353"]}
    row = env["db"].one("SELECT value FROM alert_state WHERE key = 'acme_settings'")
    assert row is not None
    assert json.loads(row["value"]) == expected
    env["db"].init_db()
    importlib.reload(acme)
    assert acme.get_acme_settings() == expected

    with pytest.raises(ValueError, match="DNS-Server"):
        acme.save_acme_settings(["8.8.8.8", "invalid"])
    assert acme.get_acme_settings() == expected

    acme.save_acme_settings([])
    importlib.reload(acme)
    assert acme.get_acme_settings() == {"dns_resolvers": []}


@pytest.mark.parametrize("provider", ["cloudflare", "cloudns", "technitium", "manual"])
@pytest.mark.parametrize(("renew", "existing_cert"), [(False, False), (True, True), (True, False)])
@pytest.mark.parametrize(("resolvers", "expected"), [
    (None, ["9.9.9.9:53", "1.1.1.1:53"]),
    ([], []),
    (["9.9.9.9:5353", "2620:fe::fe"], ["9.9.9.9:5353", "[2620:fe::fe]:53"]),
])
def test_acme_uses_dns_resolvers_for_all_issuance_paths(
    env, acme, monkeypatch, provider, renew, existing_cert, resolvers, expected
):
    if resolvers is not None:
        acme.save_acme_settings(resolvers)
    config = {
        "CLOUDFLARE_DNS_API_TOKEN": "test-token",
        "CLOUDNS_AUTH_ID": "12345",
        "CLOUDNS_AUTH_PASSWORD": "test-pass",
        "CLOUDNS_PROPAGATION_TIMEOUT": "600",
        "TECHNITIUM_SERVER": "http://192.0.2.1:5380",
        "TECHNITIUM_TOKEN": "test-token",
    }
    db = env["db"]
    cid = db.execute(
        "INSERT INTO certificates (name, domains, email, dns_provider, provider_config)"
        " VALUES (?, ?, ?, ?, ?)",
        ("dns-test", '["example.com", "*.example.com"]', "admin@example.com",
         provider, json.dumps(config)),
    )
    cert = db.one("SELECT * FROM certificates WHERE id = ?", (cid,))
    assert cert is not None
    crt = Path(acme.cert_paths(cert)[0])
    crt.parent.mkdir(parents=True, exist_ok=True)
    if existing_cert:
        crt.write_bytes(b"existing certificate")
    calls = []
    deployed = []
    expiry = datetime(2030, 1, 1, tzinfo=timezone.utc)

    def fake_lego(cmd, **kwargs):
        calls.append((cmd, kwargs))
        crt.write_bytes(b"issued certificate")
        return SimpleNamespace(returncode=0, stdout="", stderr="", wait=lambda timeout: 0)

    monkeypatch.setattr(acme.subprocess, "run", fake_lego)
    monkeypatch.setattr(acme.subprocess, "Popen", fake_lego)
    monkeypatch.setattr(
        acme.x509, "load_pem_x509_certificate",
        lambda data: SimpleNamespace(not_valid_after_utc=expiry),
    )
    monkeypatch.setattr(acme, "deploy_cert", deployed.append)

    acme.issue(cid, renew=renew)

    assert len(calls) == 1
    cmd, kwargs = calls[0]
    resolver_indices = [i for i, arg in enumerate(cmd) if arg == "--dns.resolvers"]
    assert [cmd[i + 1] for i in resolver_indices] == expected
    assert all(i + 1 < len(cmd) - 1 for i in resolver_indices)
    assert cmd[-1] == ("renew" if renew and existing_cert else "run")
    assert cmd[cmd.index("--dns") + 1] == (
        provider if provider in ("cloudflare", "cloudns") else "exec"
    )
    assert [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--domains"] == [
        "example.com", "*.example.com"
    ]
    assert "--dns.disable-cp" not in cmd
    assert "--dns.propagation-disable-ans" not in cmd
    if provider == "cloudflare":
        assert kwargs["env"]["CLOUDFLARE_DNS_API_TOKEN"] == "test-token"
    elif provider == "cloudns":
        assert kwargs["env"]["CLOUDNS_AUTH_ID"] == "12345"
        assert kwargs["env"]["CLOUDNS_AUTH_PASSWORD"] == "test-pass"
        assert kwargs["env"]["CLOUDNS_PROPAGATION_TIMEOUT"] == "600"
        assert "CLOUDNS_SUB_AUTH_ID" not in kwargs["env"]
    else:
        assert kwargs["env"]["EXEC_PATH"]
    issued = db.one("SELECT * FROM certificates WHERE id = ?", (cid,))
    assert issued is not None
    assert issued["status"] == "active"
    assert issued["not_after"] == expiry.isoformat()
    assert deployed == [cid]


@pytest.mark.parametrize("provider", ["cloudflare", "manual"])
@pytest.mark.parametrize("settings", [
    "{", "[]", "{}", '{"dns_resolvers": null}', '{"dns_resolvers": ["invalid"]}',
])
def test_invalid_stored_acme_settings_fail_before_starting_lego(
    env, acme, monkeypatch, provider, settings
):
    db = env["db"]
    db.execute(
        "INSERT INTO alert_state (key, value) VALUES ('acme_settings', ?)", (settings,)
    )
    cid = db.execute(
        "INSERT INTO certificates (name, domains, dns_provider) VALUES (?, ?, ?)",
        ("invalid-dns", '["example.com"]', provider),
    )

    def unexpected_process(*args, **kwargs):
        pytest.fail("lego must not start with invalid DNS settings")

    monkeypatch.setattr(acme.subprocess, "run", unexpected_process)
    monkeypatch.setattr(acme.subprocess, "Popen", unexpected_process)
    acme.issue(cid)
    cert = db.one("SELECT * FROM certificates WHERE id = ?", (cid,))
    assert cert is not None
    assert cert["status"] == "error"
    assert cert["message"]


# ---------------- Security-Regressionstests ----------------

def test_clean_balance_rejects_injection():
    from app.services import validate

    assert validate.clean_balance("roundrobin") == "roundrobin"
    assert validate.clean_balance("url_param sid") == "url_param sid"
    assert validate.clean_balance("hdr(host)") == "hdr(host)"
    assert validate.clean_balance("random(2)") == "random(2)"
    for malicious in (
        "roundrobin\nbackend evil",
        "roundrobin server evil 10.0.0.9:4444 check",
        "hdr(host) use_domain_only; shutdown",
        "roundrobin;shutdown",
    ):
        with pytest.raises(ValueError):
            validate.clean_balance(malicious)


def test_clean_config_block_rejects_sections_and_code_execution():
    from app.services import validate

    for block in (
        "program evil\n  command /bin/sh",
        "lua-load /tmp/evil.lua",
        "module-load evil.so",
        "stats socket *:9999 level admin",
        # Whitespace-Umgehungsversuche des Directive-Checks
        "stats    socket *:9999 level admin",
        "stats\tsocket *:9999 level admin",
        "  LUA-LOAD  /tmp/evil.lua  ",
        "lua-load-per-thread /tmp/evil.lua",
        "frontend evil\n  bind *:80",
        "# ok\nbackend evil",
        "resolvers evil\n  nameserver n 10.0.0.9",
    ):
        with pytest.raises(ValueError):
            validate.clean_config_block(block, "global_extra")
    assert validate.clean_config_block(
        "# Kommentar\ntune.bufsize 16384\nlog stdout format raw local0 info"
    ).startswith("# Kommentar")


def test_clean_config_block_allows_stats_directives_without_socket():
    from app.services import validate

    assert validate.clean_config_block("stats timeout 30s") == "stats timeout 30s"


def test_clean_webhook_url_rejects_non_http_schemes():
    from app.services import validate

    assert validate.clean_webhook_url("") == ""
    assert validate.clean_webhook_url("https://hooks.example.com/x").startswith("https://")
    for url in ("file:///etc/passwd", "ftp://x/y", "http://user:pass@host/x", "gopher://x"):
        with pytest.raises(ValueError):
            validate.clean_webhook_url(url)


def test_validate_provider_config_rejects_unknown_keys_and_meta_characters():
    from app.services import certs as certsvc

    cfg = certsvc.validate_provider_config(
        "technitium",
        {"TECHNITIUM_SERVER": "http://192.0.2.1:5380", "TECHNITIUM_TOKEN": "abc123"},
    )
    assert cfg == {
        "TECHNITIUM_SERVER": "http://192.0.2.1:5380",
        "TECHNITIUM_TOKEN": "abc123",
    }
    with pytest.raises(ValueError, match="Unbekannter Konfigurationsschlüssel"):
        certsvc.validate_provider_config("technitium", {"EVIL": "x"})
    with pytest.raises(ValueError):
        certsvc.validate_provider_config("technitium", {"TECHNITIUM_SERVER": "file:///e"})
    with pytest.raises(ValueError):
        certsvc.validate_provider_config("technitium", {"TECHNITIUM_TOKEN": "a; rm -rf /"})
    with pytest.raises(ValueError):
        certsvc.validate_provider_config("technitium", {"TECHNITIUM_TOKEN": "a\nb"})


def test_alert_settings_smtp_password_is_encrypted_at_rest(env):
    from app.services import alerting

    alerting.save_settings({"enabled": 0, "smtp_pass": "geheim123", "smtp_host": ""})
    row = env["db"].one("SELECT * FROM alert_settings WHERE id = 1")
    assert row["smtp_pass"].startswith("enc:")
    assert "geheim123" not in row["smtp_pass"]
    assert alerting.get_settings()["smtp_pass"] == "geheim123"


def test_alert_settings_reject_file_webhook_urls(env):
    from app.services import alerting

    with pytest.raises(ValueError, match="Webhook-URL"):
        alerting.save_settings({"webhook_url": "file:///etc/passwd"})
    alerting.save_settings({"webhook_url": "https://hooks.example.com/x"})
    assert alerting.get_settings()["webhook_url"] == "https://hooks.example.com/x"


def test_ldap_bind_password_is_encrypted_at_rest(env):
    from app.services import ldapsvc

    ldapsvc.save_settings(
        {"enabled": 0, "server_uri": "ldaps://ldap.example.com", "bind_password": "topsecret"}
    )
    row = env["db"].one("SELECT value FROM alert_state WHERE key = 'ldap_settings'")
    assert "topsecret" not in row["value"]
    settings = ldapsvc.get_settings()
    assert settings["bind_password"] == "topsecret"
    assert settings["use_tls"] == 1


def test_ldap_settings_reject_non_ldap_uri(env):
    from app.services import ldapsvc

    with pytest.raises(ValueError, match="ldap"):
        ldapsvc.save_settings({"server_uri": "http://evil", "bind_password": ""})


def test_ssh_host_key_verification_blocks_key_type_switch(env, tmp_path, monkeypatch):
    import paramiko

    from app.services import sshclient

    monkeypatch.setattr(sshclient, "KNOWN_HOSTS", str(tmp_path / "known_hosts"))

    rsa = paramiko.RSAKey.generate(2048)
    policy = sshclient._VerifyHostKey()
    policy.missing_host_key(None, "host1", rsa)  # TOFU: erster Key wird akzeptiert

    # MITM mit anderem Key-Typ darf nicht akzeptiert werden
    with pytest.raises(paramiko.SSHException, match="ge\u00e4ndert"):
        policy.missing_host_key(None, "host1", paramiko.ECDSAKey.generate())

    # MITM mit gleichem Key-Typ, anderem Key ebenso nicht
    with pytest.raises(paramiko.SSHException, match="ge\u00e4ndert"):
        policy.missing_host_key(None, "host1", paramiko.RSAKey.generate(2048))

    # Passender, bereits gespeicherter Key bleibt akzeptiert
    policy.missing_host_key(None, "host1", rsa)


def test_keepalived_auth_pass_is_masked_in_get(env, cluster):
    from app.routers import keepalived as router
    from app.services import keepalived as ksvc

    cid = cluster["cluster"]["id"]
    nid = cluster["node"]["id"]
    body = router.KeepalivedIn(
        vip="192.0.2.10/24", iface="eth0", vr_id=51, auth_pass="sneaky",
        nodes=[router.KeepalivedNodeIn(node_id=nid)],
    )
    router.put_keepalived(cid, body, user={"username": "tester"})

    data = router.get_keepalived(cid, user={"username": "tester"})
    assert data["config"]["auth_pass"] == "***"
    assert ksvc.get_cluster_config(cid)["config"]["auth_pass"] == "sneaky"

    body_masked = router.KeepalivedIn(
        vip="192.0.2.10/24", iface="eth0", vr_id=52, auth_pass="***",
        nodes=[router.KeepalivedNodeIn(node_id=nid)],
    )
    router.put_keepalived(cid, body_masked, user={"username": "tester"})
    assert ksvc.get_cluster_config(cid)["config"]["auth_pass"] == "sneaky"


def _server_stat(px, sv, status, check="L4OK"):
    return {
        "pxname": px, "svname": sv, "status": status, "check_status": check,
        "type_name": "server", "type": "2", "scur": "1",
    }


def test_alerting_reports_server_down_and_up_transitions(env, cluster, monkeypatch):
    from app.services import alerting as alertsvc

    node = dict(cluster["node"], cluster_name=cluster["cluster"]["name"])
    statuses = {"current": "UP"}

    def fake_show_info(n):
        return {"Version": "x"}

    def fake_show_stat(n):
        return [
            _server_stat("app_backend", "app1", statuses["current"]),
            _server_stat("app_backend", "app2", "UP"),
        ]

    monkeypatch.setattr(alertsvc.runtimesvc, "show_info", fake_show_info)
    monkeypatch.setattr(alertsvc.runtimesvc, "show_stat", fake_show_stat)
    sent = []
    monkeypatch.setattr(alertsvc, "send", lambda message: sent.append(message))

    alertsvc.save_settings({"enabled": 1, "alert_server_down": 1})

    alertsvc._check_once()
    assert sent == []  # alles UP -> kein Alert

    statuses["current"] = "DOWN"
    alertsvc._check_once()
    assert len(sent) == 1 and "Server DOWN" in sent[0] and "app_backend/app1" in sent[0]

    alertsvc._check_once()  # immer noch DOWN -> kein Doppelt-Alert
    assert len(sent) == 1

    statuses["current"] = "UP"
    alertsvc._check_once()
    assert len(sent) == 2 and "wieder UP" in sent[1]

    alertsvc._check_once()
    assert len(sent) == 2


def test_alerting_server_alerts_can_be_disabled(env, cluster, monkeypatch):
    from app.services import alerting as alertsvc

    node = dict(cluster["node"], cluster_name=cluster["cluster"]["name"])

    monkeypatch.setattr(alertsvc.runtimesvc, "show_info", lambda n: {"Version": "x"})
    monkeypatch.setattr(
        alertsvc.runtimesvc, "show_stat",
        lambda n: [_server_stat("app_backend", "app1", "DOWN")],
    )
    sent = []
    monkeypatch.setattr(alertsvc, "send", lambda message: sent.append(message))

    alertsvc.save_settings({"enabled": 1, "alert_server_down": 0})
    alertsvc._check_once()
    assert sent == []


def test_alerting_ignores_offline_nodes_for_server_alerts(env, cluster, monkeypatch):
    from app.services import alerting as alertsvc

    monkeypatch.setattr(
        alertsvc.runtimesvc, "show_info",
        lambda n: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    called = []
    monkeypatch.setattr(
        alertsvc.runtimesvc, "show_stat", lambda n: called.append(n) or [],
    )
    sent = []
    monkeypatch.setattr(alertsvc, "send", lambda message: sent.append(message) or [])

    alertsvc.save_settings({"enabled": 1, "alert_server_down": 1})
    alertsvc._check_once()
    assert called == []  # Node offline -> Statistik wird gar nicht erst abgefragt
    assert all("Server DOWN" not in m for m in sent)


def test_alerting_keeps_down_flag_during_maintenance(env, cluster, monkeypatch):
    from app.services import alerting as alertsvc

    statuses = {"current": "DOWN"}

    def fake_show_stat(n):
        return [_server_stat("app_backend", "app1", statuses["current"])]

    monkeypatch.setattr(alertsvc.runtimesvc, "show_info", lambda n: {"Version": "x"})
    monkeypatch.setattr(alertsvc.runtimesvc, "show_stat", fake_show_stat)
    sent = []
    monkeypatch.setattr(alertsvc, "send", lambda message: sent.append(message) or [])
    alertsvc.save_settings({"enabled": 1, "alert_server_down": 1})

    alertsvc._check_once()
    assert len(sent) == 1  # DOWN gemeldet

    statuses["current"] = "MAINT"  # administrativ -> keine Recovery, kein Flag-Reset
    alertsvc._check_once()
    assert len(sent) == 1

    statuses["current"] = "DOWN"  # gleiche Störung -> kein zweiter DOWN-Alert
    alertsvc._check_once()
    assert len(sent) == 1

    statuses["current"] = "UP"
    alertsvc._check_once()
    assert len(sent) == 2 and "wieder UP" in sent[1]


def test_alerting_retries_failed_delivery_and_keeps_alerts(env, cluster, monkeypatch):
    from app.services import alerting as alertsvc

    statuses = {"current": "DOWN"}
    failures = {"left": 1}

    def fake_show_stat(n):
        return [_server_stat("app_backend", "app1", statuses["current"])]

    def flaky_send(message):
        if failures["left"] > 0:
            failures["left"] -= 1
            return ["Webhook: Versand fehlgeschlagen"]
        sent.append(message)
        return []

    monkeypatch.setattr(alertsvc.runtimesvc, "show_info", lambda n: {"Version": "x"})
    monkeypatch.setattr(alertsvc.runtimesvc, "show_stat", fake_show_stat)
    sent = []
    monkeypatch.setattr(alertsvc, "send", flaky_send)
    alertsvc.save_settings({"enabled": 1, "alert_server_down": 1})

    alertsvc._check_once()  # Zustellung schlägt fehl -> Alert darf nicht verloren gehen
    assert sent == []
    key = "server_down:{}:app_backend/app1".format(cluster["node"]["id"])
    assert alertsvc._state_get(key).startswith("1P:")

    alertsvc._check_once()  # Zustand unverändert -> Retry liefert den Alert nach
    assert len(sent) == 1 and "Server DOWN" in sent[0]
    assert alertsvc._state_get(key) == "1"


def test_alerting_batches_simultaneous_server_outages(env, cluster, monkeypatch):
    from app.services import alerting as alertsvc

    def fake_show_stat(n):
        return [
            _server_stat("app_backend", "app1", "DOWN"),
            _server_stat("app_backend", "app2", "DOWN"),
        ]

    monkeypatch.setattr(alertsvc.runtimesvc, "show_info", lambda n: {"Version": "x"})
    monkeypatch.setattr(alertsvc.runtimesvc, "show_stat", fake_show_stat)
    sent = []
    monkeypatch.setattr(alertsvc, "send", lambda message: sent.append(message) or [])
    alertsvc.save_settings({"enabled": 1, "alert_server_down": 1})

    alertsvc._check_once()
    assert len(sent) == 1  # eine gebündelte Nachricht statt einer je Server
    assert "2 Server" in sent[0] and "app1" in sent[0] and "app2" in sent[0]


def test_webhook_payload_matches_configured_type(env):
    from app.services import alerting as alertsvc

    generic = alertsvc._webhook_payload({}, "einfach")
    assert json.loads(generic) == {"text": "einfach"}

    slack = alertsvc._webhook_payload(
        {"webhook_type": "slack", "webhook_channel": "#ops"}, "moin")
    assert json.loads(slack) == {"text": "moin", "channel": "#ops"}

    telegram = alertsvc._webhook_payload(
        {"webhook_type": "telegram", "webhook_channel": "@meinkanal"}, "moin")
    assert json.loads(telegram) == {"chat_id": "@meinkanal", "text": "moin"}


def test_webhook_payload_escapes_json_control_characters(env):
    from app.services import alerting as alertsvc

    payload = json.loads(
        alertsvc._webhook_payload({}, 'quote " backslash \\ line\nbreak \t tab')
    )
    assert payload["text"] == 'quote " backslash \\ line\nbreak \t tab'


def test_webhook_settings_validation(env):
    from app.services import alerting as alertsvc

    alertsvc.save_settings(
        {"enabled": 0, "webhook_url": "https://api.telegram.org/bot1: x/sendMessage",
         "webhook_type": "telegram", "webhook_channel": "@meinkanal"}
    )
    st = alertsvc.get_settings()
    assert st["webhook_type"] == "telegram"
    assert st["webhook_channel"] == "@meinkanal"

    with pytest.raises(ValueError, match="Chat-ID"):
        alertsvc.save_settings({"webhook_type": "telegram", "webhook_channel": ""})
    with pytest.raises(ValueError, match="Webhook-Typ"):
        alertsvc.save_settings({"webhook_type": "pigeon"})
    with pytest.raises(ValueError, match="Telegram-Chat-ID"):
        alertsvc.save_settings(
            {"webhook_type": "telegram", "webhook_channel": "kein plain name!"})
    with pytest.raises(ValueError, match="Webhook-Kanal"):
        alertsvc.save_settings(
            {"webhook_type": "slack", "webhook_channel": "#bad channel; rm -rf"})

    alertsvc.save_settings(
        {"enabled": 0, "webhook_type": "slack", "webhook_channel": "#ops"})
    assert alertsvc.get_settings()["webhook_type"] == "slack"


def test_fetch_live_config_via_ssh(env, monkeypatch):
    from app.services import deploy as deploysvc

    node = {
        "name": "remote", "config_path": "/etc/haproxy/haproxy.cfg",
        "is_local": 0,
    }
    monkeypatch.setattr(
        deploysvc.sshclient, "run_ssh",
        lambda n, cmd, timeout=15: (0, "global\n", ""),
    )
    assert deploysvc.fetch_live_config(node) == "global\n"

    def failing(n, cmd, timeout=15):
        return 1, "", "No such file"

    monkeypatch.setattr(deploysvc.sshclient, "run_ssh", failing)
    with pytest.raises(RuntimeError, match="Config konnte nicht gelesen"):
        deploysvc.fetch_live_config(node)


def test_verify_online_retries_until_success(env, monkeypatch):
    from app.services import deploy as deploysvc

    attempts = []

    def flaky(node):
        attempts.append(1)
        if len(attempts) < 3:
            raise RuntimeError("not yet")
        return {"Version": "3.0"}

    monkeypatch.setattr(deploysvc.runtime, "show_info", flaky)
    monkeypatch.setattr(deploysvc.time, "sleep", lambda s: None)
    assert deploysvc._verify_online({}, attempts=5) == {"Version": "3.0"}
    assert len(attempts) == 3


def test_ensure_online_after_reload_rolls_back_on_dead_node(env, monkeypatch):
    from app.services import deploy as deploysvc

    monkeypatch.setattr(deploysvc, "_verify_online", lambda node, attempts=None: None)
    log = []
    rolled = []
    error, safe = deploysvc._ensure_online_after_reload(
        {}, log, lambda: rolled.append(1) or True, was_online=True
    )
    assert rolled == [1]
    assert error and "durchgeführt" in error
    assert safe is True

    # Rollback schlägt fehl -> entsprechende Rückmeldung
    error, safe = deploysvc._ensure_online_after_reload(
        {}, log, lambda: rolled.append(2) or False, was_online=True
    )
    assert "Rollback fehlgeschlagen" in error

    # Node antwortet direkt -> kein Rollback
    monkeypatch.setattr(
        deploysvc, "_verify_online", lambda node, attempts=None: {"Version": "x"}
    )
    log.clear()
    assert deploysvc._ensure_online_after_reload(
        {}, log, lambda: False, was_online=True
    ) == (None, False)
    assert rolled[-1] == 2


def test_verify_online_requires_recognizable_haproxy_fields(env, monkeypatch):
    from app.services import deploy as deploysvc

    calls = {"n": 0}

    def empty_then_valid(node):
        calls["n"] += 1
        if calls["n"] < 2:
            return {}  # Socket antwortet ohne verwertbare Felder
        return {"Version": "3.0", "Pid": "1"}

    monkeypatch.setattr(deploysvc.runtime, "show_info", empty_then_valid)
    sleeps = []
    monkeypatch.setattr(deploysvc.time, "sleep", sleeps.append)
    assert deploysvc._verify_online({}) == {"Version": "3.0", "Pid": "1"}
    assert calls["n"] == 2
    assert sleeps == [2]  # nur zwischen den Versuchen schlafen


def test_ensure_online_skips_rollback_when_node_was_offline_before(env, monkeypatch):
    from app.services import deploy as deploysvc

    # Runtime-Socket war auch vor dem Deploy nicht erreichbar:
    # kein Rollback, Deploy gilt trotzdem als erfolgreich.
    monkeypatch.setattr(deploysvc, "_verify_online", lambda node, attempts=None: None)
    log = []
    rolled = []
    assert deploysvc._ensure_online_after_reload(
        {}, log, lambda: rolled.append(1) or True, was_online=False
    ) == (None, False)
    assert rolled == []
    assert any("kein Rollback" in line for line in log)


def test_deploy_diff_endpoint_reports_changes(env, cluster, monkeypatch):
    from app.routers import clusters as clusters_router

    cluster_rows = {}

    def fake_fetch(node):
        return "global\n    stats timeout 30s\n"

    def fake_generate(cluster, node):
        return cluster_rows.get("cfg", "global\n    stats timeout 30s\n")

    monkeypatch.setattr(clusters_router.deploysvc, "fetch_live_config", fake_fetch)
    monkeypatch.setattr(clusters_router, "generate_config", fake_generate)

    cid = cluster["cluster"]["id"]
    body = clusters_router.DeployIn()

    # Keine Unterschiede
    res = clusters_router.deploy_diff(cid, body, user={"username": "tester"})
    assert len(res["results"]) == 1
    assert res["results"][0]["changed"] is False
    assert res["results"][0]["diff"] == "(keine Unterschiede)"

    # Mit Änderungen
    cluster_rows["cfg"] = "global\n    stats timeout 60s\n"
    res = clusters_router.deploy_diff(cid, body, user={"username": "tester"})
    assert res["results"][0]["changed"] is True
    assert "-    stats timeout 30s" in res["results"][0]["diff"]
    assert "+    stats timeout 60s" in res["results"][0]["diff"]

    # Node nicht lesbar
    def broken_fetch(node):
        raise RuntimeError("ssh down")

    monkeypatch.setattr(clusters_router.deploysvc, "fetch_live_config", broken_fetch)
    res = clusters_router.deploy_diff(cid, body, user={"username": "tester"})
    assert res["results"][0]["changed"] is None
    assert res["results"][0]["error"]


def test_mfa_setup_rejected_while_mfa_is_enabled(env, monkeypatch):
    """start_setup würde aktives MFA sofort deaktivieren -> muss abgelehnt werden."""
    from fastapi import HTTPException

    from app.routers import users as users_router
    from app.services import totp as totpsvc

    db = env["db"]
    totpsvc._ensure_column()  # Spalten existieren erst nach dem ersten Aufruf
    uid = db.one("SELECT id FROM users WHERE username = 'admin'")["id"]
    monkeypatch.setattr(totpsvc, "is_enabled", lambda user_id: True)
    with pytest.raises(HTTPException) as exc:
        users_router.mfa_setup(
            user={"id": uid, "username": "admin", "role": "admin"}
        )
    assert exc.value.status_code == 400
    assert "bereits aktiviert" in exc.value.detail
    # Kein Secret-Reset: TOTP bleibt unangetastet
    row = db.one("SELECT totp_enabled, totp_secret FROM users WHERE id = ?", (uid,))
    assert row["totp_enabled"] == 0 and not row["totp_secret"]
