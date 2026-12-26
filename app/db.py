import os
import sqlite3
import threading

DATA_DIR = os.environ.get("HG_DATA", "/data")
DB_PATH = os.path.join(DATA_DIR, "haproxy-gui.db")

_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS clusters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT DEFAULT '',
    global_extra TEXT DEFAULT '',
    defaults_extra TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    ssh_port INTEGER DEFAULT 22,
    ssh_user TEXT DEFAULT 'root',
    ssh_key TEXT DEFAULT '',
    ssh_password TEXT DEFAULT '',
    is_local INTEGER DEFAULT 0,
    config_path TEXT DEFAULT '/etc/haproxy/haproxy.cfg',
    cert_dir TEXT DEFAULT '/etc/haproxy/certs',
    socket_type TEXT DEFAULT 'ssh',
    socket_path TEXT DEFAULT '/var/run/haproxy/admin.sock',
    socket_host TEXT DEFAULT '',
    socket_port INTEGER DEFAULT 0,
    reload_cmd TEXT DEFAULT '',
    UNIQUE(cluster_id, name)
);
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    domains TEXT NOT NULL,
    email TEXT DEFAULT '',
    dns_provider TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'acme',
    provider_config TEXT DEFAULT '{}',
    auto_renew INTEGER DEFAULT 1,
    status TEXT DEFAULT 'pending',
    message TEXT DEFAULT '',
    not_after TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS imported_certificates (
    cert_id INTEGER PRIMARY KEY REFERENCES certificates(id) ON DELETE CASCADE,
    cert_pem BLOB NOT NULL,
    key_encrypted TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS backends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    mode TEXT DEFAULT 'http',
    balance TEXT DEFAULT 'roundrobin',
    check_path TEXT DEFAULT '',
    check_expect TEXT DEFAULT '',
    extra TEXT DEFAULT '',
    UNIQUE(cluster_id, name)
);
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    backend_id INTEGER NOT NULL REFERENCES backends(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    "check" INTEGER DEFAULT 1,
    ssl INTEGER DEFAULT 0,
    ssl_verify INTEGER DEFAULT 0,
    weight INTEGER DEFAULT 100,
    maxconn INTEGER DEFAULT 0,
    backup INTEGER DEFAULT 0,
    UNIQUE(backend_id, name)
);
CREATE TABLE IF NOT EXISTS frontends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    bind_ip TEXT DEFAULT '*',
    bind_family TEXT NOT NULL DEFAULT 'ipv4',
    bind_ips TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL,
    mode TEXT DEFAULT 'http',
    use_ssl INTEGER DEFAULT 0,
    cert_id INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
    ssl_redirect INTEGER DEFAULT 0,
    default_backend_id INTEGER REFERENCES backends(id) ON DELETE SET NULL,
    acls TEXT DEFAULT '[]',
    rules TEXT DEFAULT '[]',
    extra TEXT DEFAULT '',
    rate_limit_requests INTEGER NOT NULL DEFAULT 0,
    rate_limit_period INTEGER NOT NULL DEFAULT 10,
    UNIQUE(cluster_id, name)
);
CREATE TABLE IF NOT EXISTS frontend_certs (
    frontend_id INTEGER NOT NULL REFERENCES frontends(id) ON DELETE CASCADE,
    cert_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    position INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (frontend_id, cert_id)
);
CREATE INDEX IF NOT EXISTS idx_frontend_certs_cert ON frontend_certs(cert_id);
CREATE TABLE IF NOT EXISTS backend_certs (
    backend_id INTEGER NOT NULL REFERENCES backends(id) ON DELETE CASCADE,
    cert_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    position INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (backend_id, cert_id)
);
CREATE INDEX IF NOT EXISTS idx_backend_certs_cert ON backend_certs(cert_id);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'viewer',
    token_version INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    role TEXT DEFAULT 'operator',
    created_at TEXT DEFAULT (datetime('now')),
    last_used TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT DEFAULT (datetime('now')),
    user TEXT DEFAULT 'system',
    action TEXT NOT NULL,
    detail TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS config_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL,
    node_name TEXT DEFAULT '',
    content TEXT NOT NULL,
    user TEXT DEFAULT 'system',
    note TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS alert_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER DEFAULT 0,
    webhook_url TEXT DEFAULT '',
    webhook_type TEXT DEFAULT 'generic',
    webhook_channel TEXT DEFAULT '',
    smtp_host TEXT DEFAULT '',
    smtp_port INTEGER DEFAULT 587,
    smtp_user TEXT DEFAULT '',
    smtp_pass TEXT DEFAULT '',
    smtp_from TEXT DEFAULT '',
    smtp_to TEXT DEFAULT '',
    alert_node_down INTEGER DEFAULT 1,
    alert_server_down INTEGER DEFAULT 1,
    alert_cert_expiry INTEGER DEFAULT 1,
    alert_deploy_fail INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS alert_state (
    key TEXT PRIMARY KEY,
    value TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS keepalived (
    cluster_id INTEGER PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
    vip TEXT DEFAULT '',
    iface TEXT DEFAULT 'eth0',
    vr_id INTEGER DEFAULT 51,
    auth_pass TEXT DEFAULT '',
    track_haproxy INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS keepalived_nodes (
    node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    state TEXT DEFAULT 'BACKUP',
    priority INTEGER DEFAULT 100,
    peer_ip TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS stats_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT DEFAULT (datetime('now')),
    node_id INTEGER NOT NULL,
    item_type TEXT NOT NULL DEFAULT '',
    pxname TEXT NOT NULL DEFAULT '',
    svname TEXT NOT NULL DEFAULT '',
    status TEXT DEFAULT '',
    scur INTEGER DEFAULT 0,
    rate INTEGER DEFAULT 0,
    hrsp_5xx INTEGER DEFAULT 0,
    bin INTEGER DEFAULT 0,
    bout INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_stats_samples_node_ts ON stats_samples(node_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_samples_ts ON stats_samples(ts);
"""


def audit(username, action, detail=""):
    execute(
        "INSERT INTO audit_log (user, action, detail) VALUES (?, ?, ?)",
        (username, action, (detail or "")[:2000]),
    )


def get_db():
    conn = getattr(_local, "conn", None)
    if conn is None:
        os.makedirs(DATA_DIR, exist_ok=True)
        conn = sqlite3.connect(DB_PATH, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        _local.conn = conn
        _harden_db_file()
    return conn


def _harden_db_file():
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def q(sql, args=()):
    return [dict(r) for r in get_db().execute(sql, args).fetchall()]


def one(sql, args=()):
    row = get_db().execute(sql, args).fetchone()
    return dict(row) if row else None


def execute(sql, args=()):
    cur = get_db().execute(sql, args)
    get_db().commit()
    return cur.lastrowid


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    certificate_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(certificates)").fetchall()
    }
    if "source" not in certificate_columns:
        db.execute(
            "ALTER TABLE certificates ADD COLUMN source TEXT NOT NULL DEFAULT 'acme'"
        )
    frontend_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(frontends)").fetchall()
    }
    if "bind_family" not in frontend_columns:
        db.execute(
            "ALTER TABLE frontends ADD COLUMN bind_family TEXT NOT NULL DEFAULT 'ipv4'"
        )
    if "bind_ips" not in frontend_columns:
        db.execute(
            "ALTER TABLE frontends ADD COLUMN bind_ips TEXT NOT NULL DEFAULT ''"
        )
    if "rate_limit_requests" not in frontend_columns:
        db.execute(
            "ALTER TABLE frontends ADD COLUMN rate_limit_requests"
            " INTEGER NOT NULL DEFAULT 0"
        )
    if "rate_limit_period" not in frontend_columns:
        db.execute(
            "ALTER TABLE frontends ADD COLUMN rate_limit_period"
            " INTEGER NOT NULL DEFAULT 10"
        )
    server_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(servers)").fetchall()
    }
    if "ssl_verify" not in server_columns:
        db.execute("ALTER TABLE servers ADD COLUMN ssl_verify INTEGER DEFAULT 0")
    user_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()
    }
    if "token_version" not in user_columns:
        db.execute(
            "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"
        )
    alert_settings_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(alert_settings)").fetchall()
    }
    if "alert_server_down" not in alert_settings_columns:
        db.execute(
            "ALTER TABLE alert_settings ADD COLUMN alert_server_down INTEGER DEFAULT 1"
        )
    if "webhook_type" not in alert_settings_columns:
        db.execute(
            "ALTER TABLE alert_settings ADD COLUMN webhook_type TEXT DEFAULT 'generic'"
        )
    if "webhook_channel" not in alert_settings_columns:
        db.execute(
            "ALTER TABLE alert_settings ADD COLUMN webhook_channel TEXT DEFAULT ''"
        )
    keepalived_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(keepalived)").fetchall()
    }
    if "track_haproxy" not in keepalived_columns:
        db.execute(
            "ALTER TABLE keepalived ADD COLUMN track_haproxy INTEGER DEFAULT 0"
        )
    keepalived_node_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(keepalived_nodes)").fetchall()
    }
    if "peer_ip" not in keepalived_node_columns:
        db.execute(
            "ALTER TABLE keepalived_nodes ADD COLUMN peer_ip TEXT DEFAULT ''"
        )
    db.commit()
    _seed_local()


def _seed_local():
    if os.environ.get("ENABLE_LOCAL_HAPROXY", "true").lower() != "true":
        return
    if one("SELECT id FROM clusters WHERE name = 'Local'"):
        return
    cid = execute(
        "INSERT INTO clusters (name, description) VALUES (?, ?)",
        ("Local", "Eingebettete HAProxy-Instanz in diesem Container"),
    )
    execute(
        "INSERT INTO nodes (cluster_id, name, host, is_local, config_path, cert_dir,"
        " socket_type, socket_path, reload_cmd) VALUES (?, ?, ?, 1, ?, ?, 'unix', ?, 'sigusr2')",
        (
            cid,
            "local",
            "127.0.0.1",
            os.path.join(DATA_DIR, "haproxy", "haproxy.cfg"),
            os.path.join(DATA_DIR, "haproxy", "certs"),
            "/run/haproxy/admin.sock",
        ),
    )
