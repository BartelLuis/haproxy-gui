import base64
import binascii
import hashlib
import hmac
import os
import secrets
import tempfile
import time

from fastapi import Depends, HTTPException, Request

from . import db

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
TOKEN_TTL = int(os.environ.get("TOKEN_TTL_HOURS", "12")) * 3600
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}

_secret = None
_fernet = None
_login_attempts = {}  # ip/username -> [fehlversuch-timestamps]
LOGIN_WINDOW = 300    # 5 Minuten
LOGIN_MAX = 5         # max. Fehlversuche pro Fenster
LOGIN_LOCKOUT = 300   # Sperrdauer in Sekunden


def _load_or_create_secret():
    data_dir = os.environ.get("HG_DATA", "/data")
    os.makedirs(data_dir, exist_ok=True)
    secret_path = os.path.join(data_dir, "app_secret")

    try:
        with open(secret_path, "rb") as secret_file:
            secret = secret_file.read()
    except FileNotFoundError:
        fd, temp_path = tempfile.mkstemp(prefix=".app_secret.", dir=data_dir)
        try:
            with os.fdopen(fd, "wb") as secret_file:
                secret_file.write(secrets.token_urlsafe(32).encode())
                secret_file.flush()
                os.fsync(secret_file.fileno())
            try:
                os.link(temp_path, secret_path)
            except FileExistsError:
                pass
        finally:
            os.unlink(temp_path)
        with open(secret_path, "rb") as secret_file:
            secret = secret_file.read()

    if not secret:
        raise RuntimeError(f"Application secret file is empty: {secret_path}")
    os.chmod(secret_path, 0o600)
    return secret.decode()


def _get_secret():
    global _secret
    if _secret is None:
        secret = os.environ.get("APP_SECRET") or _load_or_create_secret()
        _secret = secret.encode()
    return _secret


def _get_fernet():
    """Symmetrischer Schlüssel (aus secret.key) zum Verschlüsseln von Secrets in der DB."""
    global _fernet
    if _fernet is None:
        import base64 as b64
        from cryptography.fernet import Fernet
        key = b64.urlsafe_b64encode(hashlib.sha256(_get_secret()).digest())
        _fernet = Fernet(key)
    return _fernet


def encrypt_secret(plaintext):
    if not plaintext:
        return ""
    return "enc:" + _get_fernet().encrypt(plaintext.encode()).decode()


def decrypt_secret(value):
    if not value:
        return ""
    if not value.startswith("enc:"):
        return value  # Altbestand unverschlüsselt
    try:
        return _get_fernet().decrypt(value[4:].encode()).decode()
    except Exception:
        return ""


def login_rate_check(key):
    """True = erlaubt, False = gesperrt (zu viele Fehlversuche)."""
    now = time.time()
    attempts = [t for t in _login_attempts.get(key, []) if now - t < LOGIN_WINDOW]
    _login_attempts[key] = attempts
    return len(attempts) < LOGIN_MAX


def login_failed(key):
    now = time.time()
    _login_attempts.setdefault(key, []).append(now)


def login_succeeded(key):
    _login_attempts.pop(key, None)


def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 150000).hex()
    return f"pbkdf2${salt.hex()}${digest}"


def verify_password(password, stored):
    try:
        _, salt_hex, digest = stored.split("$", 2)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), 150000
        ).hex()
        return hmac.compare_digest(candidate, digest)
    except Exception:
        return False


def seed_admin():
    """Legt den initialen Admin aus den Umgebungsvariablen an."""
    if db.one("SELECT id FROM users LIMIT 1"):
        return
    if not ADMIN_PASSWORD.strip():
        raise RuntimeError("ADMIN_PASSWORD must be set to create the initial admin user")
    db.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
        (ADMIN_USER, hash_password(ADMIN_PASSWORD)),
    )


def check_credentials(username, password):
    row = db.one("SELECT * FROM users WHERE username = ?", (username,))
    if row and verify_password(password, row["password_hash"]):
        return {
            "id": row["id"], "username": row["username"], "role": row["role"],
            # Version Snapshot zum Zeitpunkt der Passwortprüfung: ein nebenläufiger
            # Passwortwechsel inkrementiert danach die Version, damit das hier
            # erzeugte Token beim Versionsvergleich abgewiesen wird (TOCTOU-Schutz).
            "token_version": int(row["token_version"]),
        }
    return None


def create_token(user, version=None):
    if version is None:
        if user.get("token_version") is not None:
            version = int(user["token_version"])
        elif user.get("id", 0) > 0:
            row = db.one("SELECT token_version FROM users WHERE id = ?", (user["id"],))
            version = int(row["token_version"]) if row else 0
        else:
            version = 0
    exp = int(time.time()) + TOKEN_TTL
    payload = f"{user['id']}:{user['username']}:{user['role']}:{exp}:{version}"
    sig = hmac.new(_get_secret(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}:{sig}".encode()).decode()


def verify_token(token):
    try:
        normalized = token + ("=" * (-len(token) % 4))
        raw = base64.b64decode(
            normalized.encode(), altchars=b"-_", validate=True
        ).decode()
        parts = raw.rsplit(":", 5)
        if len(parts) == 5:
            # Altbestand ohne Versions-Feld -> gilt als Version 0
            uid, username, role, exp, sig = parts
            signed = f"{uid}:{username}:{role}:{exp}"
            version = 0
        elif len(parts) == 6:
            uid, username, role, exp, version_raw, sig = parts
            int(version_raw)  # validiert
            signed = f"{uid}:{username}:{role}:{exp}:{version_raw}"
            version = int(version_raw)
        else:
            return None
        if time.time() > int(exp):
            return None
        expected = hmac.new(
            _get_secret(), signed.encode(), hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return {
            "id": int(uid), "username": username, "role": role,
            "token_version": version,
        }
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None


def _api_token_user(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = db.one("SELECT * FROM api_tokens WHERE token_hash = ?", (token_hash,))
    if not row:
        return None
    db.execute(
        "UPDATE api_tokens SET last_used = datetime('now') WHERE id = ?", (row["id"],)
    )
    return {"id": 0, "username": f"api:{row['name']}", "role": row["role"]}


def _authenticate(request: Request):
    """Token/Cookie prüfen und Rolle aus der DB laden. Ohne Viewer-Schreibschutz."""
    user = None
    token = request.cookies.get("hg_token", "")
    if token:
        user = verify_token(token)
    if not user:
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            raw = header[7:].strip()
            if raw.startswith("hg_"):
                user = _api_token_user(raw)
            else:
                user = verify_token(raw)
    if not user:
        raise HTTPException(status_code=401, detail="Nicht authentifiziert")
    if user["id"] > 0:
        # Rolle, Existenz und Session-Version aus der DB nachschlagen:
        # heruntergestufte/gelöschte Konten und Sitzungen aus der Zeit vor
        # einem Passwortwechsel verlieren sofort ihre Gültigkeit.
        row = db.one(
            "SELECT role, token_version FROM users WHERE id = ?", (user["id"],)
        )
        if not row:
            raise HTTPException(status_code=401, detail="Sitzung ist ungültig")
        if int(row["token_version"]) != int(user.get("token_version", 0)):
            raise HTTPException(status_code=401, detail="Sitzung ist ungültig")
        user["role"] = row["role"]
    if user["role"] not in ROLE_LEVEL:
        raise HTTPException(status_code=403, detail="Unbekannte Rolle")
    return user


def require_auth(request: Request):
    user = _authenticate(request)
    if user["role"] == "viewer" and request.method not in ("GET", "HEAD", "OPTIONS"):
        raise HTTPException(status_code=403, detail="Viewer haben nur Lesezugriff")
    return user


def require_self(request: Request):
    """Authentifizierung ohne Viewer-Schreibschutz – nur für Self-Service-Endpunkte
    (Passwortwechsel, MFA), die ausschließlich das eigene Konto betreffen."""
    return _authenticate(request)


def require_role(min_role):
    def dep(user=Depends(require_auth)):
        if ROLE_LEVEL.get(user["role"], 0) < ROLE_LEVEL[min_role]:
            raise HTTPException(403, f"Rolle '{min_role}' erforderlich")
        return user

    return dep
