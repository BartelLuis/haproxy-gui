import ipaddress
import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from .. import auth, db as dbmod
from ..db import audit
from ..services import ldapsvc

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str
    password: str
    totp: str = ""


class PasswordChangeIn(BaseModel):
    old_password: str
    new_password: str


def _trusted_proxy_networks():
    return [
        ipaddress.ip_network(item.strip(), strict=False)
        for item in os.environ.get("TRUSTED_PROXIES", "").split(",")
        if item.strip()
    ]


def _normalized_ip(value):
    ip = ipaddress.ip_address(value)
    return getattr(ip, "ipv4_mapped", None) or ip


def _is_trusted_proxy(ip):
    return any(ip in network for network in _trusted_proxy_networks())


def _client_ip(request):
    peer = request.client.host if request.client else "unknown"
    try:
        peer_ip = _normalized_ip(peer)
    except ValueError:
        return peer

    if not _is_trusted_proxy(peer_ip):
        return str(peer_ip)

    forwarded = request.headers.get("x-forwarded-for", "")
    try:
        chain = [ipaddress.ip_address(item.strip()) for item in forwarded.split(",")]
        if not chain:
            return str(peer_ip)
    except ValueError:
        return str(peer_ip)
    chain.append(peer_ip)
    for candidate in reversed(chain):
        candidate = getattr(candidate, "ipv4_mapped", None) or candidate
        if not _is_trusted_proxy(candidate):
            return str(candidate)
    return str(peer_ip)


def _request_is_secure(request):
    if request.url.scheme == "https":
        return True
    peer = request.client.host if request.client else ""
    try:
        peer_ip = _normalized_ip(peer)
    except ValueError:
        return False
    return (
        _is_trusted_proxy(peer_ip)
        and request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
        == "https"
    )


def _rate_limit_key(client_ip, username):
    try:
        parsed_ip = _normalized_ip(client_ip)
        network = ipaddress.ip_network(
            f"{parsed_ip}/64" if parsed_ip.version == 6 else parsed_ip,
            strict=False,
        )
        client_ip = str(network)
    except ValueError:
        pass
    return f"{client_ip}|{username}"


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response):
    client_ip = _client_ip(request)
    rate_key = _rate_limit_key(client_ip, body.username)
    ip = rate_key.rsplit("|", 1)[0]
    if not auth.login_rate_check(rate_key):
        audit(body.username, "login.locked", f"IP {ip}")
        raise HTTPException(429, "Zu viele Fehlversuche – bitte kurz warten")

    user = auth.check_credentials(body.username, body.password)
    if not user:
        ldap_user = ldapsvc.authenticate(body.username, body.password)
        if ldap_user:
            user = {"id": -1, **ldap_user}

    if not user:
        auth.login_failed(rate_key)
        audit(body.username, "login.failed", f"IP {ip}")
        raise HTTPException(status_code=401, detail="Ungültige Zugangsdaten")

    # MFA: TOTP erforderlich, wenn für den Benutzer aktiviert
    if user.get("id", 0) > 0:
        from ..services import totp as totpsvc
        if totpsvc.is_enabled(user["id"]):
            if not body.totp:
                return {"mfa_required": True}
            if not totpsvc.verify(user["id"], body.totp):
                auth.login_failed(rate_key)
                audit(body.username, "login.mfa_failed", f"IP {ip}")
                raise HTTPException(401, "Ungültiger MFA-Code")

    auth.login_succeeded(rate_key)
    token = auth.create_token(user)
    # Secure-Flag nur über HTTPS sinnvoll; bei lokalem HTTP würde der Browser es ablehnen.
    secure = _request_is_secure(request)
    response.set_cookie(
        "hg_token", token, httponly=True, samesite="lax",
        secure=secure, max_age=auth.TOKEN_TTL,
    )
    audit(user["username"], "login", f"IP {ip}")
    return {"token": token, "username": user["username"], "role": user["role"],
            "local": user.get("id", 0) > 0, "mfa_required": False}


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie("hg_token")
    return {"ok": True}


@router.get("/me")
def me(user=Depends(auth.require_auth)):
    return {
        "username": user["username"],
        "role": user["role"],
        "local": user["id"] > 0,
    }


@router.post("/me/password")
def change_password(
    body: PasswordChangeIn, request: Request, response: Response,
    user=Depends(auth.require_self),
):
    """Selbstständiger Passwortwechsel; alle anderen Sitzungen werden ungültig."""
    if user["id"] <= 0:
        raise HTTPException(400, "Passwortwechsel ist nur für lokale Benutzer möglich")
    row = dbmod.one("SELECT * FROM users WHERE id = ?", (user["id"],))
    if not row:
        raise HTTPException(401, "Sitzung ist ungültig")
    # Brute-Force auf das alte Passwort auch mit gestohlener Session verhindern
    # (eigenes Limit, unabhängig vom Login-Rate-Limit).
    rate_key = f"pwchange|{row['username']}"
    if not auth.login_rate_check(rate_key):
        audit(row["username"], "password.change_locked", "")
        raise HTTPException(429, "Zu viele Fehlversuche – bitte kurz warten")
    if not auth.verify_password(body.old_password, row["password_hash"]):
        auth.login_failed(rate_key)
        audit(row["username"], "password.change_failed", "")
        raise HTTPException(400, "Aktuelles Passwort ist falsch")
    if len(body.new_password) < 8:
        raise HTTPException(400, "Neues Passwort muss mindestens 8 Zeichen lang sein")
    # Bedingtes Update (optimistic locking): nur wenn die Version seit der
    # Prüfung unverändert ist, darf dieser Request schreiben. Parallele
    # Passwortwechsel können sich sonst gegenseitig überschreiben.
    conn = dbmod.get_db()
    cur = conn.execute(
        "UPDATE users SET password_hash = ?, token_version = token_version + 1"
        " WHERE id = ? AND token_version = ?",
        (auth.hash_password(body.new_password), row["id"], row["token_version"]),
    )
    conn.commit()
    if cur.rowcount != 1:
        raise HTTPException(409, "Passwort wurde zwischenzeitlich geändert – bitte neu anmelden")
    auth.login_succeeded(rate_key)
    audit(row["username"], "password.change", "")
    # Neue Session mit der Version aus dem eigenen Update ausstellen. Der Client
    # hat das NEUE Passwort bewiesen, daher ist die aktuelle Version hier das
    # korrekte Issue-Level (kein TOCTOU-Fenster wie beim Login mit Alt-Credentials).
    fresh = dbmod.one("SELECT token_version FROM users WHERE id = ?", (row["id"],))
    token = auth.create_token(user, version=int(fresh["token_version"]))
    response.set_cookie(
        "hg_token", token, httponly=True, samesite="lax",
        secure=_request_is_secure(request), max_age=auth.TOKEN_TTL,
    )
    return {"ok": True, "token": token}
