import json
import ipaddress
import sqlite3

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import auth, db as dbmod
from ..db import audit
from ..services import certmap
from ..services import validate as v

router = APIRouter(prefix="/api/frontends", tags=["frontends"])


class FrontendIn(BaseModel):
    cluster_id: int
    name: str
    bind_ip: str = "*"
    bind_family: str = "ipv4"
    # Kanonisch: Liste von Bind-Adressen ('*', '::', IPs oder Hostnamen).
    # Fehlt sie (alte Clients), wird sie aus bind_ip/bind_family abgeleitet.
    bind_ips: list[str] | None = None
    port: int
    mode: str = "http"
    use_ssl: bool = False
    # Veraltet: setzt nur das Standard-Zertifikat, wenn cert_ids fehlt.
    cert_id: int | None = None
    # Reihenfolge = Priorität; das erste Zertifikat ist das Standard-Zertifikat.
    cert_ids: list[int] | None = None
    ssl_redirect: bool = False
    default_backend_id: int | None = None
    acls: list = []
    rules: list = []
    extra: str = ""
    rate_limit_requests: int = 0
    rate_limit_period: int = 10


def _cert_ids(body: FrontendIn, fid: int | None = None):
    if body.cert_ids is not None:
        return certmap.unique_ids(body.cert_ids)
    if not body.cert_id:
        return []
    # Ältere Clients senden nur cert_id: Standard ersetzen, weitere Zertifikate behalten.
    current = certmap.frontend_cert_ids().get(fid, []) if fid else []
    return [body.cert_id] + [c for c in current if c != body.cert_id]


def _validate(body: FrontendIn, cert_ids: list[int]):
    if body.mode not in ("http", "tcp"):
        raise HTTPException(400, "Mode muss http oder tcp sein")
    if not 1 <= body.port <= 65535:
        raise HTTPException(400, "Port muss zwischen 1 und 65535 liegen")
    if body.bind_family not in ("ipv4", "ipv6", "dual"):
        raise HTTPException(400, "Bind-Familie muss ipv4, ipv6 oder dual sein")
    if body.rate_limit_requests < 0 or body.rate_limit_requests > 100000:
        raise HTTPException(400, "Rate-Limit muss zwischen 0 und 100000 liegen")
    if body.rate_limit_period < 1 or body.rate_limit_period > 3600:
        raise HTTPException(400, "Rate-Limit-Zeitraum muss zwischen 1 und 3600 Sekunden liegen")
    if body.rate_limit_requests and body.mode != "http":
        raise HTTPException(400, "Rate-Limits werden nur für HTTP-Frontends unterstützt")
    try:
        v.clean_name(body.name, "Frontend-Name")
        if body.bind_ips is not None:
            body.bind_ips = v.clean_bind_ips(body.bind_ips)
            body.bind_ip, body.bind_family = v.bind_mirror(body.bind_ips)
        else:
            bind_ip = v.clean_bind_ip(body.bind_ip, "bind_ip")
            body.bind_ip = bind_ip
            if body.bind_family == "dual" and bind_ip not in ("*", "::"):
                raise ValueError("Dual-Stack-Binds benötigen die Wildcard-Adresse '*'")
            if bind_ip != "*":
                try:
                    address_family = ipaddress.ip_address(bind_ip).version
                except ValueError:
                    address_family = None
                if body.bind_family == "ipv4" and address_family == 6:
                    raise ValueError("IPv4-Binds benötigen eine IPv4-Adresse")
                if body.bind_family == "ipv6" and address_family == 4:
                    raise ValueError("IPv6-Binds benötigen eine IPv6-Adresse")
            body.bind_ips = v.resolve_bind_list(body.model_dump())
        body.extra = v.clean_config_block(body.extra, "extra")
        for acl in body.acls:
            v.clean_name(acl.get("name", ""), "ACL-Name")
            v.no_newline(acl.get("criterion", ""), "ACL-Kriterium")
            v.no_newline(acl.get("value", ""), "ACL-Wert")
        for rule in body.rules:
            v.no_newline(rule.get("backend", ""), "Regel-Backend")
            v.no_newline(rule.get("condition", ""), "Regel-Bedingung")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if body.default_backend_id and not dbmod.one(
        "SELECT id FROM backends WHERE id = ? AND cluster_id = ?",
        (body.default_backend_id, body.cluster_id),
    ):
        raise HTTPException(400, "Default-Backend nicht im selben Cluster")
    known_certs = {row["id"] for row in dbmod.q("SELECT id FROM certificates")}
    if any(cert_id not in known_certs for cert_id in cert_ids):
        raise HTTPException(400, "Zertifikat nicht gefunden")
    if len(cert_ids) > certmap.MAX_FRONTEND_CERTS:
        raise HTTPException(
            400, f"Maximal {certmap.MAX_FRONTEND_CERTS} Zertifikate je Frontend möglich"
        )
    if body.use_ssl:
        effective = certmap.effective_cert_ids(
            cert_ids,
            certmap.routed_backend_ids(
                body.default_backend_id,
                body.rules,
                dbmod.q("SELECT id, name FROM backends WHERE cluster_id = ?", (body.cluster_id,)),
            ),
            certmap.backend_cert_ids(body.cluster_id),
        )
        if not effective:
            raise HTTPException(
                400,
                "SSL aktiviert, aber weder dem Frontend noch seinen Backends"
                " ist ein Zertifikat zugeordnet",
            )
        if len(effective) > certmap.MAX_FRONTEND_CERTS:
            raise HTTPException(
                400,
                f"Das Frontend hätte inkl. Backend-Zertifikaten {len(effective)}"
                f" Zertifikate, maximal {certmap.MAX_FRONTEND_CERTS} möglich",
            )


@router.get("/bind-options")
def bind_options(cluster_id: int, user=Depends(auth.require_auth)):
    """Bind-Adressen zur Auswahl im Frontend-Formular: Wildcards, Keepalived-VIPs
    und Node-IPs des Clusters."""
    if not dbmod.one("SELECT id FROM clusters WHERE id = ?", (cluster_id,)):
        raise HTTPException(404, "Cluster nicht gefunden")
    addresses, seen = [], set()

    def add(value, label):
        if value not in seen:
            seen.add(value)
            addresses.append({"value": value, "label": label})

    add("*", "* (alle IPv4-Adressen)")
    add("::", ":: (alle IPv6-Adressen)")
    keepalived = dbmod.one("SELECT vip FROM keepalived WHERE cluster_id = ?", (cluster_id,))
    if keepalived and keepalived["vip"]:
        for item in keepalived["vip"].replace(",", "\n").splitlines():
            item = item.split("%")[0].strip()
            if not item:
                continue
            try:
                address = ipaddress.ip_address(item.split("/")[0])
            except ValueError:
                continue
            add(str(address), f"{address} (Keepalived-VIP)")
    nodes = dbmod.q("SELECT name, host FROM nodes WHERE cluster_id = ?", (cluster_id,))
    # Node-IPs nur für Ein-Node-Cluster anbieten: ein Frontend bindet auf jedem
    # Node des Clusters – auf den übrigen wäre eine fremde Node-IP nicht
    # vorhanden und das HAProxy-Reload würde fehlschlagen. VIPs sind davon
    # ausgenommen, sie wandern über Keepalived zwischen den Nodes.
    if len(nodes) == 1:
        try:
            node_address = ipaddress.ip_address(nodes[0]["host"])
        except ValueError:
            node_address = None
        if node_address is not None:
            add(str(node_address), f"{node_address} (Node {nodes[0]['name']})")
    return {"addresses": addresses}


@router.get("")
def list_frontends(cluster_id: int | None = None):
    if cluster_id:
        frontends = dbmod.q(
            "SELECT * FROM frontends WHERE cluster_id = ? ORDER BY name", (cluster_id,)
        )
    else:
        frontends = dbmod.q("SELECT * FROM frontends ORDER BY name")
    return certmap.annotate_frontends(frontends, cluster_id or None)


@router.post("")
def create_frontend(body: FrontendIn, user=Depends(auth.require_auth)):
    cert_ids = _cert_ids(body)
    _validate(body, cert_ids)
    try:
        fid = dbmod.execute(
            "INSERT INTO frontends (cluster_id, name, bind_ip, bind_family, bind_ips,"
            " port, mode, use_ssl, cert_id, ssl_redirect, default_backend_id, acls, rules,"
            " extra, rate_limit_requests, rate_limit_period)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                body.cluster_id, body.name, body.bind_ip, body.bind_family,
                json.dumps(body.bind_ips),
                body.port, body.mode,
                int(body.use_ssl), cert_ids[0] if cert_ids else None, int(body.ssl_redirect),
                body.default_backend_id, json.dumps(body.acls),
                json.dumps(body.rules), body.extra, body.rate_limit_requests,
                body.rate_limit_period,
            ),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Frontend-Name existiert in diesem Cluster bereits")
    certmap.save_frontend_certs(fid, cert_ids)
    audit(user["username"], "frontend.create", body.name)
    return {"id": fid}


@router.put("/{fid}")
def update_frontend(fid: int, body: FrontendIn, user=Depends(auth.require_auth)):
    row = dbmod.one("SELECT * FROM frontends WHERE id = ?", (fid,))
    if not row:
        raise HTTPException(404, "Frontend nicht gefunden")
    if (
        body.bind_ips is None
        and row["bind_ip"] == body.bind_ip
        and (row["bind_family"] or "ipv4") == body.bind_family
    ):
        # Legacy-Client sendet die unveränderten Mirror-Felder: die gespeicherte
        # Adressliste bleibt erhalten, sonst würde sie stillschweigend geleert.
        try:
            stored = json.loads(row["bind_ips"] or "null")
        except ValueError:
            stored = None
        if isinstance(stored, list) and stored:
            body.bind_ips = stored
    cert_ids = _cert_ids(body, fid)
    _validate(body, cert_ids)
    dbmod.execute(
        "UPDATE frontends SET cluster_id=?, name=?, bind_ip=?, bind_family=?, bind_ips=?,"
        " port=?, mode=?, use_ssl=?, cert_id=?, ssl_redirect=?, default_backend_id=?,"
        " acls=?, rules=?, extra=?, rate_limit_requests=?, rate_limit_period=? WHERE id=?",
        (
            body.cluster_id, body.name, body.bind_ip, body.bind_family,
            json.dumps(body.bind_ips),
            body.port, body.mode,
            int(body.use_ssl), cert_ids[0] if cert_ids else None, int(body.ssl_redirect),
            body.default_backend_id, json.dumps(body.acls), json.dumps(body.rules),
            body.extra, body.rate_limit_requests, body.rate_limit_period, fid,
        ),
    )
    certmap.save_frontend_certs(fid, cert_ids)
    audit(user["username"], "frontend.update", body.name)
    return {"ok": True}


@router.delete("/{fid}")
def delete_frontend(fid: int, user=Depends(auth.require_auth)):
    fe = dbmod.one("SELECT name FROM frontends WHERE id = ?", (fid,))
    dbmod.execute("DELETE FROM frontends WHERE id = ?", (fid,))
    audit(user["username"], "frontend.delete", (fe or {}).get("name", str(fid)))
    return {"ok": True}
