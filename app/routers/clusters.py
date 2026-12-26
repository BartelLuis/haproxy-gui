import difflib
import logging
import sqlite3

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from .. import auth, db as dbmod
from ..db import audit
from ..services import deploy as deploysvc
from ..services import runtime as runtimesvc
from ..services import validate as v
from ..services.configgen import generate_config

router = APIRouter(prefix="/api", tags=["clusters"])
logger = logging.getLogger(__name__)


class ClusterIn(BaseModel):
    name: str
    description: str = ""
    global_extra: str = ""
    defaults_extra: str = ""


class NodeIn(BaseModel):
    cluster_id: int
    name: str
    host: str
    ssh_port: int = 22
    ssh_user: str = "root"
    ssh_key: str = ""
    ssh_password: str = ""
    is_local: bool = False
    config_path: str = "/etc/haproxy/haproxy.cfg"
    cert_dir: str = "/etc/haproxy/certs"
    socket_type: str = "ssh"
    socket_path: str = "/var/run/haproxy/admin.sock"
    socket_host: str = ""
    socket_port: int = 0
    reload_cmd: str = ""


class DeployIn(BaseModel):
    validate_only: bool = False
    node_ids: list[int] = []
    stop_on_failure: bool = True


def node_public(node):
    n = dict(node)
    n["has_key"] = bool(n.pop("ssh_key", ""))
    n["has_password"] = bool(n.pop("ssh_password", ""))
    return n


def _validate_cluster(body: ClusterIn):
    """Verbietet Config-Injektion über die freien Extra-Felder."""
    try:
        v.clean_name(body.name, "Cluster-Name")
        v.clean_config_block(body.global_extra, "global_extra")
        v.clean_config_block(body.defaults_extra, "defaults_extra")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def _get_cluster(cid):
    cluster = dbmod.one("SELECT * FROM clusters WHERE id = ?", (cid,))
    if not cluster:
        raise HTTPException(404, "Cluster nicht gefunden")
    return cluster


def _get_node(nid):
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    return node


@router.get("/clusters")
def list_clusters():
    clusters = dbmod.q("SELECT * FROM clusters ORDER BY name")
    for c in clusters:
        c["nodes"] = [
            node_public(n)
            for n in dbmod.q(
                "SELECT * FROM nodes WHERE cluster_id = ? ORDER BY name", (c["id"],)
            )
        ]
    return clusters


@router.post("/clusters")
def create_cluster(body: ClusterIn, user=Depends(auth.require_auth)):
    _validate_cluster(body)
    try:
        cid = dbmod.execute(
            "INSERT INTO clusters (name, description, global_extra, defaults_extra)"
            " VALUES (?, ?, ?, ?)",
            (body.name, body.description, body.global_extra, body.defaults_extra),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Cluster-Name existiert bereits")
    audit(user["username"], "cluster.create", body.name)
    return {"id": cid}


@router.put("/clusters/{cid}")
def update_cluster(cid: int, body: ClusterIn, user=Depends(auth.require_auth)):
    _get_cluster(cid)
    _validate_cluster(body)
    dbmod.execute(
        "UPDATE clusters SET name=?, description=?, global_extra=?, defaults_extra=?"
        " WHERE id=?",
        (body.name, body.description, body.global_extra, body.defaults_extra, cid),
    )
    audit(user["username"], "cluster.update", body.name)
    return {"ok": True}


@router.delete("/clusters/{cid}")
def delete_cluster(cid: int, user=Depends(auth.require_auth)):
    cluster = _get_cluster(cid)
    dbmod.execute("DELETE FROM clusters WHERE id = ?", (cid,))
    audit(user["username"], "cluster.delete", cluster["name"])
    return {"ok": True}


def _validate_node(body):
    """Validiert Node-Felder gegen Command-/Config-Injection."""
    try:
        v.clean_name(body.name, "Node-Name")
        body.host = v.clean_host(body.host, "Host")
        if not 1 <= body.ssh_port <= 65535:
            raise ValueError("SSH-Port muss zwischen 1 und 65535 liegen")
        if body.socket_port and not 1 <= body.socket_port <= 65535:
            raise ValueError("Socket-Port muss zwischen 1 und 65535 liegen")
        v.clean_path(body.config_path, "config_path")
        v.clean_path(body.cert_dir, "cert_dir")
        if body.socket_path:
            v.clean_path(body.socket_path, "socket_path")
        if body.socket_host:
            body.socket_host = v.clean_host(body.socket_host, "socket_host")
        # reload_cmd ist bewusst frei (Root-Befehl) -> nur Admin darf es setzen;
        # hier nur Zeilenumbrüche verbieten
        v.no_newline(body.reload_cmd, "reload_cmd")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/nodes")
def create_node(body: NodeIn, user=Depends(auth.require_role("admin"))):
    _get_cluster(body.cluster_id)
    _validate_node(body)
    try:
        nid = dbmod.execute(
            "INSERT INTO nodes (cluster_id, name, host, ssh_port, ssh_user, ssh_key,"
            " ssh_password, is_local, config_path, cert_dir, socket_type, socket_path,"
            " socket_host, socket_port, reload_cmd)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                body.cluster_id, body.name, body.host, body.ssh_port, body.ssh_user,
                auth.encrypt_secret(body.ssh_key), auth.encrypt_secret(body.ssh_password),
                int(body.is_local), body.config_path,
                body.cert_dir, body.socket_type, body.socket_path, body.socket_host,
                body.socket_port, body.reload_cmd,
            ),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Node-Name existiert in diesem Cluster bereits")
    audit(user["username"], "node.create", body.name)
    return {"id": nid}


@router.put("/nodes/{nid}")
def update_node(nid: int, body: NodeIn, user=Depends(auth.require_role("admin"))):
    node = _get_node(nid)
    _validate_node(body)
    key = auth.encrypt_secret(body.ssh_key) if body.ssh_key else node["ssh_key"]
    password = (
        auth.encrypt_secret(body.ssh_password) if body.ssh_password else node["ssh_password"]
    )
    dbmod.execute(
        "UPDATE nodes SET cluster_id=?, name=?, host=?, ssh_port=?, ssh_user=?,"
        " ssh_key=?, ssh_password=?, is_local=?, config_path=?, cert_dir=?,"
        " socket_type=?, socket_path=?, socket_host=?, socket_port=?, reload_cmd=?"
        " WHERE id=?",
        (
            body.cluster_id, body.name, body.host, body.ssh_port, body.ssh_user,
            key, password, int(body.is_local), body.config_path, body.cert_dir,
            body.socket_type, body.socket_path, body.socket_host, body.socket_port,
            body.reload_cmd, nid,
        ),
    )
    audit(user["username"], "node.update", body.name)
    return {"ok": True}


@router.delete("/nodes/{nid}")
def delete_node(nid: int, user=Depends(auth.require_auth)):
    node = _get_node(nid)
    dbmod.execute("DELETE FROM nodes WHERE id = ?", (nid,))
    audit(user["username"], "node.delete", node["name"])
    return {"ok": True}


@router.post("/nodes/{nid}/test")
def test_node(nid: int):
    node = _get_node(nid)
    try:
        info = runtimesvc.show_info(node)
        return {
            "ok": True,
            "version": info.get("Version", "?"),
            "uptime": info.get("Uptime", "?"),
        }
    except Exception:
        logger.exception("Node test failed for node id %s", nid)
        return {"ok": False, "error": "Interner Fehler beim Node-Test"}


@router.get("/clusters/{cid}/config", response_class=PlainTextResponse)
def preview_config(cid: int, node_id: int | None = None):
    cluster = _get_cluster(cid)
    if node_id:
        node = dbmod.one(
            "SELECT * FROM nodes WHERE id = ? AND cluster_id = ?", (node_id, cid)
        )
        if not node:
            raise HTTPException(404, "Node nicht gefunden")
    else:
        node = dbmod.one(
            "SELECT * FROM nodes WHERE cluster_id = ?"
            " ORDER BY is_local DESC, name LIMIT 1",
            (cid,),
        )
    try:
        return generate_config(cluster, node)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


DIFF_LINE_LIMIT = 400


def _cluster_nodes(cid, node_ids):
    if node_ids:
        placeholders = ",".join("?" for _ in node_ids)
        nodes = dbmod.q(
            f"SELECT * FROM nodes WHERE cluster_id = ? AND id IN ({placeholders})",
            (cid, *node_ids),
        )
    else:
        nodes = dbmod.q("SELECT * FROM nodes WHERE cluster_id = ?", (cid,))
    return nodes


@router.post("/clusters/{cid}/deploy-diff")
def deploy_diff(cid: int, body: DeployIn, user=Depends(auth.require_auth)):
    """Zeigt pro Node den Diff zwischen Live-Config und neu generierter Config."""
    cluster = _get_cluster(cid)
    nodes = _cluster_nodes(cid, body.node_ids)
    if not nodes:
        raise HTTPException(400, "Cluster hat keine Nodes")
    results = []
    for node in nodes:
        try:
            live = deploysvc.fetch_live_config(node)
            new = generate_config(cluster, node)
        except Exception:
            logger.exception("Pre-Deploy-Diff fehlgeschlagen für Node %s", node["id"])
            results.append({
                "node": node["name"], "changed": None, "diff": "",
                "error": "Live-Config konnte nicht gelesen werden",
            })
            continue
        diff_lines = list(
            difflib.unified_diff(
                live.splitlines(), new.splitlines(),
                fromfile=f"aktiv ({node['name']})", tofile="neu generiert",
                lineterm="",
            )
        )
        truncated = len(diff_lines) > DIFF_LINE_LIMIT
        if truncated:
            diff_lines = diff_lines[:DIFF_LINE_LIMIT]
            diff_lines.append(f"… Diff gekürzt ({DIFF_LINE_LIMIT} Zeilen)")
        results.append({
            "node": node["name"],
            "changed": live != new,
            "diff": "\n".join(diff_lines) or "(keine Unterschiede)",
            "error": "",
        })
    audit(
        user["username"], "cluster.deploydiff",
        f"{cluster['name']}: {len(nodes)} Node(s)",
    )
    return {"results": results}


class DeployResult(BaseModel):
    results: list


@router.post("/clusters/{cid}/deploy")
def deploy_cluster(cid: int, body: DeployIn, user=Depends(auth.require_auth)):
    cluster = _get_cluster(cid)
    nodes = _cluster_nodes(cid, body.node_ids)
    if not nodes:
        raise HTTPException(400, "Cluster hat keine Nodes")
    results = []
    for node in nodes:
        result = deploysvc.deploy_node(
            cluster, node, body.validate_only, user=user["username"]
        )
        results.append(result)
        if not result["ok"] and body.stop_on_failure:
            break
    ok_count = sum(1 for r in results if r["ok"])
    audit(
        user["username"],
        "cluster.deploy" if not body.validate_only else "cluster.validate",
        f"{cluster['name']}: {ok_count}/{len(results)} Nodes OK",
    )
    safe_results = []
    for r in results:
        item = dict(r)
        if not item.get("ok"):
            # Selbst formulierte Meldungen (z. B. Rollback-Ergebnisse) enthalten
            # keine Node-/SSH-Interna und dürfen die Ursache nicht verschleiern.
            if not item.get("safe_error"):
                item["error"] = "Deployment fehlgeschlagen"
            item["log"] = []
        item.pop("safe_error", None)
        safe_results.append(item)
    return {"results": safe_results}
