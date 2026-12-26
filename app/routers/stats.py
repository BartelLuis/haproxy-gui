from concurrent.futures import ThreadPoolExecutor

import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import db as dbmod
from ..services import runtime as runtimesvc
from .clusters import node_public

router = APIRouter(prefix="/api", tags=["stats"])
logger = logging.getLogger(__name__)


def _probe(node):
    try:
        info = runtimesvc.show_info(node)
        return {"online": True, "info": info}
    except Exception:
        logger.exception("Node-Probe fehlgeschlagen für '%s'", node.get("name"))
        return {"online": False, "error": "Node nicht erreichbar"}


@router.get("/overview")
def overview():
    clusters = dbmod.q("SELECT * FROM clusters ORDER BY name")
    all_nodes = []
    for c in clusters:
        nodes = dbmod.q(
            "SELECT * FROM nodes WHERE cluster_id = ? ORDER BY name", (c["id"],)
        )
        c["nodes"] = nodes
        all_nodes.extend(nodes)
    if all_nodes:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_probe, all_nodes))
        probed = {n["id"]: r for n, r in zip(all_nodes, results)}
        for c in clusters:
            c["nodes"] = [
                dict(node_public(n), **probed[n["id"]]) for n in c["nodes"]
            ]
    return clusters


@router.get("/stats/nodes/{nid}/stat")
def node_stat(nid: int):
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    try:
        rows = runtimesvc.show_stat(node)
        return {"ok": True, "rows": rows}
    except runtimesvc.RuntimeResponseError:
        return {"ok": False, "error": runtimesvc.NO_STAT_DATA, "rows": []}
    except Exception:
        return {"ok": False, "error": "Interner Fehler beim Abrufen der Statistiken", "rows": []}


class ServerStateIn(BaseModel):
    backend: str
    server: str
    state: str


@router.post("/stats/nodes/{nid}/server-state")
def server_state(nid: int, body: ServerStateIn):
    if body.state not in ("ready", "drain", "maint"):
        raise HTTPException(400, "state muss ready, drain oder maint sein")
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    try:
        out = runtimesvc.set_server_state(node, body.backend, body.server, body.state)
        return {"ok": True, "message": out.strip()}
    except runtimesvc.RuntimeResponseError as exc:
        msg = str(exc)
        if "permission denied" in msg.lower():
            msg = "Runtime-Socket erlaubt keine Statusänderung (stats socket benötigt level admin)"
        raise HTTPException(502, msg)
    except Exception:
        logger.exception("Server-State-Änderung fehlgeschlagen für Node %s", nid)
        raise HTTPException(502, "Statusänderung fehlgeschlagen")


def _parse_tables(text):
    tables = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("# table:"):
            name = line.split(":", 1)[1].split(",")[0].strip()
            info = {"name": name}
            for part in line.split(","):
                if ":" in part:
                    k, v = part.split(":", 1)
                    info[k.strip().lstrip("#").strip()] = v.strip()
            tables.append(info)
    return tables


@router.get("/stats/nodes/{nid}/tables")
def list_tables(nid: int):
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    try:
        return {"ok": True, "tables": _parse_tables(runtimesvc.runtime_cmd(node, "show table"))}
    except Exception:
        return {"ok": False, "error": "Interner Fehler beim Abrufen der Tabellen", "tables": []}


class TableIn(BaseModel):
    table: str


@router.post("/stats/nodes/{nid}/tables/clear")
def clear_table(nid: int, body: TableIn):
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    try:
        table = runtimesvc.sanitize_token(body.table)
        out = runtimesvc.runtime_cmd(node, f"clear table {table}")
        return {"ok": True, "message": out.strip()}
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except Exception:
        logger.exception("Tabellen-Leerung fehlgeschlagen für Node %s", nid)
        raise HTTPException(502, "Tabellen-Leerung fehlgeschlagen")


def _parse_maps(text):
    maps = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("# id") and "(" not in line:
            continue
        if line.startswith("#"):
            # Format: "# 1 (desc) size" bzw. "# id (file) curr_size"
            content = line.lstrip("#").strip()
            parts = content.split(None, 1)
            if parts and parts[0].isdigit():
                maps.append({"id": parts[0], "info": parts[1] if len(parts) > 1 else ""})
    return maps


@router.get("/stats/nodes/{nid}/maps")
def list_maps(nid: int):
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    try:
        return {"ok": True, "maps": _parse_maps(runtimesvc.runtime_cmd(node, "show map"))}
    except Exception:
        return {"ok": False, "error": "Interner Fehler", "maps": []}


FMT_MIN = "%Y-%m-%d %H:%M"


def _bucket(buckets, key):
    return buckets.setdefault(
        key, {"scur_sum": 0, "scur_n": 0, "rate_sum": 0, "rate_n": 0,
              "hrsp_5xx": 0, "traffic": 0},
    )


def _covered_minute_keys(prev_key, cur_key):
    """Minutenschlüssel (exklusive Startminute, inklusive Zielminute)."""
    start = datetime.strptime(prev_key, FMT_MIN)
    end = datetime.strptime(cur_key, FMT_MIN)
    keys = []
    while start < end:
        start += timedelta(minutes=1)
        keys.append(start.strftime(FMT_MIN))
    return keys


def _distribute(buckets, keys, amount, field):
    """Verteilt ein Delta gleichmäßig auf die überstrichenen Minuten –
    so erzeugen Sample-Lücken (Node offline) keine falschen Spitzen."""
    if amount <= 0:
        return
    share, rest = divmod(amount, len(keys))
    for i, key in enumerate(keys):
        _bucket(buckets, key)[field] += share + (1 if i < rest else 0)


def _counter_delta(prev_value, cur_value):
    """Reset-bewusster Zuwachs: nach einem Neustart beginnt der Zähler bei 0,
    der Zuwachs entspricht dann dem aktuellen Stand."""
    return cur_value if cur_value < prev_value else cur_value - prev_value


def _minute_series(rows):
    """Aggregiert Roh-Samples pro Minute. Kumulative Zähler (5xx, Bytes)
    werden vorher in reset-sichere Deltas umgerechnet und lückenbewusst auf
    die betroffenen Minuten verteilt; scur/rate werden gemittelt."""
    buckets = {}
    prev = None
    for r in rows:
        key = str(r["ts"])[:16]
        if prev is not None:
            p_key, p = prev
            spread = _covered_minute_keys(p_key, key) or [key]
            _distribute(
                buckets, spread,
                _counter_delta(int(p["hrsp_5xx"] or 0), int(r["hrsp_5xx"] or 0)),
                "hrsp_5xx",
            )
            _distribute(
                buckets, spread,
                _counter_delta(int(p["bin"] or 0), int(r["bin"] or 0))
                + _counter_delta(int(p["bout"] or 0), int(r["bout"] or 0)),
                "traffic",
            )
        prev = (key, r)
        b = _bucket(buckets, key)
        b["scur_sum"] += int(r["scur"] or 0)
        b["scur_n"] += 1
        b["rate_sum"] += int(r["rate"] or 0)
        b["rate_n"] += 1
    series = []
    for key in sorted(buckets):
        b = buckets[key]
        series.append({
            "ts": key,
            "scur": round(b["scur_sum"] / max(1, b["scur_n"])),
            "rate": round(b["rate_sum"] / max(1, b["rate_n"])),
            "hrsp_5xx": b["hrsp_5xx"],
            "traffic": b["traffic"],
        })
    return series


@router.get("/stats/nodes/{nid}/history")
def node_history(
    nid: int, minutes: int = 60,
    item_type: str = "", pxname: str = "", svname: str = "",
):
    """Statistik-Historie eines Nodes.

    Ohne item_type/pxname: Liste der verfügbaren Objekte (für die Auswahl in
    der UI). Mit Objekt-Filter: pro Minute aggregierte Serie eines Objekts;
    kumulative Zähler sind bereits als reset-sichere Deltas je Minute
    aufbereitet (Felder hrsp_5xx / traffic).
    """
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    minutes = max(5, min(int(minutes or 60), 1440))
    cutoff = (
        datetime.now(timezone.utc) - timedelta(minutes=minutes)
    ).strftime("%Y-%m-%d %H:%M:%S")
    if not (item_type and pxname):
        items = dbmod.q(
            "SELECT DISTINCT item_type, pxname, svname FROM stats_samples"
            " WHERE node_id = ? AND ts >= ?"
            " ORDER BY item_type, pxname, svname",
            (nid, cutoff),
        )
        return {"ok": True, "minutes": minutes, "items": items}
    rows = dbmod.q(
        "SELECT ts, scur, rate, hrsp_5xx, bin, bout FROM stats_samples"
        " WHERE node_id = ? AND ts >= ? AND item_type = ? AND pxname = ?"
        " AND svname = ? ORDER BY ts",
        (nid, cutoff, item_type, pxname, svname),
    )
    return {"ok": True, "minutes": minutes, "series": _minute_series(rows)}


@router.get("/stats/nodes/{nid}/maps/{map_id}/entries")
def map_entries(nid: int, map_id: str):
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    if not map_id.isdigit():
        raise HTTPException(400, "Ungültige Map-ID")
    try:
        out = runtimesvc.runtime_cmd(node, f"show map #{map_id}")
        entries = []
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            entries.append({"key": parts[0], "value": parts[1] if len(parts) > 1 else ""})
        return {"ok": True, "entries": entries}
    except Exception:
        return {"ok": False, "error": "Interner Fehler beim Auslesen der Map-Einträge", "entries": []}


class MapEntryIn(BaseModel):
    map_id: str
    key: str
    value: str = ""
    action: str = "add"


@router.post("/stats/nodes/{nid}/maps/entry")
def map_entry(nid: int, body: MapEntryIn):
    if body.action not in ("add", "del"):
        raise HTTPException(400, "action muss add oder del sein")
    node = dbmod.one("SELECT * FROM nodes WHERE id = ?", (nid,))
    if not node:
        raise HTTPException(404, "Node nicht gefunden")
    try:
        map_id = runtimesvc.sanitize_token(body.map_id)
        key = runtimesvc.sanitize_token(body.key)
        value = runtimesvc.sanitize_token(body.value)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if body.action == "add":
        cmd = f"add map #{map_id} {key} {value}"
    else:
        cmd = f"del map #{map_id} {key}"
    try:
        out = runtimesvc.runtime_cmd(node, cmd)
        return {"ok": True, "message": out.strip()}
    except Exception:
        logger.exception("Map-Änderung fehlgeschlagen für Node %s", nid)
        raise HTTPException(502, "Map-Änderung fehlgeschlagen")
