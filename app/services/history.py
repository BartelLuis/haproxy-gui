"""Regelmäßige Stichproben der Runtime-Statistik für Verlaufs-Charts."""
import asyncio
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .. import db as dbmod
from . import runtime as runtimesvc

logger = logging.getLogger(__name__)

SAMPLE_INTERVAL = max(10, int(os.environ.get("STATS_SAMPLE_INTERVAL", "30")))
RETENTION_HOURS = max(1, int(os.environ.get("STATS_RETENTION_HOURS", "48")))


def _to_int(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _sample_rows(node, rows):
    data = []
    for r in rows:
        item_type = r.get("type_name")
        if item_type not in ("frontend", "server"):
            continue
        # HTTP-Frontends liefern req_rate (Anfragen/s), TCP-Frontends und
        # Server rate (Sessions/s). Fehlt req_rate, greift rate als Fallback –
        # eine echte HTTP-Rate von 0 wird nicht durch den Fallback ersetzt.
        if item_type == "frontend":
            raw_rate = str(r.get("req_rate") or "").strip()
            rate = _to_int(raw_rate) if raw_rate else _to_int(r.get("rate"))
        else:
            rate = _to_int(r.get("rate"))
        data.append(
            (
                node["id"], item_type, r.get("pxname", ""),
                r.get("svname", ""), str(r.get("status") or ""),
                _to_int(r.get("scur")), rate,
                _to_int(r.get("hrsp_5xx")), _to_int(r.get("bin")),
                _to_int(r.get("bout")),
            )
        )
    return data


def prune():
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=RETENTION_HOURS)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    dbmod.execute("DELETE FROM stats_samples WHERE ts < ?", (cutoff,))


def sample_once():
    """Sammelt eine Statistik-Stichprobe aller Nodes. Rückgabe: Anzahl Zeilen."""
    nodes = dbmod.q("SELECT * FROM nodes")
    if not nodes:
        return 0

    def collect(node):
        try:
            return _sample_rows(node, runtimesvc.show_stat(node))
        except Exception:
            return []

    samples = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for node, rows in zip(nodes, pool.map(collect, nodes)):
            samples.extend(rows)
    if samples:
        conn = dbmod.get_db()
        conn.executemany(
            "INSERT INTO stats_samples (node_id, item_type, pxname, svname, status,"
            " scur, rate, hrsp_5xx, bin, bout) VALUES (?,?,?,?,?,?,?,?,?,?)",
            samples,
        )
        conn.commit()
    prune()
    return len(samples)


async def sampling_loop():
    """Hintergrund-Task: Stichproben alle SAMPLE_INTERVAL Sekunden."""
    await asyncio.sleep(15)
    while True:
        try:
            await asyncio.to_thread(sample_once)
        except Exception:
            logger.exception("Stats-Sampling fehlgeschlagen")
        await asyncio.sleep(SAMPLE_INTERVAL)
