from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException


def _node(env):
    return env["db"].one("SELECT * FROM nodes ORDER BY id LIMIT 1")


def _stat_row(px, sv, item_type, **kwargs):
    row = {
        "pxname": px, "svname": sv, "type_name": item_type, "status": "UP",
        "scur": "3", "rate": "2", "req_rate": "12", "hrsp_5xx": "40",
        "bin": "1000", "bout": "2000",
    }
    row.update(kwargs)
    return row


def _insert_sample(env, nid, dt, **fields):
    values = {
        "item_type": "frontend", "pxname": "http_in", "svname": "FRONTEND",
        "status": "UP", "scur": 5, "rate": 10, "hrsp_5xx": 0, "bin": 0,
        "bout": 0,
    }
    values.update(fields)
    env["db"].execute(
        "INSERT INTO stats_samples (ts, node_id, item_type, pxname, svname,"
        " status, scur, rate, hrsp_5xx, bin, bout)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (dt.strftime("%Y-%m-%d %H:%M:%S"), nid, values["item_type"],
         values["pxname"], values["svname"], values["status"], values["scur"],
         values["rate"], values["hrsp_5xx"], values["bin"], values["bout"]),
    )


def test_sample_once_stores_frontend_and_server_rows(env, cluster, monkeypatch):
    from app.services import history

    monkeypatch.setattr(
        history.runtimesvc,
        "show_stat",
        lambda node: [
            _stat_row("http_in", "FRONTEND", "frontend"),
            _stat_row("app_backend", "app1", "server"),
            {"pxname": "app_backend", "svname": "BACKEND", "type_name": "backend"},
        ],
    )
    count = history.sample_once()
    assert count == 2  # Backend-Aggregat und Listener werden nicht gespeichert
    rows = env["db"].q("SELECT * FROM stats_samples ORDER BY id")
    by_item = {(r["item_type"], r["pxname"], r["svname"]): r for r in rows}
    assert set(by_item) == {
        ("frontend", "http_in", "FRONTEND"),
        ("server", "app_backend", "app1"),
    }
    fe = by_item[("frontend", "http_in", "FRONTEND")]
    assert fe["rate"] == 12  # req_rate für HTTP-Frontends
    assert fe["hrsp_5xx"] == 40
    sv = by_item[("server", "app_backend", "app1")]
    assert sv["rate"] == 2


def test_sample_once_falls_back_to_rate_for_tcp_frontends(env, monkeypatch):
    from app.services import history

    monkeypatch.setattr(
        history.runtimesvc,
        "show_stat",
        lambda node: [_stat_row("tcp_in", "FRONTEND", "frontend", req_rate="", status="OPEN")],
    )
    history.sample_once()
    row = env["db"].one("SELECT rate FROM stats_samples")
    assert row["rate"] == 2  # req_rate leer -> Session-Rate als Fallback


def test_sample_once_tolerates_offline_nodes(env, monkeypatch):
    from app.services import history

    def broken(node):
        raise RuntimeError("offline")

    monkeypatch.setattr(history.runtimesvc, "show_stat", broken)
    assert history.sample_once() == 0


def test_sample_once_prunes_old_samples(env, cluster, monkeypatch):
    from app.services import history

    old_ts = (datetime.now(timezone.utc) - timedelta(hours=3)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    env["db"].execute(
        "INSERT INTO stats_samples (ts, node_id, item_type, pxname, svname)"
        " VALUES (?, 1, 'frontend', 'x', 'FRONTEND')",
        (old_ts,),
    )
    monkeypatch.setattr(history, "RETENTION_HOURS", 2)
    monkeypatch.setattr(
        history.runtimesvc, "show_stat",
        lambda node: [_stat_row("http_in", "FRONTEND", "frontend")],
    )
    history.sample_once()
    assert env["db"].one(
        "SELECT id FROM stats_samples WHERE ts = ?", (old_ts,)
    ) is None


def test_node_history_lists_available_items(env, cluster):
    from app.routers import stats as stats_router

    nid = _node(env)["id"]
    base = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    _insert_sample(
        env, nid, base - timedelta(minutes=2),
        item_type="server", pxname="app_backend", svname="app1",
    )
    res = stats_router.node_history(nid, minutes=60)
    assert res["ok"] is True
    items = {(i["item_type"], i["pxname"], i["svname"]) for i in res["items"]}
    assert ("server", "app_backend", "app1") in items


def test_node_history_aggregates_per_minute(env, cluster):
    from app.routers import stats as stats_router

    nid = _node(env)["id"]
    base = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    # Zwei Stichproben in derselben Minute, eine in der Minute davor
    _insert_sample(env, nid, base - timedelta(minutes=2), rate=10, scur=4, hrsp_5xx=100)
    _insert_sample(
        env, nid, base - timedelta(minutes=2) + timedelta(seconds=30),
        rate=20, scur=6, hrsp_5xx=130,
    )
    _insert_sample(env, nid, base - timedelta(minutes=1), rate=42, scur=8, hrsp_5xx=150)

    res = stats_router.node_history(
        nid, minutes=60, item_type="frontend", pxname="http_in", svname="FRONTEND"
    )
    assert res["ok"] is True
    series = res["series"]
    assert len(series) == 2
    first, second = series
    assert first["ts"].endswith("00") or ":" in first["ts"]
    assert sorted([first["rate"], second["rate"]]) == [15, 42]
    assert sorted([first["scur"], second["scur"]]) == [5, 8]
    # Deltas je Minute: 30 in der ersten Minute, 20 in der zweiten
    assert sorted([first["hrsp_5xx"], second["hrsp_5xx"]]) == [20, 30]


def test_node_history_handles_counter_resets_and_gaps(env, cluster):
    from app.routers import stats as stats_router

    nid = _node(env)["id"]
    base = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    _insert_sample(
        env, nid, base - timedelta(minutes=6),
        hrsp_5xx=100, bin=1000, bout=1000,
    )
    _insert_sample(
        env, nid, base - timedelta(minutes=1),
        hrsp_5xx=5, bin=50, bout=50,  # Counter-Reset + Lücke von 5 Minuten
    )

    res = stats_router.node_history(
        nid, minutes=60, item_type="frontend", pxname="http_in", svname="FRONTEND"
    )
    series = {s["ts"]: s for s in res["series"]}
    total_5xx = sum(s["hrsp_5xx"] for s in res["series"])
    total_traffic = sum(s["traffic"] for s in res["series"])
    # Reset: Zuwachs = neuer Stand (5 bzw. 100 Bytes), verteilt über 5 Minuten
    assert total_5xx == 5
    assert total_traffic == 100
    # Verteilung über alle 5 überstrichenen Minuten statt einer Spitze
    last = max(series)
    assert series[last]["hrsp_5xx"] <= 2  # 5 // 5 = 1 (+Rest auf letzte Minute)


def test_node_history_clamps_minutes_and_404s(env):
    from app.routers import stats as stats_router

    nid = _node(env)["id"]
    res = stats_router.node_history(nid, minutes=999999)
    assert res["minutes"] == 1440
    res = stats_router.node_history(nid, minutes=1)
    assert res["minutes"] == 5
    with pytest.raises(HTTPException) as exc:
        stats_router.node_history(999999, minutes=60)
    assert exc.value.status_code == 404
