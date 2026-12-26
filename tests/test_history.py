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
    assert fe["rate"] == 12  # req_rate vor rate für Frontends
    assert fe["hrsp_5xx"] == 40
    sv = by_item[("server", "app_backend", "app1")]
    assert sv["rate"] == 2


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


def test_node_history_aggregates_per_minute(env, cluster):
    from app.routers import stats as stats_router

    nid = _node(env)["id"]
    base = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    # Zwei Stichproben in derselben Minute, eine in der Minute davor
    for ts, rate in (
        (base - timedelta(minutes=2), 10),
        (base - timedelta(minutes=2) + timedelta(seconds=30), 20),
        (base - timedelta(minutes=1), 42),
    ):
        env["db"].execute(
            "INSERT INTO stats_samples (ts, node_id, item_type, pxname, svname,"
            " status, scur, rate, hrsp_5xx) VALUES (?, ?, 'frontend', 'http_in',"
            " 'FRONTEND', 'UP', 5, ?, 7)",
            (ts.strftime("%Y-%m-%d %H:%M:%S"), nid, rate),
        )
    res = stats_router.node_history(nid, minutes=60)
    assert res["ok"] is True
    series = [s for s in res["series"] if s["pxname"] == "http_in"]
    assert len(series) == 2  # zwei Minuten-Buckets
    first, second = series
    assert first["rate"] == 15  # Durchschnitt aus 10 und 20
    assert first["hrsp_5xx"] == 7
    assert second["rate"] == 42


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
