import base64
import json
import os
import subprocess
import sys
import time
import pytest
import requests

BASE_URL = "http://127.0.0.1:18180"


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    """Startet die FastAPI-App einmal pro Test-Session als echten Prozess."""
    data = tmp_path_factory.mktemp("data")
    env = dict(os.environ)
    env["HG_DATA"] = str(data)
    env["ADMIN_USER"] = "admin"
    env["ADMIN_PASSWORD"] = "test123"
    env["APP_SECRET"] = "test-app-secret"
    env["TRUSTED_PROXIES"] = ""
    env["ENABLE_API_DOCS"] = ""
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", "18180", "--no-proxy-headers"],
        cwd=base, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        try:
            if requests.get(BASE_URL + "/", timeout=1).status_code == 200:
                break
        except requests.RequestException:
            time.sleep(0.5)
    else:
        proc.terminate()
        pytest.fail("Server startete nicht")
    yield BASE_URL
    proc.terminate()
    proc.wait(timeout=10)


def _login(server, username="admin", password="test123"):
    res = requests.post(
        server + "/api/auth/login", json={"username": username, "password": password}
    )
    assert res.status_code == 200, res.text
    return res.json()["token"]


def _h(token):
    return {"Authorization": f"Bearer {token}"}


def test_index_and_static(server):
    res = requests.get(server + "/")
    assert res.status_code == 200
    assert "HAProxy" in res.text
    assert requests.get(server + "/static/app.js").status_code == 200
    assert requests.get(server + "/static/style.css").status_code == 200


def test_unauthenticated(server):
    assert requests.get(server + "/api/clusters").status_code == 401


def test_api_docs_disabled_by_default(server):
    assert requests.get(server + "/docs").status_code == 404
    assert requests.get(server + "/openapi.json").status_code == 404


def test_login_and_me(server):
    token = _login(server)
    me = requests.get(server + "/api/auth/me", headers=_h(token))
    assert me.json()["role"] == "admin"
    bad = requests.post(
        server + "/api/auth/login", json={"username": "admin", "password": "falsch"}
    )
    assert bad.status_code == 401


def test_login_rate_limit_ignores_untrusted_forwarded_for(server):
    endpoint = server + "/api/auth/login"
    username = "forwarded-for-check"
    statuses = []
    for index in range(5):
        response = requests.post(
            endpoint,
            headers={"X-Forwarded-For": f"2001:db8:1::{index + 1}"},
            json={"username": username, "password": "wrong"},
        )
        statuses.append(response.status_code)
        assert response.status_code == 401
    blocked = requests.post(
        endpoint,
        headers={"X-Forwarded-For": "198.51.100.10"},
        json={"username": username, "password": "wrong"},
    )
    assert blocked.status_code == 429, statuses + [blocked.status_code]


def test_seeded_local_cluster(server):
    token = _login(server)
    clusters = requests.get(server + "/api/clusters", headers=_h(token)).json()
    local = next(c for c in clusters if c["name"] == "Local")
    assert len(local["nodes"]) == 1
    assert local["nodes"][0]["is_local"] == 1


def test_viewer_cannot_modify(server):
    token = _login(server)
    requests.post(
        server + "/api/users", json={"username": "v1", "password": "pw12345", "role": "viewer"},
        headers=_h(token),
    )
    vtoken = _login(server, "v1", "pw12345")
    assert requests.get(server + "/api/clusters", headers=_h(vtoken)).status_code == 200
    res = requests.post(
        server + "/api/clusters", json={"name": "verboten"}, headers=_h(vtoken)
    )
    assert res.status_code == 403
    # Admin-Endpunkte auch für GET gesperrt
    assert requests.get(server + "/api/users", headers=_h(vtoken)).status_code == 403


def test_operator_token_cannot_manage_users(server):
    token = _login(server)
    res = requests.post(
        server + "/api/tokens", json={"name": "ci", "role": "operator"}, headers=_h(token)
    )
    api_token = res.json()["token"]
    assert api_token.startswith("hg_")
    assert requests.get(server + "/api/clusters", headers=_h(api_token)).status_code == 200
    assert requests.get(server + "/api/users", headers=_h(api_token)).status_code == 403


def test_crud_frontend_backend(server):
    token = _login(server)
    clusters = requests.get(server + "/api/clusters", headers=_h(token)).json()
    cid = clusters[0]["id"]
    be = requests.post(
        server + "/api/backends",
        json={"cluster_id": cid, "name": "t-web", "servers": [
            {"name": "s1", "host": "127.0.0.1", "port": 9000}]},
        headers=_h(token),
    )
    assert be.status_code == 200, be.text
    be_id = be.json()["id"]
    fe = requests.post(
        server + "/api/frontends",
        json={"cluster_id": cid, "name": "t-http", "port": 8080,
              "default_backend_id": be_id},
        headers=_h(token),
    )
    assert fe.status_code == 200, fe.text
    cfg = requests.get(
        server + f"/api/clusters/{cid}/config", headers=_h(token)
    )
    assert "frontend t-http" in cfg.text
    assert "server s1 127.0.0.1:9000 check" in cfg.text


def test_ipv6_node_and_dual_stack_frontend(server):
    token = _login(server)
    headers = _h(token)
    clusters = requests.get(server + "/api/clusters", headers=headers).json()
    cid = clusters[0]["id"]
    node = requests.post(
        server + "/api/nodes",
        json={
            "cluster_id": cid,
            "name": "ipv6-node",
            "host": "2001:db8::10",
            "socket_type": "tcp",
            "socket_host": "::1",
        },
        headers=headers,
    )
    assert node.status_code == 200, node.text
    backend = requests.post(
        server + "/api/backends",
        json={
            "cluster_id": cid,
            "name": "ipv6-backend",
            "servers": [
                {"name": "v6-server", "host": "[2001:db8::20]", "port": 8080}
            ],
        },
        headers=headers,
    )
    assert backend.status_code == 200, backend.text
    frontend = requests.post(
        server + "/api/frontends",
        json={
            "cluster_id": cid,
            "name": "dual-http",
            "port": 8081,
            "bind_family": "dual",
        },
        headers=headers,
    )
    assert frontend.status_code == 200, frontend.text
    cfg = requests.get(
        server + f"/api/clusters/{cid}/config", headers=headers
    ).text
    assert "bind *:8081" in cfg
    assert "bind :::8081 v6only" in cfg
    assert "server v6-server 2001:db8::20:8080 check" in cfg


def test_frontend_multiple_bind_ips_flow(server):
    """bind_ips ist kanonisch: mehrere Adressen pro Frontend, Mirror-Spalten
    werden abgeleitet, alte Clients (bind_ip/bind_family) funktionieren weiter."""
    headers = _h(_login(server))
    cid = requests.post(
        server + "/api/clusters", json={"name": "multi-bind"}, headers=headers
    ).json()["id"]
    for name, host in (("lb1", "10.99.0.10"), ("lb2", "10.99.0.11")):
        requests.post(
            server + "/api/nodes",
            json={"cluster_id": cid, "name": name, "host": host},
            headers=headers,
        )
    requests.put(
        server + f"/api/clusters/{cid}/keepalived",
        json={"vip": "10.99.0.100\n2001:db8:99::100", "iface": "eth0", "vr_id": 51},
        headers=headers,
    )
    # Multi-Node-Cluster: Node-IPs werden nicht angeboten (auf dem jeweils
    # anderen Node nicht bindbar), VIPs und Wildcards schon.
    options = requests.get(
        server + f"/api/frontends/bind-options?cluster_id={cid}", headers=headers
    ).json()["addresses"]
    assert [o["value"] for o in options] == [
        "*", "::", "10.99.0.100", "2001:db8:99::100",
    ]

    created = requests.post(
        server + "/api/frontends",
        json={
            "cluster_id": cid,
            "name": "multi",
            "bind_ips": ["10.99.0.100", "10.99.0.101", "::"],
            "port": 443,
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    fid = created.json()["id"]
    cfg = requests.get(
        server + f"/api/clusters/{cid}/config", headers=headers
    ).text
    assert "bind 10.99.0.100:443" in cfg
    assert "bind 10.99.0.101:443" in cfg
    assert "bind :::443 v6only" in cfg

    listed = requests.get(
        server + f"/api/frontends?cluster_id={cid}", headers=headers
    ).json()
    fe = next(f for f in listed if f["id"] == fid)
    assert json.loads(fe["bind_ips"]) == ["10.99.0.100", "10.99.0.101", "::"]
    # Legacy-Mirror für alte Clients/Anzeigen
    assert fe["bind_ip"] == "10.99.0.100"
    assert fe["bind_family"] == "ipv4"

    # Legacy-Client ohne bind_ips: Herleitung über bind_ip/bind_family bleibt intakt
    legacy = requests.post(
        server + "/api/frontends",
        json={
            "cluster_id": cid,
            "name": "legacy",
            "bind_ip": "*",
            "bind_family": "dual",
            "port": 80,
        },
        headers=headers,
    )
    assert legacy.status_code == 200, legacy.text
    cfg = requests.get(
        server + f"/api/clusters/{cid}/config", headers=headers
    ).text
    assert "bind *:80" in cfg
    assert "bind :::80 v6only" in cfg

    # Legacy-Update mit unveränderten Mirror-Feldern: Liste bleibt erhalten
    preserved = requests.put(
        server + f"/api/frontends/{fid}",
        json={
            "cluster_id": cid,
            "name": "multi",
            "bind_ip": "10.99.0.100",
            "bind_family": "ipv4",
            "port": 443,
        },
        headers=headers,
    )
    assert preserved.status_code == 200, preserved.text
    fe = next(
        f
        for f in requests.get(
            server + f"/api/frontends?cluster_id={cid}", headers=headers
        ).json()
        if f["id"] == fid
    )
    assert json.loads(fe["bind_ips"]) == ["10.99.0.100", "10.99.0.101", "::"]

    # Legacy-Update, das die Mirror-Felder ändert: Liste wird neu hergeleitet
    changed = requests.put(
        server + f"/api/frontends/{fid}",
        json={
            "cluster_id": cid,
            "name": "multi",
            "bind_ip": "*",
            "bind_family": "ipv4",
            "port": 443,
        },
        headers=headers,
    )
    assert changed.status_code == 200, changed.text
    fe = next(
        f
        for f in requests.get(
            server + f"/api/frontends?cluster_id={cid}", headers=headers
        ).json()
        if f["id"] == fid
    )
    assert json.loads(fe["bind_ips"]) == ["*"]


def test_frontend_bind_options_single_node_cluster_offers_node_ip(server):
    headers = _h(_login(server))
    cid = requests.post(
        server + "/api/clusters", json={"name": "single-bind"}, headers=headers
    ).json()["id"]
    requests.post(
        server + "/api/nodes",
        json={"cluster_id": cid, "name": "solo", "host": "10.99.9.10"},
        headers=headers,
    )
    options = requests.get(
        server + f"/api/frontends/bind-options?cluster_id={cid}", headers=headers
    ).json()["addresses"]
    assert [o["value"] for o in options] == ["*", "::", "10.99.9.10"]


def test_frontend_bind_ips_validation(server):
    headers = _h(_login(server))
    cid = requests.get(server + "/api/clusters", headers=headers).json()[0]["id"]

    def create(name, body):
        merged = {"cluster_id": cid, "name": name, "port": 443}
        merged.update(body)
        return requests.post(server + "/api/frontends", json=merged, headers=headers)

    assert create("leer", {"bind_ips": []}).status_code == 400
    assert create("muell", {"bind_ips": ["kein host!"]}).status_code == 400
    assert create("zu-viel", {"bind_ips": [f"10.99.1.{i}" for i in range(17)]}).status_code == 400
    assert create("overlap4", {"bind_ips": ["*", "10.99.3.1"]}).status_code == 400
    assert create("overlap6", {"bind_ips": ["::", "2001:db8:99::1"]}).status_code == 400
    res = create("duplikate", {"bind_ips": ["10.99.2.1", "10.99.2.1"]})
    assert res.status_code == 200, res.text
    listed = requests.get(
        server + f"/api/frontends?cluster_id={cid}", headers=headers
    ).json()
    fe = next(f for f in listed if f["name"] == "duplikate")
    assert json.loads(fe["bind_ips"]) == ["10.99.2.1"]


def test_backend_and_frontend_accept_multiline_extra(server):
    headers = _h(_login(server))
    cid = requests.get(server + "/api/clusters", headers=headers).json()[0]["id"]

    created = requests.post(
        server + "/api/backends",
        json={
            "cluster_id": cid,
            "name": "header-be",
            "servers": [{"name": "web1", "host": "10.0.0.1", "port": 8080}],
            "extra": "http-response set-header X-A a\nhttp-response set-header X-B b",
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    cfg = requests.get(server + f"/api/clusters/{cid}/config", headers=headers).text
    assert "    http-response set-header X-A a" in cfg
    assert "    http-response set-header X-B b" in cfg

    fe = requests.post(
        server + "/api/frontends",
        json={
            "cluster_id": cid,
            "name": "header-fe",
            "bind_ips": ["*"],
            "port": 8443,
            "extra": "http-request add-header X-C c\nhttp-response del-header X-D",
        },
        headers=headers,
    )
    assert fe.status_code == 200, fe.text
    cfg = requests.get(server + f"/api/clusters/{cid}/config", headers=headers).text
    assert "    http-request add-header X-C c" in cfg
    assert "    http-response del-header X-D" in cfg

    injected = requests.post(
        server + "/api/backends",
        json={
            "cluster_id": cid,
            "name": "evil-be",
            "servers": [],
            "extra": "http-response set-header X-A a\nbackend evil\n  bind *:8080",
        },
        headers=headers,
    )
    assert injected.status_code == 400
    assert "Sektions-Keyword" in injected.json()["detail"]


def test_backend_update_rejects_invalid_server_host_without_mutation(server):
    token = _login(server)
    headers = _h(token)
    cid = requests.get(server + "/api/clusters", headers=headers).json()[0]["id"]
    created = requests.post(
        server + "/api/backends",
        json={
            "cluster_id": cid,
            "name": "validated-update",
            "servers": [{"name": "good", "host": "127.0.0.1", "port": 8000}],
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    bid = created.json()["id"]
    updated = requests.put(
        server + f"/api/backends/{bid}",
        json={
            "cluster_id": cid,
            "name": "validated-update",
            "servers": [{"name": "bad", "host": "bad host", "port": 8001}],
        },
        headers=headers,
    )
    assert updated.status_code == 400
    stored = requests.get(
        server + f"/api/backends?cluster_id={cid}", headers=headers
    ).json()
    backend = next(item for item in stored if item["id"] == bid)
    assert backend["servers"][0]["host"] == "127.0.0.1"


def test_backend_ssl_verification_roundtrip_and_validation(server):
    headers = _h(_login(server))
    cid = requests.get(server + "/api/clusters", headers=headers).json()[0]["id"]

    def backend_body(servers):
        return {"cluster_id": cid, "name": "tls-backend", "servers": servers}

    rejected = requests.post(
        server + "/api/backends",
        json=backend_body([{"name": "tls-ip", "host": "10.0.0.7", "port": 443,
                            "ssl": True, "ssl_verify": True}]),
        headers=headers,
    )
    assert rejected.status_code == 400
    assert "Hostnamen" in rejected.json()["detail"]
    stored = requests.get(server + f"/api/backends?cluster_id={cid}", headers=headers).json()
    assert all(item["name"] != "tls-backend" for item in stored)

    created = requests.post(
        server + "/api/backends",
        json=backend_body([
            {"name": "tls-host", "host": "app.example.com", "port": 443,
             "ssl": True, "ssl_verify": True},
            {"name": "tls-plain", "host": "10.0.0.8", "port": 443, "ssl": True},
            {"name": "no-tls", "host": "10.0.0.9", "port": 80, "ssl_verify": True},
        ]),
        headers=headers,
    )
    assert created.status_code == 200, created.text
    bid = created.json()["id"]
    stored = requests.get(server + f"/api/backends?cluster_id={cid}", headers=headers).json()
    servers = {s["name"]: s for s in next(b for b in stored if b["id"] == bid)["servers"]}
    assert {name: (s["ssl"], s["ssl_verify"]) for name, s in servers.items()} == {
        "tls-host": (1, 1), "tls-plain": (1, 0), "no-tls": (0, 0),
    }
    cfg = requests.get(server + f"/api/clusters/{cid}/config", headers=headers).text
    assert (
        "server tls-host app.example.com:443 check ssl verify required"
        " ca-file @system-ca sni str(app.example.com) verifyhost app.example.com"
        " check-ssl check-sni app.example.com"
    ) in cfg
    assert "server tls-plain 10.0.0.8:443 check ssl verify none check-ssl" in cfg
    assert "server no-tls 10.0.0.9:80 check\n" in cfg

    updated = requests.put(
        server + f"/api/backends/{bid}",
        json=backend_body([{"name": "tls-ip", "host": "10.0.0.7", "port": 443,
                            "ssl": True, "ssl_verify": True}]),
        headers=headers,
    )
    assert updated.status_code == 400
    stored = requests.get(server + f"/api/backends?cluster_id={cid}", headers=headers).json()
    assert {s["name"] for s in next(b for b in stored if b["id"] == bid)["servers"]} == {
        "tls-host", "tls-plain", "no-tls",
    }
    assert requests.delete(server + f"/api/backends/{bid}", headers=headers).status_code == 200


def test_multiple_certificates_for_frontends_and_backends(server):
    headers = _h(_login(server))
    cid = requests.get(server + "/api/clusters", headers=headers).json()[0]["id"]
    cert_ids, cleanup = [], []

    def stored(kind, item_id):
        items = requests.get(server + f"/api/{kind}?cluster_id={cid}", headers=headers).json()
        return next(item for item in items if item["id"] == item_id)

    try:
        for name in ("multi-a.example.test", "multi-b.example.test", "multi-c.example.test"):
            res = requests.post(
                server + "/api/certificates",
                json={"name": name, "domains": [name], "dns_provider": "manual"},
                headers=headers,
            )
            assert res.status_code == 200, res.text
            cert_ids.append(res.json()["id"])
        a, b, c = cert_ids

        be_body = {
            "cluster_id": cid,
            "name": "multi-app",
            "servers": [{"name": "s1", "host": "127.0.0.1", "port": 9100}],
            "cert_ids": [c],
        }
        res = requests.post(server + "/api/backends", json=be_body, headers=headers)
        assert res.status_code == 200, res.text
        bid = res.json()["id"]
        cleanup.append(f"/api/backends/{bid}")

        fe_body = {
            "cluster_id": cid,
            "name": "multi-https",
            "port": 18443,
            "use_ssl": True,
            "default_backend_id": bid,
            "cert_ids": [b, a, b],
        }
        res = requests.post(server + "/api/frontends", json=fe_body, headers=headers)
        assert res.status_code == 200, res.text
        fid = res.json()["id"]
        cleanup.insert(0, f"/api/frontends/{fid}")
        frontend = stored("frontends", fid)
        assert (frontend["cert_ids"], frontend["cert_id"]) == ([b, a], b)
        assert frontend["effective_cert_ids"] == [b, a, c]

        cfg = requests.get(server + f"/api/clusters/{cid}/config", headers=headers).text
        bind = next(line for line in cfg.splitlines() if "bind *:18443" in line)
        assert [word.rsplit("/", 1)[-1] for word in bind.split() if word.endswith(".crt")] == [
            "multi-b.example.test.crt", "multi-a.example.test.crt", "multi-c.example.test.crt",
        ]

        certs = {item["id"]: item for item in requests.get(
            server + "/api/certificates", headers=headers
        ).json()}
        assert [(u["type"], u["name"]) for u in certs[a]["used_by"]] == [("frontend", "multi-https")]
        assert [(u["type"], u["name"]) for u in certs[c]["used_by"]] == [("backend", "multi-app")]

        # Ältere Clients senden nur cert_id: Standard wechselt, weitere bleiben erhalten.
        legacy = {key: value for key, value in fe_body.items() if key != "cert_ids"}
        res = requests.put(
            server + f"/api/frontends/{fid}", json=dict(legacy, cert_id=a), headers=headers
        )
        assert res.status_code == 200, res.text
        assert stored("frontends", fid)["cert_ids"] == [a, b]

        # Ohne cert_ids bleiben die Backend-Zertifikate beim Bearbeiten unverändert.
        be_update = {key: value for key, value in be_body.items() if key != "cert_ids"}
        res = requests.put(server + f"/api/backends/{bid}", json=be_update, headers=headers)
        assert res.status_code == 200, res.text
        assert stored("backends", bid)["cert_ids"] == [c]

        res = requests.put(
            server + f"/api/frontends/{fid}", json=dict(fe_body, cert_ids=[]), headers=headers
        )
        assert res.status_code == 200, res.text
        frontend = stored("frontends", fid)
        assert (frontend["cert_ids"], frontend["effective_cert_ids"]) == ([], [c])

        res = requests.put(
            server + f"/api/backends/{bid}", json=dict(be_body, cert_ids=[]), headers=headers
        )
        assert res.status_code == 400
        assert "multi-https" in res.json()["detail"]
        assert stored("backends", bid)["cert_ids"] == [c]

        for body, detail in (
            (dict(fe_body, name="multi-unknown", cert_ids=[999999]), "nicht gefunden"),
            (dict(fe_body, name="multi-none", default_backend_id=None, cert_ids=[]),
             "weder dem Frontend noch seinen Backends"),
        ):
            res = requests.post(server + "/api/frontends", json=body, headers=headers)
            assert res.status_code == 400, res.text
            assert detail in res.json()["detail"]

        res = requests.delete(server + f"/api/certificates/{c}", headers=headers)
        assert res.status_code == 200
        cert_ids.remove(c)
        assert stored("backends", bid)["cert_ids"] == []
    finally:
        for path in cleanup:
            requests.delete(server + path, headers=headers)
        for cert_id in cert_ids:
            requests.delete(server + f"/api/certificates/{cert_id}", headers=headers)


def test_versions_and_audit(server):
    token = _login(server)
    audit = requests.get(server + "/api/audit", headers=_h(token)).json()
    assert any(a["action"] == "login" for a in audit)
    clusters = requests.get(server + "/api/clusters", headers=_h(token)).json()
    versions = requests.get(
        server + f"/api/clusters/{clusters[0]['id']}/versions", headers=_h(token)
    )
    assert versions.status_code == 200


def test_dns_providers_and_cert_validation(server):
    token = _login(server)
    providers = requests.get(server + "/api/dns-providers", headers=_h(token)).json()
    assert "cloudflare" in providers
    bad = requests.post(
        server + "/api/certificates",
        json={"name": "x", "domains": [], "dns_provider": "unbekannt"},
        headers=_h(token),
    )
    assert bad.status_code == 400


@pytest.mark.parametrize("format", ["pem", "pkcs12"])
def test_manual_certificate_import_and_replacement(server, certificate_factory, format):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    headers = _h(_login(server))
    leaf = certificate_factory((f"import-{format}.example.test", "*.example.test"))
    name = f"import-{format}"
    body = {"name": name, "format": format}
    if format == "pem":
        body.update(certificate_pem=leaf["certificate_pem"], private_key_pem=leaf["private_key_pem"])
    else:
        data = pkcs12.serialize_key_and_certificates(
            b"test-only", leaf["key"], leaf["cert"], None,
            serialization.BestAvailableEncryption(b"test-import-password"),
        )
        body.update(pkcs12_base64=base64.b64encode(data).decode("ascii"), password="test-import-password")
    assert requests.post(server + "/api/certificates/import", json=body).status_code == 401
    viewer = requests.post(
        server + "/api/tokens", json={"name": f"import-viewer-{format}", "role": "viewer"},
        headers=headers,
    )
    assert viewer.status_code == 200, viewer.text
    viewer_headers = _h(viewer.json()["token"])
    assert requests.post(
        server + "/api/certificates/import", json=body, headers=viewer_headers
    ).status_code == 403
    cleanup = []
    try:
        response = requests.post(server + "/api/certificates/import", json=body, headers=headers)
        assert response.status_code == 200, response.text
        cid = response.json()["id"]
        cleanup.append(f"/api/certificates/{cid}")

        def stored():
            response = requests.get(server + "/api/certificates", headers=headers)
            assert response.status_code == 200
            return next(cert for cert in response.json() if cert["id"] == cid)

        cert = stored()
        assert cert["source"] == "imported"
        assert cert["status"] == "active"
        assert cert["auto_renew"] is False
        assert cert["domains"] == [f"import-{format}.example.test", "*.example.test"]
        assert cert["not_after"] == leaf["cert"].not_valid_after_utc.isoformat()
        assert "private_key_pem" not in cert and "key_encrypted" not in cert
        assert requests.post(
            server + f"/api/certificates/{cid}/renew", headers=headers
        ).status_code == 400
        assert requests.put(
            server + f"/api/certificates/{cid}/auto-renew",
            json={"auto_renew": True}, headers=headers,
        ).status_code == 400
        cluster = requests.get(server + "/api/clusters", headers=headers).json()[0]
        backend = requests.post(server + "/api/backends", headers=headers, json={
            "cluster_id": cluster["id"], "name": f"be-{name}", "cert_ids": [cid],
        })
        assert backend.status_code == 200, backend.text
        bid = backend.json()["id"]
        cleanup.append(f"/api/backends/{bid}")
        frontend = requests.post(server + "/api/frontends", headers=headers, json={
            "cluster_id": cluster["id"], "name": f"fe-{name}", "port": 18444,
            "use_ssl": True, "cert_ids": [], "default_backend_id": bid,
        })
        assert frontend.status_code == 200, frontend.text
        fid = frontend.json()["id"]
        cleanup.append(f"/api/frontends/{fid}")
        config = requests.get(server + f"/api/clusters/{cluster['id']}/config", headers=headers)
        assert config.status_code == 200, config.text
        assert f"{name}.crt" in config.text

        replacement = certificate_factory((f"new-{format}.example.test",), valid_days=180)
        replacement_body = {
            "certificate_pem": replacement["certificate_pem"],
            "private_key_pem": replacement["private_key_pem"],
        }
        url = server + f"/api/certificates/{cid}/import"
        assert requests.put(url, json=replacement_body, headers=viewer_headers).status_code == 403
        before = stored()
        invalid = requests.put(
            url, json={**replacement_body, "private_key_pem": leaf["private_key_pem"]}, headers=headers
        )
        assert invalid.status_code == 400, invalid.text
        assert leaf["private_key_pem"] not in invalid.text
        assert stored() == before
        replaced = requests.put(url, json=replacement_body, headers=headers)
        assert replaced.status_code == 200, replaced.text
        updated = stored()
        assert updated["name"] == name
        assert updated["domains"] == [f"new-{format}.example.test"]
        assert updated["used_by"] == before["used_by"]
        frontends = requests.get(server + "/api/frontends", headers=headers).json()
        assert next(fe for fe in frontends if fe["id"] == fid)["effective_cert_ids"] == [cid]
        assert "test-import-password" not in str(updated)
    finally:
        for path in reversed(cleanup):
            requests.delete(server + path, headers=headers)


def test_acme_settings_require_authentication(server):
    assert requests.get(server + "/api/acme/settings").status_code == 401
    assert requests.put(
        server + "/api/acme/settings", json={"dns_resolvers": ["9.9.9.9"]}
    ).status_code == 401


def test_acme_settings_round_trip_and_audit(server):
    headers = _h(_login(server))
    url = server + "/api/acme/settings"
    original = requests.get(url, headers=headers)
    assert original.status_code == 200
    assert original.json() == {"dns_resolvers": ["9.9.9.9:53", "1.1.1.1:53"]}
    try:
        response = requests.put(
            url,
            json={"dns_resolvers": ["1.1.1.1", "1.1.1.1:53", "[2620:fe::fe]:5353"]},
            headers=headers,
        )
        assert response.status_code == 200, response.text
        assert requests.get(url, headers=headers).json() == {
            "dns_resolvers": ["1.1.1.1:53", "[2620:fe::fe]:5353"]
        }
        audit = requests.get(server + "/api/audit", headers=headers).json()
        assert any(entry["action"] == "acme.settings" for entry in audit)
        assert requests.put(url, json={"dns_resolvers": []}, headers=headers).status_code == 200
        assert requests.get(url, headers=headers).json() == {"dns_resolvers": []}
    finally:
        assert requests.put(url, json=original.json(), headers=headers).status_code == 200


@pytest.mark.parametrize("role", ["viewer", "operator"])
def test_acme_settings_writable_only_by_admin(server, role):
    admin_headers = _h(_login(server))
    response = requests.post(
        server + "/api/tokens", json={"name": f"acme-{role}", "role": role},
        headers=admin_headers,
    )
    assert response.status_code == 200, response.text
    headers = _h(response.json()["token"])
    url = server + "/api/acme/settings"
    original = requests.get(url, headers=headers)
    assert original.status_code == 200
    assert requests.put(url, json={"dns_resolvers": []}, headers=headers).status_code == 403
    assert requests.get(url, headers=headers).json() == original.json()


@pytest.mark.parametrize(("payload", "status"), [
    ({"dns_resolvers": ["invalid"]}, 400),
    ({"dns_resolvers": ["9.9.9.9:65536"]}, 400),
    ({"dns_resolvers": ["9.9.9.9", "1.1.1.1:0"]}, 400),
    ({"dns_resolvers": ["[2620:fe::fe]:"]}, 400),
    ({"dns_resolvers": ["[2620:fe::fe]extra"]}, 400),
    pytest.param(
        {"dns_resolvers": ["9.9.9.9", "[" + "[\\" * 50_000]},
        400,
        id="long-bracketed-resolver",
    ),
    ({"dns_resolvers": "9.9.9.9"}, 422),
    ({"dns_resolvers": [53]}, 422),
    ({}, 422),
])
def test_acme_settings_reject_invalid_input_without_saving(server, payload, status):
    headers = _h(_login(server))
    url = server + "/api/acme/settings"
    original = requests.get(url, headers=headers).json()
    response = requests.put(url, json=payload, headers=headers, timeout=5)
    assert response.status_code == status, response.text
    assert response.json()["detail"]
    assert requests.get(url, headers=headers).json() == original


def test_ldap_settings_admin_only(server):
    token = _login(server)
    res = requests.get(server + "/api/ldap/settings", headers=_h(token))
    assert res.status_code == 200
    res = requests.put(
        server + "/api/ldap/settings",
        json={"enabled": False, "server_uri": "ldap://10.255.255.1:389"},
        headers=_h(token),
    )
    assert res.status_code == 200


def test_keepalived_endpoint(server):
    token = _login(server)
    clusters = requests.get(server + "/api/clusters", headers=_h(token)).json()
    res = requests.get(
        server + f"/api/clusters/{clusters[0]['id']}/keepalived", headers=_h(token)
    )
    assert res.status_code == 200
    assert "config" in res.json() and "nodes" in res.json()


def test_keepalived_rejects_auth_for_ipv6_only(server):
    token = _login(server)
    headers = _h(token)
    clusters = requests.get(server + "/api/clusters", headers=headers).json()
    cid = clusters[0]["id"]
    res = requests.put(
        server + f"/api/clusters/{cid}/keepalived",
        json={"vip": "2001:db8::10/64", "auth_pass": "secret"},
        headers=headers,
    )
    assert res.status_code == 400
    assert "VRRPv3" in res.text


def test_portscan(server):
    token = _login(server)
    res = requests.post(
        server + "/api/tools/portscan",
        json={"host": "127.0.0.1", "ports": [18180]},
        headers=_h(token),
    ).json()
    assert any(r["port"] == 18180 and r["open"] for r in res["results"])
    ipv6 = requests.post(
        server + "/api/tools/portscan",
        json={"host": "[::1]", "ports": [18180]},
        headers=_h(token),
    )
    assert ipv6.status_code == 200
    assert ipv6.json()["host"] == "::1"


def test_logs_endpoint(server):
    token = _login(server)
    res = requests.get(server + "/api/logs/nodes/1", headers=_h(token))
    assert res.status_code == 200


def test_compare_configs(server):
    token = _login(server)
    clusters = requests.get(server + "/api/clusters", headers=_h(token)).json()
    cid, nid = clusters[0]["id"], clusters[0]["nodes"][0]["id"]
    res = requests.get(
        server + f"/api/tools/compare?cluster_id={cid}&node_a={nid}&node_b={nid}",
        headers=_h(token),
    )
    assert res.status_code == 200
    assert "keine Unterschiede" in res.json()["diff"]


def test_operator_can_manage_own_mfa(server):
    token = _login(server)
    requests.post(
        server + "/api/users",
        json={"username": "op_mfa", "password": "pw12345", "role": "operator"},
        headers=_h(token),
    )
    op_token = _login(server, "op_mfa", "pw12345")
    status = requests.get(server + "/api/users/me/mfa", headers=_h(op_token))
    assert status.status_code == 200
    assert status.json() == {"enabled": False}
    setup = requests.post(server + "/api/users/me/mfa/setup", headers=_h(op_token))
    assert setup.status_code == 200, setup.text
    assert setup.json()["secret"]


def test_cluster_config_injection_is_rejected(server):
    token = _login(server)
    res = requests.post(
        server + "/api/clusters",
        json={
            "name": "injected",
            "global_extra": "program evil\n  command /bin/sh -c 'x'",
        },
        headers=_h(token),
    )
    assert res.status_code == 400
    assert "global_extra" in res.json()["detail"]
    res = requests.post(
        server + "/api/clusters",
        json={"name": "injected2", "defaults_extra": "timeout check 5s\nbackend evil"},
        headers=_h(token),
    )
    assert res.status_code == 400


def test_map_entries_rejects_newline_in_map_id(server):
    token = _login(server)
    res = requests.get(
        server + "/api/stats/nodes/1/maps/0%0Aclear%20table%20x/entries",
        headers=_h(token),
    )
    assert res.status_code == 400


def test_downgraded_user_token_loses_privileges_immediately(server):
    token = _login(server)
    requests.post(
        server + "/api/users",
        json={"username": "tempadmin", "password": "pw12345", "role": "admin"},
        headers=_h(token),
    )
    temp_token = _login(server, "tempadmin", "pw12345")
    assert requests.get(server + "/api/users", headers=_h(temp_token)).status_code == 200

    users = requests.get(server + "/api/users", headers=_h(token)).json()
    uid = next(u["id"] for u in users if u["username"] == "tempadmin")
    requests.put(
        server + f"/api/users/{uid}",
        json={"username": "tempadmin", "role": "operator", "password": ""},
        headers=_h(token),
    )
    # Der noch gültige Token des herabgestuften Users darf keine Admin-Rechte mehr haben
    assert requests.get(server + "/api/users", headers=_h(temp_token)).status_code == 403


def test_self_service_password_change(server):
    token = _login(server)
    requests.post(
        server + "/api/users",
        json={"username": "pwuser", "password": "pw12345", "role": "viewer"},
        headers=_h(token),
    )
    user_token = _login(server, "pwuser", "pw12345")
    me = requests.get(server + "/api/auth/me", headers=_h(user_token)).json()
    assert me == {"username": "pwuser", "role": "viewer", "local": True}

    # Falsches aktuelles Passwort wird abgelehnt
    res = requests.post(
        server + "/api/auth/me/password",
        json={"old_password": "falsch", "new_password": "neues-passwort-42"},
        headers=_h(user_token),
    )
    assert res.status_code == 400
    assert "falsch" in res.json()["detail"].lower()

    # Zu kurzes neues Passwort wird abgelehnt
    res = requests.post(
        server + "/api/auth/me/password",
        json={"old_password": "pw12345", "new_password": "kurz"},
        headers=_h(user_token),
    )
    assert res.status_code == 400

    # Erfolgreicher Wechsel liefert ein frisches Token
    res = requests.post(
        server + "/api/auth/me/password",
        json={"old_password": "pw12345", "new_password": "neues-passwort-42"},
        headers=_h(user_token),
    )
    assert res.status_code == 200
    fresh_token = res.json()["token"]

    # Alte Sitzung ist ungültig, neue funktioniert
    assert requests.get(server + "/api/clusters", headers=_h(user_token)).status_code == 401
    assert requests.get(server + "/api/clusters", headers=_h(fresh_token)).status_code == 200

    # Login nur noch mit dem neuen Passwort möglich
    res = requests.post(
        server + "/api/auth/login",
        json={"username": "pwuser", "password": "pw12345"},
    )
    assert res.status_code == 401
    new_token = _login(server, "pwuser", "neues-passwort-42")
    assert requests.get(server + "/api/clusters", headers=_h(new_token)).status_code == 200
