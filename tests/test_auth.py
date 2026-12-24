from fastapi.testclient import TestClient

from pwnsat_ids.console import AlertFeed, build_app
from pwnsat_ids.engine import Engine


def _app():
    return build_app(Engine(rules=[]), AlertFeed(), {})


def test_console_requires_login(monkeypatch):
    monkeypatch.setenv("PWNSAT_IDS_SECRET", "test-secret")
    monkeypatch.setenv("PWNSAT_IDS_PASSPHRASE", "orbit")
    client = TestClient(_app())

    # No session -> protected API is refused.
    assert client.get("/api/status").status_code == 401

    # Wrong passphrase -> rejected.
    bad = client.post("/login", data={"passphrase": "nope"}, follow_redirects=False)
    assert bad.status_code in (401, 403)

    # Right passphrase -> cookie set, API now reachable.
    ok = client.post("/login", data={"passphrase": "orbit"}, follow_redirects=False)
    assert ok.status_code in (200, 303)
    assert client.get("/api/status").status_code == 200


def test_matrix_endpoint_behind_login(monkeypatch):
    monkeypatch.setenv("PWNSAT_IDS_SECRET", "test-secret")
    monkeypatch.setenv("PWNSAT_IDS_PASSPHRASE", "orbit")
    client = TestClient(_app())
    assert client.get("/api/matrix").status_code == 401
    client.post("/login", data={"passphrase": "orbit"}, follow_redirects=False)
    assert client.get("/api/matrix").status_code == 200
