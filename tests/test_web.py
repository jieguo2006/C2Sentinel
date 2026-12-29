import pytest

from c2sentinel.rules import load_rules
from c2sentinel.web import create_app


@pytest.fixture(autouse=True)
def _isolated_history(tmp_path, monkeypatch):
    monkeypatch.setenv("C2SENTINEL_HISTORY", str(tmp_path / "history.db"))


def _client():
    app = create_app(load_rules("rules"))
    app.config.update(TESTING=True)
    return app.test_client()


def test_index_serves_dashboard():
    r = _client().get("/")
    assert r.status_code == 200
    assert b"C2Sentinel" in r.data


def test_state_idle():
    r = _client().get("/api/state")
    body = r.get_json()
    assert r.status_code == 200
    assert body["mode"] == "idle"
    assert body["groups"] == []


def test_rules_endpoint():
    body = _client().get("/api/rules").get_json()
    assert len(body["rules"]) >= 20
    assert len({r["id"] for r in body["rules"]}) == len(body["rules"])
    assert all("break" in r and "fp" in r for r in body["rules"])


def test_demo_fixed_then_state():
    c = _client()
    r = c.post("/api/demo/fixed")
    assert r.status_code == 200
    assert r.get_json()["alerts"] >= 3
    state = c.get("/api/state").get_json()
    assert state["mode"] == "demo"
    assert state["groups"][0]["verdict"] == "CRITICAL"
    assert state["groups"][0]["alerts"][0]["matches"]


def test_demo_unknown_404():
    r = _client().post("/api/demo/nope")
    assert r.status_code == 404


def test_token_required_for_api():
    app = create_app(load_rules("rules"), token="s3cret")
    c = app.test_client()
    assert c.get("/api/state").status_code == 401
    assert c.get("/api/state", headers={"X-Auth-Token": "s3cret"}).status_code == 200
    assert c.get("/api/state?token=s3cret").status_code == 200
    # the shell itself stays reachable so the UI can ask for the token
    assert c.get("/").status_code == 200


def test_history_saved_and_reloadable():
    c = _client()
    c.post("/api/demo/fixed")
    runs = c.get("/api/history").get_json()["runs"]
    assert runs and runs[0]["mode"] == "demo"
    assert runs[0]["verdict"] == "CRITICAL"
    one = c.get(f"/api/history/{runs[0]['id']}").get_json()
    assert one["groups"][0]["group"].startswith("192.168.56.20")


def test_rule_toggle_changes_result():
    c = _client()
    r = c.post("/api/rules/toggle", json={"id": "C2-NET-001", "enabled": False})
    assert r.get_json()["enabled"] is False
    c.post("/api/demo/fixed")
    state = c.get("/api/state").get_json()
    ids = {a["rule_id"] for g in state["groups"] for a in g["alerts"]}
    assert "C2-NET-001" not in ids
    assert "C2-NET-003" in ids
