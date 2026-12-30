import copy
import io
import json
from pathlib import Path
import sqlite3

import pytest

from securecase import create_app
from securecase.db import get_db
from securecase.services import create_user


@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "test.sqlite"),
                      "SECRET_KEY": "test-key-not-for-deployment-0123456789"})
    with app.app_context():
        create_user("admin", "TestPasswordAdmin123", "admin")
        create_user("analyst", "TestPasswordAnalyst123", "analyst")
        create_user("viewer", "TestPasswordViewer123", "viewer")
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client):
    with client.session_transaction() as session:
        return session.get("csrf")


def login(client, role="analyst", password=None):
    assert client.get("/login").status_code == 200
    return client.post("/login", data={"username": role, "password": password or f"TestPassword{role.title()}123",
                                       "csrf_token": csrf(client)})


def api(client, method, path, payload=None):
    return client.open(path, method=method, json=payload, headers={"X-CSRF-Token": csrf(client) or ""})


def create(client, **changes):
    payload = {"title": "Synthetic SSH alert", "description": "Review SSH authentication evidence.",
               "severity": "high", **changes}
    response = api(client, "POST", "/api/cases", payload)
    assert response.status_code == 201, response.get_json()
    return response.get_json()


def sample():
    return json.loads((Path(__file__).parent.parent / "examples/authwatch-report.json").read_text())


def test_auth_required(client):
    assert client.get("/").status_code == 302
    assert client.get("/api/cases").status_code == 401
    assert client.get("/api/stats").status_code == 401


def test_login_logout_revoke_session(app, client):
    assert login(client).status_code == 302
    session_cookie = client.get_cookie("securecase_session")
    assert session_cookie.http_only and session_cookie.same_site == "Strict"
    assert client.get("/").status_code == 200
    assert client.post("/logout", data={"csrf_token": csrf(client)}).status_code == 302
    client.set_cookie("securecase_session", session_cookie.value)
    assert client.get("/api/stats").status_code == 401


def test_csrf_required_for_login(client):
    assert client.post("/login", data={"username": "admin", "password": "TestPasswordAdmin123"}).status_code == 400


def test_login_csrf_rotated(client):
    client.get("/login")
    before = csrf(client)
    assert login(client).status_code == 302
    assert csrf(client) != before


def test_invalid_login_rate_limit(client):
    for _ in range(5):
        assert login(client, "analyst", "WrongPassword000").status_code == 401
    assert login(client).status_code == 429


def test_passwords_hashed(app):
    with app.app_context():
        hashes = [r[0] for r in get_db().execute("SELECT password_hash FROM users")]
        assert len(hashes) == 3 and all(h.startswith("scrypt:") for h in hashes)
        assert not any("TestPassword" in h for h in hashes)


def test_csrf_required_for_api_mutations(client):
    login(client)
    r = client.post("/api/cases", json={"title": "Bad", "description": "Missing token", "severity": "high"})
    assert r.status_code == 400
    assert client.get("/api/cases").get_json()["total"] == 0


def test_viewer_cannot_mutate(client):
    login(client, "viewer")
    assert client.get("/").status_code == 200
    assert b"New case" not in client.get("/").data
    for path in ("/api/cases", "/api/import/authwatch", "/api/cases/1/status", "/api/cases/1/notes"):
        assert api(client, "POST", path, {}).status_code == 403
    assert api(client, "PATCH", "/api/cases/1", {}).status_code == 403
    assert client.get("/cases/new").status_code == 403
    assert client.get("/users").status_code == 403


def test_admin_user_management(client, app):
    login(client, "admin")
    assert client.get("/users").status_code == 200
    r = client.post("/users", data={"csrf_token": csrf(client), "username": "new-analyst",
                                   "role": "analyst", "password": "NewAnalystPassword123"})
    assert r.status_code == 302
    with app.app_context():
        assert get_db().execute("SELECT role FROM users WHERE username='new-analyst'").fetchone()[0] == "analyst"
        assert get_db().execute("SELECT COUNT(*) FROM audit WHERE action='user_created'").fetchone()[0] == 4


def test_analyst_cannot_manage_users(client):
    login(client)
    assert client.get("/users").status_code == 403
    assert client.post("/users", data={"csrf_token": csrf(client), "username": "new-user",
                                      "role": "admin", "password": "LongEnoughPassword"}).status_code == 403


def test_create_and_view_case(client):
    login(client)
    c = create(client)
    detail = client.get(f"/api/cases/{c['id']}").get_json()
    assert detail["case"]["version"] == 1
    assert detail["case"]["status"] == "open"
    assert detail["audit"][0]["action"] == "case_created"
    assert b"Synthetic SSH alert" in client.get(f"/cases/{c['id']}").data


def test_case_validation(client):
    login(client)
    for payload in [
        {"title": "x", "description": "hello", "severity": "high"},
        {"title": "Synthetic", "description": "hello", "severity": "extreme"},
        {"title": "Synthetic", "description": "hello", "severity": "high", "assigned_to": 3},
        {"title": "Synthetic", "description": "hello", "severity": "high", "assigned_to": True},
    ]:
        assert api(client, "POST", "/api/cases", payload).status_code == 400


def test_case_edit_conflict_and_audit(client):
    login(client)
    c = create(client)
    payload = {"title": c["title"], "description": c["description"], "severity": "critical",
               "assigned_to": 2, "version": c["version"]}
    path = f"/api/cases/{c['id']}"
    updated = api(client, "PATCH", path, payload).get_json()
    assert updated["version"] == 2 and updated["severity"] == "critical" and updated["assigned_to"] == 2
    assert api(client, "PATCH", path, payload).status_code == 409
    audit = client.get(path).get_json()["audit"]
    assert audit[0]["action"] == "case_updated" and "Severity high → critical" in audit[0]["detail"]


def test_transition_and_notes(client):
    login(client)
    c = create(client)
    path = f"/api/cases/{c['id']}"
    assert api(client, "POST", path + "/status", {"status": "resolved", "version": 1, "note": "Test evidence"}).status_code == 409
    assert api(client, "POST", path + "/status", {"status": "investigating", "version": 1, "note": ""}).status_code == 400
    assert api(client, "POST", path + "/status", {"status": "investigating", "version": 1, "note": "Reviewing events"}).status_code == 200
    assert api(client, "POST", path + "/notes", {"note": "Verified test host"}).status_code == 201
    assert api(client, "POST", path + "/status", {"status": "resolved", "version": 2, "note": "Checked test host"}).status_code == 409
    detail = client.get(path).get_json()
    assert detail["case"]["version"] == 3
    assert [a["action"] for a in detail["audit"]] == ["note_added", "status_changed", "case_created"]


def test_audit_cannot_be_updated_or_deleted(app, client):
    login(client)
    c = create(client)
    with app.app_context():
        conn = get_db()
        for sql in ("UPDATE audit SET detail='replaced' WHERE case_id=?", "DELETE FROM audit WHERE case_id=?"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(sql, (c["id"],))
            conn.rollback()


def test_filters_pagination_and_injection_strings(client):
    login(client)
    create(client, title="Network anomaly", severity="medium")
    create(client, title="SSH login incident", severity="critical")
    assert client.get("/api/cases?severity=critical").get_json()["total"] == 1
    assert client.get("/api/cases?query=network").get_json()["total"] == 1
    assert client.get("/api/cases?query=%27%20OR%201%3D1--").get_json()["total"] == 0
    data = client.get("/api/cases?limit=1&page=2").get_json()
    assert data["total"] == 2 and len(data["items"]) == 1
    assert client.get("/api/cases?limit=1000").status_code == 400
    assert client.get("/?page=2").status_code == 200


def test_xss_escaped(client):
    login(client)
    c = create(client, title="<script>alert(1)</script>")
    page = client.get(f"/cases/{c['id']}")
    assert b"<script>alert(1)</script>" not in page.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in page.data
    assert "script-src 'none'" in page.headers["Content-Security-Policy"]
    assert page.headers["Cache-Control"] == "no-store"


def test_import_and_duplicate_detection(client):
    login(client)
    payload = sample()
    response = api(client, "POST", "/api/import/authwatch", payload)
    assert response.status_code == 201 and response.get_json()["created"] == 2
    again = api(client, "POST", "/api/import/authwatch", payload)
    assert again.get_json()["duplicates"] == 2 and again.get_json()["created"] == 0
    case = client.get("/api/cases").get_json()["items"][0]
    assert case["source"] == "authwatch" and case["severity"] == "critical"
    assert client.get("/api/stats").get_json()["active"] == 2


def test_import_atomic_validation_and_timezone(client):
    login(client)
    report = sample()
    report["alerts"][1]["source_ip"] = "not-an-address"
    assert api(client, "POST", "/api/import/authwatch", report).status_code == 400
    assert client.get("/api/cases").get_json()["total"] == 0
    report = sample()
    report["alerts"][0]["first_seen"] = "2026-12-29T09:01:45"
    assert api(client, "POST", "/api/import/authwatch", report).status_code == 400
    assert client.get("/api/cases").get_json()["total"] == 0


def test_import_uses_canonical_utc_fingerprint(client):
    login(client)
    report = sample()
    assert api(client, "POST", "/api/import/authwatch", report).get_json()["created"] == 2
    same = copy.deepcopy(report)
    same["alerts"][0]["first_seen"] = "2026-12-29T11:01:45+02:00"
    same["alerts"][0]["last_seen"] = "2026-12-29T11:03:24+02:00"
    assert api(client, "POST", "/api/import/authwatch", same).get_json()["duplicates"] == 2


def test_import_form_upload(client):
    login(client)
    r = client.post("/import", data={"csrf_token": csrf(client),
                                   "report": (io.BytesIO(json.dumps(sample()).encode()), "sample.json")},
                    content_type="multipart/form-data")
    assert r.status_code == 302
    assert client.get("/api/cases").get_json()["total"] == 2


def test_import_size_limit(client):
    login(client)
    r = client.post("/import", data={"csrf_token": csrf(client),
                                   "report": (io.BytesIO(b"x" * (256*1024+1)), "sample.json")},
                    content_type="multipart/form-data")
    assert r.status_code == 413


def test_api_invalid_body_and_not_found(client):
    login(client)
    assert client.post("/api/cases", data="abc", headers={"X-CSRF-Token": csrf(client)}).status_code == 400
    assert client.get("/api/cases/999").status_code == 404


def test_form_creation(client):
    login(client)
    assert client.get("/cases/new").status_code == 200
    response = client.post("/cases/new", data={"csrf_token": csrf(client), "title": "Manual case",
                                              "description": "Evidence from lab", "severity": "low",
                                              "assigned_to": "2"})
    assert response.status_code == 302
    assert b"Manual case" in client.get(response.location).data


def test_demo_seed_cli(app, client):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["seed-demo", "admin"])
    assert result.exit_code == 0, result.output
    assert runner.invoke(args=["seed-demo", "admin"]).exit_code != 0
    login(client)
    assert client.get("/api/cases").get_json()["total"] == 4
    page = client.get("/")
    assert b"Investigation queue" in page.data
    assert b"SSH login after multiple failures" in page.data
