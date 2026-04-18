"""HTTP 서버 구조 테스트."""

from __future__ import annotations

from fastapi.testclient import TestClient

from cti_triage.server import create_app
from cti_triage.server_ui import detect_hint, make_renderer
from cti_triage.types.config import AppConfig


def test_create_app_routes():
    app = create_app(AppConfig())
    paths = {route.path for route in app.routes}
    assert "/" in paths
    assert "/health" in paths
    assert "/api/config" in paths
    assert "/api/config/features" in paths
    assert "/api/stats" in paths
    assert "/api/baseline" in paths
    assert "/api/import/local" in paths
    assert "/api/triage" in paths
    assert "/api/triage/upload" in paths
    assert "/api/exposure" in paths
    assert "/api/exposure/upload" in paths
    assert "/api/exposure/analyze" in paths
    assert "/api/exposure/history" in paths
    assert "/api/exposure/history/{old_id}/diff/{new_id}" in paths
    assert "/triage" in paths


def test_detect_hint():
    assert detect_hint('{"a":1}') == "json"
    assert detect_hint("[1,2,3]") == "json"
    assert detect_hint("a,b\n1,2\n") == "csv"
    assert detect_hint("evil.com\n1.2.3.4\n") == "stdin"


def test_make_renderer():
    assert type(make_renderer("json")).__name__ == "JsonRenderer"
    assert type(make_renderer("stix")).__name__ == "StixRenderer"
    assert type(make_renderer("markdown")).__name__ == "MarkdownRenderer"
    assert type(make_renderer("webhook")).__name__ == "WebhookRenderer"


def test_config_includes_feature_flags():
    client = TestClient(create_app(AppConfig()))
    response = client.get("/api/config")
    assert response.status_code == 200
    data = response.json()
    assert "features" in data
    assert data["features"]["storage_enabled"] is False
    assert data["features"]["profile_enabled"] is False
    assert data["features"]["llm_enabled"] is False
    assert data["features"]["watch_enabled"] is False


def test_feature_toggle_update():
    client = TestClient(create_app(AppConfig()))
    response = client.post("/api/config/features", json={"storage_enabled": True, "profile_enabled": True})
    assert response.status_code == 200
    data = response.json()
    assert data["features"]["storage_enabled"] is True
    assert data["features"]["profile_enabled"] is True


def test_dashboard_serves_static_links():
    client = TestClient(create_app(AppConfig()))
    response = client.get("/")
    assert response.status_code == 200
    assert "/static/dashboard.css" in response.text
    assert "/static/dashboard.js" in response.text


def test_exposure_text_json():
    client = TestClient(create_app(AppConfig()))
    payload = {
        "evidence": [
            {
                "evidence_type": "credential_leak",
                "target_domain": "example.com",
                "affected_identity": "admin@example.com",
                "secret_value": "Password123!",
                "source_name": "unit",
            }
        ]
    }
    response = client.post("/api/exposure?target=example.com&format=json", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["target_domain"] == "example.com"
    assert data["stats"]["credential_leaks"] == 1


def test_exposure_text_markdown():
    client = TestClient(create_app(AppConfig()))
    payload = '{"evidence":[{"evidence_type":"phishing_domain","target_domain":"example.com","affected_asset":"examp1e.com","source_name":"unit"}]}'
    response = client.post("/api/exposure?target=example.com&format=markdown", content=payload)
    assert response.status_code == 200
    data = response.json()
    assert "markdown" in data
    assert "Section 1. 현재 확인된 피해 및 노출 현황" in data["markdown"]


def test_exposure_analyze_multipart_combines_evidence_and_ioc():
    client = TestClient(create_app(AppConfig()))
    evidence = (
        b'{"evidence":[{"evidence_type":"credential_leak",'
        b'"target_domain":"example.com",'
        b'"affected_identity":"admin@example.com",'
        b'"secret_value":"Password123!",'
        b'"source_name":"unit"}]}'
    )
    iocs = b"evil.example.com\nhxxps://phish[.]example.com/login\n"
    response = client.post(
        "/api/exposure/analyze?format=json",
        data={"target": "example.com", "min_ioc_score": "0"},
        files=[
            ("evidence_files", ("evidence.json", evidence, "application/json")),
            ("ioc_files", ("iocs.txt", iocs, "text/plain")),
        ],
    )
    assert response.status_code == 200
    data = response.json()
    assert data["stats"]["credential_leaks"] == 1
    assert data["stats"]["total_evidence"] >= 3
    assert data["upload"]["evidence_files"] == ["evidence.json"]
    assert data["upload"]["ioc_files"] == ["iocs.txt"]


def test_triage_upload_txt_iocs():
    client = TestClient(create_app(AppConfig()))
    response = client.post(
        "/api/triage/upload?format=json",
        files=[("files", ("iocs.txt", b"evil.example.com\n8.8.8.8\n", "text/plain"))],
    )
    assert response.status_code == 200
    values = {item["value"] for item in response.json()["results"]}
    assert "evil.example.com" in values


def test_exposure_history_save_and_get(tmp_path):
    cfg = AppConfig()
    cfg.storage.sqlite_path = str(tmp_path / "history.db")
    client = TestClient(create_app(cfg))
    payload = {
        "evidence": [
            {
                "evidence_type": "credential_leak",
                "target_domain": "example.com",
                "affected_identity": "admin@example.com",
                "secret_value": "Password123!",
                "source_name": "unit",
            }
        ]
    }
    response = client.post("/api/exposure?target=example.com&format=json&save=true", json=payload)
    assert response.status_code == 200
    history_id = response.json()["history_id"]

    listing = client.get("/api/exposure/history?target=example.com")
    assert listing.status_code == 200
    assert listing.json()["items"][0]["id"] == history_id

    detail = client.get(f"/api/exposure/history/{history_id}")
    assert detail.status_code == 200
    assert detail.json()["summary"]["target_domain"] == "example.com"
    assert "markdown" in detail.json()


def test_exposure_history_diff(tmp_path):
    cfg = AppConfig()
    cfg.storage.sqlite_path = str(tmp_path / "history.db")
    client = TestClient(create_app(cfg))

    first = {
        "evidence": [
            {
                "evidence_type": "credential_leak",
                "target_domain": "example.com",
                "affected_identity": "admin@example.com",
                "secret_value": "Password123!",
                "source_name": "unit",
            }
        ]
    }
    second = {
        "evidence": [
            first["evidence"][0],
            {
                "evidence_type": "phishing_domain",
                "target_domain": "example.com",
                "affected_asset": "examp1e.com",
                "source_name": "unit",
            },
        ]
    }

    old_response = client.post("/api/exposure?target=example.com&format=json&save=true", json=first)
    new_response = client.post("/api/exposure?target=example.com&format=json&save=true", json=second)
    assert old_response.status_code == 200
    assert new_response.status_code == 200

    old_id = old_response.json()["history_id"]
    new_id = new_response.json()["history_id"]
    diff = client.get(f"/api/exposure/history/{old_id}/diff/{new_id}")
    assert diff.status_code == 200
    data = diff.json()["diff"]
    assert data["summary"]["added"] == 1
    assert data["added"][0]["evidence_type"] == "phishing_domain"
    assert data["stats_delta"]["total_evidence"]["delta"] == 1


def test_exposure_history_delete(tmp_path):
    cfg = AppConfig()
    cfg.storage.sqlite_path = str(tmp_path / "history.db")
    client = TestClient(create_app(cfg))
    payload = {
        "evidence": [
            {
                "evidence_type": "credential_leak",
                "target_domain": "example.com",
                "affected_identity": "admin@example.com",
                "secret_value": "Password123!",
                "source_name": "unit",
            }
        ]
    }

    saved = client.post("/api/exposure?target=example.com&format=json&save=true", json=payload)
    assert saved.status_code == 200
    history_id = saved.json()["history_id"]

    deleted = client.delete(f"/api/exposure/history/{history_id}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    detail = client.get(f"/api/exposure/history/{history_id}")
    assert detail.status_code == 404
