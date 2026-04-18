"""Local export import summary tests."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from cti_triage.cli import app
from cti_triage.local_import.report import build_local_import_report
from cti_triage.server import create_app
from cti_triage.types.config import AppConfig


def test_build_local_import_report_fixtures():
    report = build_local_import_report(root=Path("fixtures"), config=AppConfig())
    assert report.supported_files >= 1
    assert report.total_scored >= 1
    assert any(item.status == "exposure_evidence" for item in report.files)
    assert any(item.status == "baseline_seed" for item in report.files)


def test_cli_import_dir_json():
    result = CliRunner().invoke(app, ["import-dir", "fixtures", "-o", "json"])
    assert result.exit_code == 0
    assert '"supported_files"' in result.stdout
    assert '"total_scored"' in result.stdout


def test_api_local_import_json():
    client = TestClient(create_app(AppConfig()))
    response = client.post("/api/import/local?format=json", data={"root": "fixtures", "max_files": "20"})
    assert response.status_code == 200
    data = response.json()
    assert data["supported_files"] >= 1
    assert data["total_scored"] >= 1


def test_api_local_import_rejects_disallowed_root(tmp_path):
    cfg = AppConfig()
    cfg.local_import.allowed_roots = ["fixtures"]
    outside = tmp_path / "outside.json"
    outside.write_text('{"value":"evil.example.com"}', encoding="utf-8")
    client = TestClient(create_app(cfg))

    response = client.post("/api/import/local?format=json", data={"root": str(outside)})
    assert response.status_code == 403
