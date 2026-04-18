"""Seed-only baseline report tests."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from cti_triage.baseline.report import build_seed_baseline_report
from cti_triage.cli import app
from cti_triage.server import create_app
from cti_triage.types.baseline import SeedBaselineRequest
from cti_triage.types.config import AppConfig


def test_build_seed_baseline_report_domain():
    report = build_seed_baseline_report(SeedBaselineRequest(domain=["example.com"]))
    assert report.report_type == "seed_baseline"
    assert report.assertion_level == "non_assertive"
    assert report.known_scope[0].value == "example.com"
    assert "No external API calls" in report.non_assertive_summary
    assert any(gap.category == "attack_surface" for gap in report.collection_gaps)


def test_cli_baseline_json():
    result = CliRunner().invoke(app, ["baseline", "--domain", "example.com", "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["report_type"] == "seed_baseline"
    assert data["seeds"][0]["value"] == "example.com"
    assert data["assertion_level"] == "non_assertive"


def test_cli_baseline_requires_seed():
    result = CliRunner().invoke(app, ["baseline", "-o", "json"])
    assert result.exit_code != 0
    assert "at least one seed is required" in result.stderr


def test_api_baseline_json():
    client = TestClient(create_app(AppConfig()))
    response = client.post("/api/baseline?format=json", json={"domain": ["example.com"]})
    assert response.status_code == 200
    data = response.json()
    assert data["report_type"] == "seed_baseline"
    assert data["known_scope"][0]["scope_type"] == "domain"
    assert data["recommended_channels"]


def test_api_baseline_markdown():
    client = TestClient(create_app(AppConfig()))
    response = client.post("/api/baseline?format=markdown", json={"brand_name": ["Example"]})
    assert response.status_code == 200
    assert "markdown" in response.json()
    assert "Non-assertive Summary" in response.json()["markdown"]
