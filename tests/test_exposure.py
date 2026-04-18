from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from cti_triage.cli import app
from cti_triage.exposure.ioc_bridge import evidence_from_pipeline_output
from cti_triage.exposure.parser import parse_exposure_files
from cti_triage.exposure.report import build_exposure_report
from cti_triage.output.exposure_markdown import ExposureMarkdownRenderer
from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import StdinInput
from cti_triage.types.config import AppConfig
from cti_triage.types.exposure import EvidenceType


def test_parse_exposure_sample():
    evidence = parse_exposure_files([Path("fixtures/sample_exposure.json")], "example.com")
    assert len(evidence) == 5
    assert evidence[0].target_domain == "example.com"
    assert any(item.evidence_type == EvidenceType.CREDENTIAL_LEAK for item in evidence)
    assert all(item.risk_score > 0 for item in evidence)


def test_build_exposure_report_stats():
    evidence = parse_exposure_files([Path("fixtures/sample_exposure.json")], "example.com")
    report = build_exposure_report("example.com", evidence)
    assert report.stats.total_evidence == 5
    assert report.stats.credential_leaks == 1
    assert report.stats.unique_identities == 1
    assert report.stats.infra_findings == 1


def test_exposure_markdown_sections():
    evidence = parse_exposure_files([Path("fixtures/sample_exposure.json")], "example.com")
    report = build_exposure_report("example.com", evidence)
    rendered = ExposureMarkdownRenderer().render(report)
    assert "Section 1. 현재 확인된 피해 및 노출 현황" in rendered
    assert "Section 2. 추가 피해 가능성과 즉시 조치" in rendered
    assert "Section 3. CTI 분석 및 후속 수집 제안" in rendered
    assert "Ad*************3!" in rendered


def test_exposure_cli_json():
    runner = CliRunner()
    result = runner.invoke(app, ["exposure", "example.com", "-f", "fixtures/sample_exposure.json", "-o", "json"])
    assert result.exit_code == 0
    assert '"target_domain": "example.com"' in result.output


def test_ioc_bridge_generates_exposed_service_evidence():
    pipeline = Pipeline(AppConfig())
    output = pipeline.run([(StdinInput(text="evil.example.com\nhxxps://phish[.]example.com/login\n8.8.8.8"), None)])
    evidence = evidence_from_pipeline_output("example.com", output, min_score=0)
    assert evidence
    assert any(item.affected_asset == "evil.example.com" for item in evidence)
    assert all("ioc_pipeline" in item.tags for item in evidence)


def test_ioc_bridge_propagates_passive_import_metadata():
    pipeline = Pipeline(AppConfig())
    payload = json.dumps(
        {
            "items": [
                {
                    "value": "vpn.dbins.co.kr",
                    "type": "domain",
                    "confidence": 0.84,
                    "tags": ["passive_observed", "passive_import", "amass"],
                    "passive_source_family": "amass",
                    "passive_source_families": ["amass"],
                    "passive_source_file": "passive_dbins_amass.txt",
                    "passive_source_files": ["passive_dbins_amass.txt"],
                    "passive_source_summary": "amass:passive_dbins_amass.txt",
                }
            ]
        },
        ensure_ascii=False,
    )
    output = pipeline.run([(StdinInput(text=payload), "json")])
    evidence = evidence_from_pipeline_output("dbins.co.kr", output, min_score=0)
    assert evidence
    item = evidence[0]
    assert item.metadata["discovery_tier"] == "passive_observed"
    assert item.source_name == "passive discovery import (Amass)"
    assert item.metadata["source_family"] == "Amass"
    assert item.metadata["source_summary"] == "passive discovery import (Amass)"
    assert "amass" in item.metadata["passive_import"]["families"]
    assert "passive_dbins_amass.txt" in item.metadata["passive_import"]["files"]
    assert "Sources: Amass" in item.metadata["passive_import"]["summary"]
    assert item.description.startswith("Externally observed candidate")


def test_exposure_cli_with_ioc_file(tmp_path):
    feed = tmp_path / "iocs.txt"
    feed.write_text("evil.example.com\nhxxps://phish[.]example.com/login\n", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(app, ["exposure", "example.com", "--ioc-file", str(feed), "-o", "markdown"])
    assert result.exit_code == 0
    assert "내부 접근 표면과 세션 노출" in result.output
    assert "evil.example.com" in result.output


def test_exposure_scoring_prioritizes_employee_internal_access():
    evidence = parse_exposure_files([Path("fixtures/demo_internal_exposure.json")], "example.com")
    report = build_exposure_report("example.com", evidence)
    assert report.evidence[0].affected_identity == "vpn-admin@example.com"
    assert report.evidence[0].risk_score >= 90
    assert any("mail.example.com/owa" in (item.affected_asset or "") for item in report.evidence)


def test_parse_employee_exposure_fixture():
    evidence = parse_exposure_files([Path("fixtures/demo_dbins_employee_exposure.json")], "dbins.co.kr")
    assert len(evidence) == 3
    assert any(item.affected_identity == "vpn-admin@dbins.co.kr" for item in evidence)
    assert any(item.evidence_type == EvidenceType.SESSION_COOKIE for item in evidence)


def test_parse_employee_evidence_schema_aliases_and_metadata():
    evidence = parse_exposure_files([Path("fixtures/demo_employee_evidence_schema_examples.json")], "dbins.co.kr")
    assert len(evidence) == 5
    identity_only = next(item for item in evidence if item.affected_identity == "staff@dbins.co.kr")
    assert identity_only.evidence_type == EvidenceType.OTHER
    assert identity_only.target_domain == "dbins.co.kr"

    alias_payload = json.dumps(
        {
            "evidence": [
                {
                    "evidence_type": "source_code_exposure",
                    "target_domain": "dbins.co.kr",
                    "identity_email": "secops@dbins.co.kr",
                    "internal_url": "https://admin.dbins.co.kr/",
                    "secret_excerpt": "ghp_***********",
                    "source_category": "github",
                    "source_name": "schema_alias_test",
                    "observed_at": "2026-04-16T13:00:00+00:00",
                    "metadata": {
                        "repo": "dbins/private-admin",
                        "match_reason": "public code search"
                    }
                }
            ]
        },
        ensure_ascii=False,
    )
    parsed = parse_exposure_text(alias_payload, "dbins.co.kr", "json", "alias_test")
    assert len(parsed) == 1
    item = parsed[0]
    assert item.affected_identity == "secops@dbins.co.kr"
    assert item.affected_asset == "https://admin.dbins.co.kr/"
    assert item.masked_secret == "ghp_***********"
    assert item.metadata["repo"] == "dbins/private-admin"
    assert item.metadata["match_reason"] == "public code search"


def test_exposure_cli_save_and_history(tmp_path):
    history_db = tmp_path / "demo_history.db"
    runner = CliRunner()

    first = runner.invoke(
        app,
        [
            "exposure",
            "example.com",
            "-f",
            "fixtures/demo_internal_exposure.json",
            "-o",
            "json",
            "--save",
            "--history-db",
            str(history_db),
        ],
    )
    assert first.exit_code == 0
    first_data = json.loads(first.stdout)
    assert first_data["saved"] is True

    second = runner.invoke(
        app,
        [
            "exposure",
            "example.com",
            "-f",
            "fixtures/demo_internal_exposure.json",
            "--ioc-file",
            "fixtures/demo_internal_iocs.txt",
            "-o",
            "json",
            "--save",
            "--history-db",
            str(history_db),
        ],
    )
    assert second.exit_code == 0
    second_data = json.loads(second.stdout)

    listing = runner.invoke(
        app,
        ["exposure-history", "list", "--history-db", str(history_db)],
    )
    assert listing.exit_code == 0
    items = json.loads(listing.stdout)["items"]
    assert len(items) == 2

    diff = runner.invoke(
        app,
        [
            "exposure-history",
            "diff",
            first_data["history_id"],
            second_data["history_id"],
            "--history-db",
            str(history_db),
        ],
    )
    assert diff.exit_code == 0
    diff_data = json.loads(diff.stdout)
    assert diff_data["diff"]["summary"]["added"] >= 1
