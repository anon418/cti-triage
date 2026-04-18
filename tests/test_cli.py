"""CLI integration tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from cti_triage.cli import AssessDomainPlan, _assessment_plan_lines, _scoped_env_file, app
from cti_triage.domain_utils import is_domain_or_subdomain


runner = CliRunner()


def _write(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_cli_root_file_json_output(tmp_path):
    feed = _write(
        tmp_path / "sample_feed.csv",
        "value,type,source,tags,confidence\n"
        "evil.com,domain,misp,c2,0.9\n"
        "1.2.3.4,ip,internal_siem,apt,0.95\n",
    )
    result = runner.invoke(app, ["-f", str(feed), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert "version" in data
    assert "results" in data
    assert any(item["value"] == "evil.com" for item in data["results"])


def test_cli_root_stdin_input():
    result = runner.invoke(app, input="1.2.3.4\nevil.com\n")
    assert result.exit_code == 0
    assert "evil.com" in result.stdout


def test_cli_missing_file():
    result = runner.invoke(app, ["-f", "/tmp/nonexistent_file_12345.csv"])
    assert result.exit_code != 0
    assert "file not found" in result.stderr.lower()


def test_cli_multiple_files(tmp_path):
    csv_feed = _write(
        tmp_path / "sample_feed.csv",
        "value,type,source\n"
        "evil.com,domain,misp\n",
    )
    json_feed = _write(
        tmp_path / "sample_feed.json",
        '[{"value":"malware-domain.xyz","type":"domain","source":"threatfox"}]\n',
    )
    result = runner.invoke(app, ["-f", str(csv_feed), "-f", str(json_feed), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    values = {item["value"] for item in data["results"]}
    assert "evil.com" in values
    assert "malware-domain.xyz" in values


def test_cli_parser_hint(tmp_path):
    feed = _write(
        tmp_path / "sample_feed.any",
        "value,type,source\n"
        "evil.com,domain,misp\n",
    )
    result = runner.invoke(app, ["-f", str(feed), "--parser", "csv", "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert any(item["value"] == "evil.com" for item in data["results"])


def test_cli_collect_manual_json():
    result = runner.invoke(app, ["collect", "evil.com", "--collector", "manual", "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert any(item["value"] == "evil.com" for item in data["results"])


def test_cli_collect_internal_seed_json():
    result = runner.invoke(app, ["collect", "dbins.co.kr", "--collector", "internal-seed", "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    values = {item["value"] for item in data["results"]}
    assert "vpn.dbins.co.kr" in values
    assert "https://mail.dbins.co.kr/owa" in values


def test_cli_collect_passive_import_json():
    result = runner.invoke(
        app,
        ["collect", "dbins.co.kr", "--collector", "passive-import", "--passive-root", "fixtures", "-o", "json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    values = {item["value"] for item in data["results"]}
    assert "vpn.dbins.co.kr" in values
    assert "admin.dbins.co.kr" in values
    assert "sso.dbins.co.kr" in values
    assert "owa.dbins.co.kr" in values


def test_cli_collect_passive_import_json_reads_real_subfinder_jsonl(tmp_path):
    (tmp_path / "subdomains.jsonl").write_bytes(
        (
            '\ufeff{"host":"mail.example.com","input":"example.com","source":"hackertarget"}\n'
            '{"host":"portal.example.com","input":"example.com","source":"crtsh"}\n'
        ).encode("utf-16"),
    )
    result = runner.invoke(
        app,
        ["collect", "example.com", "--collector", "passive-import", "--passive-root", str(tmp_path), "-o", "json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    values = {item["value"] for item in data["results"]}
    assert "mail.example.com" in values
    assert "portal.example.com" in values
    mail_item = next(item for item in data["results"] if item["value"] == "mail.example.com")
    assert mail_item["extra"]["passive_source_family"] == "subfinder"
    assert mail_item["extra"]["passive_source_name"] == "subfinder:hackertarget"


def test_cli_assess_domain_json():
    result = runner.invoke(app, ["assess-domain", "dbins.co.kr", "--passive-root", "fixtures", "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["assessment_mode"] == "candidate_discovery"
    assert data["authorization_status"] == "no_allowlist_provided"
    assert data["external_calls_allowed"] is True
    assert data["employee_evidence_provided"] is False
    assert data["employee_directory_provided"] is False
    assert data["employee_exposure_detected"] is False
    assert data["report"]["target_domain"] == "dbins.co.kr"
    assert data["report"]["stats"]["infra_findings"] >= 1
    assert data["provenance_summary"]["seed_derived"] >= 1
    assert data["provenance_summary"]["passive_observed"] >= 1
    assert any(stage["label"] == "estimated candidate" for stage in data["discovery_stages"])
    assert any(stage["label"] == "externally observed candidate" for stage in data["discovery_stages"])
    assert data["assessment_source_mode"] == "local_only"
    assert "amass" in data["passive_import_summary"]["families"]
    assert "certificate_transparency" in data["passive_import_summary"]["families"]
    assert "source_families_used" in data["collection_summary"]
    assert data["collection_summary"]["unique_assets"] >= 1
    assert data["collection_summary"]["internal_access_surfaces"] >= 1
    assert data["collection_summary"]["evidence_backed_employee_exposures"] == 0
    assert "source_coverage" in data
    assert any(item["source_name"] == "internal-seed" for item in data["source_coverage"]["sources_used"])
    assert any(item["coverage_tier"] == "tier_0_seed_local_only" for item in data["source_coverage"]["sources_used"])
    assert "internal_seed" in data["source_coverage"]["max_claim_level_by_source_family"]
    assert any(item["source_name"] == "urlscan" for item in data["source_coverage"]["planned_sources"])
    assert data["source_coverage"]["source_coverage_tier"] == "open_source_enriched"
    assert data["source_coverage"]["coverage_caveat"] == (
        "No enterprise dark web / instant messaging feed configured. "
        "Results are based on open-source imports, optional APIs, and local evidence."
    )
    assert data["source_coverage"]["coverage_gap_warning"] == data["source_coverage"]["coverage_caveat"]
    assert "tier_0_seed_local_only" in data["source_coverage"]["summary"]["used_by_source_coverage_tier"]


def test_cli_assess_domain_seed_only_caps_and_uses_conservative_wording():
    result = runner.invoke(app, ["assess-domain", "dbhitek.com", "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    seed_items = [
        item for item in data["report"]["evidence"]
        if item.get("metadata", {}).get("discovery_tier") == "seed_derived"
    ]
    assert seed_items
    assert all(float(item["risk_score"]) <= 50.0 for item in seed_items)
    assert all("Estimated candidate to verify" in str(item["description"]) for item in seed_items)
    assert all("not observed externally" in str(item["description"]) for item in seed_items)
    assert "candidate to verify" in str(data["top_risks"][0]["why"]).lower()


def test_cli_assess_domain_imports_amass_subfinder_and_ct_inputs(tmp_path):
    (tmp_path / "passive_dbins_amass.txt").write_text(
        "vpn.dbins.co.kr\nadmin.dbins.co.kr\n",
        encoding="utf-8",
    )
    (tmp_path / "passive_dbins_subfinder.jsonl").write_text(
        '{"host":"sso.dbins.co.kr","input":"dbins.co.kr","source":"crtsh"}\n',
        encoding="utf-8",
    )
    (tmp_path / "passive_dbins_ct.json").write_text(
        '{"observed":[{"common_name":"owa.dbins.co.kr","name_value":["owa.dbins.co.kr","webmail.dbins.co.kr"]}]}',
        encoding="utf-8",
    )

    result = runner.invoke(app, ["assess-domain", "dbins.co.kr", "--passive-root", str(tmp_path), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["provenance_summary"]["passive_observed"] >= 1
    assert "amass" in data["passive_import_summary"]["families"]
    assert "subfinder" in data["passive_import_summary"]["families"]
    assert "certificate_transparency" in data["passive_import_summary"]["families"]
    report_assets = json.dumps(data["report"], ensure_ascii=False)
    assert "vpn.dbins.co.kr" in report_assets
    assert "sso.dbins.co.kr" in report_assets
    assert "owa.dbins.co.kr" in report_assets
    evidence = data["report"]["evidence"]
    passive_item = next(item for item in evidence if item.get("affected_asset") == "owa.dbins.co.kr")
    assert passive_item["metadata"]["discovery_tier"] == "passive_observed"
    assert "certificate_transparency" in passive_item["metadata"]["passive_import"]["families"]
    assert passive_item["source_name"] == "passive discovery import (Certificate-derived discovery)"
    assert passive_item["metadata"]["source_family"] == "Certificate-derived discovery"
    assert "Certificate-derived discovery" in passive_item["metadata"]["passive_import"]["summary"]
    assert passive_item["description"].startswith("Externally observed candidate")


def test_cli_assess_domain_generic_jsonl_subfinder_updates_source_coverage(tmp_path):
    (tmp_path / "subdomains.jsonl").write_bytes(
        (
            '\ufeff{"host":"mail.example.com","input":"example.com","source":"hackertarget"}\n'
            '{"host":"vpn.example.com","input":"example.com","source":"crtsh"}\n'
        ).encode("utf-16"),
    )

    result = runner.invoke(app, ["assess-domain", "example.com", "--passive-root", str(tmp_path), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["provenance_summary"]["passive_observed"] > 0
    assert data["source_coverage"]["source_coverage_tier"] == "open_source_enriched"
    assert "subfinder" in data["passive_import_summary"]["families"]
    assert "subfinder" in data["source_coverage"]["source_families_used"]
    assert any(item["source_name"] == "subfinder" for item in data["source_coverage"]["sources_used"])
    assert data["collection_summary"]["findings_per_source"]["passive discovery import (Subfinder)"] >= 1
    assert data["collection_summary"]["passive_subdomains_observed"] >= 1
    evidence = data["report"]["evidence"]
    passive_item = next(item for item in evidence if item.get("affected_asset") == "mail.example.com")
    assert passive_item["metadata"]["discovery_tier"] == "passive_observed"
    assert passive_item["metadata"]["verification_status"] == "passive_observed_unresolved"


def test_cli_assess_domain_imports_spiderfoot_csv(tmp_path):
    (tmp_path / "spiderfoot_dbins_export.csv").write_text(
        "Type,Data,Source\n"
        "INTERNET_NAME,vpn.dbins.co.kr,SpiderFoot\n"
        "URL,https://admin.dbins.co.kr/,SpiderFoot\n"
        "EMAILADDR,security@dbins.co.kr,SpiderFoot\n"
        "URL,https://evil-dbins.co.kr.attacker.com/login,SpiderFoot\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["assess-domain", "dbins.co.kr", "--passive-root", str(tmp_path), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["provenance_summary"]["passive_observed"] >= 1
    assert "spiderfoot" in data["passive_import_summary"]["families"]
    assert "SpiderFoot export" in data["collection_summary"]["source_families_used"]
    report_assets = json.dumps(data["report"], ensure_ascii=False)
    assert "vpn.dbins.co.kr" in report_assets
    assert "admin.dbins.co.kr" in report_assets
    assert "evil-dbins.co.kr.attacker.com" not in report_assets


def test_cli_assess_domain_markdown_shows_passive_import_summary():
    result = runner.invoke(app, ["assess-domain", "dbins.co.kr", "--passive-root", "fixtures", "-o", "markdown"])
    assert result.exit_code == 0
    assert "## Executive Summary" in result.stdout
    assert "## Assessment Note" in result.stdout
    assert "No employee evidence file was provided for this run." in result.stdout
    assert "Employee exposure is not claimed here." in result.stdout
    assert "Subfinder and Amass findings are observed names, not confirmed active services." in result.stdout
    assert "Browser access failure does not invalidate DNS or passive observation by itself." in result.stdout
    assert "## Top 3 Risks" in result.stdout
    assert "Scope analyzed:" in result.stdout
    assert "Why risky:" in result.stdout
    assert "Immediate action:" in result.stdout
    assert "## Passive Import Sources" in result.stdout
    assert "## Collection Breadth" in result.stdout
    assert "Passive subdomains observed:" in result.stdout
    assert "DNS-resolved assets:" in result.stdout
    assert "Web-reachable assets:" in result.stdout
    assert "GitHub/API-enriched findings:" in result.stdout
    assert "## Source Coverage" in result.stdout
    assert "Coverage tier: open_source_enriched" in result.stdout
    assert "No enterprise dark web / instant messaging feed configured." in result.stdout
    assert "Source coverage tiers used:" in result.stdout
    assert "## Discovery Provenance Summary" in result.stdout
    assert "Estimated Candidate (seed-derived)" in result.stdout
    assert "Externally Observed Candidate (passive-observed)" in result.stdout
    assert "not validated in this run" in result.stdout
    assert "amass" in result.stdout
    assert "subfinder" in result.stdout
    assert "Planned sources:" in result.stdout
    assert "internal_seed -> estimated_candidate" in result.stdout
    assert "passive discovery import (Amass" in result.stdout or "passive discovery import (Subfinder" in result.stdout


def test_cli_assess_domain_passive_root_no_match_stays_baseline(tmp_path):
    (tmp_path / "unrelated_passive.txt").write_text("vpn.example.net\nportal.other.org\n", encoding="utf-8")
    result = runner.invoke(app, ["assess-domain", "dbhitek.com", "--passive-root", str(tmp_path), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["passive_root_note"] == "Passive root was provided, but no matching passive observations were found for this domain."
    assert data["source_coverage"]["source_coverage_tier"] == "baseline"
    assert data["provenance_summary"]["passive_observed"] == 0

    markdown = runner.invoke(app, ["assess-domain", "dbhitek.com", "--passive-root", str(tmp_path), "-o", "markdown"])
    assert markdown.exit_code == 0
    assert "Passive root was provided, but no matching passive observations were found for this domain." in markdown.stdout
    assert "Coverage tier: baseline" in markdown.stdout


def test_cli_assess_domain_seed_only_report_says_candidates_to_verify():
    result = runner.invoke(app, ["assess-domain", "dbhitek.com", "-o", "markdown"])
    assert result.exit_code == 0
    assert "## Top candidates to verify" in result.stdout
    assert "### Candidate 1." in result.stdout
    assert "## Top 3 Risks" not in result.stdout
    assert "#### Candidate Surfaces To Verify" in result.stdout


def test_cli_assess_domain_passive_findings_outrank_seed_candidates(tmp_path):
    (tmp_path / "subdomains.jsonl").write_text(
        '{"host":"mail.example.com","input":"example.com","source":"hackertarget"}\n',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["assess-domain", "example.com", "--passive-root", str(tmp_path), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["top_risks"][0]["asset"] == "mail.example.com"
    assert "passive-observed" in data["top_risks"][0]["provenance"]
    assert data["top_risks"][0]["verification"] == "Observed name in passive discovery. Not validated in this run."


def test_cli_assess_domain_passive_finding_without_live_probe_says_not_validated(tmp_path):
    (tmp_path / "subdomains.jsonl").write_text(
        '{"host":"mail.example.com","input":"example.com","source":"hackertarget"}\n',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["assess-domain", "example.com", "--passive-root", str(tmp_path), "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    passive_item = next(item for item in data["report"]["evidence"] if item.get("affected_asset") == "mail.example.com")
    assert passive_item["metadata"]["verification_status"] == "passive_observed_unresolved"
    assert passive_item["metadata"]["verification_note"] == "Observed name in passive discovery. Not validated in this run."


def test_cli_assess_domain_source_coverage_marks_planned_provider_as_not_run():
    result = runner.invoke(
        app,
        ["assess-domain", "dbins.co.kr", "--enrich", "urlscan", "-o", "json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    configured = data["source_coverage"]["sources_configured_but_not_run"]
    assert any(item["source_name"] == "urlscan" for item in configured)
    assert any(item["source_name"] == "urlscan" for item in data["source_coverage"]["planned_sources"])
    assert data["source_coverage"]["source_coverage_tier"] == "baseline"
    assert all(item["implementation_status"] == "planned" for item in data["source_coverage"]["planned_sources"])


def test_cli_assess_domain_markdown_shows_api_budget_and_surface_signals():
    payload = {
        "items": [
            {
                "html_url": "https://github.com/example/repo/blob/main/config.env",
                "path": "config.env",
                "repository": {"full_name": "example/repo", "html_url": "https://github.com/example/repo"},
                "text_matches": [
                    {
                        "fragment": "user@dbins.co.kr\nhttps://id.dbins.co.kr/login\nsecret=abcd1234SECRET",
                    }
                ],
            }
        ]
    }
    with patch("cti_triage.adapters.api_enrichment.GitHubCodeSearchProvider._search_query", return_value=payload):
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--enrich",
                "github",
                "--api-key-env",
                "github=GITHUB_TOKEN",
                "-o",
                "markdown",
            ],
            env={"GITHUB_TOKEN": "test-token"},
        )
    assert result.exit_code == 0
    assert "API budget used:" in result.stdout
    assert "identity/auth" in result.stdout
    assert "matched GitHub context" in result.stdout or "matched hostname term" in result.stdout


def test_cli_assess_domain_surface_signals_do_not_show_truncated_internal_access_surface():
    result = runner.invoke(app, ["assess-domain", "dbhitek.com", "-o", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    signal_text = json.dumps(data["report"]["evidence"], ensure_ascii=False)
    assert "rnal_access_surface" not in signal_text


def test_cli_assess_domain_with_employee_evidence_file():
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--evidence-file",
            "fixtures/demo_dbins_employee_exposure.json",
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["assessment_mode"] == "employee_exposure_triage"
    assert data["employee_evidence_provided"] is True
    assert data["employee_exposure_detected"] is True
    assert data["provenance_summary"]["evidence_backed_employee_exposure"] >= 2
    assert data["employee_exposure_summary"]["count"] >= 2
    assert "remote access" in data["employee_exposure_summary"]["surfaces"]
    evidence = data["report"]["evidence"]
    cred = next(item for item in evidence if item.get("affected_identity") == "vpn-admin@dbins.co.kr")
    assert cred["metadata"]["discovery_tier"] == "evidence_backed_employee_exposure"
    assert "credential, session, token, or secret evidence" in cred["metadata"]["evidence_basis"]
    assert "https://vpn.dbins.co.kr/login" in cred["metadata"]["correlated_internal_surfaces"]


def test_cli_assess_domain_markdown_shows_employee_exposure_stage():
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--evidence-file",
            "fixtures/demo_dbins_employee_exposure.json",
            "-o",
            "markdown",
        ],
    )
    assert result.exit_code == 0
    assert "Evidence-Backed Employee Exposure (evidence-backed-employee-exposure)" in result.stdout
    assert "## Employee Exposure Evidence" in result.stdout
    assert "vpn-admin@dbins.co.kr" in result.stdout


def test_cli_assess_domain_with_employee_directory_match():
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--evidence-file",
            "fixtures/demo_dbins_employee_exposure.json",
            "--employee-directory",
            "fixtures/demo_employee_directory.csv",
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["employee_directory_file"].endswith("demo_employee_directory.csv")
    assert data["employee_exposure_summary"]["known_employee_matches"] >= 2
    assert data["employee_exposure_summary"]["privileged_or_sensitive_matches"] >= 2
    assert data["employee_exposure_summary"]["inactive_matches"] >= 1
    evidence = data["report"]["evidence"]
    cred = next(item for item in evidence if item.get("affected_identity") == "vpn-admin@dbins.co.kr")
    assert cred["metadata"]["company_domain_identity"] is True
    assert cred["metadata"]["known_employee"] is True
    assert cred["metadata"]["employee_department"] == "IT"
    assert cred["metadata"]["employee_role"] == "VPN Administrator"
    assert cred["metadata"]["employee_status"] == "active"
    assert cred["metadata"]["employee_criticality"] == "high"
    assert cred["metadata"]["privileged_or_sensitive_role"] is True
    inactive = next(item for item in evidence if item.get("affected_identity") == "security@dbins.co.kr")
    assert inactive["metadata"]["known_employee"] is True
    assert inactive["metadata"]["inactive_employee"] is True


def test_cli_assess_domain_identity_plus_directory_only_does_not_create_backed_employee_exposure(tmp_path):
    evidence_file = _write(
        tmp_path / "identity_only.json",
        json.dumps(
            {
                "evidence": [
                    {
                        "evidence_type": "other",
                        "target_domain": "dbins.co.kr",
                        "affected_identity": "vpn-admin@dbins.co.kr",
                        "source_category": "manual",
                        "source_name": "identity_only",
                        "observed_at": "2026-04-16T12:30:00+00:00",
                        "confidence": 0.6,
                        "tags": ["employee_access"],
                    }
                ]
            },
            ensure_ascii=False,
        ),
    )
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--evidence-file",
            str(evidence_file),
            "--employee-directory",
            "fixtures/demo_employee_directory.csv",
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    evidence = data["report"]["evidence"]
    identity_only = next(item for item in evidence if item.get("affected_identity") == "vpn-admin@dbins.co.kr")
    assert identity_only["metadata"]["company_domain_identity"] is True
    assert identity_only["metadata"]["known_employee"] is True
    assert identity_only["metadata"]["discovery_tier"] != "evidence_backed_employee_exposure"
    assert identity_only["metadata"]["evidence_basis"] == []
    assert "known employee directory match" in identity_only["metadata"]["context_factors"]


def test_cli_assess_domain_identity_only_evidence_does_not_create_backed_employee_exposure():
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--evidence-file",
            "fixtures/demo_employee_evidence_schema_examples.json",
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    evidence = data["report"]["evidence"]
    identity_only = next(item for item in evidence if item.get("affected_identity") == "staff@dbins.co.kr")
    assert identity_only["metadata"]["company_domain_identity"] is True
    assert identity_only["metadata"]["known_employee"] is False
    assert identity_only["metadata"]["discovery_tier"] != "evidence_backed_employee_exposure"


def test_cli_assess_domain_identity_plus_internal_url_promotes_to_backed_employee_exposure(tmp_path):
    evidence_file = _write(
        tmp_path / "identity_internal_url.json",
        json.dumps(
            {
                "evidence": [
                    {
                        "evidence_type": "exposed_service",
                        "target_domain": "dbins.co.kr",
                        "affected_identity": "vpn-admin@dbins.co.kr",
                        "affected_asset": "https://vpn.dbins.co.kr/login",
                        "source_category": "manual",
                        "source_name": "identity_and_internal_url",
                        "observed_at": "2026-04-16T12:30:00+00:00",
                        "confidence": 0.8,
                        "tags": ["vpn", "login", "employee_access"],
                    }
                ]
            },
            ensure_ascii=False,
        ),
    )
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--evidence-file",
            str(evidence_file),
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    evidence = data["report"]["evidence"]
    item = next(item for item in evidence if item.get("affected_identity") == "vpn-admin@dbins.co.kr")
    assert item["metadata"]["discovery_tier"] == "evidence_backed_employee_exposure"
    assert "internal access surface correlation with supporting evidence" in item["metadata"]["evidence_basis"]


def test_cli_assess_domain_api_enrichment_missing_key_is_non_fatal():
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--enrich",
            "securitytrails",
            "--api-key-env",
            "securitytrails=SECURITYTRAILS_API_KEY",
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["api_enrichment"]["providers"][0]["provider"] == "securitytrails"
    assert data["api_enrichment"]["providers"][0]["status"] == "missing_key"
    assert data["api_enrichment"]["providers"][0]["api_key_env"] == "SECURITYTRAILS_API_KEY"
    assert data["api_enrichment"]["providers"][0]["key_available"] is False
    assert data["api_enrichment"]["providers"][0]["key_status"] == "missing"
    assert data["report"]["target_domain"] == "dbins.co.kr"


def test_cli_assess_domain_env_file_loads_api_key_for_opt_in_provider(tmp_path):
    env_file = _write(tmp_path / ".env.test", "SECURITYTRAILS_API_KEY=test-key\n")
    assert os.environ.get("SECURITYTRAILS_API_KEY") is None
    payload = {"subdomains": ["vpn"], "records": 1}
    with patch("cti_triage.adapters.api_enrichment.SecurityTrailsSubdomainProvider._fetch_subdomains", return_value=payload):
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--env-file",
                str(env_file),
                "--enrich",
                "securitytrails",
                "--api-key-env",
                "securitytrails=SECURITYTRAILS_API_KEY",
                "-o",
                "json",
            ],
        )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["env_file"].endswith(".env.test")
    assert data["api_enrichment"]["providers"][0]["status"] == "ok"
    assert data["provenance_summary"]["api_enriched"] >= 1
    assert os.environ.get("SECURITYTRAILS_API_KEY") is None


def test_scoped_env_file_restores_previous_values(tmp_path):
    env_file = _write(tmp_path / ".env.restore", "SECURITYTRAILS_API_KEY=scoped-value\nTEMP_ONLY_KEY=temp-value\n")
    os.environ["SECURITYTRAILS_API_KEY"] = "original-value"
    os.environ.pop("TEMP_ONLY_KEY", None)
    with _scoped_env_file(env_file):
        assert os.environ["SECURITYTRAILS_API_KEY"] == "scoped-value"
        assert os.environ["TEMP_ONLY_KEY"] == "temp-value"
    assert os.environ["SECURITYTRAILS_API_KEY"] == "original-value"
    assert "TEMP_ONLY_KEY" not in os.environ
    os.environ.pop("SECURITYTRAILS_API_KEY", None)


def test_domain_boundary_matching_rejects_fake_substrings():
    assert is_domain_or_subdomain("vpn.dbins.co.kr", "dbins.co.kr") is True
    assert is_domain_or_subdomain("https://vpn.dbins.co.kr/login", "dbins.co.kr") is True
    assert is_domain_or_subdomain("notdbins.co.kr.example", "dbins.co.kr") is False
    assert is_domain_or_subdomain("https://evil-dbins.co.kr.attacker.com/login", "dbins.co.kr") is False


def test_cli_assess_domain_unauthorized_allowlist_keeps_local_only(tmp_path):
    allowlist = _write(tmp_path / "authorized_domains.txt", "lge.co.kr\n# comment\n")
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--authorized-domains",
            str(allowlist),
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["authorization_status"] == "unauthorized_external_calls_blocked"
    assert data["external_calls_allowed"] is False
    assert data["report"]["target_domain"] == "dbins.co.kr"
    assert data["provenance_summary"]["seed_derived"] >= 1


def test_cli_assess_domain_unauthorized_allowlist_blocks_live_probe(tmp_path):
    allowlist = _write(tmp_path / "authorized_domains.txt", "lge.co.kr\n")
    with patch("cti_triage.cli.LiveProbeCollector.collect") as mocked_probe:
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--live-probe",
                "--authorized-domains",
                str(allowlist),
                "-o",
                "json",
            ],
        )
    assert result.exit_code == 0
    mocked_probe.assert_not_called()
    data = json.loads(result.stdout)
    assert data["authorization_status"] == "unauthorized_external_calls_blocked"
    assert data["live_probe_requested"] is True
    assert data["live_probe_enabled"] is False
    assert any("blocked by the authorized domain allowlist" in item.lower() for item in data["live_probe_errors"])


def test_cli_assess_domain_unauthorized_allowlist_blocks_api_enrichment(tmp_path):
    allowlist = _write(tmp_path / "authorized_domains.txt", "lge.co.kr\n")
    with patch("cti_triage.adapters.api_enrichment.SecurityTrailsSubdomainProvider._fetch_subdomains") as mocked_fetch:
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--enrich",
                "securitytrails",
                "--api-key-env",
                "securitytrails=SECURITYTRAILS_API_KEY",
                "--authorized-domains",
                str(allowlist),
                "-o",
                "json",
            ],
            env={"SECURITYTRAILS_API_KEY": "test-key"},
        )
    assert result.exit_code == 0
    mocked_fetch.assert_not_called()
    data = json.loads(result.stdout)
    provider = data["api_enrichment"]["providers"][0]
    assert data["authorization_status"] == "unauthorized_external_calls_blocked"
    assert data["external_calls_allowed"] is False
    assert provider["provider"] == "securitytrails"
    assert provider["status"] == "blocked_unauthorized_domain"
    assert provider["key_available"] is None
    assert provider["key_status"] == "not_checked_due_to_authorization"
    assert provider["evidence_count"] == 0
    assert provider["queries_executed"] == 0


def test_cli_assess_domain_live_probe_reports_unverified_tls_metadata():
    result = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--live-probe",
            "-o",
            "json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    live_items = [
        item
        for item in data["report"]["evidence"]
        if item.get("metadata", {}).get("discovery_tier") == "live_validated"
    ]
    assert live_items
    validation = live_items[0]["metadata"]["validation"]
    assert validation["tls_verified"] is False
    assert validation["tls_verification_mode"] in {"unverified_tls", "not_applicable_http"}
    assert "TLS" in validation["validation_reason"] or "HTTP without TLS" in validation["validation_reason"]


def test_cli_assess_domain_authorized_allowlist_permits_api_enrichment(tmp_path):
    allowlist = _write(tmp_path / "authorized_domains.txt", "dbins.co.kr\n")
    payload = {"subdomains": ["vpn", "sso"], "records": 2}
    with patch("cti_triage.adapters.api_enrichment.SecurityTrailsSubdomainProvider._fetch_subdomains", return_value=payload):
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--enrich",
                "securitytrails",
                "--api-key-env",
                "securitytrails=SECURITYTRAILS_API_KEY",
                "--authorized-domains",
                str(allowlist),
                "-o",
                "json",
            ],
            env={"SECURITYTRAILS_API_KEY": "test-key"},
        )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["authorization_status"] == "authorized"
    assert data["external_calls_allowed"] is True
    assert data["api_enrichment"]["providers"][0]["status"] == "ok"


def test_cli_assess_domain_securitytrails_enrichment_creates_api_enriched_surface_candidates():
    payload = {
        "subdomains": ["vpn", "sso", "mail", "admin", "cdn"],
        "records": 5,
    }
    with patch("cti_triage.adapters.api_enrichment.SecurityTrailsSubdomainProvider._fetch_subdomains", return_value=payload):
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--enrich",
                "securitytrails",
                "--api-key-env",
                "securitytrails=SECURITYTRAILS_API_KEY",
                "-o",
                "json",
            ],
            env={"SECURITYTRAILS_API_KEY": "test-key"},
        )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["assessment_mode"] == "candidate_discovery"
    assert data["provenance_summary"]["api_enriched"] >= 1
    assert data["employee_exposure_detected"] is False
    provider = data["api_enrichment"]["providers"][0]
    assert provider["provider"] == "securitytrails"
    assert provider["status"] == "ok"
    assert provider["evidence_count"] >= 1
    assert provider["max_queries_per_domain"] >= 1
    assert provider["queries_executed"] == 1
    assert provider["results_returned"] >= 1
    evidence = data["report"]["evidence"]
    st_item = next(item for item in evidence if item.get("source_name") == "securitytrails_subdomains")
    assert st_item["metadata"]["discovery_tier"] == "api_enriched"
    assert st_item["metadata"]["api_provider"] == "securitytrails"
    assert st_item["metadata"]["source_family"] == "SecurityTrails"
    assert st_item["metadata"]["surface_class"] in {"remote_access", "identity_auth", "admin_management", "mail_collaboration", "gateway_portal", "vdi_rdp"}
    assert isinstance(st_item["metadata"]["surface_detection_signals"], list)


def test_cli_assess_domain_hybrid_securitytrails_enrichment_works_with_passive_root():
    payload = {
        "subdomains": ["vpn", "sso", "portal"],
        "records": 3,
    }
    with patch("cti_triage.adapters.api_enrichment.SecurityTrailsSubdomainProvider._fetch_subdomains", return_value=payload):
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--passive-root",
                "fixtures",
                "--enrich",
                "securitytrails",
                "--api-key-env",
                "securitytrails=SECURITYTRAILS_API_KEY",
                "-o",
                "json",
            ],
            env={"SECURITYTRAILS_API_KEY": "test-key"},
        )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["assessment_source_mode"] == "hybrid_local_api"
    assert data["provenance_summary"]["passive_observed"] >= 1
    assert data["provenance_summary"]["api_enriched"] >= 1


def test_cli_assess_domain_github_enrichment_creates_api_enriched_evidence():
    payload = {
        "items": [
            {
                "html_url": "https://github.com/example/repo/blob/main/config.env",
                "path": "config.env",
                "repository": {"full_name": "example/repo", "html_url": "https://github.com/example/repo"},
                "text_matches": [
                    {
                        "fragment": "vpn-admin@dbins.co.kr\nVPN_URL=https://vpn.dbins.co.kr/login\ntoken=ghp_TESTVALUE123456",
                    }
                ],
            }
        ]
    }
    with patch("cti_triage.adapters.api_enrichment.GitHubCodeSearchProvider._search_query", return_value=payload):
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--passive-root",
                "fixtures",
                "--enrich",
                "github",
                "--api-key-env",
                "github=GITHUB_TOKEN",
                "-o",
                "json",
            ],
            env={"GITHUB_TOKEN": "test-token"},
        )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["assessment_mode"] == "candidate_discovery"
    assert data["employee_evidence_provided"] is False
    assert data["provenance_summary"]["api_enriched"] >= 1
    assert data["employee_exposure_detected"] is False
    assert data["api_enrichment"]["providers"][0]["provider"] == "github"
    assert data["api_enrichment"]["providers"][0]["status"] == "ok"
    assert data["api_enrichment"]["providers"][0]["evidence_count"] >= 1
    assert data["api_enrichment"]["providers"][0]["queries_executed"] >= 1
    evidence = data["report"]["evidence"]
    github_item = next(item for item in evidence if item.get("source_name") == "github_code_search")
    assert github_item["metadata"]["discovery_tier"] == "api_enriched"
    assert github_item["metadata"]["api_provider"] == "github"
    assert github_item["metadata"]["surface_class"] in {"remote_access", "identity_auth", "admin_management", "mail_collaboration", "gateway_portal", "vdi_rdp", ""}
    assert isinstance(github_item["metadata"]["surface_detection_signals"], list)


def test_cli_assess_domain_api_only_github_mode_without_passive_root():
    payload = {
        "items": [
            {
                "html_url": "https://github.com/example/repo/blob/main/config.env",
                "path": "config.env",
                "repository": {"full_name": "example/repo", "html_url": "https://github.com/example/repo"},
                "text_matches": [
                    {
                        "fragment": "security@dbins.co.kr\nADMIN_URL=https://admin.dbins.co.kr/\nsecret=abcd1234SECRET",
                    }
                ],
            }
        ]
    }
    with patch("cti_triage.adapters.api_enrichment.GitHubCodeSearchProvider._search_query", return_value=payload):
        result = runner.invoke(
            app,
            [
                "assess-domain",
                "dbins.co.kr",
                "--enrich",
                "github",
                "--api-key-env",
                "github=GITHUB_TOKEN",
                "-o",
                "json",
            ],
            env={"GITHUB_TOKEN": "test-token"},
        )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["assessment_mode"] == "candidate_discovery"
    assert data["assessment_source_mode"] == "api_only"
    assert data["provenance_summary"]["api_enriched"] >= 1
    assert data["provenance_summary"]["passive_observed"] == 0
    github_item = next(item for item in data["report"]["evidence"] if item.get("source_name") == "github_code_search")
    assert github_item["metadata"]["employee_evidence_schema_observations"] == [
        "company_domain_identity_observation",
        "internal_url_observation",
        "secret_like_context",
        "source_code_exposure",
    ]
    assert github_item["metadata"]["surface_class"] == "admin_management"


def test_cli_serve_help_includes_port_option():
    result = runner.invoke(app, ["serve", "--help"])
    assert result.exit_code == 0
    assert "--port" in result.stdout


def test_assessment_plan_lines_show_skipped_values():
    plan = AssessDomainPlan(
        domain="dbins.co.kr",
        passive_root=None,
        live_probe=False,
        evidence_files=[],
        employee_directory=None,
        enrich=[],
        api_key_env=[],
        format="markdown",
        save=False,
        history_db=None,
    )
    lines = _assessment_plan_lines(plan)
    text = "\n".join(lines)
    assert "Target domain: dbins.co.kr" in text
    assert "Passive root: skipped" in text
    assert "API providers: skipped" in text
    assert "Expected output level: Candidate discovery only" in text
    assert "Save/history: disabled" in text


def test_cli_assess_domain_wizard_local_only():
    wizard_input = "\n".join([
        "dbins.co.kr",
        "1",
        "3",
        "1",
        "1",
        "1",
        "1",
        "1",
        "1",
        "y",
    ]) + "\n"
    result = runner.invoke(app, ["assess-domain-wizard"], input=wizard_input)
    assert result.exit_code == 0
    assert "# Assessment Plan" in result.stdout
    assert "- Passive root: skipped" in result.stdout
    assert "- Live probe: disabled" in result.stdout
    assert "- API providers: skipped" in result.stdout
    assert "- Expected output level: Candidate discovery only" in result.stdout
    assert "# dbins.co.kr Internal Exposure Discovery and Assessment" in result.stdout


def test_cli_assess_domain_save_and_history_roundtrip(tmp_path):
    history_db = tmp_path / "assess_history.db"
    first = runner.invoke(
        app,
        [
            "assess-domain",
            "dbins.co.kr",
            "--passive-root",
            "fixtures",
            "--evidence-file",
            "fixtures/demo_dbins_employee_exposure.json",
            "--employee-directory",
            "fixtures/demo_employee_directory.csv",
            "--save",
            "--history-db",
            str(history_db),
            "-o",
            "json",
        ],
    )
    assert first.exit_code == 0
    first_data = json.loads(first.stdout)
    assert first_data["saved"] is True
    history_id = first_data["history_id"]

    listing = runner.invoke(app, ["exposure-history", "list", "--history-db", str(history_db), "-o", "json"])
    assert listing.exit_code == 0
    items = json.loads(listing.stdout)["items"]
    assert any(item["id"] == history_id for item in items)

    detail = runner.invoke(app, ["exposure-history", "show", history_id, "--history-db", str(history_db), "-o", "json"])
    assert detail.exit_code == 0
    detail_data = json.loads(detail.stdout)
    assert detail_data["summary"]["id"] == history_id
    assert detail_data["report"]["target_domain"] == "dbins.co.kr"


def test_assessment_plan_lines_show_api_provider_status(tmp_path):
    allowlist = _write(tmp_path / "authorized_domains.txt", "dbins.co.kr\n")
    plan = AssessDomainPlan(
        domain="dbins.co.kr",
        env_file=Path(".env.example"),
        passive_root=Path("fixtures"),
        live_probe=False,
        evidence_files=[],
        employee_directory=None,
        enrich=["github", "securitytrails", "urlscan"],
        api_key_env=["github=GITHUB_TOKEN"],
        format="json",
        save=False,
        history_db=None,
        authorized_domains=allowlist,
    )
    lines = _assessment_plan_lines(plan)
    text = "\n".join(lines)
    assert "Env file: .env.example" in text
    assert f"Authorized domains file: {allowlist}" in text
    assert "Authorization status: authorized" in text
    assert "External calls allowed: yes" in text
    assert "GitHub Code Search [implemented] env GITHUB_TOKEN" in text
    assert "SecurityTrails [implemented]" in text
    assert "urlscan [planned]" in text
    assert "Expected output level: Candidate discovery with optional API-enriched observations" in text
