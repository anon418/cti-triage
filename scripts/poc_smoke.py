"""Standalone local PoC smoke test for CTI Triage.

This script intentionally avoids pytest, external APIs, live collection, and LLMs.
It validates the local-first workbench flow:

seed baseline -> IoC triage -> exposure report -> history -> diff
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cti_triage.baseline.report import build_seed_baseline_report
from cti_triage.exposure.diff import diff_exposure_reports
from cti_triage.exposure.parser import parse_exposure_files
from cti_triage.exposure.report import build_exposure_report
from cti_triage.local_import.report import build_local_import_report
from cti_triage.output.exposure_markdown import ExposureMarkdownRenderer
from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import FileInput
from cti_triage.storage.exposure_history import ExposureHistory
from cti_triage.types.baseline import SeedBaselineRequest
from cti_triage.types.config import AppConfig
from cti_triage.types.exposure import EvidenceType, ExposureEvidence


def main() -> int:
    results: dict[str, Any] = {
        "mode": "local-only",
        "external_api_calls": False,
        "live_collection": False,
        "llm_used": False,
        "checks": [],
    }

    baseline = build_seed_baseline_report(SeedBaselineRequest(domain=["example.com"]))
    _assert(baseline.assertion_level == "non_assertive", "baseline is non-assertive")
    _assert(baseline.known_scope[0].value == "example.com", "baseline known scope includes seed")
    _assert(baseline.collection_gaps, "baseline shows collection gaps")
    results["checks"].append({
        "name": "seed_baseline",
        "status": "ok",
        "commercial_value": ["time saved", "local-first data governance", "opt-in connector extensibility"],
    })

    pipeline_output = Pipeline(AppConfig()).run([(FileInput(path=ROOT / "fixtures" / "sample_feed.json"), "json")])
    _assert(len(pipeline_output.scored) > 0, "IoC triage produced scored results")
    results["checks"].append({
        "name": "ioc_triage",
        "status": "ok",
        "scored_count": len(pipeline_output.scored),
        "commercial_value": ["low-noise triage", "time saved"],
    })

    import_report = build_local_import_report(ROOT / "fixtures", AppConfig(), max_files=20)
    _assert(import_report.supported_files >= 1, "local import found supported files")
    _assert(import_report.total_scored >= 1, "local import produced scored results")
    results["checks"].append({
        "name": "local_export_import",
        "status": "ok",
        "supported_files": import_report.supported_files,
        "total_scored": import_report.total_scored,
        "commercial_value": ["time saved", "low-noise triage", "local-first data governance"],
    })

    evidence = parse_exposure_files([ROOT / "fixtures" / "sample_exposure.json"], "example.com")
    first_report = build_exposure_report("example.com", evidence)
    _assert(first_report.stats.total_evidence > 0, "exposure report contains evidence")
    markdown = ExposureMarkdownRenderer().render(first_report)
    _assert("Section 1. 현재 확인된 피해 및 노출 현황" in markdown, "executive-ready section exists")
    results["checks"].append({
        "name": "exposure_report",
        "status": "ok",
        "evidence_count": first_report.stats.total_evidence,
        "commercial_value": ["executive-ready reporting", "time saved"],
    })

    second_evidence = [
        *evidence,
        ExposureEvidence(
            evidence_type=EvidenceType.PHISHING_DOMAIN,
            target_domain="example.com",
            affected_asset="examp1e.com",
            source_name="poc_manual_seed",
            title="Lookalike domain candidate",
            confidence=0.7,
            tags=["poc", "lookalike"],
        ),
    ]
    second_report = build_exposure_report("example.com", second_evidence)

    output_dir = ROOT / "output"
    output_dir.mkdir(exist_ok=True)
    history_path = output_dir / f"poc_smoke_history_{uuid4().hex}.db"
    history = ExposureHistory(str(history_path))
    try:
        old_id = history.save(first_report)
        new_id = history.save(second_report)
        old_record = history.get(old_id)
        new_record = history.get(new_id)
        _assert(old_record is not None and new_record is not None, "history records can be loaded")
        diff = diff_exposure_reports(old_record.report, new_record.report)
        _assert(diff["summary"]["added"] >= 1, "diff detects added evidence")
    finally:
        history.close()
    results["checks"].append({
        "name": "history_and_diff",
        "status": "ok",
        "storage_path": str(history_path.relative_to(ROOT)),
        "diff_added": diff["summary"]["added"],
        "commercial_value": ["repeated operation", "executive-ready reporting"],
    })

    open_source_check = _check_open_source_reference_fields(ROOT / "OPEN_SOURCE_REFERENCES.md")
    results["checks"].append({
        "name": "open_source_reference_status_fields",
        "status": "ok",
        **open_source_check,
    })

    results["commercial_summary"] = {
        "paid_reason": "The local flow reduces manual report prep, keeps sensitive evidence local, and supports repeated assessment through history/diff.",
        "not_yet_enough": "A sellable workbench still needs guided UI, local export import, saved targets, and branded exports.",
        "next_best_step": "Build a guided baseline -> import -> triage -> report -> diff workflow before live API connectors.",
    }

    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


def _check_open_source_reference_fields(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    sections = [line for line in text.splitlines() if line.startswith("### ")]
    required = [
        "Current status:",
        "Current code reflection:",
        "Legal/license caution:",
        "Network/terms dependency:",
        "Differentiation point:",
    ]
    missing = []
    for idx, section in enumerate(sections):
        start = text.index(section)
        end = text.index(sections[idx + 1], start) if idx + 1 < len(sections) else len(text)
        block = text[start:end]
        for field in required:
            if field not in block:
                missing.append({"section": section, "field": field})
    _assert(not missing, f"OPEN_SOURCE_REFERENCES.md missing fields: {missing}")
    return {"section_count": len(sections), "required_fields_per_section": len(required)}


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


if __name__ == "__main__":
    raise SystemExit(main())
