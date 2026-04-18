"""Standalone API PoC smoke test for CTI Triage.

This script uses FastAPI TestClient in-process. It does not start a public
server, call external APIs, perform live collection, or use an LLM.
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

from fastapi.testclient import TestClient

from cti_triage.server import create_app
from cti_triage.types.config import AppConfig


def main() -> int:
    output_dir = ROOT / "output"
    output_dir.mkdir(exist_ok=True)
    history_path = output_dir / f"poc_api_history_{uuid4().hex}.db"
    config = AppConfig()
    config.storage.sqlite_path = str(history_path)
    client = TestClient(create_app(config))

    results: dict[str, Any] = {
        "mode": "in-process FastAPI TestClient",
        "external_api_calls": False,
        "live_collection": False,
        "llm_used": False,
        "history_path": str(history_path.relative_to(ROOT)),
        "checks": [],
    }

    health = client.get("/health")
    _assert_status(health, 200, "health")
    results["checks"].append({"name": "health", "status": "ok"})

    baseline = client.post("/api/baseline?format=json", json={"domain": ["example.com"]})
    _assert_status(baseline, 200, "baseline")
    baseline_data = baseline.json()
    _assert(baseline_data["assertion_level"] == "non_assertive", "baseline is non-assertive")
    _assert(baseline_data["collection_gaps"], "baseline has collection gaps")
    results["checks"].append({
        "name": "baseline_api",
        "status": "ok",
        "commercial_value": ["time saved", "local-first data governance"],
    })

    triage_payload = (ROOT / "fixtures" / "sample_feed.json").read_text(encoding="utf-8")
    triage = client.post("/api/triage?format=json", content=triage_payload)
    _assert_status(triage, 200, "triage")
    triage_data = triage.json()
    _assert(len(triage_data["results"]) > 0, "triage produced results")
    results["checks"].append({
        "name": "triage_api",
        "status": "ok",
        "result_count": len(triage_data["results"]),
        "commercial_value": ["low-noise triage"],
    })

    local_import = client.post(
        "/api/import/local?format=json",
        data={"root": str(ROOT / "fixtures"), "max_files": "20"},
    )
    _assert_status(local_import, 200, "local import")
    local_import_data = local_import.json()
    _assert(local_import_data["supported_files"] >= 1, "local import found supported files")
    _assert(local_import_data["total_scored"] >= 1, "local import produced scored results")
    results["checks"].append({
        "name": "local_import_api",
        "status": "ok",
        "supported_files": local_import_data["supported_files"],
        "commercial_value": ["time saved", "low-noise triage", "local-first data governance"],
    })

    evidence_payload = (ROOT / "fixtures" / "sample_exposure.json").read_text(encoding="utf-8")
    first = client.post("/api/exposure?target=example.com&format=json&save=true", content=evidence_payload)
    _assert_status(first, 200, "first exposure")
    first_data = first.json()
    _assert(first_data.get("history_id"), "first report saved")

    second_payload = json.loads(evidence_payload)
    second_payload["evidence"].append({
        "evidence_type": "phishing_domain",
        "target_domain": "example.com",
        "affected_asset": "examp1e.com",
        "source_name": "poc_api_manual",
        "confidence": 0.7,
        "tags": ["poc", "lookalike"],
    })
    second = client.post(
        "/api/exposure?target=example.com&format=json&save=true",
        json=second_payload,
    )
    _assert_status(second, 200, "second exposure")
    second_data = second.json()
    _assert(second_data.get("history_id"), "second report saved")
    results["checks"].append({
        "name": "exposure_history_api",
        "status": "ok",
        "commercial_value": ["executive-ready reporting", "repeated operation"],
    })

    listing = client.get("/api/exposure/history?target=example.com")
    _assert_status(listing, 200, "history listing")
    _assert(len(listing.json()["items"]) >= 2, "history listing includes saved reports")

    diff = client.get(
        f"/api/exposure/history/{first_data['history_id']}/diff/{second_data['history_id']}"
    )
    _assert_status(diff, 200, "history diff")
    diff_data = diff.json()["diff"]
    _assert(diff_data["summary"]["added"] >= 1, "diff detects added evidence")
    results["checks"].append({
        "name": "diff_api",
        "status": "ok",
        "added": diff_data["summary"]["added"],
        "commercial_value": ["repeated operation", "time saved"],
    })

    markdown = client.post("/api/exposure?target=example.com&format=markdown", content=evidence_payload)
    _assert_status(markdown, 200, "markdown exposure")
    _assert("Section 1. 현재 확인된 피해 및 노출 현황" in markdown.json()["markdown"], "markdown report has Section 1")
    results["checks"].append({
        "name": "executive_markdown_api",
        "status": "ok",
        "commercial_value": ["executive-ready reporting"],
    })

    results["success_criteria"] = [
        "baseline is non-assertive",
        "triage produces prioritized results",
        "local import summarizes supported exports",
        "exposure report can be saved",
        "history lists saved reports",
        "diff detects added evidence",
        "markdown report includes executive report sections",
    ]

    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


def _assert_status(response: Any, expected: int, name: str) -> None:
    if response.status_code != expected:
        raise AssertionError(f"{name} returned {response.status_code}: {response.text}")


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


if __name__ == "__main__":
    raise SystemExit(main())
