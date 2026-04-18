"""Diff helpers for saved exposure reports."""

from __future__ import annotations

from typing import Any


def diff_exposure_reports(old_report: dict[str, Any], new_report: dict[str, Any]) -> dict[str, Any]:
    """Compare two serialized exposure reports without using raw secret values."""
    old_evidence = _index_evidence(old_report.get("evidence", []))
    new_evidence = _index_evidence(new_report.get("evidence", []))

    old_keys = set(old_evidence)
    new_keys = set(new_evidence)

    added_keys = sorted(new_keys - old_keys)
    removed_keys = sorted(old_keys - new_keys)
    shared_keys = sorted(old_keys & new_keys)

    changed = []
    for key in shared_keys:
        old_item = old_evidence[key]
        new_item = new_evidence[key]
        field_changes = _field_changes(old_item, new_item)
        if field_changes:
            changed.append(
                {
                    "fingerprint": key,
                    "before": _summarize_evidence(old_item),
                    "after": _summarize_evidence(new_item),
                    "changes": field_changes,
                }
            )

    stats_delta = _stats_delta(old_report.get("stats", {}), new_report.get("stats", {}))
    return {
        "target_domain": new_report.get("target_domain") or old_report.get("target_domain"),
        "old_generated_at": old_report.get("generated_at"),
        "new_generated_at": new_report.get("generated_at"),
        "summary": {
            "added": len(added_keys),
            "removed": len(removed_keys),
            "changed": len(changed),
            "old_total_evidence": old_report.get("stats", {}).get("total_evidence", 0),
            "new_total_evidence": new_report.get("stats", {}).get("total_evidence", 0),
        },
        "added": [_summarize_evidence(new_evidence[key]) for key in added_keys],
        "removed": [_summarize_evidence(old_evidence[key]) for key in removed_keys],
        "changed": changed,
        "stats_delta": stats_delta,
        "recommended_actions": _recommended_actions(added_keys, changed, new_evidence),
    }


def _index_evidence(items: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(items, list):
        return {}
    indexed = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        indexed[_fingerprint(item)] = item
    return indexed


def _fingerprint(item: dict[str, Any]) -> str:
    parts = [
        item.get("evidence_type"),
        item.get("target_domain"),
        item.get("affected_identity"),
        item.get("affected_asset"),
        item.get("source_name"),
        item.get("source_url"),
        item.get("title"),
    ]
    return "|".join(_stable_part(part) for part in parts)


def _stable_part(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def _summarize_evidence(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "evidence_type": item.get("evidence_type"),
        "target_domain": item.get("target_domain"),
        "affected_identity": item.get("affected_identity"),
        "affected_asset": item.get("affected_asset"),
        "source_category": item.get("source_category"),
        "source_name": item.get("source_name"),
        "source_url": item.get("source_url"),
        "observed_at": item.get("observed_at"),
        "severity": item.get("severity"),
        "risk_score": item.get("risk_score"),
        "confidence": item.get("confidence"),
        "tags": item.get("tags", []),
        "title": item.get("title"),
    }


def _field_changes(old_item: dict[str, Any], new_item: dict[str, Any]) -> dict[str, dict[str, Any]]:
    changes = {}
    for field in ("severity", "risk_score", "confidence", "observed_at", "last_seen", "tags"):
        old_value = old_item.get(field)
        new_value = new_item.get(field)
        if old_value != new_value:
            changes[field] = {"old": old_value, "new": new_value}
    return changes


def _stats_delta(old_stats: Any, new_stats: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(old_stats, dict):
        old_stats = {}
    if not isinstance(new_stats, dict):
        new_stats = {}
    deltas = {}
    for key in sorted(set(old_stats) | set(new_stats)):
        old_value = old_stats.get(key)
        new_value = new_stats.get(key)
        if old_value == new_value:
            continue
        delta = None
        if isinstance(old_value, (int, float)) and isinstance(new_value, (int, float)):
            delta = new_value - old_value
        deltas[key] = {"old": old_value, "new": new_value, "delta": delta}
    return deltas


def _recommended_actions(
    added_keys: list[str],
    changed: list[dict[str, Any]],
    new_evidence: dict[str, dict[str, Any]],
) -> list[str]:
    actions = []
    added_items = [new_evidence[key] for key in added_keys]
    if any(item.get("evidence_type") == "credential_leak" for item in added_items):
        actions.append("새 계정 유출 증거가 추가되었습니다. 계정 무효화, 비밀번호 재설정, MFA 적용 상태를 우선 확인하세요.")
    if any(item.get("evidence_type") in {"exposed_service", "session_cookie"} for item in added_items):
        actions.append("새 인프라 또는 세션 노출 증거가 추가되었습니다. 외부 노출 서비스와 세션 탈취 가능성을 점검하세요.")
    if any(item.get("evidence_type") == "phishing_domain" for item in added_items):
        actions.append("새 피싱/사칭 도메인 증거가 추가되었습니다. 차단, 모니터링, takedown 가능성을 검토하세요.")
    if changed:
        actions.append("기존 증거의 위험도 또는 관측 시점이 변경되었습니다. 이전 조치 상태와 최신 근거를 대조하세요.")
    if not actions:
        actions.append("신규 또는 변경된 고위험 증거는 확인되지 않았습니다. 정기 추적을 유지하세요.")
    return actions
