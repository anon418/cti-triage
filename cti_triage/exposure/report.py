"""Build aggregate exposure reports from evidence."""

from __future__ import annotations

from cti_triage.types.exposure import EvidenceType, ExposureEvidence, ExposureReport, ExposureReportStats


def build_exposure_report(target_domain: str, evidence: list[ExposureEvidence]) -> ExposureReport:
    filtered = [
        item for item in evidence
        if target_domain == "unknown" or item.target_domain == target_domain.lower().rstrip(".")
    ]
    if not filtered and evidence:
        filtered = evidence

    filtered.sort(key=lambda item: (item.risk_score, item.observed_at), reverse=True)
    return ExposureReport(
        target_domain=target_domain.lower().rstrip(".") if target_domain else "unknown",
        evidence=filtered,
        stats=_build_stats(filtered),
    )


def _build_stats(evidence: list[ExposureEvidence]) -> ExposureReportStats:
    stats = ExposureReportStats(total_evidence=len(evidence))
    credential_secret_count = 0
    seen_times = []
    credential_seen_times = []
    credential_identities = set()
    for item in evidence:
        if item.first_seen:
            seen_times.append(item.first_seen)
        if item.last_seen:
            seen_times.append(item.last_seen)
        if item.observed_at:
            seen_times.append(item.observed_at)
        if item.evidence_type == EvidenceType.CREDENTIAL_LEAK:
            if item.affected_identity:
                credential_identities.add(item.affected_identity.lower())
            if item.first_seen:
                credential_seen_times.append(item.first_seen)
            if item.last_seen:
                credential_seen_times.append(item.last_seen)
            if item.observed_at:
                credential_seen_times.append(item.observed_at)
    if seen_times:
        stats.earliest_seen = min(seen_times)
        stats.latest_seen = max(seen_times)
    if credential_seen_times:
        stats.earliest_seen = min(credential_seen_times)
        stats.latest_seen = max(credential_seen_times)
    stats.unique_identities = len(credential_identities)

    for item in evidence:
        tags = {tag.lower() for tag in item.tags}
        if item.evidence_type == EvidenceType.CREDENTIAL_LEAK:
            stats.credential_leaks += 1
            if item.secret_value or item.masked_secret or "plaintext_password" in tags:
                credential_secret_count += 1
        if item.secret_value or item.masked_secret or "plaintext_password" in tags:
            stats.plaintext_secret_count += 1
        if item.evidence_type == EvidenceType.CREDENTIAL_LEAK and item.risk_score >= 80:
            stats.high_risk_accounts += 1
        if item.evidence_type == EvidenceType.TELEGRAM_POST:
            stats.telegram_findings += 1
        if item.evidence_type == EvidenceType.PHISHING_DOMAIN:
            stats.phishing_findings += 1
        if item.evidence_type == EvidenceType.SOURCE_CODE_EXPOSURE:
            stats.source_code_findings += 1
        if item.evidence_type == EvidenceType.FINANCIAL_DATA:
            stats.financial_findings += 1
        if item.evidence_type == EvidenceType.EXPOSED_SERVICE:
            stats.infra_findings += 1
        if item.evidence_type == EvidenceType.SESSION_COOKIE:
            stats.session_cookie_findings += 1

    if stats.credential_leaks:
        stats.plaintext_secret_ratio = round(
            credential_secret_count / stats.credential_leaks,
            4,
        )
    return stats
