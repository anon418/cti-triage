"""Deterministic exposure risk scoring."""

from __future__ import annotations

from datetime import datetime, timezone

from cti_triage.domain_utils import is_domain_or_subdomain
from cti_triage.exposure.redact import mask_secret
from cti_triage.surface_taxonomy import detect_surface
from cti_triage.types.exposure import EvidenceType, ExposureEvidence, ExposureSeverity

_BASE_SCORE: dict[EvidenceType, float] = {
    EvidenceType.CREDENTIAL_LEAK: 55.0,
    EvidenceType.SESSION_COOKIE: 70.0,
    EvidenceType.FINANCIAL_DATA: 65.0,
    EvidenceType.SOURCE_CODE_EXPOSURE: 55.0,
    EvidenceType.EXPOSED_SERVICE: 45.0,
    EvidenceType.PHISHING_DOMAIN: 45.0,
    EvidenceType.TELEGRAM_POST: 40.0,
    EvidenceType.DARKWEB_LISTING: 50.0,
    EvidenceType.OTHER: 25.0,
}

_HIGH_VALUE_IDENTITY_MARKERS = (
    "admin",
    "administrator",
    "root",
    "ceo",
    "cfo",
    "cto",
    "ciso",
    "security",
    "finance",
    "payroll",
    "hr",
    "it",
)

_PASSIVE_OBSERVED_TAGS = ("passive_observed", "passive_import", "subfinder", "amass", "spiderfoot")
_LIVE_VALIDATED_TAGS = ("live_validated", "httpx", "validated")
_VALIDATION_SIGNAL_TAGS = ("login_keyword", "redirect_login", "redirect_observed", "http_status_200", "http_status_401", "http_status_403")
_DISCOVERY_TIER_CAPS: dict[str, float] = {
    "seed_derived": 50.0,
    "passive_observed": 70.0,
    "api_enriched": 75.0,
    "live_validated": 80.0,
}


def score_evidence(evidence: ExposureEvidence) -> ExposureEvidence:
    tags = {tag.lower() for tag in evidence.tags}
    metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
    score = _BASE_SCORE.get(evidence.evidence_type, 25.0)

    if evidence.secret_value and not evidence.masked_secret:
        evidence.masked_secret = mask_secret(evidence.secret_value)

    secret_type = (evidence.secret_type or "").lower()
    if evidence.secret_value or evidence.masked_secret or "plaintext_password" in tags:
        score += 18.0
    if secret_type in {"password", "passwd", "credential"}:
        score += 8.0
    if secret_type in {"cookie", "session", "token", "api_key", "apikey"}:
        score += 12.0

    identity = (evidence.affected_identity or "").lower()
    if any(marker in identity for marker in _HIGH_VALUE_IDENTITY_MARKERS):
        score += 12.0
    if "@" in identity and identity.split("@", 1)[1] == evidence.target_domain:
        score += 15.0
    if metadata.get("known_employee") is True or "known_employee" in tags or "employee_directory_match" in tags:
        score += 8.0
    if metadata.get("privileged_or_sensitive_role") is True or "privileged_role" in tags:
        score += 8.0
    if metadata.get("company_domain_identity") is True and metadata.get("known_employee") is not True:
        score += 3.0
    if metadata.get("inactive_employee") is True or "inactive_employee" in tags:
        score += 4.0

    validation = metadata.get("validation") if isinstance(metadata.get("validation"), dict) else {}
    surface_class, signals = detect_surface(
        value=evidence.affected_asset or evidence.source_url,
        title=str((validation or {}).get("title", "") or evidence.title or "").strip(),
        redirect_target=str((validation or {}).get("redirect_target", "") or "").strip(),
        github_context=str(metadata.get("github_fragment_excerpt", "") or "").strip(),
        provider_metadata=metadata,
        tags=evidence.tags,
    )
    if surface_class and not metadata.get("surface_class"):
        metadata["surface_class"] = surface_class
    if signals and not metadata.get("surface_detection_signals"):
        metadata["surface_detection_signals"] = signals

    if "ransomware" in tags or "lockbit" in tags or "qilin" in tags:
        score += 10.0
    if "public" in tags or "indexed" in tags:
        score += 6.0

    asset = (evidence.affected_asset or "").lower()
    if asset:
        if evidence.target_domain and is_domain_or_subdomain(asset, evidence.target_domain):
            score += 10.0
        if surface_class:
            score += 15.0

    if surface_class:
        score += 10.0

    if (identity and "@" in identity and identity.split("@", 1)[1] == evidence.target_domain) and (
        bool(surface_class)
    ):
        score += 10.0

    if (evidence.secret_value or evidence.masked_secret) and (
        bool(surface_class)
    ):
        score += 10.0

    if any(tag in tags for tag in _PASSIVE_OBSERVED_TAGS):
        score += 8.0
    if any(tag in tags for tag in _LIVE_VALIDATED_TAGS):
        score += 18.0
    if any(tag in tags for tag in _VALIDATION_SIGNAL_TAGS):
        score += 6.0
    if "seed_candidate" in tags and not any(tag in tags for tag in _PASSIVE_OBSERVED_TAGS + _LIVE_VALIDATED_TAGS):
        score -= 12.0

    now = datetime.now(timezone.utc)
    seen = evidence.last_seen or evidence.observed_at
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    age_days = max(0, (now - seen).days)
    if age_days <= 7:
        score += 10.0
    elif age_days <= 30:
        score += 6.0
    elif age_days <= 90:
        score += 3.0

    score *= 0.7 + (0.3 * evidence.confidence)
    discovery_tier = str(metadata.get("discovery_tier", "") or "").strip().lower()
    tier_cap = _DISCOVERY_TIER_CAPS.get(discovery_tier)
    if tier_cap is not None:
        score = min(score, tier_cap)
    evidence.risk_score = round(max(0.0, min(100.0, score)), 1)
    evidence.severity = severity_from_score(evidence.risk_score)
    return evidence


def severity_from_score(score: float) -> ExposureSeverity:
    if score >= 80.0:
        return ExposureSeverity.CRITICAL
    if score >= 60.0:
        return ExposureSeverity.HIGH
    if score >= 40.0:
        return ExposureSeverity.MEDIUM
    return ExposureSeverity.LOW
