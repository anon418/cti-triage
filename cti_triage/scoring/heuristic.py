"""Deterministic heuristic IoC scoring."""

from __future__ import annotations

from datetime import datetime, timezone

from cti_triage.pipeline.protocols import ScoreResult
from cti_triage.surface_taxonomy import detect_surface, surface_label
from cti_triage.types.config import ScoringConfig
from cti_triage.types.ioc import IoCType, NormalizedIoC, ScoreBreakdown, Severity

_BASE_SCORES: dict[IoCType, float] = {
    IoCType.IPV4: 30.0,
    IoCType.IPV6: 30.0,
    IoCType.DOMAIN: 25.0,
    IoCType.URL: 35.0,
    IoCType.EMAIL: 20.0,
    IoCType.HASH_MD5: 40.0,
    IoCType.HASH_SHA1: 40.0,
    IoCType.HASH_SHA256: 40.0,
    IoCType.CVE_ID: 45.0,
}

_HIGH_VALUE_EMAIL_MARKERS = (
    "admin",
    "security",
    "finance",
    "payroll",
    "hr",
    "it",
)

_PASSIVE_OBSERVED_TAGS = ("passive_observed", "passive_import", "subfinder", "amass", "spiderfoot")
_LIVE_VALIDATED_TAGS = ("live_validated", "httpx", "validated")
_VALIDATION_SIGNAL_TAGS = ("login_keyword", "redirect_login", "redirect_observed", "http_status_200", "http_status_401", "http_status_403")


class HeuristicScorer:
    def score(self, ioc: NormalizedIoC, config: ScoringConfig) -> ScoreResult:
        base = _BASE_SCORES.get(ioc.ioc_type, 15.0)
        src_bonus = config.multi_source_weight * max(0, len(ioc.sources) - 1)

        now = datetime.now(timezone.utc)
        age_days = (now - ioc.last_seen).days
        if config.recency_days > 0 and age_days <= config.recency_days:
            recency = config.recency_bonus * (1.0 - age_days / config.recency_days)
        else:
            recency = 0.0

        tag_w = sum(config.tag_weights.get(tag, 0.0) for tag in ioc.tags)
        contextual_bonus = _contextual_bonus(ioc)
        confidence = ioc.confidence if ioc.confidence is not None else _default_confidence_for_ioc(ioc, config)
        reputation = 1.0

        raw = base + src_bonus + recency + tag_w + contextual_bonus
        final = max(0.0, min(100.0, raw * confidence * reputation))

        severity = _severity_from_score(final, config)
        reasons = _build_reasons(ioc, config)

        return ScoreResult(
            score=final,
            severity=severity,
            breakdown=ScoreBreakdown(
                base_score=base + contextual_bonus,
                source_count_bonus=src_bonus,
                recency_bonus=recency,
                tag_weight=tag_w,
                confidence_factor=confidence,
                reputation_factor=reputation,
                reasons=reasons,
            ),
        )


def _severity_from_score(score: float, config: ScoringConfig) -> Severity:
    thresholds = config.severity_thresholds
    if score >= thresholds.critical:
        return Severity.CRITICAL
    if score >= thresholds.high:
        return Severity.HIGH
    if score >= thresholds.medium:
        return Severity.MEDIUM
    return Severity.LOW


def _contextual_bonus(ioc: NormalizedIoC) -> float:
    value = ioc.value.lower()
    tags = {tag.lower() for tag in ioc.tags}
    bonus = 0.0
    surface_class, _ = detect_surface(
        value=ioc.value,
        title=str(ioc.extra.get("title", "") or "").strip(),
        redirect_target=str(ioc.extra.get("redirect_target", "") or "").strip(),
        provider_metadata=ioc.extra,
        tags=ioc.tags,
    )
    if surface_class:
        bonus += 45.0
    if ioc.ioc_type == IoCType.EMAIL:
        local_part = value.split("@", 1)[0]
        if any(marker in local_part for marker in _HIGH_VALUE_EMAIL_MARKERS):
            bonus += 25.0
    if any(tag in tags for tag in _PASSIVE_OBSERVED_TAGS):
        bonus += 10.0
    if any(tag in tags for tag in _LIVE_VALIDATED_TAGS):
        bonus += 20.0
    if any(tag in tags for tag in _VALIDATION_SIGNAL_TAGS):
        bonus += 8.0
    return bonus


def _default_confidence_for_ioc(ioc: NormalizedIoC, config: ScoringConfig) -> float:
    value = ioc.value.lower()
    tags = {tag.lower() for tag in ioc.tags}
    surface_class, _ = detect_surface(
        value=ioc.value,
        title=str(ioc.extra.get("title", "") or "").strip(),
        redirect_target=str(ioc.extra.get("redirect_target", "") or "").strip(),
        provider_metadata=ioc.extra,
        tags=ioc.tags,
    )
    if any(tag in tags for tag in _LIVE_VALIDATED_TAGS):
        if any(tag in tags for tag in _VALIDATION_SIGNAL_TAGS):
            return max(config.min_confidence, 0.96)
        return max(config.min_confidence, 0.92)
    if any(tag in tags for tag in _PASSIVE_OBSERVED_TAGS):
        return max(config.min_confidence, 0.82)
    if surface_class:
        return max(config.min_confidence, 0.85)
    if ioc.ioc_type == IoCType.EMAIL and any(marker in value for marker in _HIGH_VALUE_EMAIL_MARKERS):
        return max(config.min_confidence, 0.75)
    return config.min_confidence


def _build_reasons(ioc: NormalizedIoC, config: ScoringConfig) -> list[str]:
    reasons = []
    if len(ioc.sources) > 1:
        reasons.append(f"Observed from {len(ioc.sources)} sources")
    value = ioc.value.lower()
    tags = {tag.lower() for tag in ioc.tags}
    surface_class, signals = detect_surface(
        value=ioc.value,
        title=str(ioc.extra.get("title", "") or "").strip(),
        redirect_target=str(ioc.extra.get("redirect_target", "") or "").strip(),
        provider_metadata=ioc.extra,
        tags=ioc.tags,
    )
    if surface_class:
        reasons.append(f"Internal access surface signals matched ({surface_label(surface_class)})")
        if signals:
            signal = signals[0]
            reasons.append(f"{signal['kind']}: {signal['term']}")
    if ioc.ioc_type == IoCType.EMAIL and any(marker in value for marker in _HIGH_VALUE_EMAIL_MARKERS):
        reasons.append("High-value employee email pattern matched")
    if any(tag in tags for tag in _PASSIVE_OBSERVED_TAGS):
        reasons.append("Passive-observed provenance")
    if any(tag in tags for tag in _LIVE_VALIDATED_TAGS):
        reasons.append("Live-validated provenance")
    if "validation_reason" in ioc.extra:
        reasons.append(str(ioc.extra["validation_reason"]))
    elif any(tag in tags for tag in _VALIDATION_SIGNAL_TAGS):
        reasons.append("Live probe validation signals observed")
    for tag in ioc.tags:
        weight = config.tag_weights.get(tag)
        if weight:
            reasons.append(f"Tag '{tag}' (+{weight:.0f})")
    if ioc.confidence is not None and ioc.confidence >= 0.8:
        reasons.append(f"High confidence ({ioc.confidence * 100:.0f}%)")
    return reasons
