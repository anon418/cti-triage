"""Convert scored IoCs into exposure evidence without coupling pipelines."""

from __future__ import annotations

from cti_triage.exposure.scoring import score_evidence
from cti_triage.surface_taxonomy import detect_surface, summarize_surface_signals, surface_label
from cti_triage.types.exposure import EvidenceType, ExposureEvidence, SourceCategory
from cti_triage.types.ioc import IoCType, ScoredIoC, Severity
from cti_triage.types.output import PipelineOutput


def evidence_from_pipeline_output(
    target_domain: str,
    output: PipelineOutput,
    min_score: float = 40.0,
) -> list[ExposureEvidence]:
    evidence: list[ExposureEvidence] = []
    for item in output.scored:
        if item.score < min_score:
            continue
        evidence_type = _evidence_type_for_ioc(item)
        if evidence_type == EvidenceType.OTHER:
            continue
        evidence.append(evidence_from_scored_ioc(target_domain, item))
    return evidence


def evidence_from_scored_ioc(target_domain: str, item: ScoredIoC) -> ExposureEvidence:
    ioc = item.ioc
    evidence_type = _evidence_type_for_ioc(item)
    source = ioc.sources[0] if ioc.sources else None
    discovery_tier = _discovery_tier_for_ioc(item)
    passive_import_summary = _passive_import_summary(ioc.extra)
    source_category = _source_category(
        source.source_type if source else None,
        source.source_name if source else None,
        ioc.tags,
    )
    description = _description_for_ioc(item)
    surface_class = _surface_class_for_ioc(item)
    surface_signals = _surface_signals_for_ioc(item)
    source_name = _source_name_for_ioc(item, source, discovery_tier, passive_import_summary)
    source_family = _source_family_for_ioc(item, discovery_tier, passive_import_summary)

    evidence = ExposureEvidence(
        evidence_type=evidence_type,
        target_domain=target_domain,
        affected_asset=ioc.value,
        source_category=source_category,
        source_name=source_name,
        source_url=(source.url if source else None),
        observed_at=ioc.last_seen,
        first_seen=ioc.first_seen,
        last_seen=ioc.last_seen,
        confidence=ioc.confidence if ioc.confidence is not None else _confidence_from_severity(item.severity),
        tags=["ioc_pipeline", ioc.ioc_type.value, item.severity.value] + list(ioc.tags),
        title=f"{ioc.ioc_type.value} IoC: {ioc.value}",
        description=description,
        metadata={
            "ioc_type": ioc.ioc_type.value,
            "ioc_score": round(item.score, 1),
            "ioc_severity": item.severity.value,
            "mitre_ttps": item.mitre_ttps,
            "discovery_tier": discovery_tier,
            "surface_class": surface_class,
            "surface_label": surface_label(surface_class),
            "surface_detection_signals": surface_signals,
            "source_family": source_family,
            "source_summary": source_name,
            "passive_import": passive_import_summary,
            "validation": _validation_metadata(ioc.extra),
            "verification_status": _verification_status(item, discovery_tier, surface_class),
            "verification_note": _verification_note(item, discovery_tier, surface_class),
        },
    )
    evidence.risk_score = round(item.score, 1)
    evidence.severity = _exposure_severity_from_ioc(item.severity)
    return score_evidence(evidence)


def _evidence_type_for_ioc(item: ScoredIoC) -> EvidenceType:
    tags = {tag.lower() for tag in item.ioc.tags}
    if "phishing" in tags or item.ioc.ioc_type in {IoCType.URL, IoCType.DOMAIN, IoCType.SUBDOMAIN} and "typosquat" in tags:
        return EvidenceType.PHISHING_DOMAIN
    if item.ioc.ioc_type in {IoCType.IPV4, IoCType.IPV6, IoCType.DOMAIN, IoCType.SUBDOMAIN, IoCType.URL, IoCType.CVE_ID}:
        return EvidenceType.EXPOSED_SERVICE
    return EvidenceType.OTHER


def _source_category(source_type: str | None, source_name: str | None, tags: list[str]) -> SourceCategory:
    tags_l = {tag.lower() for tag in tags}
    if any(tag in tags_l for tag in {"passive_observed", "passive_import", "subfinder", "amass", "spiderfoot"}):
        return SourceCategory.OSINT
    if any(tag in tags_l for tag in {"live_validated", "httpx", "validated"}):
        return SourceCategory.MANUAL
    if source_name and source_name.startswith("internal-seed:"):
        return SourceCategory.INTERNAL
    if not source_type:
        return SourceCategory.INTERNAL
    normalized = source_type.lower()
    mapping = {
        "shodan": SourceCategory.SHODAN,
        "github": SourceCategory.GITHUB,
        "misp": SourceCategory.MISP,
        "opencti": SourceCategory.OPENCTI,
        "sn0int": SourceCategory.OSINT,
        "otx": SourceCategory.OSINT,
        "csv": SourceCategory.INTERNAL,
        "json": SourceCategory.INTERNAL,
        "stdin": SourceCategory.MANUAL,
    }
    return mapping.get(normalized, SourceCategory.OTHER)


def _description_for_ioc(item: ScoredIoC) -> str:
    tier = _discovery_tier_for_ioc(item)
    passive_summary = _passive_import_summary(item.ioc.extra)
    validation = _validation_metadata(item.ioc.extra)
    surface_class = _surface_class_for_ioc(item)
    target = item.ioc.value
    family_text = _friendly_family_text(passive_summary["families"])

    if tier == "seed_derived":
        return (
            f"Estimated candidate to verify for {surface_label(surface_class)} at {target}. "
            "This finding was generated from the company domain and common internal access patterns. "
            "It was not observed externally in passive, API, or live validation for this run. "
            "Confirm existence before prioritizing response."
        )
    elif tier == "passive_observed":
        if family_text:
            return (
                f"Externally observed candidate for {surface_label(surface_class)} exposure at {target}. "
                f"It was seen in local passive discovery sources: {family_text}. "
                "Review business ownership, exposure, and access controls."
            )
        return (
            f"Externally observed candidate for {surface_label(surface_class)} exposure at {target}. "
            "It was seen in local passive discovery inputs. Review business ownership, exposure, and access controls."
        )
    elif tier == "live_validated":
        validation_text = _validation_text(validation)
        signal_text = summarize_surface_signals(_surface_signals_for_ioc(item), limit=2)
        return (
            f"Validated surface for {surface_label(surface_class)} exposure at {target}. "
            f"Local validation signals were observed{validation_text}. Detection signals: {signal_text}. "
            "Review access requirements, exposure, and authentication controls."
        )
    return (
        f"Internal exposure candidate at {target}. "
        "Review the finding in context before treating it as an incident."
    )


def _validation_metadata(extra: dict) -> dict[str, object]:
    validation = {}
    for key in ("scheme", "status_code", "title", "redirect_target", "login_keywords", "validation_reason", "probe_url", "tls_verified", "tls_verification_mode"):
        value = extra.get(key)
        if value not in (None, "", [], {}):
            validation[key] = value
    return validation


def _passive_import_summary(extra: dict) -> dict[str, list[str] | str | None]:
    families = _normalize_string_list(extra.get("passive_source_families"))
    if not families:
        single_family = str(extra.get("passive_source_family", "") or "").strip()
        if single_family:
            families = [single_family]

    files = _normalize_string_list(extra.get("passive_source_files"))
    if not files:
        single_file = str(extra.get("passive_source_file", "") or "").strip()
        if single_file:
            files = [single_file]

    summary = _build_passive_summary_text(families, files)
    return {
        "families": families,
        "files": files,
        "summary": summary,
    }


def _normalize_string_list(value: object) -> list[str]:
    if isinstance(value, list):
        deduped: list[str] = []
        seen = set()
        for item in value:
            text = str(item).strip()
            if not text or text in seen:
                continue
            seen.add(text)
            deduped.append(text)
        return deduped
    return []


def _discovery_tier_for_ioc(item: ScoredIoC) -> str:
    tags = {tag.lower() for tag in item.ioc.tags}
    if "live_validated" in tags or "validated" in tags or "httpx" in tags:
        return "live_validated"
    if "passive_observed" in tags or "passive_import" in tags or "subfinder" in tags or "amass" in tags or "spiderfoot" in tags:
        return "passive_observed"
    if "seed_candidate" in tags:
        return "seed_derived"
    return "unknown"


def _source_family_for_ioc(item: ScoredIoC, tier: str, passive_summary: dict[str, list[str] | str | None]) -> str:
    if tier == "passive_observed":
        families = passive_summary["families"]
        if isinstance(families, list) and families:
            return _friendly_family_text(families)
        return "Passive discovery import"
    if tier == "live_validated":
        return "Validated surface"
    if tier == "seed_derived":
        return "Estimated from domain pattern"
    return "Pipeline evidence"


def _source_name_for_ioc(
    item: ScoredIoC,
    source,
    tier: str,
    passive_summary: dict[str, list[str] | str | None],
) -> str:
    if tier == "live_validated":
        return "validated surface (local live probe)"
    if tier == "passive_observed":
        family_text = _friendly_family_text(passive_summary["families"])
        if family_text:
            return f"passive discovery import ({family_text})"
        return "passive discovery import"
    if tier == "seed_derived":
        return "estimated from domain seed"
    return source.source_name if source else "ioc_pipeline"


def _friendly_family_text(families: list[str] | object) -> str:
    if not isinstance(families, list):
        return ""
    normalized = [str(family).strip().lower() for family in families if str(family).strip()]
    if len(normalized) > 1 and "passive_import" in normalized:
        normalized = [family for family in normalized if family != "passive_import"]
    labels = [_friendly_family_name(family) for family in normalized]
    return ", ".join(labels)


def _friendly_family_name(name: str) -> str:
    normalized = name.strip().lower()
    mapping = {
        "amass": "Amass",
        "subfinder": "Subfinder",
        "spiderfoot": "SpiderFoot export",
        "certificate_transparency": "Certificate-derived discovery",
        "passive_import": "Passive discovery import",
    }
    return mapping.get(normalized, normalized.replace("_", " ").title())


def _build_passive_summary_text(families: list[str], files: list[str]) -> str | None:
    parts: list[str] = []
    family_text = _friendly_family_text(families)
    if family_text:
        parts.append(f"Sources: {family_text}")
    if files:
        parts.append(f"Files: {', '.join(files)}")
    if not parts:
        return None
    return "; ".join(parts)


def _validation_text(validation: dict[str, object]) -> str:
    parts: list[str] = []
    scheme = str(validation.get("scheme", "") or "").strip()
    status = validation.get("status_code")
    title = str(validation.get("title", "") or "").strip()
    redirect = str(validation.get("redirect_target", "") or "").strip()
    tls_verified = validation.get("tls_verified")
    tls_mode = str(validation.get("tls_verification_mode", "") or "").strip()
    if scheme:
        parts.append(scheme.upper())
    if status not in (None, ""):
        parts.append(str(status))
    if tls_mode:
        if tls_mode == "unverified_tls":
            parts.append("TLS not verified")
        elif tls_mode == "verified_tls":
            parts.append("TLS verified")
        elif tls_mode == "not_applicable_http":
            parts.append("HTTP without TLS")
        elif tls_verified is True:
            parts.append("TLS verified")
        elif tls_verified is False:
            parts.append("TLS not verified")
    if title:
        parts.append(f"title '{title}'")
    if redirect:
        parts.append(f"redirect '{redirect}'")
    if not parts:
        return ""
    return f" ({', '.join(parts)})"


def _verification_status(item: ScoredIoC, tier: str, surface_class: str) -> str:
    validation = _validation_metadata(item.ioc.extra)
    if tier == "live_validated":
        if surface_class in {
            "identity_auth",
            "remote_access",
            "mail_collaboration",
            "admin_management",
            "gateway_portal",
            "vdi_rdp",
        }:
            return "live_validated_auth_surface"
        return "live_validated_surface"
    if tier == "passive_observed":
        resolution_state = str(
            item.ioc.extra.get("resolution_status")
            or item.ioc.extra.get("dns_status")
            or item.ioc.extra.get("dns_resolution")
            or ""
        ).strip().lower()
        if validation.get("status_code") not in (None, "") or validation.get("scheme") not in (None, ""):
            return "passive_observed_web_reachable"
        if resolution_state in {"resolved", "resolves", "dns_resolved"}:
            return "passive_observed_resolves"
        return "passive_observed_unresolved"
    if tier == "seed_derived":
        return "seed_generated_candidate"
    if tier == "api_enriched":
        return "api_enriched_observation"
    if tier == "evidence_backed_employee_exposure":
        return "evidence_backed_employee_exposure"
    return "unknown"


def _verification_note(item: ScoredIoC, tier: str, surface_class: str) -> str:
    status = _verification_status(item, tier, surface_class)
    if status == "passive_observed_unresolved":
        return "Observed name in passive discovery. Not validated in this run."
    if status == "passive_observed_resolves":
        return "Observed name in passive discovery and DNS-resolved locally. Web reachability was not validated in this run."
    if status == "passive_observed_web_reachable":
        return "Observed name in passive discovery and web-reachable in local validation."
    if status == "live_validated_auth_surface":
        return "Locally validated auth-related surface."
    if status == "seed_generated_candidate":
        return "Generated from the company domain pattern. Not observed externally in this run."
    if status == "api_enriched_observation":
        return "Observed through an opt-in API provider and still requires analyst review."
    return "Verification status not available."


def _surface_class_for_ioc(item: ScoredIoC) -> str:
    surface_class, _ = detect_surface(
        value=item.ioc.value,
        title=str(item.ioc.extra.get("title", "") or "").strip(),
        redirect_target=str(item.ioc.extra.get("redirect_target", "") or "").strip(),
        provider_metadata=item.ioc.extra,
        tags=item.ioc.tags,
    )
    if surface_class:
        return surface_class
    return item.ioc.ioc_type.value


def _surface_signals_for_ioc(item: ScoredIoC) -> list[dict[str, str]]:
    _, signals = detect_surface(
        value=item.ioc.value,
        title=str(item.ioc.extra.get("title", "") or "").strip(),
        redirect_target=str(item.ioc.extra.get("redirect_target", "") or "").strip(),
        provider_metadata=item.ioc.extra,
        tags=item.ioc.tags,
    )
    return signals


def _confidence_from_severity(severity: Severity) -> float:
    if severity == Severity.CRITICAL:
        return 0.9
    if severity == Severity.HIGH:
        return 0.75
    if severity == Severity.MEDIUM:
        return 0.6
    return 0.45


def _exposure_severity_from_ioc(severity: Severity):
    from cti_triage.types.exposure import ExposureSeverity

    mapping = {
        Severity.CRITICAL: ExposureSeverity.CRITICAL,
        Severity.HIGH: ExposureSeverity.HIGH,
        Severity.MEDIUM: ExposureSeverity.MEDIUM,
        Severity.LOW: ExposureSeverity.LOW,
    }
    return mapping[severity]
