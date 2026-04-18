"""Typer-based CLI entrypoint."""

from __future__ import annotations

import csv
import json as json_mod
import os
import sys
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import typer
from typer import Context

from cti_triage.adapters.api_enrichment import (
    ApiEnrichmentCoordinator,
    ApiEnrichmentResult,
    ApiProviderStatus,
    get_api_provider_catalog,
)
from cti_triage.adapters.base import CollectionRequest
from cti_triage.adapters.filesystem import DirectoryFeedCollector
from cti_triage.adapters.internal_seed import InternalSeedCollector
from cti_triage.adapters.manual import ManualSeedCollector
from cti_triage.adapters.misp import MispCollector
from cti_triage.adapters.opencti import OpenCtiCollector
from cti_triage.adapters.passive_import import PassiveImportCollector
from cti_triage.adapters.live_probe import LiveProbeCollector
from cti_triage.adapters.registry import AdapterRegistry
from cti_triage.adapters.sn0int import Sn0intCollector
from cti_triage.baseline.report import build_seed_baseline_report
from cti_triage.domain_utils import is_domain_or_subdomain, normalize_domain
from cti_triage.exposure.diff import diff_exposure_reports
from cti_triage.local_import.report import build_local_import_report
from cti_triage.output.baseline_markdown import BaselineMarkdownRenderer
from cti_triage.output.exposure_markdown import ExposureMarkdownRenderer
from cti_triage.output.local_import_markdown import LocalImportMarkdownRenderer
from cti_triage.output.registry import select_renderer
from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import FileInput, StdinInput
from cti_triage.source_registry import (
    SourceRegistryEntry,
    list_planned_source_entries,
    resolve_source_entry,
)
from cti_triage.surface_taxonomy import detect_surface, surface_label, summarize_surface_signals
from cti_triage.storage.exposure_history import ExposureHistory
from cti_triage.types.baseline import SeedBaselineRequest
from cti_triage.types.config import AppConfig
from cti_triage.types.exposure import EvidenceType, ExposureEvidence

_INTERNAL_SURFACE_CLASSES = (
    "identity_auth",
    "remote_access",
    "mail_collaboration",
    "admin_management",
    "gateway_portal",
    "vdi_rdp",
)

_EMPLOYEE_SECRET_TYPES = {"password", "passwd", "credential", "session", "cookie", "token", "api_key", "apikey"}
_PRIVILEGED_ROLE_MARKERS = {"admin", "administrator", "security", "finance", "it", "infra", "ops", "soc", "ciso", "cto", "cfo"}
_WIZARD_EMPTY_SNAPSHOT_ROOT = Path("__wizard_live_probe_snapshots_disabled__")

app = typer.Typer(
    name="cti-triage",
    help="Local-first employee exposure triage and internal exposure intelligence workbench",
    invoke_without_command=True,
    no_args_is_help=False,
)


def _load_config(path: Path | None) -> AppConfig:
    try:
        if path:
            return AppConfig.load_from_file(path)
        return AppConfig.load_default()
    except Exception as exc:
        typer.echo(f"config load error: {exc}", err=True)
        raise typer.Exit(1)


def _exposure_history_path(config: AppConfig, history_db: Path | None) -> str:
    return str(history_db) if history_db is not None else config.storage.sqlite_path


def _top_employee_email_candidates(output, limit: int = 5) -> list[dict[str, str | float]]:
    items = []
    for scored in output.scored:
        if scored.ioc.ioc_type.value != "email":
            continue
        items.append({
            "value": scored.ioc.value,
            "score": round(scored.score, 1),
            "severity": scored.severity.value,
        })
    return items[:limit]


def _provenance_summary_from_evidence(evidence: list[ExposureEvidence]) -> dict[str, int]:
    summary = {
        "seed_derived": 0,
        "passive_observed": 0,
        "live_validated": 0,
        "api_enriched": 0,
        "evidence_backed_employee_exposure": 0,
        "unknown": 0,
    }
    for item in evidence:
        tier = str(item.metadata.get("discovery_tier", "") or "").strip()
        if tier in summary:
            summary[tier] += 1
        else:
            summary["unknown"] += 1
    return summary


def _passive_import_summary(output) -> dict[str, object]:
    families: dict[str, int] = {}
    files: dict[str, int] = {}
    examples: list[str] = []

    for scored in output.scored:
        extra = scored.ioc.extra or {}
        source_families = extra.get("passive_source_families")
        if isinstance(source_families, list):
            for family in source_families:
                name = str(family).strip()
                if not name:
                    continue
                families[name] = families.get(name, 0) + 1

        source_files = extra.get("passive_source_files")
        if isinstance(source_files, list):
            for file_name in source_files:
                name = str(file_name).strip()
                if not name:
                    continue
                files[name] = files.get(name, 0) + 1

        summary = str(extra.get("passive_source_summary", "") or "").strip()
        if summary and summary not in examples:
            examples.append(summary)

    return {
        "families": dict(sorted(families.items())),
        "files": dict(sorted(files.items())),
        "examples": examples[:8],
    }


def _passive_root_no_match_note(passive_root: Path | None, passive_summary: dict[str, object], provenance: dict[str, int]) -> str | None:
    if passive_root is None:
        return None
    families = passive_summary.get("families")
    files = passive_summary.get("files")
    passive_found = bool(provenance.get("passive_observed", 0))
    if passive_found:
        return None
    if isinstance(families, dict) and families:
        return None
    if isinstance(files, dict) and files:
        return None
    return "Passive root was provided, but no matching passive observations were found for this domain."


def _assessment_source_mode(plan, api_enrichment: ApiEnrichmentResult) -> str:
    api_requested = bool(plan.enrich)
    local_evidence = bool(plan.evidence_files) or bool(plan.employee_directory)
    local_collection = plan.passive_root is not None or plan.live_probe or local_evidence
    if api_requested and local_collection:
        return "hybrid_local_api"
    if api_requested:
        return "api_only"
    if local_evidence:
        return "local_evidence"
    return "local_only"


def _collection_summary(report, passive_summary: dict[str, object], api_enrichment: ApiEnrichmentResult) -> dict[str, object]:
    source_counts: dict[str, int] = {}
    source_families: set[str] = set()
    unique_assets: set[str] = set()
    internal_surfaces: set[str] = set()
    company_domain_identities: set[str] = set()
    secret_like_or_source_code_findings = 0
    evidence_backed_count = 0
    seed_generated_candidates = 0
    passive_subdomains_observed = 0
    dns_resolved_assets = 0
    web_reachable_assets = 0
    api_enriched_findings = 0

    passive_families = passive_summary.get("families")
    if isinstance(passive_families, dict):
        for family in passive_families:
            text = str(family).strip()
            if text:
                source_families.add(_friendly_collection_family(text))

    for provider in api_enrichment.statuses:
        if provider.evidence_count > 0:
            source_families.add(provider.display_name)

    for item in report.evidence:
        source_name = str(item.source_name or "unknown").strip()
        source_counts[source_name] = source_counts.get(source_name, 0) + 1

        source_family = str(item.metadata.get("source_family", "") or "").strip()
        if source_family:
            source_families.add(source_family)

        if item.affected_asset:
            unique_assets.add(item.affected_asset.strip().lower())

        surface_class = str(item.metadata.get("surface_class", "") or "").strip().lower()
        if surface_class and surface_class not in {"identity", "domain", "other"}:
            internal_surfaces.add(surface_label(surface_class))

        if bool(item.metadata.get("company_domain_identity")) and item.affected_identity:
            company_domain_identities.add(item.affected_identity.strip().lower())

        evidence_basis = item.metadata.get("evidence_basis")
        has_secret_basis = isinstance(evidence_basis, list) and any(
            "credential" in str(part).lower() or "secret" in str(part).lower() or "token" in str(part).lower()
            for part in evidence_basis
        )
        if has_secret_basis or item.evidence_type == EvidenceType.SOURCE_CODE_EXPOSURE:
            secret_like_or_source_code_findings += 1

        tier = str(item.metadata.get("discovery_tier", "") or "").strip()
        verification_status = str(item.metadata.get("verification_status", "") or "").strip()
        if tier == "seed_derived":
            seed_generated_candidates += 1
        elif tier == "passive_observed":
            passive_subdomains_observed += 1
        elif tier == "api_enriched":
            api_enriched_findings += 1
        if verification_status == "passive_observed_resolves":
            dns_resolved_assets += 1
        if verification_status in {"passive_observed_web_reachable", "live_validated_auth_surface", "live_validated_surface"}:
            web_reachable_assets += 1

        if tier == "evidence_backed_employee_exposure":
            evidence_backed_count += 1

    return {
        "source_families_used": sorted(source_families, key=str.lower),
        "findings_per_source": dict(sorted(source_counts.items(), key=lambda item: (-item[1], item[0].lower()))),
        "seed_generated_candidates": seed_generated_candidates,
        "passive_subdomains_observed": passive_subdomains_observed,
        "dns_resolved_assets": dns_resolved_assets,
        "web_reachable_assets": web_reachable_assets,
        "api_enriched_findings": api_enriched_findings,
        "unique_assets": len(unique_assets),
        "internal_access_surfaces": len(internal_surfaces),
        "internal_surface_values": sorted(internal_surfaces),
        "company_domain_identities": len(company_domain_identities),
        "secret_like_or_source_code_findings": secret_like_or_source_code_findings,
        "evidence_backed_employee_exposures": evidence_backed_count,
    }


def _friendly_collection_family(value: str) -> str:
    entry = resolve_source_entry(value)
    if entry is not None:
        return entry.display_name
    normalized = value.strip().lower()
    if normalized == "passive_import":
        return "Passive discovery import"
    return value.strip()


def _source_runtime_dict(
    entry: SourceRegistryEntry,
    findings_count: int = 0,
    runtime_status: str = "used",
    provider_status: str | None = None,
) -> dict[str, object]:
    data = entry.to_dict()
    data["findings_count"] = findings_count
    data["runtime_status"] = runtime_status
    if provider_status:
        data["provider_status"] = provider_status
    return data


def _coverage_tier_label(value: str) -> str:
    labels = {
        "tier_0_seed_local_only": "Tier 0: seed/local-only",
        "tier_1_open_source_import": "Tier 1: open-source imports",
        "tier_2_opt_in_official_api": "Tier 2: opt-in official APIs",
        "tier_3_cti_platform_export": "Tier 3: CTI platform/export",
        "tier_4_enterprise_feed": "Tier 4: enterprise feed providers",
    }
    return labels.get(value, value)


def _source_coverage_summary(
    provenance: dict[str, int],
    passive_summary: dict[str, object],
    api_enrichment: ApiEnrichmentResult,
) -> dict[str, object]:
    used_entries: list[dict[str, object]] = []
    configured_not_run: list[dict[str, object]] = []
    used_families: set[str] = set()
    max_claims: dict[str, str] = {}

    internal_seed = resolve_source_entry("internal-seed")
    if internal_seed is not None:
        findings = int(provenance.get("seed_derived", 0))
        used_entries.append(_source_runtime_dict(internal_seed, findings_count=findings, runtime_status="used"))
        used_families.add(internal_seed.source_family)
        max_claims[internal_seed.source_family] = internal_seed.max_claim_level

    passive_families = passive_summary.get("families")
    if isinstance(passive_families, dict):
        for family, count in passive_families.items():
            entry = resolve_source_entry(str(family))
            if entry is None:
                continue
            used_entries.append(_source_runtime_dict(entry, findings_count=int(count), runtime_status="used"))
            used_families.add(entry.source_family)
            max_claims[entry.source_family] = entry.max_claim_level

    for provider in api_enrichment.statuses:
        entry = resolve_source_entry(provider.provider)
        if entry is None:
            continue
        if provider.status == "ok" and provider.evidence_count > 0:
            used_entries.append(
                _source_runtime_dict(
                    entry,
                    findings_count=provider.evidence_count,
                    runtime_status="used",
                    provider_status=provider.status,
                )
            )
            used_families.add(entry.source_family)
            max_claims[entry.source_family] = entry.max_claim_level
        elif provider.requested or provider.enabled:
            configured_not_run.append(
                _source_runtime_dict(
                    entry,
                    findings_count=provider.evidence_count,
                    runtime_status="configured_but_not_run",
                    provider_status=provider.status,
                )
            )

    planned_sources = [entry.to_dict() for entry in list_planned_source_entries()]
    used_entries = sorted(used_entries, key=lambda item: str(item["display_name"]).lower())
    configured_not_run = sorted(configured_not_run, key=lambda item: str(item["display_name"]).lower())
    planned_sources = sorted(planned_sources, key=lambda item: str(item["display_name"]).lower())

    used_by_type: dict[str, int] = {}
    used_by_coverage_tier: dict[str, int] = {}
    for item in used_entries:
        integration_type = str(item.get("integration_type", "unknown"))
        used_by_type[integration_type] = used_by_type.get(integration_type, 0) + 1
        coverage_tier = str(item.get("coverage_tier", "unknown"))
        used_by_coverage_tier[coverage_tier] = used_by_coverage_tier.get(coverage_tier, 0) + 1

    coverage_tier = "baseline"
    if any(item.get("integration_type") == "api_provider" for item in used_entries):
        coverage_tier = "api_enriched"
    elif any(item.get("source_name") != "internal-seed" for item in used_entries):
        coverage_tier = "open_source_enriched"

    coverage_caveat = (
        "No enterprise dark web / instant messaging feed configured. "
        "Results are based on open-source imports, optional APIs, and local evidence."
    )

    return {
        "sources_used": used_entries,
        "sources_configured_but_not_run": configured_not_run,
        "planned_sources": planned_sources,
        "source_families_used": sorted(used_families),
        "max_claim_level_by_source_family": dict(sorted(max_claims.items())),
        "source_coverage_tier": coverage_tier,
        "coverage_caveat": coverage_caveat,
        "coverage_gap_warning": coverage_caveat,
        "summary": {
            "sources_used_count": len(used_entries),
            "configured_but_not_run_count": len(configured_not_run),
            "planned_sources_count": len(planned_sources),
            "used_by_integration_type": dict(sorted(used_by_type.items())),
            "used_by_source_coverage_tier": dict(sorted(used_by_coverage_tier.items())),
        },
    }


def _discovery_stage_labels() -> dict[str, str]:
    return {
        "seed_derived": "estimated candidate",
        "passive_observed": "externally observed candidate",
        "live_validated": "validated surface",
        "api_enriched": "API-enriched observed candidate",
        "evidence_backed_employee_exposure": "evidence-backed employee exposure",
    }


def _stage_summary(provenance: dict[str, int]) -> list[dict[str, str | int]]:
    labels = _discovery_stage_labels()
    return [
        {
            "stage": "seed_derived",
            "label": labels["seed_derived"],
            "count": provenance.get("seed_derived", 0),
            "meaning": "Generated from the company domain and common internal access patterns. This is not exposure by itself.",
        },
        {
            "stage": "passive_observed",
            "label": labels["passive_observed"],
            "count": provenance.get("passive_observed", 0),
            "meaning": "Seen in local passive discovery files such as Amass, Subfinder, or certificate-derived results. This is passive evidence, not confirmed compromise.",
        },
        {
            "stage": "live_validated",
            "label": labels["live_validated"],
            "count": provenance.get("live_validated", 0),
            "meaning": "Supported by optional validation signals such as reachable scheme, status, title, or redirect behavior. This means the surface was locally validated as reachable or auth-related.",
        },
        {
            "stage": "api_enriched",
            "label": labels["api_enriched"],
            "count": provenance.get("api_enriched", 0),
            "meaning": "Reserved for opt-in third-party API enrichment. API enrichment is optional, non-fatal, and off by default.",
        },
        {
            "stage": "evidence_backed_employee_exposure",
            "label": labels["evidence_backed_employee_exposure"],
            "count": provenance.get("evidence_backed_employee_exposure", 0),
            "meaning": "Requires real employee evidence such as company-domain email, credential, session, token, API key, or correlated internal access surface evidence.",
        },
    ]


def _top_risk_summary(report, limit: int = 3) -> list[dict[str, str]]:
    seen: set[str] = set()
    summary: list[dict[str, str]] = []

    for item in sorted(
        report.evidence,
        key=lambda evidence: (
            _top_summary_priority(str(evidence.metadata.get("discovery_tier", "") or "").strip()),
            evidence.risk_score,
            evidence.observed_at,
        ),
        reverse=True,
    ):
        key = item.affected_asset or item.affected_identity or item.title or str(item.id)
        if key in seen:
            continue
        seen.add(key)
        provenance_name = _provenance_label_from_metadata(item.metadata)
        label_map = _discovery_stage_labels()
        friendly_provenance = label_map.get(provenance_name.replace("-", "_"), provenance_name)
        summary.append({
            "asset": item.affected_asset or item.affected_identity or item.title or "-",
            "risk": f"{item.risk_score:.1f}",
            "provenance": f"{friendly_provenance} ({provenance_name})",
            "why": _why_risky(item),
            "action": _immediate_action(item),
            "verification": _verification_status_line(item),
        })
        if len(summary) >= limit:
            break
    return summary


def _top_summary_priority(tier: str) -> int:
    mapping = {
        "evidence_backed_employee_exposure": 5,
        "live_validated": 4,
        "api_enriched": 3,
        "passive_observed": 2,
        "seed_derived": 1,
    }
    return mapping.get(tier, 0)


def _has_non_seed_findings(report) -> bool:
    evidence_items = report.evidence if hasattr(report, "evidence") else report.get("evidence", []) if isinstance(report, dict) else []
    for item in evidence_items:
        metadata = item.metadata if hasattr(item, "metadata") else item.get("metadata", {}) if isinstance(item, dict) else {}
        if str(metadata.get("discovery_tier", "") or "").strip() != "seed_derived":
            return True
    return False


def _top_summary_heading(report) -> str:
    return "Top 3 Risks" if _has_non_seed_findings(report) else "Top candidates to verify"


def _top_summary_item_label(report, idx: int) -> str:
    return f"Risk {idx}" if _has_non_seed_findings(report) else f"Candidate {idx}"


def _provenance_label_from_metadata(metadata: dict[str, object]) -> str:
    tier = str(metadata.get("discovery_tier", "") or "").strip()
    if tier == "seed_derived":
        return "seed-derived"
    if tier == "passive_observed":
        return "passive-observed"
    if tier == "live_validated":
        return "live-validated"
    if tier == "api_enriched":
        return "api-enriched"
    if tier == "evidence_backed_employee_exposure":
        return "evidence-backed-employee-exposure"
    return "unknown"


def _why_risky(item) -> str:
    tier = str(item.metadata.get("discovery_tier", "") or "").strip().lower()
    if tier == "seed_derived":
        surface = str(item.metadata.get("surface_class", "") or "").strip().lower()
        if surface in _INTERNAL_SURFACE_CLASSES:
            return (
                f"This is a candidate to verify for a possible {surface_label(surface)} surface. "
                "It was not observed externally in this run."
            )
        return "This is a candidate to verify. It was not observed externally in this run."
    if tier == "evidence_backed_employee_exposure":
        return "Real employee-domain evidence is tied to an internal access surface, which raises account takeover and unauthorized access risk."
    if tier == "passive_observed":
        verification_note = str(item.metadata.get("verification_note", "") or "").strip()
        surface = str(item.metadata.get("surface_class", "") or "").strip().lower()
        if surface in _INTERNAL_SURFACE_CLASSES:
            base = f"Observed external name for a possible {surface_label(surface)} surface."
        else:
            base = "Observed external name that still requires analyst review."
        if verification_note:
            return f"{base} {verification_note}"
        return base
    surface = str(item.metadata.get("surface_class", "") or "").strip().lower()
    if surface in _INTERNAL_SURFACE_CLASSES:
        return f"Externally visible {surface_label(surface)} surface could support unauthorized access or credential abuse."
    if item.affected_identity:
        return "Employee-linked identity exposure increases the chance of account takeover or targeted phishing."
    if item.description:
        sentence = str(item.description).split(".")[0].strip()
        if sentence:
            return sentence + "."
    return "This finding is prioritized because it may expose an internal access surface or identity-related risk."


def _immediate_action(item) -> str:
    tier = str(item.metadata.get("discovery_tier", "") or "").strip().lower()
    if tier == "seed_derived":
        return "Confirm existence before prioritizing response, then verify ownership and exposure if the asset is real."
    if tier == "evidence_backed_employee_exposure":
        return "Validate the employee exposure, rotate affected credentials or tokens, review sessions, and restrict exposed access surfaces."
    surface = str(item.metadata.get("surface_class", "") or "").strip().lower()
    if surface in _INTERNAL_SURFACE_CLASSES:
        return "Confirm ownership, restrict public access if unnecessary, and review authentication controls and logs."
    if item.affected_identity:
        return "Review account exposure, reset credentials if needed, and verify MFA and session hygiene."
    return "Validate the asset, confirm business need, and contain or monitor if externally exposed."


def _verification_status_line(item) -> str:
    note = str(item.metadata.get("verification_note", "") or "").strip()
    if note:
        return note
    status = str(item.metadata.get("verification_status", "") or "").strip()
    if status:
        return status.replace("_", " ")
    return "-"


def _target_domain_matches_email(value: str | None, target_domain: str) -> bool:
    if not value or "@" not in value:
        return False
    return value.strip().lower().split("@", 1)[1].rstrip(".") == target_domain.lower().rstrip(".")


def _evidence_surface_class(item: ExposureEvidence) -> str:
    existing = str(item.metadata.get("surface_class", "") or "").strip().lower()
    if existing:
        return existing
    validation = item.metadata.get("validation") if isinstance(item.metadata, dict) else None
    title = str((validation or {}).get("title", "") or item.title or "").strip() if isinstance(validation, dict) else (item.title or "")
    redirect_target = str((validation or {}).get("redirect_target", "") or "").strip() if isinstance(validation, dict) else ""
    surface_class, signals = detect_surface(
        value=item.affected_asset or item.source_url,
        title=title,
        redirect_target=redirect_target,
        github_context=str(item.metadata.get("github_fragment_excerpt", "") or "").strip(),
        provider_metadata={
            "source_family": item.metadata.get("source_family"),
            "source_summary": item.metadata.get("source_summary"),
            "validation_reason": (validation or {}).get("validation_reason") if isinstance(validation, dict) else None,
        },
        tags=item.tags,
    )
    if surface_class:
        item.metadata["surface_detection_signals"] = signals
        return surface_class
    return "identity" if item.affected_identity else item.evidence_type.value


def _has_employee_secret(item: ExposureEvidence) -> bool:
    secret_type = (item.secret_type or "").strip().lower()
    tags = {tag.lower() for tag in item.tags}
    return bool(
        item.secret_value
        or item.masked_secret
        or secret_type in _EMPLOYEE_SECRET_TYPES
        or item.evidence_type in {EvidenceType.CREDENTIAL_LEAK, EvidenceType.SESSION_COOKIE}
        or any(tag in tags for tag in _EMPLOYEE_SECRET_TYPES)
    )


def _correlated_surfaces(item: ExposureEvidence, domain: str, candidate_evidence: list[ExposureEvidence]) -> list[str]:
    correlated: list[str] = []
    surface_class = _evidence_surface_class(item)
    asset = (item.affected_asset or "").lower()
    source_url = (item.source_url or "").lower()
    for candidate in candidate_evidence:
        candidate_asset = (candidate.affected_asset or "").lower()
        candidate_surface = str(candidate.metadata.get("surface_class", "") or "").strip().lower()
        if not candidate_asset:
            continue
        if not is_domain_or_subdomain(candidate_asset, domain):
            continue
        if surface_class and surface_class == candidate_surface:
            correlated.append(candidate.affected_asset or candidate_asset)
            continue
        if asset and asset == candidate_asset:
            correlated.append(candidate.affected_asset or candidate_asset)
            continue
        if source_url and source_url == candidate_asset:
            correlated.append(candidate.affected_asset or candidate_asset)
    deduped: list[str] = []
    seen = set()
    for value in correlated:
        text = str(value).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        deduped.append(text)
    return deduped[:5]


def _annotate_employee_evidence(
    evidence: list[ExposureEvidence],
    target_domain: str,
    candidate_evidence: list[ExposureEvidence],
    employee_directory: dict[str, dict[str, str]] | None = None,
    default_tier: str | None = None,
    allow_evidence_backed: bool = True,
) -> list[ExposureEvidence]:
    from cti_triage.exposure.scoring import score_evidence

    target_domain = target_domain.lower().rstrip(".")
    employee_directory = employee_directory or {}
    for item in evidence:
        identity = (item.affected_identity or "").strip().lower()
        has_company_identity = _target_domain_matches_email(identity, target_domain)
        employee_record = employee_directory.get(identity) if has_company_identity else None
        known_employee = employee_record is not None
        surface_class = _evidence_surface_class(item)
        correlated_surfaces = _correlated_surfaces(item, target_domain, candidate_evidence)
        privileged_role = _is_privileged_directory_role(employee_record) if employee_record else False
        employee_status = (employee_record or {}).get("status", "")
        inactive_employee = employee_status.lower() in {"inactive", "terminated", "disabled", "former"}
        supports_internal_surface = bool(correlated_surfaces) or (
            surface_class in _INTERNAL_SURFACE_CLASSES and is_domain_or_subdomain(item.affected_asset or item.source_url, target_domain)
        )
        has_secret_exposure = _has_employee_secret(item)
        has_source_code_exposure = item.evidence_type == EvidenceType.SOURCE_CODE_EXPOSURE
        real_exposure_basis: list[str] = []
        if has_secret_exposure:
            real_exposure_basis.append("credential, session, token, or secret evidence")
        if has_source_code_exposure:
            real_exposure_basis.append("source-code exposure evidence")
        if supports_internal_surface:
            real_exposure_basis.append("internal access surface correlation with supporting evidence")
        context_factors: list[str] = []
        evidence_basis: list[str] = []
        if has_company_identity:
            context_factors.append("company-domain identity")
        if known_employee:
            context_factors.append("known employee directory match")
        if privileged_role:
            context_factors.append("privileged or sensitive role")
        if inactive_employee:
            context_factors.append("inactive employee status")
        evidence_basis.extend(real_exposure_basis)

        if allow_evidence_backed and has_company_identity and bool(real_exposure_basis):
            tier = "evidence_backed_employee_exposure"
        elif default_tier:
            tier = default_tier
        elif item.evidence_type in {EvidenceType.EXPOSED_SERVICE, EvidenceType.SESSION_COOKIE, EvidenceType.CREDENTIAL_LEAK}:
            tier = "passive_observed"
        else:
            tier = str(item.metadata.get("discovery_tier", "") or "unknown")

        item.metadata["discovery_tier"] = tier
        item.metadata["surface_class"] = surface_class
        item.metadata["surface_label"] = surface_label(surface_class)
        item.metadata["correlated_internal_surfaces"] = correlated_surfaces
        item.metadata["evidence_basis"] = evidence_basis
        item.metadata["context_factors"] = context_factors
        item.metadata["company_domain_identity"] = has_company_identity
        item.metadata["known_employee"] = known_employee
        item.metadata["employee_directory_match"] = known_employee
        item.metadata["employee_name"] = (employee_record or {}).get("name", "")
        item.metadata["employee_department"] = (employee_record or {}).get("department", "")
        item.metadata["employee_role"] = (employee_record or {}).get("role", "")
        item.metadata["employee_status"] = employee_status
        item.metadata["employee_criticality"] = (employee_record or {}).get("criticality", "")
        item.metadata["privileged_or_sensitive_role"] = privileged_role
        item.metadata["inactive_employee"] = inactive_employee
        item.metadata["identity_classification"] = _employee_match_summary(employee_record, has_company_identity)
        item.metadata["source_family"] = str(item.metadata.get("source_family", "") or item.source_category.value.replace("_", " ").title())
        item.metadata["source_summary"] = str(item.metadata.get("source_summary", "") or item.source_name)
        if known_employee:
            item.confidence = min(1.0, item.confidence + 0.08)
            item.tags = list(dict.fromkeys(list(item.tags) + ["known_employee", "employee_directory_match"]))
        elif has_company_identity:
            item.tags = list(dict.fromkeys(list(item.tags) + ["company_domain_identity"]))
        if privileged_role:
            item.confidence = min(1.0, item.confidence + 0.05)
            item.tags = list(dict.fromkeys(list(item.tags) + ["privileged_role"]))
        if inactive_employee:
            item.tags = list(dict.fromkeys(list(item.tags) + ["inactive_employee"]))

        if tier == "evidence_backed_employee_exposure":
            item.tags = list(dict.fromkeys(list(item.tags) + ["employee_exposure", "evidence_backed"]))
            basis_text = ", ".join(evidence_basis) if evidence_basis else "real supporting evidence"
            target = item.affected_identity or item.affected_asset or item.title or "the employee-linked finding"
            identity_summary = _employee_match_summary(employee_record, has_company_identity)
            suffix = " Flag the inactive-user condition separately during triage." if inactive_employee else ""
            item.description = (
                f"Evidence-backed employee exposure for {target}. "
                f"Identity classification: {identity_summary}. "
                f"Supporting evidence includes {basis_text}. "
                f"Review the affected identity, exposed access surface, and credential or session hygiene.{suffix}"
            )
        elif tier == "api_enriched":
            item.tags = list(dict.fromkeys(list(item.tags) + ["api_enriched"]))
            target = item.affected_asset or item.affected_identity or item.title or "the API-enriched finding"
            identity_summary = _employee_match_summary(employee_record, has_company_identity)
            basis_text = ", ".join(evidence_basis) if evidence_basis else "public code or third-party observation context"
            provider_context = "repository context" if str(item.metadata.get("api_provider", "") or "").strip().lower() == "github" else "provider context"
            item.description = (
                f"API-enriched observed candidate for {target}. "
                f"Identity classification: {identity_summary}. "
                f"Supporting context includes {basis_text}. "
                f"Validate the {provider_context}, asset ownership, and business relevance before escalating this as employee exposure."
            )
        elif tier == "passive_observed" and not item.description:
            target = item.affected_asset or item.affected_identity or item.title or "the imported finding"
            item.description = (
                f"Externally observed candidate tied to {target}. "
                "This finding came from imported local evidence and should be reviewed with business context."
            )
        score_evidence(item)
    return evidence


def _employee_evidence_summary(evidence: list[ExposureEvidence]) -> dict[str, object]:
    backed = [item for item in evidence if item.metadata.get("discovery_tier") == "evidence_backed_employee_exposure"]
    identities = sorted({
        (item.affected_identity or "").lower()
        for item in backed
        if item.affected_identity
    })
    surfaces = sorted({
        surface_label(str(item.metadata.get("surface_class", "") or "").lower())
        for item in backed
        if str(item.metadata.get("surface_class", "") or "").strip()
    })
    known_employee_matches = sum(1 for item in backed if item.metadata.get("known_employee") is True)
    company_domain_identities = sum(1 for item in backed if item.metadata.get("company_domain_identity") is True)
    privileged_matches = sum(1 for item in backed if item.metadata.get("privileged_or_sensitive_role") is True)
    inactive_matches = sum(1 for item in backed if str(item.metadata.get("employee_status", "") or "").strip().lower() in {"inactive", "terminated", "disabled", "former"})
    return {
        "count": len(backed),
        "identities": identities[:10],
        "surfaces": surfaces[:10],
        "known_employee_matches": known_employee_matches,
        "company_domain_identities": company_domain_identities,
        "privileged_or_sensitive_matches": privileged_matches,
        "inactive_matches": inactive_matches,
    }


def _load_employee_directory(path: Path | None) -> dict[str, dict[str, str]]:
    if path is None:
        return {}
    if not path.exists():
        raise typer.BadParameter(f"employee directory file not found: {path}")
    entries: dict[str, dict[str, str]] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            normalized = {str(key or "").strip().lower(): str(value or "").strip() for key, value in row.items()}
            email = normalized.get("email", "").lower()
            if not email:
                continue
            entries[email] = {
                "email": email,
                "name": normalized.get("name", ""),
                "department": normalized.get("department", ""),
                "role": normalized.get("role", ""),
                "status": normalized.get("status", ""),
                "criticality": normalized.get("criticality", ""),
            }
    return entries


def _is_privileged_directory_role(entry: dict[str, str]) -> bool:
    haystacks = [
        entry.get("role", ""),
        entry.get("department", ""),
        entry.get("criticality", ""),
    ]
    lowered = " ".join(value.lower() for value in haystacks if value)
    return any(marker in lowered for marker in _PRIVILEGED_ROLE_MARKERS)


def _employee_match_summary(entry: dict[str, str] | None, company_domain_identity: bool) -> str:
    if entry:
        parts = ["known employee match"]
        if entry.get("department"):
            parts.append(entry["department"])
        if entry.get("role"):
            parts.append(entry["role"])
        if entry.get("status"):
            parts.append(entry["status"])
        if entry.get("criticality"):
            parts.append(entry["criticality"])
        return " / ".join(parts)
    if company_domain_identity:
        return "company-domain identity"
    return "identity not classified"


def _parse_api_key_env_overrides(values: list[str] | None) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for value in values or []:
        text = str(value).strip()
        if not text:
            continue
        if "=" not in text:
            raise typer.BadParameter(
                f"invalid --api-key-env value '{text}'. Use provider=ENV_VAR, for example securitytrails=SECURITYTRAILS_API_KEY."
            )
        provider, env_name = text.split("=", 1)
        provider_name = provider.strip().lower()
        env_value = env_name.strip()
        if not provider_name or not env_value:
            raise typer.BadParameter(
                f"invalid --api-key-env value '{text}'. Use provider=ENV_VAR, for example github=GITHUB_TOKEN."
            )
        overrides[provider_name] = env_value
    return overrides


@dataclass
class AssessDomainPlan:
    domain: str
    config: Path | None = None
    env_file: Path | None = None
    format: str = "markdown"
    min_ioc_score: float = 40.0
    evidence_files: list[Path] = field(default_factory=list)
    employee_directory: Path | None = None
    enrich: list[str] = field(default_factory=list)
    api_key_env: list[str] = field(default_factory=list)
    save: bool = False
    history_db: Path | None = None
    passive_root: Path | None = field(default_factory=lambda: Path("fixtures"))
    live_probe: bool = False
    probe_timeout: float = 4.0
    probe_limit: int = 8
    authorized_domains: Path | None = None


@dataclass
class AssessDomainRunResult:
    plan: AssessDomainPlan
    payload: dict[str, object]
    markdown: str


def _assessment_note(assessment_mode: str, employee_evidence_provided: bool) -> str:
    if assessment_mode == "employee_exposure_triage" and employee_evidence_provided:
        return (
            "Assessment mode: employee_exposure_triage. "
            "This run combines local candidate discovery with provided employee evidence. "
            "Estimated candidates are not exposure by themselves, externally observed candidates are passive evidence, validated surfaces are locally validated reachability or auth-surface findings, and employee exposure is only claimed when real supporting employee evidence exists. "
            "The workflow remains local-first and is not presented as real-time leak monitoring, a dark web crawler, a confirmed breach detector, or a full CTI platform."
        )
    return (
        "Assessment mode: candidate_discovery. "
        "No employee evidence file was provided for this run, so employee exposure is not claimed here. "
        "This command limits its conclusions to estimated candidates, externally observed candidates, validated surfaces, and any opt-in API-enriched observations. "
        "The workflow remains local-first and is not presented as real-time leak monitoring, a dark web crawler, a confirmed breach detector, or a full CTI platform."
    )


def _read_env_file_values(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    if not path.exists():
        typer.echo(f"env file not found: {path}", err=True)
        raise typer.Exit(1)
    try:
        lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError as exc:
        typer.echo(f"failed to read env file {path}: {exc}", err=True)
        raise typer.Exit(1)

    values: dict[str, str] = {}
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        env_name = key.strip()
        if not env_name:
            continue
        env_value = value.strip()
        if len(env_value) >= 2 and env_value[0] == env_value[-1] and env_value[0] in {"'", '"'}:
            env_value = env_value[1:-1]
        values[env_name] = env_value
    return values


@contextmanager
def _scoped_env_file(path: Path | None):
    values = _read_env_file_values(path)
    previous: dict[str, str | None] = {key: os.environ.get(key) for key in values}
    try:
        for key, value in values.items():
            os.environ[key] = value
        yield
    finally:
        for key, prior_value in previous.items():
            if prior_value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prior_value


def _normalize_domain(value: str) -> str:
    return normalize_domain(value)


def _load_authorized_domain_rules(path: Path | None) -> tuple[set[str], set[str]]:
    exact: set[str] = set()
    wildcard_suffixes: set[str] = set()
    if path is None:
        return exact, wildcard_suffixes
    if not path.exists():
        typer.echo(f"authorized domain allowlist file not found: {path}", err=True)
        raise typer.Exit(1)
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        typer.echo(f"failed to read authorized domain allowlist {path}: {exc}", err=True)
        raise typer.Exit(1)
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*."):
            wildcard_suffixes.add(_normalize_domain(line[2:]))
            continue
        if line.startswith("."):
            wildcard_suffixes.add(_normalize_domain(line[1:]))
            continue
        exact.add(_normalize_domain(line))
    return exact, wildcard_suffixes


def _is_domain_authorized(target_domain: str, path: Path | None) -> bool:
    exact, wildcard_suffixes = _load_authorized_domain_rules(path)
    normalized = _normalize_domain(target_domain)
    if normalized in exact:
        return True
    return any(normalized.endswith(f".{suffix}") for suffix in wildcard_suffixes)


def _authorization_status(target_domain: str, path: Path | None) -> tuple[str, bool, str | None]:
    if path is None:
        return "no_allowlist_provided", True, None
    if _is_domain_authorized(target_domain, path):
        return "authorized", True, None
    warning = (
        f"Target domain '{target_domain}' is not present in the authorized domain allowlist '{path}'. "
        "External API enrichment and live probing were blocked. Continuing with local-only analysis."
    )
    return "unauthorized_external_calls_blocked", False, warning


def _blocked_api_enrichment_result(
    requested: list[str],
    warning: str,
    env_overrides: dict[str, str],
) -> ApiEnrichmentResult:
    catalog = get_api_provider_catalog()
    statuses: list[ApiProviderStatus] = []
    for provider in requested:
        descriptor = catalog.get(provider)
        if descriptor is None:
            continue
        env_name = env_overrides.get(provider) or descriptor.default_env
        statuses.append(
            ApiProviderStatus(
                provider=provider,
                display_name=descriptor.display_name,
                requested=True,
                enabled=False,
                api_key_env=env_name,
                key_available=None,
                key_status="not_checked_due_to_authorization",
                implemented=descriptor.implementation_stage == "implemented",
                implementation_stage=descriptor.implementation_stage,
                status="blocked_unauthorized_domain",
                max_queries_per_domain=None,
                max_results=None,
                queries_planned=0,
                queries_executed=0,
                cache_hits=0,
                results_returned=0,
                expected_output_level=descriptor.expected_output_level,
                warning=warning,
            )
        )
    return ApiEnrichmentResult(statuses=statuses, warnings=[warning] if warning else [])


def _expected_output_level(plan: AssessDomainPlan) -> str:
    if plan.evidence_files:
        return "Candidate discovery plus employee exposure triage when evidence supports it"
    if plan.enrich:
        return "Candidate discovery with optional API-enriched observations"
    return "Candidate discovery only"


def _api_provider_plan_descriptions(plan: AssessDomainPlan) -> list[str]:
    catalog = get_api_provider_catalog()
    overrides = _parse_api_key_env_overrides(plan.api_key_env)
    descriptions: list[str] = []
    for provider in plan.enrich:
        descriptor = catalog.get(provider)
        if descriptor is None:
            descriptions.append(f"{provider} (unsupported)")
            continue
        env_name = overrides.get(provider) or descriptor.default_env or "not set"
        descriptions.append(
            f"{descriptor.display_name} [{descriptor.implementation_stage}] env {env_name}"
        )
    return descriptions


def _assessment_plan_lines(plan: AssessDomainPlan) -> list[str]:
    passive_root = str(plan.passive_root) if plan.passive_root is not None else "skipped"
    evidence_files = ", ".join(str(path) for path in plan.evidence_files) if plan.evidence_files else "skipped"
    employee_directory = str(plan.employee_directory) if plan.employee_directory else "skipped"
    api_providers = ", ".join(_api_provider_plan_descriptions(plan)) if plan.enrich else "skipped"
    api_env = ", ".join(plan.api_key_env) if plan.api_key_env else "configured env vars or skipped"
    history_setting = str(plan.history_db) if plan.save and plan.history_db else ("config default" if plan.save else "disabled")
    authorization_status, external_calls_allowed, _warning = _authorization_status(plan.domain, plan.authorized_domains)
    return [
        "# Assessment Plan",
        "",
        f"- Target domain: {plan.domain}",
        f"- Env file: {str(plan.env_file) if plan.env_file else 'not provided'}",
        f"- Authorized domains file: {str(plan.authorized_domains) if plan.authorized_domains else 'not provided'}",
        f"- Authorization status: {authorization_status}",
        f"- External calls allowed: {'yes' if external_calls_allowed else 'no'}",
        f"- Passive root: {passive_root}",
        f"- Live probe: {'enabled' if plan.live_probe else 'disabled'}",
        f"- Evidence file: {evidence_files}",
        f"- Employee directory: {employee_directory}",
        f"- API providers: {api_providers}",
        f"- External-call providers: {api_providers if plan.enrich else 'skipped'}",
        f"- API env selection: {api_env}",
        f"- Expected output level: {_expected_output_level(plan)}",
        f"- Output format: {plan.format}",
        f"- Save/history: {history_setting}",
        "",
    ]


def _emit_assessment_plan(plan: AssessDomainPlan) -> None:
    typer.echo("\n".join(_assessment_plan_lines(plan)))


def _render_assess_domain_markdown(result: AssessDomainRunResult) -> str:
    plan = result.plan
    payload = result.payload
    report = payload["report"]
    assert isinstance(report, dict)
    rendered = result.markdown
    top_risks = payload["top_risks"]
    assert isinstance(top_risks, list)
    passive_summary = payload["passive_import_summary"]
    assert isinstance(passive_summary, dict)
    stage_summary = payload["discovery_stages"]
    assert isinstance(stage_summary, list)
    employee_summary = payload["employee_exposure_summary"]
    assert isinstance(employee_summary, dict)
    collection_summary = payload.get("collection_summary") or {}
    assert isinstance(collection_summary, dict)
    source_coverage = payload.get("source_coverage") or {}
    assert isinstance(source_coverage, dict)
    api_enrichment = payload["api_enrichment"]
    assert isinstance(api_enrichment, dict)
    top_email_candidates = payload["top_employee_email_candidates"]
    assert isinstance(top_email_candidates, list)
    history_id = payload.get("history_id")
    live_probe_errors = payload["live_probe_errors"]
    assert isinstance(live_probe_errors, list)
    assessment_mode = str(payload.get("assessment_mode", "candidate_discovery"))
    employee_evidence_provided = bool(payload.get("employee_evidence_provided"))
    employee_directory_provided = bool(payload.get("employee_directory_provided"))
    employee_exposure_detected = bool(payload.get("employee_exposure_detected"))
    authorization_status = str(payload.get("authorization_status", "no_allowlist_provided"))
    external_calls_allowed = bool(payload.get("external_calls_allowed", True))
    authorization_warning = str(payload.get("authorization_warning", "") or "")
    assessment_source_mode = str(payload.get("assessment_source_mode", "local_only") or "local_only")
    live_probe_requested = bool(payload.get("live_probe_requested", plan.live_probe))
    live_probe_effective = bool(payload.get("live_probe_enabled", plan.live_probe))
    passive_root_note = str(payload.get("passive_root_note", "") or "")
    passive_scope = f"local passive imports from `{plan.passive_root}`" if plan.passive_root is not None else "seed-derived local assessment only"

    lines = [
        f"# {plan.domain} Internal Exposure Discovery and Assessment",
        "",
        str(payload["note"]),
        "",
        "## Executive Summary",
        "",
        f"- Scope analyzed: domain seed `{plan.domain}` with {passive_scope}" + (" and optional live validation." if plan.live_probe else "."),
        f"- Assessment mode: `{assessment_mode}`",
        f"- Employee evidence inputs: {', '.join(str(path) for path in plan.evidence_files)}" if plan.evidence_files else "- Employee evidence inputs: none provided for this run.",
        f"- Employee directory: `{plan.employee_directory}`" if plan.employee_directory else "- Employee directory: none provided for this run.",
        f"- API enrichment: {', '.join(str(item) for item in plan.enrich)}" if plan.enrich else "- API enrichment: local-only mode (default).",
        f"- Assessment source mode: `{assessment_source_mode}`",
        f"- Authorization status: `{authorization_status}`",
        f"- External calls allowed: {'yes' if external_calls_allowed else 'no'}",
        f"- Most significant current concern: {top_risks[0]['asset']} (risk {top_risks[0]['risk']}, {top_risks[0]['provenance']})" if top_risks else "- Most significant current concern: no high-priority finding met the reporting threshold.",
        f"- Key message: {top_risks[0]['why']}" if top_risks else "- Key message: continue collecting evidence before drawing stronger conclusions.",
        f"- Immediate focus: {top_risks[0]['action']}" if top_risks else "- Immediate focus: validate scope and gather more internal context.",
        "",
    ]
    if authorization_warning:
        lines.extend([
            "## Authorization Guard",
            "",
            f"- {authorization_warning}",
            "",
        ])
    if passive_root_note:
        lines.extend([
            "## Passive Import Note",
            "",
            f"- {passive_root_note}",
            "",
        ])
    if not employee_evidence_provided:
        lines.extend([
            "## Assessment Note",
            "",
            "- No employee evidence file was provided for this run.",
            "- Employee exposure is not claimed here.",
            "- Current results are limited to estimated candidates, externally observed candidates, validated surfaces, and any opt-in API-enriched observations.",
            "- Subfinder and Amass findings are observed names, not confirmed active services.",
            "- Browser access failure does not invalidate DNS or passive observation by itself.",
            "- Recommended next inputs: provide `--evidence-file` with employee evidence records and optionally `--employee-directory` for known employee matching.",
            "",
        ])
    elif employee_directory_provided and not employee_exposure_detected:
        lines.extend([
            "## Assessment Note",
            "",
            "- Employee evidence and a local employee directory were provided.",
            "- No evidence-backed employee exposure crossed the current threshold in this run.",
            "- Subfinder and Amass findings are observed names, not confirmed active services.",
            "- Browser access failure does not invalidate DNS or passive observation by itself.",
            "- Continue with analyst review and compare the evidence against internal logs, session state, and asset ownership.",
            "",
        ])
    if top_risks:
        lines.extend([f"## {_top_summary_heading(report)}", ""])
        for idx, item in enumerate(top_risks, start=1):
            lines.extend([
                f"### {_top_summary_item_label(report, idx)}. {item['asset']}",
                "",
                f"- Risk score: {item['risk']}",
                f"- Provenance: {item['provenance']}",
                f"- Verification status: {item['verification']}",
                f"- Why risky: {item['why']}",
                f"- Immediate action: {item['action']}",
                "",
            ])
    lines.extend(["## Discovery Provenance Summary", ""])
    for stage in stage_summary:
        if not isinstance(stage, dict):
            continue
        lines.extend([
            f"- {str(stage['label']).title()} ({str(stage['stage']).replace('_', '-')}): {stage['count']}",
            f"  {stage['meaning']}",
        ])
    lines.append("")
    if employee_summary.get("count"):
        lines.extend([
            "## Employee Exposure Evidence",
            "",
            f"- Evidence-backed employee exposure findings: {employee_summary['count']}",
            f"- Company-domain identities with supporting evidence: {employee_summary['company_domain_identities']}",
            f"- Known employee directory matches: {employee_summary['known_employee_matches']}",
            f"- Privileged or sensitive role matches: {employee_summary['privileged_or_sensitive_matches']}",
            f"- Inactive employee matches: {employee_summary['inactive_matches']}",
            f"- Employee identities: {', '.join(employee_summary['identities']) if employee_summary['identities'] else '-'}",
            f"- Correlated internal surfaces: {', '.join(employee_summary['surfaces']) if employee_summary['surfaces'] else '-'}",
            "",
        ])
    if passive_summary.get("families") or passive_summary.get("files"):
        lines.extend([
            "## Passive Import Sources",
            "",
            f"- Source families: {', '.join(f'{name} {count}' for name, count in passive_summary['families'].items()) or '-'}",
            f"- Source files: {', '.join(f'{name} {count}' for name, count in passive_summary['files'].items()) or '-'}",
        ])
        examples = passive_summary.get("examples") or []
        if isinstance(examples, list) and examples:
            lines.append(f"- Examples: {', '.join(str(item) for item in examples)}")
        lines.append("")
    if collection_summary:
        findings_per_source = collection_summary.get("findings_per_source") or {}
        lines.extend([
            "## Collection Breadth",
            "",
            f"- Source families used: {', '.join(str(item) for item in collection_summary.get('source_families_used', [])) or '-'}",
            f"- Findings per source: {', '.join(f'{name} {count}' for name, count in findings_per_source.items()) or '-'}",
            f"- Seed-generated candidates: {collection_summary.get('seed_generated_candidates', 0)}",
            f"- Passive subdomains observed: {collection_summary.get('passive_subdomains_observed', 0)}",
            f"- DNS-resolved assets: {collection_summary.get('dns_resolved_assets', 0)}",
            f"- Web-reachable assets: {collection_summary.get('web_reachable_assets', 0)}",
            f"- GitHub/API-enriched findings: {collection_summary.get('api_enriched_findings', 0)}",
            f"- Unique assets: {collection_summary.get('unique_assets', 0)}",
            f"- Internal access surfaces: {collection_summary.get('internal_access_surfaces', 0)}",
            f"- Surface classes: {', '.join(str(item) for item in collection_summary.get('internal_surface_values', [])) or '-'}",
            f"- Company-domain identities: {collection_summary.get('company_domain_identities', 0)}",
            f"- Secret-like or source-code findings: {collection_summary.get('secret_like_or_source_code_findings', 0)}",
            f"- Evidence-backed employee exposures: {collection_summary.get('evidence_backed_employee_exposures', 0)}",
            "",
        ])
    if source_coverage:
        sources_used = source_coverage.get("sources_used") or []
        sources_not_run = source_coverage.get("sources_configured_but_not_run") or []
        planned_sources = source_coverage.get("planned_sources") or []
        max_claims = source_coverage.get("max_claim_level_by_source_family") or {}
        used_tiers = (source_coverage.get("summary") or {}).get("used_by_source_coverage_tier") or {}
        lines.extend([
            "## Source Coverage",
            "",
            f"- Coverage tier: {source_coverage.get('source_coverage_tier', '-')}",
            f"- Coverage caveat: {source_coverage.get('coverage_caveat', '-')}",
            f"- Coverage gap warning: {source_coverage.get('coverage_gap_warning', '-')}",
            f"- Sources used: {', '.join(str(item.get('display_name', '-')) for item in sources_used) or '-'}",
            f"- Sources configured but not run: {', '.join(str(item.get('display_name', '-')) for item in sources_not_run) or '-'}",
            f"- Planned sources: {', '.join(str(item.get('display_name', '-')) for item in planned_sources[:8]) or '-'}",
            f"- Source families used: {', '.join(str(item) for item in source_coverage.get('source_families_used', [])) or '-'}",
            f"- Source coverage tiers used: {', '.join(f'{_coverage_tier_label(str(name))} ({count})' for name, count in used_tiers.items()) or '-'}",
            f"- Max claim levels by source family: {', '.join(f'{name} -> {level}' for name, level in max_claims.items()) or '-'}",
            "",
        ])
    providers = api_enrichment.get("providers") or []
    if providers:
        lines.extend([
            "## API Enrichment",
            "",
            "- API mode: opt-in only; local assessment continues even if enrichment is unavailable.",
        ])
        for status in providers:
            if not isinstance(status, dict):
                continue
            detail = (
                f"stage `{status.get('implementation_stage', '-')}`, "
                f"status `{status.get('status', '-')}`, "
                f"evidence {status.get('evidence_count', 0)}, "
                f"budget {status.get('queries_executed', 0)}/{status.get('max_queries_per_domain', '-') or '-'} queries, "
                f"{status.get('results_returned', 0)}/{status.get('max_results', '-') or '-'} results"
            )
            if status.get("key_status"):
                detail += f", key status: {status['key_status']}"
            if status.get("cache_hits"):
                detail += f", cache hits: {status['cache_hits']}"
            if status.get("api_key_env"):
                detail += f", env `{status['api_key_env']}`"
            if status.get("expected_output_level"):
                detail += f", output: {status['expected_output_level']}"
            if status.get("warning"):
                detail += f", note: {status['warning']}"
            lines.append(f"- {status.get('display_name', status.get('provider', '-'))}: {detail}")
        budget_summary = api_enrichment.get("budget_summary") or {}
        if isinstance(budget_summary, dict):
            lines.append(
                f"- API budget used: {budget_summary.get('queries_executed', 0)}/{budget_summary.get('queries_planned', 0)} executed/planned queries, "
                f"cache hits {budget_summary.get('cache_hits', 0)}, results {budget_summary.get('results_returned', 0)}"
            )
        lines.append("")
    if live_probe_requested or live_probe_effective:
        lines.extend([
            "## Live Probe",
            "",
            f"- Requested: {str(live_probe_requested).lower()}",
            f"- Enabled: {str(live_probe_effective).lower()}",
            f"- Probe timeout: {plan.probe_timeout:.1f}s",
            f"- Probe limit: {plan.probe_limit}",
            "- Validation semantics: reachable or auth-surface behavior is reported, but HTTPS probe results currently use unverified TLS unless stated otherwise in the finding metadata.",
        ])
        if live_probe_requested and not live_probe_effective:
            lines.append("- Probe status: blocked by the authorized domain allowlist.")
        if live_probe_errors:
            lines.append(f"- Probe notes: {len(live_probe_errors)} non-fatal probe issue(s) were observed.")
        lines.append("")
    if top_email_candidates:
        lines.extend(["## Employee Email Candidates", ""])
        for item in top_email_candidates:
            if isinstance(item, dict):
                lines.append(f"- {item['value']} (score {item['score']}, severity {item['severity']})")
        lines.append("")
    lines.append(rendered)
    if history_id:
        lines.extend(["", f"Saved report ID: {history_id}"])
    return "\n".join(lines)


def _build_assess_domain_result(plan: AssessDomainPlan) -> AssessDomainRunResult:
    from cti_triage.exposure.ioc_bridge import evidence_from_pipeline_output
    from cti_triage.exposure.parser import parse_exposure_files
    from cti_triage.exposure.report import build_exposure_report

    with _scoped_env_file(plan.env_file):
        app_config = _load_config(plan.config)
        employee_directory_entries = _load_employee_directory(plan.employee_directory)
        api_key_env_overrides = _parse_api_key_env_overrides(plan.api_key_env)
        employee_evidence_provided = bool(plan.evidence_files)
        employee_directory_provided = bool(plan.employee_directory)
        authorization_status, external_calls_allowed, authorization_warning = _authorization_status(plan.domain, plan.authorized_domains)

        adapters = [InternalSeedCollector()]
        enabled = {"internal-seed"}
        if plan.passive_root is not None:
            adapters.append(PassiveImportCollector(plan.passive_root))
            enabled.add("passive-import")

        registry = AdapterRegistry(adapters)
        collected = registry.collect(
            CollectionRequest(target=plan.domain, target_type="domain"),
            enabled=enabled,
        )
        inputs = [(item.ingest_input, item.parser_hint) for item in collected.items]
        if not inputs:
            typer.echo("no internal exposure candidates were generated for the provided domain.", err=True)
            raise typer.Exit(1)

        pipeline = Pipeline(app_config)
        output = pipeline.run(inputs)
        live_probe_errors: list[str] = []
        live_probe_requested = plan.live_probe
        live_probe_effective = plan.live_probe and external_calls_allowed
        if plan.live_probe and not external_calls_allowed:
            live_probe_errors.append("Live probe was blocked by the authorized domain allowlist.")
        if live_probe_effective:
            probe_result = LiveProbeCollector(
                snapshot_root=plan.passive_root or _WIZARD_EMPTY_SNAPSHOT_ROOT,
                timeout=plan.probe_timeout,
                max_targets=plan.probe_limit,
            ).collect(plan.domain, output)
            live_probe_errors = [error.message for error in probe_result.errors]
            if probe_result.items:
                probe_inputs = inputs + [(item.ingest_input, item.parser_hint) for item in probe_result.items]
                output = pipeline.run(probe_inputs)

        evidence = evidence_from_pipeline_output(plan.domain, output, plan.min_ioc_score)
        if plan.enrich and not external_calls_allowed and authorization_warning:
            api_enrichment = _blocked_api_enrichment_result(plan.enrich, authorization_warning, api_key_env_overrides)
        else:
            api_enrichment = ApiEnrichmentCoordinator(app_config.api, api_key_env_overrides).run(plan.domain, plan.enrich)
        if api_enrichment.evidence:
            evidence.extend(
                _annotate_employee_evidence(
                    api_enrichment.evidence,
                    plan.domain,
                    evidence,
                    employee_directory_entries,
                    default_tier="api_enriched",
                    allow_evidence_backed=False,
                )
            )
        if plan.evidence_files:
            parsed = parse_exposure_files(plan.evidence_files, plan.domain)
            evidence.extend(_annotate_employee_evidence(parsed, plan.domain, evidence, employee_directory_entries))

        report = build_exposure_report(plan.domain, evidence)
        top_email_candidates = _top_employee_email_candidates(output)
        provenance = _provenance_summary_from_evidence(report.evidence)
        passive_summary = _passive_import_summary(output)
        stage_summary = _stage_summary(provenance)
        top_risks = _top_risk_summary(report)
        employee_summary = _employee_evidence_summary(report.evidence)
        collection_summary = _collection_summary(report, passive_summary, api_enrichment)
        source_coverage = _source_coverage_summary(provenance, passive_summary, api_enrichment)
        passive_root_note = _passive_root_no_match_note(plan.passive_root, passive_summary, provenance)
        employee_exposure_detected = provenance.get("evidence_backed_employee_exposure", 0) > 0
        assessment_mode = "employee_exposure_triage" if employee_evidence_provided else "candidate_discovery"
        assessment_source_mode = _assessment_source_mode(plan, api_enrichment)

        history_id = None
        if plan.save:
            history = ExposureHistory(_exposure_history_path(app_config, plan.history_db))
            try:
                history_id = history.save(report)
            finally:
                history.close()

        payload: dict[str, object] = {
            "assessment_mode": assessment_mode,
            "note": _assessment_note(assessment_mode, employee_evidence_provided),
            "candidate_input_domain": plan.domain,
            "env_file": str(plan.env_file) if plan.env_file else None,
            "authorization_status": authorization_status,
            "authorized_domains_file": str(plan.authorized_domains) if plan.authorized_domains else None,
            "external_calls_allowed": external_calls_allowed,
            "authorization_warning": authorization_warning,
            "assessment_source_mode": assessment_source_mode,
            "employee_evidence_provided": employee_evidence_provided,
            "employee_directory_provided": employee_directory_provided,
            "employee_exposure_detected": employee_exposure_detected,
            "employee_evidence_files": [str(path) for path in plan.evidence_files],
            "employee_directory_file": str(plan.employee_directory) if plan.employee_directory else None,
            "api_enrichment": api_enrichment.to_dict(),
            "live_probe_requested": live_probe_requested,
            "live_probe_enabled": live_probe_effective,
            "live_probe_errors": live_probe_errors,
            "provenance_summary": provenance,
            "discovery_stages": stage_summary,
            "passive_import_summary": passive_summary,
            "passive_root_note": passive_root_note,
            "employee_exposure_summary": employee_summary,
            "collection_summary": collection_summary,
            "source_coverage": source_coverage,
            "pipeline_stats": output.stats.model_dump(),
            "candidate_count": len(output.scored),
            "top_employee_email_candidates": top_email_candidates,
            "top_risks": top_risks,
            "report": report.model_dump(mode="json"),
        }
        if history_id:
            payload["history_id"] = history_id
            payload["saved"] = True

        markdown = ExposureMarkdownRenderer().render(report)
        return AssessDomainRunResult(
            plan=plan,
            payload=payload,
            markdown=markdown,
        )


def _emit_assess_domain_result(result: AssessDomainRunResult) -> None:
    if result.plan.format == "json":
        typer.echo(json_mod.dumps(result.payload, ensure_ascii=False, indent=2))
        return
    if result.plan.format not in ("markdown", "md"):
        typer.echo(f"unsupported assess-domain output format: {result.plan.format}", err=True)
        raise typer.Exit(1)
    typer.echo(_render_assess_domain_markdown(result))


def _wizard_choice(prompt: str, options: list[tuple[str, str]], default: str) -> str:
    while True:
        typer.echo(prompt)
        for idx, (_, label) in enumerate(options, start=1):
            typer.echo(f"  {idx}. {label}")
        raw = typer.prompt("Select", default=default).strip()
        if raw.isdigit():
            index = int(raw) - 1
            if 0 <= index < len(options):
                return options[index][0]
        for value, _label in options:
            if raw.lower() == value.lower():
                return value
        typer.echo("Please select one of the listed options.", err=True)


def _wizard_optional_path(label: str, default_path: Path | None = None) -> Path | None:
    mode = _wizard_choice(
        label,
        [
            ("skip", "Skip"),
            ("custom", "Custom path"),
        ],
        default="1",
    )
    if mode == "skip":
        return None
    default_text = str(default_path) if default_path else ""
    entered = typer.prompt("Path", default=default_text).strip()
    return Path(entered) if entered else default_path


def _wizard_passive_root(current: Path | None) -> Path | None:
    default_value = "1" if current is not None else "3"
    mode = _wizard_choice(
        "Passive import root",
        [
            ("default", "Use default fixtures path"),
            ("custom", "Use custom path"),
            ("skip", "Skip passive import"),
        ],
        default=default_value,
    )
    if mode == "skip":
        return None
    if mode == "default":
        return Path("fixtures")
    entered = typer.prompt("Passive root path", default=str(current or Path("fixtures"))).strip()
    return Path(entered) if entered else Path("fixtures")


def _wizard_api_provider_selection(current: list[str]) -> list[str]:
    catalog = get_api_provider_catalog()
    default_value = "1" if not current else ",".join(current)
    typer.echo("Optional API enrichment providers")
    typer.echo("  1. Skip")
    typer.echo("  2. GitHub Code Search [implemented]")
    typer.echo("  3. SecurityTrails [implemented]")
    typer.echo("  4. urlscan [planned]")
    typer.echo("  5. HIBP [planned]")
    typer.echo("  6. Shodan [planned]")
    typer.echo("  7. Censys [planned]")
    typer.echo("  Use comma-separated values for multiple providers, for example: github,securitytrails")
    raw = typer.prompt("Select", default=default_value).strip().lower()
    if raw in {"1", "skip", ""}:
        return []
    if raw in {"2", "github"}:
        return ["github"]
    if raw in {"3", "securitytrails"}:
        return ["securitytrails"]
    if raw in {"4", "urlscan"}:
        return ["urlscan"]
    if raw in {"5", "hibp"}:
        return ["hibp"]
    if raw in {"6", "shodan"}:
        return ["shodan"]
    if raw in {"7", "censys"}:
        return ["censys"]
    numeric_map = {
        "2": "github",
        "3": "securitytrails",
        "4": "urlscan",
        "5": "hibp",
        "6": "shodan",
        "7": "censys",
    }
    values = []
    for item in raw.split(","):
        text = item.strip().lower()
        if not text:
            continue
        values.append(numeric_map.get(text, text))
    deduped: list[str] = []
    for value in values:
        if value in catalog and value not in deduped:
            deduped.append(value)
    return deduped


def _wizard_api_env_overrides(providers: list[str], current: dict[str, str]) -> tuple[list[str], list[str]]:
    catalog = get_api_provider_catalog()
    selected_providers: list[str] = []
    overrides: list[str] = []
    for provider in providers:
        descriptor = catalog.get(provider)
        if descriptor is None:
            typer.echo(f"- {provider}: unsupported provider; it will be skipped.")
            continue
        if descriptor.implementation_stage != "implemented":
            typer.echo(
                f"- {descriptor.display_name}: {descriptor.implementation_stage} only. "
                "It will not create evidence in this run."
            )
            selected_providers.append(provider)
            continue
        selection = _wizard_choice(
            f"API provider '{descriptor.display_name}' key handling",
            [
                ("configured", "Use configured environment variable"),
                ("custom", "Enter environment variable name"),
                ("skip", "Skip this provider"),
            ],
            default="1",
        )
        if selection == "skip":
            continue
        selected_providers.append(provider)
        if selection == "custom":
            default_env = current.get(provider, "") or (descriptor.default_env or "")
            env_name = typer.prompt("Environment variable name", default=default_env).strip()
            if env_name:
                overrides.append(f"{provider}={env_name}")
    return selected_providers, overrides


def _build_wizard_plan(
    seed_domain: str | None,
    config: Path | None,
    env_file: Path | None,
    format: str,
    min_ioc_score: float,
    evidence_files: list[Path] | None,
    employee_directory: Path | None,
    enrich: list[str] | None,
    api_key_env: list[str] | None,
    save: bool,
    history_db: Path | None,
    passive_root: Path | None,
    live_probe: bool,
    probe_timeout: float,
    probe_limit: int,
    authorized_domains: Path | None,
) -> AssessDomainPlan:
    domain = typer.prompt("Target domain", default=seed_domain or "").strip()
    if not domain:
        typer.echo("Target domain is required.", err=True)
        raise typer.Exit(1)

    mode = _wizard_choice(
        "Assessment mode",
        [
            ("local_only", "Local-only"),
            ("api_enrichment", "API enrichment"),
            ("full_local_api", "Full local + API mode"),
        ],
        default="1",
    )

    default_passive_root = passive_root if passive_root is not None else (None if mode == "api_enrichment" else Path("fixtures"))
    selected_passive_root = _wizard_passive_root(default_passive_root)

    selected_evidence_files: list[Path] = list(evidence_files or [])
    evidence_path = _wizard_optional_path("Employee evidence file", selected_evidence_files[0] if selected_evidence_files else None)
    selected_evidence_files = [evidence_path] if evidence_path else []

    selected_employee_directory = employee_directory
    selected_employee_directory = _wizard_optional_path("Employee directory file", employee_directory)

    live_default = live_probe or mode == "full_local_api"
    live_selection = _wizard_choice(
        "Live probe",
        [("no", "No"), ("yes", "Yes")],
        default="2" if live_default else "1",
    )
    selected_live_probe = live_selection == "yes"

    selected_enrich = _wizard_api_provider_selection(list(enrich or [])) if mode in {"api_enrichment", "full_local_api"} else []
    current_overrides = _parse_api_key_env_overrides(api_key_env)
    selected_enrich, selected_api_overrides = _wizard_api_env_overrides(selected_enrich, current_overrides)

    format_choice = _wizard_choice(
        "Output format",
        [("markdown", "Markdown"), ("json", "JSON")],
        default="1" if format in {"markdown", "md"} else "2",
    )

    save_choice = _wizard_choice(
        "Save report to history",
        [("no", "No"), ("yes", "Yes")],
        default="2" if save else "1",
    )
    selected_save = save_choice == "yes"
    selected_history_db = history_db
    if selected_save:
        history_text = typer.prompt(
            "History DB path",
            default=str(history_db or Path("output") / "assess_domain_wizard.db"),
        ).strip()
        selected_history_db = Path(history_text) if history_text else history_db
    else:
        selected_history_db = None

    plan = AssessDomainPlan(
        domain=domain,
        config=config,
        env_file=env_file,
        format=format_choice,
        min_ioc_score=min_ioc_score,
        evidence_files=selected_evidence_files,
        employee_directory=selected_employee_directory,
        enrich=selected_enrich,
        api_key_env=selected_api_overrides,
        save=selected_save,
        history_db=selected_history_db,
        passive_root=selected_passive_root,
        live_probe=selected_live_probe,
        probe_timeout=probe_timeout,
        probe_limit=probe_limit,
        authorized_domains=authorized_domains,
    )
    _emit_assessment_plan(plan)
    if not typer.confirm("Run this assessment?", default=True):
        raise typer.Exit(0)
    return plan


def _run_triage(
    files: list[Path] | None,
    config: Path | None,
    format: str,
    parser: str | None,
    audience: str | None,
) -> None:
    app_config = _load_config(config)
    inputs: list[tuple[FileInput | StdinInput, str | None]] = []

    if not files:
        text = sys.stdin.read()
        if not text.strip():
            typer.echo("input is empty. Provide files or pipe data through stdin.", err=True)
            typer.echo("usage: cti-triage -f input.csv", err=True)
            typer.echo("   or: Get-Content iocs.txt | cti-triage", err=True)
            raise typer.Exit(1)
        inputs.append((StdinInput(text=text), parser))
    else:
        for file_path in files:
            if not file_path.exists():
                typer.echo(f"file not found: {file_path}", err=True)
                raise typer.Exit(1)
            inputs.append((FileInput(path=file_path), parser))

    pipeline = Pipeline(app_config)
    try:
        output = pipeline.run(inputs)
    except Exception as exc:
        typer.echo(f"pipeline error: {exc}", err=True)
        raise typer.Exit(1)

    renderer = select_renderer(format, audience, app_config)
    typer.echo(renderer.render(output))


@app.callback()
def main(
    ctx: Context,
    files: list[Path] = typer.Option(None, "-f", "--file", help="Input files (CSV, JSON, TXT). Reads stdin when omitted."),
    format: str = typer.Option("table", "-o", "--format", help="Core output format: table|json|markdown. Experimental: stix|webhook"),
    config: Path = typer.Option(None, "-c", "--config", help="Config file path"),
    parser: str = typer.Option(None, "--parser", help="Parser hint (csv, json, stdin, stix, misp, sn0int)"),
    audience: str = typer.Option(None, "--audience", help="Experimental audience renderer: analyst|executive|soc-ir|hunting"),
) -> None:
    """Default run performs triage; subcommands handle reporting and local services."""
    if ctx.invoked_subcommand is None:
        _run_triage(files, config, format, parser, audience)


@app.command()
def triage(
    files: list[Path] = typer.Argument(None, help="Input files (CSV, JSON, TXT)"),
    config: Path = typer.Option(None, "-c", "--config", help="Config file path"),
    format: str = typer.Option("table", "-o", "--format", help="Core output format: table|json|markdown. Experimental: stix|webhook"),
    parser: str = typer.Option(None, "--parser", help="Parser hint (csv, json, stdin, stix, misp, sn0int)"),
    audience: str = typer.Option(None, "-a", "--audience", help="Experimental audience renderer: analyst|executive|soc-ir|hunting"),
) -> None:
    """Analyze IoC files or stdin and produce prioritized results."""
    _run_triage(files, config, format, parser, audience)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address"),
    port: int = typer.Option(8080, "-p", "--port", help="Port"),
    config: Path = typer.Option(None, "-c", "--config"),
) -> None:
    """Start the local HTTP server."""
    import uvicorn

    from cti_triage.server import create_app

    app_config = _load_config(config)
    fastapi_app = create_app(app_config)
    uvicorn.run(fastapi_app, host=host, port=port)


@app.command()
def watch(
    directory: str = typer.Option(None, "-d", "--dir", help="Watch directory"),
    interval: int = typer.Option(None, "--interval", help="Polling interval in seconds"),
    config: Path = typer.Option(None, "-c", "--config"),
) -> None:
    """Watch a directory and process newly added local files."""
    import asyncio

    from cti_triage.watch import DirectoryWatcher

    app_config = _load_config(config)
    if directory:
        app_config.watch.watch_dir = directory
    if interval:
        app_config.watch.poll_interval_secs = interval
    app_config.watch.enabled = True

    watcher = DirectoryWatcher(app_config)
    asyncio.run(watcher.run_loop())


@app.command()
def sn0int(
    action: str = typer.Argument(..., help="Action: select|run|export|all"),
    target: str = typer.Option(None, "-t", "--target", help="Entity or module target"),
    binary: str = typer.Option(None, "--binary", help="sn0int binary path"),
    workspace: Path = typer.Option(None, "--workspace"),
    format: str = typer.Option("table", "-o", "--format"),
    config: Path = typer.Option(None, "-c", "--config"),
) -> None:
    """Experimental: run sn0int locally and route results through triage."""
    from cti_triage.sn0int_runner import Sn0intRunner

    app_config = _load_config(config)
    runner = Sn0intRunner(binary=binary or "sn0int", workspace=workspace)

    if not runner.is_available():
        typer.echo("sn0int is not installed or not available on PATH.", err=True)
        typer.echo("install: https://github.com/kpcyrd/sn0int", err=True)
        raise typer.Exit(1)

    if action == "select":
        entity = target or "domains"
        typer.echo(f"sn0int select {entity} ...", err=True)
        raw_result = runner.select_and_parse(entity)
    elif action == "run":
        if not target:
            typer.echo("module name is required: --target <module>", err=True)
            raise typer.Exit(1)
        typer.echo(f"sn0int run -m {target} ...", err=True)
        raw_result = runner.run_module_and_parse(target)
    elif action == "export":
        typer.echo("sn0int export ...", err=True)
        raw_result = runner.export_and_parse()
    elif action == "all":
        typer.echo("sn0int: selecting all supported entity types ...", err=True)
        raw_result = runner.select_all_types()
    else:
        typer.echo(f"unsupported action: {action}", err=True)
        raise typer.Exit(1)

    if not raw_result.items and raw_result.errors:
        for err in raw_result.errors:
            typer.echo(f"error: {err.input_hint} - {err.error}", err=True)
        raise typer.Exit(1)

    typer.echo(
        f"sn0int: collected {len(raw_result.items)} IoCs (errors {len(raw_result.errors)})",
        err=True,
    )

    json_data = json_mod.dumps([
        {
            "value": ioc.raw_value,
            "type": ioc.suggested_type.name if ioc.suggested_type else "",
            "source": ioc.source.source_type,
            "tags": ioc.tags,
        }
        for ioc in raw_result.items
    ])

    pipeline = Pipeline(app_config)
    output = pipeline.run([(StdinInput(text=json_data), "json")])

    renderer = select_renderer(format, None, app_config)
    typer.echo(renderer.render(output))


@app.command()
def collect(
    target: str = typer.Argument(..., help="Collection target seed (domain, ip, email)"),
    target_type: str = typer.Option("domain", "--type", help="Seed type"),
    collector: list[str] = typer.Option(["manual"], "--collector", help="Core collectors: manual|internal-seed|passive-import|directory. Experimental: sn0int|misp|opencti"),
    feed_dir: Path = typer.Option(Path("fixtures"), "--feed-dir", help="Local feed directory for the directory collector"),
    passive_root: Path = typer.Option(Path("fixtures"), "--passive-root", help="Local passive import root"),
    format: str = typer.Option("table", "-o", "--format"),
    audience: str = typer.Option(None, "--audience"),
    config: Path = typer.Option(None, "-c", "--config"),
) -> None:
    """Collect local data through core or experimental adapters and run triage."""
    app_config = _load_config(config)
    registry = AdapterRegistry([
        ManualSeedCollector(),
        InternalSeedCollector(),
        PassiveImportCollector(passive_root),
        DirectoryFeedCollector(feed_dir),
        Sn0intCollector(),
        MispCollector(),
        OpenCtiCollector(),
    ])
    request = CollectionRequest(target=target, target_type=target_type)
    selected = set(collector)
    result = registry.collect(request, enabled=selected)

    inputs = [(item.ingest_input, item.parser_hint) for item in result.items]
    if not inputs:
        for err in result.errors:
            typer.echo(f"{err.adapter}: {err.message}", err=True)
        raise typer.Exit(1)

    pipeline = Pipeline(app_config)
    output = pipeline.run(inputs)
    renderer = select_renderer(format, audience, app_config)
    typer.echo(renderer.render(output))


@app.command("assess-domain")
def assess_domain(
    domain: str | None = typer.Argument(None, help="Company domain seed to assess"),
    config: Path = typer.Option(None, "-c", "--config", help="Config file path"),
    env_file: Path | None = typer.Option(None, "--env-file", help="Optional .env file to load for this run only. No .env file is auto-loaded by default."),
    format: str = typer.Option("markdown", "-o", "--format", help="Output format: markdown|json"),
    min_ioc_score: float = typer.Option(40.0, "--min-ioc-score", help="Minimum candidate score to include in the report"),
    evidence_files: list[Path] = typer.Option(None, "--evidence-file", help="Local JSON or CSV evidence files with employee-domain emails, credentials, sessions, or tokens tied to the company domain"),
    employee_directory: Path = typer.Option(None, "--employee-directory", help="Optional local CSV with email,name,department,role,status,criticality for employee identity matching"),
    enrich: list[str] = typer.Option(None, "--enrich", help="Optional API enrichment provider(s): github [implemented], securitytrails [implemented], urlscan|hibp|shodan|censys [planned]. APIs remain opt-in and non-fatal."),
    api_key_env: list[str] = typer.Option(None, "--api-key-env", help="Override provider key env names as provider=ENV_VAR, for example github=GITHUB_TOKEN"),
    save: bool = typer.Option(False, "--save", help="Save the generated exposure report to local history"),
    history_db: Path = typer.Option(None, "--history-db", help="Optional SQLite path for exposure history"),
    passive_root: Path | None = typer.Option(None, "--passive-root", help="Optional directory containing local passive files such as Amass text, Subfinder JSONL, or certificate-derived JSON"),
    live_probe: bool = typer.Option(False, "--live-probe", help="Optionally validate discovered assets with local snapshots or direct HTTP probing"),
    authorized_domains: Path | None = typer.Option(None, "--authorized-domains", help="Optional allowlist file for external calls. One domain per line; supports explicit wildcard entries like *.example.com."),
    probe_timeout: float = typer.Option(4.0, "--probe-timeout", help="Timeout in seconds for each live probe request"),
    probe_limit: int = typer.Option(8, "--probe-limit", help="Maximum discovered assets to probe"),
    wizard: bool = typer.Option(False, "--wizard", help="Run an interactive wizard for assess-domain"),
) -> None:
    """Generate a local employee exposure triage and internal exposure assessment from a company domain seed."""
    if wizard:
        plan = _build_wizard_plan(
            seed_domain=domain,
            config=config,
            env_file=env_file,
            format=format,
            min_ioc_score=min_ioc_score,
            evidence_files=evidence_files,
            employee_directory=employee_directory,
            enrich=enrich,
            api_key_env=api_key_env,
            save=save,
            history_db=history_db,
            passive_root=passive_root,
            live_probe=live_probe,
            probe_timeout=probe_timeout,
            probe_limit=probe_limit,
            authorized_domains=authorized_domains,
        )
    else:
        if not domain:
            typer.echo("company domain seed is required unless --wizard is used.", err=True)
            raise typer.Exit(1)
        plan = AssessDomainPlan(
            domain=domain,
            config=config,
            env_file=env_file,
            format=format,
            min_ioc_score=min_ioc_score,
            evidence_files=list(evidence_files or []),
            employee_directory=employee_directory,
            enrich=list(enrich or []),
            api_key_env=list(api_key_env or []),
            save=save,
            history_db=history_db,
            passive_root=passive_root,
            live_probe=live_probe,
            probe_timeout=probe_timeout,
            probe_limit=probe_limit,
            authorized_domains=authorized_domains,
        )
    result = _build_assess_domain_result(plan)
    _emit_assess_domain_result(result)


@app.command("assess-domain-wizard")
def assess_domain_wizard(
    config: Path = typer.Option(None, "-c", "--config", help="Config file path"),
    env_file: Path | None = typer.Option(None, "--env-file", help="Optional .env file to load for this run only"),
    format: str = typer.Option("markdown", "-o", "--format", help="Default output format for the wizard"),
    min_ioc_score: float = typer.Option(40.0, "--min-ioc-score", help="Minimum candidate score to include in the report"),
    authorized_domains: Path | None = typer.Option(None, "--authorized-domains", help="Optional allowlist file for external calls"),
    probe_timeout: float = typer.Option(4.0, "--probe-timeout", help="Timeout in seconds for each live probe request"),
    probe_limit: int = typer.Option(8, "--probe-limit", help="Maximum discovered assets to probe"),
) -> None:
    """Run an interactive wizard for the assess-domain workflow."""
    plan = _build_wizard_plan(
        seed_domain=None,
        config=config,
        env_file=env_file,
        format=format,
        min_ioc_score=min_ioc_score,
        evidence_files=None,
        employee_directory=None,
        enrich=None,
        api_key_env=None,
        save=False,
        history_db=None,
        passive_root=Path("fixtures"),
        live_probe=False,
        probe_timeout=probe_timeout,
        probe_limit=probe_limit,
        authorized_domains=authorized_domains,
    )
    result = _build_assess_domain_result(plan)
    _emit_assess_domain_result(result)


@app.command()
def baseline(
    domain: list[str] = typer.Option(None, "--domain", help="Domain seed"),
    ip: list[str] = typer.Option(None, "--ip", help="IP seed"),
    email: list[str] = typer.Option(None, "--email", help="Email seed"),
    org_name: list[str] = typer.Option(None, "--org-name", help="Organization name seed"),
    brand_name: list[str] = typer.Option(None, "--brand-name", help="Brand name seed"),
    format: str = typer.Option("markdown", "-o", "--format", help="Output format: markdown|json"),
) -> None:
    """Generate a non-assertive baseline report from user-supplied seeds only."""
    try:
        request = SeedBaselineRequest(
            domain=domain or [],
            ip=ip or [],
            email=email or [],
            org_name=org_name or [],
            brand_name=brand_name or [],
        )
    except Exception as exc:
        typer.echo(f"baseline seed error: {exc}", err=True)
        raise typer.Exit(1)

    report = build_seed_baseline_report(request)
    if format == "json":
        typer.echo(json_mod.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2))
        return
    if format in ("markdown", "md"):
        typer.echo(BaselineMarkdownRenderer().render(report))
        return
    typer.echo(f"unsupported baseline output format: {format}", err=True)
    raise typer.Exit(1)


@app.command("import-dir")
def import_dir(
    root: Path = typer.Argument(..., help="Local export file or directory"),
    target: str = typer.Option(None, "--target", help="Optional filename target filter"),
    recursive: bool = typer.Option(False, "--recursive", help="Scan subdirectories"),
    max_files: int = typer.Option(100, "--max-files", help="Maximum supported files to triage"),
    max_file_size_mb: int = typer.Option(50, "--max-file-size-mb", help="Maximum size per local file"),
    config: Path = typer.Option(None, "-c", "--config", help="Config file path"),
    format: str = typer.Option("json", "-o", "--format", help="Output format: json|markdown"),
) -> None:
    """Summarize local CTI/OSINT exports without external collection."""
    app_config = _load_config(config)
    try:
        report = build_local_import_report(
            root=root,
            config=app_config,
            target=target,
            recursive=recursive,
            max_files=max_files,
            max_file_size_bytes=max_file_size_mb * 1024 * 1024,
        )
    except Exception as exc:
        typer.echo(f"local import error: {exc}", err=True)
        raise typer.Exit(1)

    if format == "json":
        typer.echo(json_mod.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2))
        return
    if format in ("markdown", "md"):
        typer.echo(LocalImportMarkdownRenderer().render(report))
        return
    typer.echo(f"unsupported import output format: {format}", err=True)
    raise typer.Exit(1)


@app.command()
def exposure(
    target: str = typer.Argument(..., help="Target domain for the exposure report"),
    files: list[Path] = typer.Option(None, "-f", "--file", help="Exposure evidence JSON/CSV files"),
    ioc_files: list[Path] = typer.Option(None, "--ioc-file", help="IoC files to fold into exposure evidence"),
    parser: str = typer.Option(None, "--parser", help="IoC parser hint: csv|json|stdin|stix|misp|sn0int|otx"),
    min_ioc_score: float = typer.Option(40.0, "--min-ioc-score", help="Minimum IoC score to include in the report"),
    config: Path = typer.Option(None, "-c", "--config", help="IoC triage config file"),
    format: str = typer.Option("markdown", "-o", "--format", help="Output format: markdown|json"),
    save: bool = typer.Option(False, "--save", help="Save the generated exposure report to local history"),
    history_db: Path = typer.Option(None, "--history-db", help="Optional SQLite path for exposure history"),
) -> None:
    """Generate a local exposure report for a target domain."""
    from cti_triage.exposure.ioc_bridge import evidence_from_pipeline_output
    from cti_triage.exposure.parser import parse_exposure_files, parse_exposure_text
    from cti_triage.exposure.report import build_exposure_report

    evidence = []
    app_config = _load_config(config)

    if files:
        evidence.extend(parse_exposure_files(files, target))

    if ioc_files:
        pipeline = Pipeline(app_config)
        inputs = []
        for file_path in ioc_files:
            if not file_path.exists():
                typer.echo(f"IoC file not found: {file_path}", err=True)
                raise typer.Exit(1)
            inputs.append((FileInput(path=file_path), parser))
        output = pipeline.run(inputs)
        evidence.extend(evidence_from_pipeline_output(target, output, min_ioc_score))

    if not evidence and not files and not ioc_files:
        text = sys.stdin.read()
        if not text.strip():
            typer.echo("input is empty. Provide -f files or pipe evidence JSON/CSV through stdin.", err=True)
            raise typer.Exit(1)
        evidence = parse_exposure_text(text, target)

    report = build_exposure_report(target, evidence)
    history_id = None
    if save:
        history = ExposureHistory(_exposure_history_path(app_config, history_db))
        try:
            history_id = history.save(report)
        finally:
            history.close()

    if format == "json":
        payload = report.model_dump(mode="json")
        if history_id:
            payload["history_id"] = history_id
            payload["saved"] = True
        typer.echo(json_mod.dumps(payload, ensure_ascii=False, indent=2))
        return
    if format not in ("markdown", "md"):
        typer.echo(f"unsupported exposure output format: {format}", err=True)
        raise typer.Exit(1)
    rendered = ExposureMarkdownRenderer().render(report)
    if history_id:
        rendered = f"{rendered}\n\nSaved report ID: {history_id}"
    typer.echo(rendered)


@app.command("exposure-history")
def exposure_history(
    action: str = typer.Argument(..., help="Action: list|show|diff"),
    first_id: str | None = typer.Argument(None, help="Report ID for show, or old report ID for diff"),
    second_id: str | None = typer.Argument(None, help="New report ID for diff"),
    config: Path = typer.Option(None, "-c", "--config", help="Config file path"),
    history_db: Path = typer.Option(None, "--history-db", help="Optional SQLite path for exposure history"),
    target: str = typer.Option(None, "--target", help="Optional target filter for list"),
    limit: int = typer.Option(20, "--limit", help="Maximum list rows"),
    format: str = typer.Option("json", "-o", "--format", help="Output format: json|markdown"),
) -> None:
    """Inspect locally saved exposure report history."""
    app_config = _load_config(config)
    history = ExposureHistory(_exposure_history_path(app_config, history_db))
    try:
        if action == "list":
            items = [vars(item) for item in history.list(target, limit)]
            typer.echo(json_mod.dumps({"items": items}, ensure_ascii=False, indent=2))
            return
        if action == "show":
            if not first_id or second_id:
                typer.echo("show requires exactly one report ID.", err=True)
                raise typer.Exit(1)
            record = history.get(first_id)
            if record is None:
                typer.echo(f"report not found: {first_id}", err=True)
                raise typer.Exit(1)
            if format in ("markdown", "md"):
                typer.echo(record.markdown)
                return
            typer.echo(json_mod.dumps({
                "summary": vars(record.summary),
                "report": record.report,
                "markdown": record.markdown,
            }, ensure_ascii=False, indent=2))
            return
        if action == "diff":
            if not first_id or not second_id:
                typer.echo("diff requires exactly two report IDs.", err=True)
                raise typer.Exit(1)
            old_record = history.get(first_id)
            new_record = history.get(second_id)
            if old_record is None or new_record is None:
                typer.echo("one or both report IDs were not found.", err=True)
                raise typer.Exit(1)
            typer.echo(json_mod.dumps({
                "old_summary": vars(old_record.summary),
                "new_summary": vars(new_record.summary),
                "diff": diff_exposure_reports(old_record.report, new_record.report),
            }, ensure_ascii=False, indent=2))
            return
        typer.echo(f"unsupported history action: {action}", err=True)
        raise typer.Exit(1)
    finally:
        history.close()
