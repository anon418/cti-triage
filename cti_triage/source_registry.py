"""Central source registry for assess-domain coverage and product messaging."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SourceRegistryEntry:
    source_name: str
    source_family: str
    coverage_tier: str
    integration_type: str
    implementation_status: str
    license_risk: str
    commercial_use_posture: tuple[str, ...]
    api_cost_posture: tuple[str, ...]
    requires_api_key: bool
    cost_profile: str
    output_format: str
    max_claim_level: str
    legal_caveat: str
    product_role: str
    display_name: str
    aliases: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "source_name": self.source_name,
            "display_name": self.display_name,
            "source_family": self.source_family,
            "coverage_tier": self.coverage_tier,
            "integration_type": self.integration_type,
            "implementation_status": self.implementation_status,
            "license_risk": self.license_risk,
            "commercial_use_posture": list(self.commercial_use_posture),
            "api_cost_posture": list(self.api_cost_posture),
            "requires_api_key": self.requires_api_key,
            "cost_profile": self.cost_profile,
            "output_format": self.output_format,
            "max_claim_level": self.max_claim_level,
            "legal_caveat": self.legal_caveat,
            "product_role": self.product_role,
        }


_SOURCE_REGISTRY: dict[str, SourceRegistryEntry] = {
    "internal-seed": SourceRegistryEntry(
        source_name="internal-seed",
        display_name="Internal seed",
        source_family="internal_seed",
        coverage_tier="tier_0_seed_local_only",
        integration_type="runner_import",
        implementation_status="implemented",
        license_risk="low",
        commercial_use_posture=("safe_to_import",),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="generated seed candidates",
        max_claim_level="estimated_candidate",
        legal_caveat="Generated candidate discovery only. This is not exposure by itself.",
        product_role="Deterministic domain-first starting point for internal access surface and employee identity candidates.",
        aliases=("internal_seed", "internal-seed:", "estimated from domain seed"),
    ),
    "subfinder": SourceRegistryEntry(
        source_name="subfinder",
        display_name="Subfinder",
        source_family="subfinder",
        coverage_tier="tier_1_open_source_import",
        integration_type="runner_import",
        implementation_status="implemented",
        license_risk="medium",
        commercial_use_posture=("safe_to_run_external", "avoid_bundling"),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="JSONL",
        max_claim_level="passive_observed",
        legal_caveat="Use authorized passive collection only and preserve source context.",
        product_role="Passive subdomain discovery imported into assess-domain as externally observed candidates.",
        aliases=(),
    ),
    "amass": SourceRegistryEntry(
        source_name="amass",
        display_name="Amass",
        source_family="amass",
        coverage_tier="tier_1_open_source_import",
        integration_type="runner_import",
        implementation_status="implemented",
        license_risk="medium",
        commercial_use_posture=("safe_to_run_external", "avoid_bundling"),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="text",
        max_claim_level="passive_observed",
        legal_caveat="Active or expanded upstream use is outside CTI Triage and requires authorization.",
        product_role="Passive or analyst-generated subdomain discovery imported as externally observed candidates.",
        aliases=(),
    ),
    "certificate_transparency": SourceRegistryEntry(
        source_name="certificate_transparency",
        display_name="CT / certificate",
        source_family="certificate_transparency",
        coverage_tier="tier_1_open_source_import",
        integration_type="file_import",
        implementation_status="implemented",
        license_risk="low",
        commercial_use_posture=("safe_to_import",),
        api_cost_posture=("free_with_limits",),
        requires_api_key=False,
        cost_profile="low",
        output_format="JSON",
        max_claim_level="passive_observed",
        legal_caveat="Certificate-derived hostnames are passive observations and still require analyst review.",
        product_role="Certificate-derived host observations that improve domain-only internal surface discovery.",
        aliases=("ct", "certificate", "crtsh", "Certificate-derived discovery"),
    ),
    "spiderfoot": SourceRegistryEntry(
        source_name="spiderfoot",
        display_name="SpiderFoot CSV",
        source_family="spiderfoot",
        coverage_tier="tier_1_open_source_import",
        integration_type="runner_import",
        implementation_status="implemented",
        license_risk="medium",
        commercial_use_posture=("safe_to_run_external", "avoid_bundling", "legal_review_required"),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="CSV",
        max_claim_level="passive_observed",
        legal_caveat="Only import authorized exports. Upstream module legality varies by source and scope.",
        product_role="Open-source OSINT export import for domains, URLs, and employee-domain identities.",
        aliases=("SpiderFoot export", "spiderfoot csv"),
    ),
    "sn0int": SourceRegistryEntry(
        source_name="sn0int",
        display_name="sn0int",
        source_family="sn0int",
        coverage_tier="tier_1_open_source_import",
        integration_type="runner_import",
        implementation_status="implemented",
        license_risk="medium",
        commercial_use_posture=("safe_to_run_external", "avoid_bundling", "legal_review_required"),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="JSON export",
        max_claim_level="passive_observed",
        legal_caveat="Module behavior depends on upstream sources and operator authorization.",
        product_role="Analyst-driven OSINT runner and import boundary.",
        aliases=(),
    ),
    "github": SourceRegistryEntry(
        source_name="github",
        display_name="GitHub Code Search",
        source_family="github",
        coverage_tier="tier_2_opt_in_official_api",
        integration_type="api_provider",
        implementation_status="implemented",
        license_risk="low",
        commercial_use_posture=("legal_review_required",),
        api_cost_posture=("customer_key_required", "free_with_limits"),
        requires_api_key=True,
        cost_profile="medium",
        output_format="API JSON -> normalized evidence",
        max_claim_level="api_enriched",
        legal_caveat="Public code search only. Never store raw secrets or imply confirmed leak automatically.",
        product_role="Opt-in code-search enrichment for company-domain identities, internal URLs, and secret-like context.",
        aliases=("github_code_search", "GitHub Code Search"),
    ),
    "securitytrails": SourceRegistryEntry(
        source_name="securitytrails",
        display_name="SecurityTrails",
        source_family="securitytrails",
        coverage_tier="tier_2_opt_in_official_api",
        integration_type="api_provider",
        implementation_status="implemented",
        license_risk="low",
        commercial_use_posture=("legal_review_required",),
        api_cost_posture=("customer_key_required", "paid"),
        requires_api_key=True,
        cost_profile="medium",
        output_format="API JSON -> normalized surface candidates",
        max_claim_level="api_enriched",
        legal_caveat="Third-party observed subdomain enrichment only. Does not create employee exposure by itself.",
        product_role="Opt-in subdomain and access-surface enrichment for domain-only assessments.",
        aliases=("securitytrails_subdomains", "SecurityTrails"),
    ),
    "misp_local_json": SourceRegistryEntry(
        source_name="misp_local_json",
        display_name="MISP-style local JSON",
        source_family="misp",
        coverage_tier="tier_3_cti_platform_export",
        integration_type="file_import",
        implementation_status="partial",
        license_risk="medium",
        commercial_use_posture=("safe_to_import", "legal_review_required"),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="MISP event JSON",
        max_claim_level="passive_observed",
        legal_caveat="Respect sharing rules, sensitivity, and redistribution limits on exported events.",
        product_role="Local CTI export import path for structured observables and exposure-relevant context.",
        aliases=("misp", "MISP-style local JSON"),
    ),
    "urlscan": SourceRegistryEntry(
        source_name="urlscan",
        display_name="urlscan",
        source_family="urlscan",
        coverage_tier="tier_2_opt_in_official_api",
        integration_type="api_provider",
        implementation_status="planned",
        license_risk="low",
        commercial_use_posture=("legal_review_required",),
        api_cost_posture=("customer_key_required", "free_with_limits"),
        requires_api_key=True,
        cost_profile="medium",
        output_format="API JSON",
        max_claim_level="api_enriched",
        legal_caveat="Use public results only and do not turn the product into a crawler.",
        product_role="Planned public-web observation enrichment for login and portal context.",
        aliases=(),
    ),
    "hibp": SourceRegistryEntry(
        source_name="hibp",
        display_name="HIBP",
        source_family="hibp",
        coverage_tier="tier_2_opt_in_official_api",
        integration_type="api_provider",
        implementation_status="planned",
        license_risk="low",
        commercial_use_posture=("legal_review_required",),
        api_cost_posture=("customer_key_required", "paid"),
        requires_api_key=True,
        cost_profile="medium",
        output_format="API JSON",
        max_claim_level="evidence_backed_employee_exposure",
        legal_caveat="Privacy, consent, and product wording require strict review before use.",
        product_role="Planned identity-linked breach enrichment for employee exposure triage.",
        aliases=(),
    ),
    "shodan": SourceRegistryEntry(
        source_name="shodan",
        display_name="Shodan",
        source_family="shodan",
        coverage_tier="tier_2_opt_in_official_api",
        integration_type="api_provider",
        implementation_status="planned",
        license_risk="low",
        commercial_use_posture=("legal_review_required",),
        api_cost_posture=("customer_key_required", "paid"),
        requires_api_key=True,
        cost_profile="medium_to_high",
        output_format="API JSON",
        max_claim_level="api_enriched",
        legal_caveat="Read-only provider use only. Avoid broad ASM or breach claims.",
        product_role="Planned internet-exposed service enrichment for externally observed access surfaces.",
        aliases=(),
    ),
    "censys": SourceRegistryEntry(
        source_name="censys",
        display_name="Censys",
        source_family="censys",
        coverage_tier="tier_2_opt_in_official_api",
        integration_type="api_provider",
        implementation_status="planned",
        license_risk="low",
        commercial_use_posture=("legal_review_required",),
        api_cost_posture=("customer_key_required", "paid"),
        requires_api_key=True,
        cost_profile="medium_to_high",
        output_format="API JSON",
        max_claim_level="api_enriched",
        legal_caveat="Read-only provider use only. Avoid broad ASM or breach claims.",
        product_role="Planned certificate and infrastructure enrichment for domain-related surfaces.",
        aliases=(),
    ),
    "virustotal": SourceRegistryEntry(
        source_name="virustotal",
        display_name="VirusTotal",
        source_family="virustotal",
        coverage_tier="tier_2_opt_in_official_api",
        integration_type="api_provider",
        implementation_status="planned",
        license_risk="low",
        commercial_use_posture=("legal_review_required",),
        api_cost_posture=("customer_key_required", "paid"),
        requires_api_key=True,
        cost_profile="medium_to_high",
        output_format="API JSON",
        max_claim_level="api_enriched",
        legal_caveat="Avoid sending sensitive data by default and review redistribution restrictions.",
        product_role="Planned passive URL and domain context enrichment.",
        aliases=(),
    ),
    "opencti": SourceRegistryEntry(
        source_name="opencti",
        display_name="OpenCTI export",
        source_family="opencti",
        coverage_tier="tier_3_cti_platform_export",
        integration_type="file_import",
        implementation_status="planned",
        license_risk="medium",
        commercial_use_posture=("safe_to_import", "legal_review_required"),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="export or STIX-like JSON",
        max_claim_level="passive_observed",
        legal_caveat="Treat as customer export import, not a live connector by default.",
        product_role="Planned local knowledge-base export import path.",
        aliases=("OpenCTI export",),
    ),
    "spiderfoot_json": SourceRegistryEntry(
        source_name="spiderfoot_json",
        display_name="SpiderFoot JSON",
        source_family="spiderfoot",
        coverage_tier="tier_1_open_source_import",
        integration_type="file_import",
        implementation_status="planned",
        license_risk="medium",
        commercial_use_posture=("safe_to_import", "avoid_bundling", "legal_review_required"),
        api_cost_posture=("free",),
        requires_api_key=False,
        cost_profile="low",
        output_format="JSON export",
        max_claim_level="passive_observed",
        legal_caveat="Only import authorized exports and preserve upstream source context.",
        product_role="Planned richer SpiderFoot import path beyond the current CSV scope.",
        aliases=("SpiderFoot JSON",),
    ),
    "cloakquest3r": SourceRegistryEntry(
        source_name="cloakquest3r",
        display_name="CloakQuest3r",
        source_family="cloakquest3r",
        coverage_tier="tier_1_open_source_import",
        integration_type="planned",
        implementation_status="planned",
        license_risk="unknown",
        commercial_use_posture=("legal_review_required", "avoid_bundling"),
        api_cost_posture=("unknown",),
        requires_api_key=False,
        cost_profile="unknown",
        output_format="unknown",
        max_claim_level="passive_observed",
        legal_caveat="Upstream license, authorization scope, and product fit require review.",
        product_role="Planned evaluation only, not current product scope.",
        aliases=("CloakQuest3r",),
    ),
    "cloudrip": SourceRegistryEntry(
        source_name="cloudrip",
        display_name="CloudRip",
        source_family="cloudrip",
        coverage_tier="tier_1_open_source_import",
        integration_type="planned",
        implementation_status="planned",
        license_risk="unknown",
        commercial_use_posture=("legal_review_required", "avoid_bundling"),
        api_cost_posture=("unknown",),
        requires_api_key=False,
        cost_profile="unknown",
        output_format="unknown",
        max_claim_level="passive_observed",
        legal_caveat="Cloud enumeration and scope handling require explicit authorization review.",
        product_role="Planned evaluation only, not current product scope.",
        aliases=("CloudRip",),
    ),
}


def get_source_registry() -> dict[str, SourceRegistryEntry]:
    return dict(_SOURCE_REGISTRY)


def list_source_entries() -> list[SourceRegistryEntry]:
    return list(_SOURCE_REGISTRY.values())


def list_planned_source_entries() -> list[SourceRegistryEntry]:
    return [entry for entry in _SOURCE_REGISTRY.values() if entry.implementation_status == "planned"]


def resolve_source_entry(value: str | None) -> SourceRegistryEntry | None:
    if not value:
        return None
    normalized = value.strip().lower()
    if not normalized:
        return None
    for key, entry in _SOURCE_REGISTRY.items():
        if normalized == key:
            return entry
        if normalized == entry.source_family.lower():
            return entry
        if normalized == entry.display_name.lower():
            return entry
        if normalized.startswith(f"{key}:"):
            return entry
        for alias in entry.aliases:
            alias_normalized = alias.strip().lower()
            if normalized == alias_normalized or normalized.startswith(alias_normalized):
                return entry
    return None
