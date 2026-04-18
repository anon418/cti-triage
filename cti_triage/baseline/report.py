"""Build seed-only baseline reports without external collection."""

from __future__ import annotations

from cti_triage.types.baseline import (
    BaselineScopeItem,
    CollectionGap,
    RecommendedChannel,
    SeedBaselineReport,
    SeedBaselineRequest,
)


def build_seed_baseline_report(request: SeedBaselineRequest) -> SeedBaselineReport:
    seeds = request.seeds
    known_scope = [
        BaselineScopeItem(
            scope_type=seed.seed_type,
            value=seed.value,
            note=_scope_note(seed.seed_type),
        )
        for seed in seeds
    ]
    return SeedBaselineReport(
        seeds=seeds,
        known_scope=known_scope,
        collection_gaps=_collection_gaps(request),
        recommended_channels=_recommended_channels(request),
        non_assertive_summary=_summary(request),
        next_steps=[
            "Confirm the authorized scope before enabling any collection channel.",
            "Import existing exports first if available: MISP, OpenCTI, STIX, Shodan, GitHub, or CLI tool output.",
            "Keep confirmed evidence separate from collection gaps in any stakeholder report.",
        ],
    )


def _scope_note(seed_type: str) -> str:
    notes = {
        "domain": "User-supplied domain seed. No subdomains or exposures have been collected in this baseline.",
        "ip": "User-supplied IP seed. No port, service, or reputation lookup has been performed.",
        "email": "User-supplied email seed. No breach, mailbox, or identity exposure lookup has been performed.",
        "org_name": "User-supplied organization seed. No entity resolution or subsidiary discovery has been performed.",
        "brand_name": "User-supplied brand seed. No phishing, typosquat, or impersonation search has been performed.",
    }
    return notes.get(seed_type, "User-supplied seed. No external collection has been performed.")


def _collection_gaps(request: SeedBaselineRequest) -> list[CollectionGap]:
    gaps = [
        CollectionGap(
            category="credential_exposure",
            why_it_matters="Leaked accounts, passwords, cookies, and tokens usually require external evidence or customer-owned feeds.",
            recommended_channels=["MISP/OpenCTI export", "OTX/VirusTotal export", "manual evidence upload"],
        ),
        CollectionGap(
            category="attack_surface",
            why_it_matters="Subdomains, open services, and exposed panels cannot be asserted from a seed alone.",
            recommended_channels=["Amass/Subfinder output", "Shodan/Censys/SecurityTrails export", "ProjectDiscovery httpx output"],
        ),
        CollectionGap(
            category="phishing_and_impersonation",
            why_it_matters="Lookalike domains and brand abuse require passive DNS, domain registration, or URL scan evidence.",
            recommended_channels=["urlscan export", "GitHub search export", "manual evidence upload"],
        ),
        CollectionGap(
            category="source_code_exposure",
            why_it_matters="Repository or secret exposure must be verified from source-control search results or code scanning exports.",
            recommended_channels=["GitHub search export", "code scanning export", "manual evidence upload"],
        ),
    ]
    if request.email:
        gaps.append(
            CollectionGap(
                category="identity_context",
                why_it_matters="An email seed can identify a user or role, but compromise cannot be inferred without leak evidence.",
                recommended_channels=["credential leak evidence upload", "MISP/OpenCTI export"],
            )
        )
    return gaps


def _recommended_channels(request: SeedBaselineRequest) -> list[RecommendedChannel]:
    channels = [
        RecommendedChannel(
            name="local_export_import",
            purpose="Import analyst-approved CSV, JSON, STIX, MISP, OTX, or sn0int exports.",
            input_required="Local files or a local directory selected by the user.",
            network_access=False,
            output_mapping="RawIoC or ExposureEvidence",
            caution="Treat every file as untrusted input and preserve source context.",
        ),
        RecommendedChannel(
            name="cti_platform_export",
            purpose="Bring existing MISP/OpenCTI/STIX evidence into the local report workflow.",
            input_required="Exported event, bundle, or observable data.",
            network_access=False,
            output_mapping="RawIoC with optional ExposureEvidence",
            caution="Respect sharing group and redistribution restrictions.",
        ),
    ]
    if request.domain or request.org_name or request.brand_name:
        channels.extend([
            RecommendedChannel(
                name="passive_discovery_cli_output",
                purpose="Use user-run Amass, Subfinder, or sn0int output to expand authorized scope.",
                input_required="CLI JSON/stdout export generated outside CTI Triage.",
                network_access=False,
                output_mapping="Discovered asset or phishing-domain evidence",
                caution="Run upstream tools only on authorized scope and review each tool's source terms.",
            ),
            RecommendedChannel(
                name="source_exposure_export",
                purpose="Import GitHub or code scanning search results for source/secret exposure review.",
                input_required="Search results or code scanning export.",
                network_access=False,
                output_mapping="source_code_exposure evidence",
                caution="Do not display raw secrets in reports.",
            ),
        ])
    if request.domain or request.ip:
        channels.append(
            RecommendedChannel(
                name="attack_surface_export",
                purpose="Import Shodan, Censys, SecurityTrails, or ProjectDiscovery output for exposed service context.",
                input_required="CSV/JSON export or explicitly configured API result.",
                network_access=False,
                output_mapping="exposed_service evidence",
                caution="Review service terms, API quotas, and redistribution limits before enabling live connectors.",
            )
        )
    return channels


def _summary(request: SeedBaselineRequest) -> str:
    seed_count = len(request.seeds)
    return (
        f"This baseline was generated from {seed_count} user-supplied seed(s) only. "
        "No external API calls, network collection, LLM enrichment, or automated crawling were performed. "
        "The report does not assert compromise or exposure; it defines known scope, missing evidence categories, "
        "and safe opt-in channels that can be used to build a confirmed evidence set."
    )
