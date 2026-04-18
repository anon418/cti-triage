"""Opt-in API enrichment boundaries for local-first assessments."""

from __future__ import annotations

import json
import os
import re
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from cti_triage.exposure.redact import mask_secret
from cti_triage.exposure.scoring import score_evidence
from cti_triage.surface_taxonomy import detect_surface, surface_label, summarize_surface_signals
from cti_triage.types.config import ApiConfig, ApiProviderConfig
from cti_triage.types.exposure import EvidenceType, ExposureEvidence, SourceCategory

_INTERNAL_SURFACE_TERMS = (
    "login",
    "auth",
    "id",
    "okta",
    "adfs",
    "vpn",
    "citrix",
    "mail",
    "owa",
    "admin",
    "portal",
    "gateway",
    "workspace",
    "rdweb",
)
_SECRET_TERMS = ("token", "api_key", "secret", "password", "access_key")
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(token|api[_-]?key|secret|password|access[_-]?key)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{6,})"
)


@dataclass(frozen=True)
class ApiProviderDescriptor:
    provider: str
    display_name: str
    implementation_stage: str
    default_env: str | None
    expected_output_level: str


_PROVIDER_CATALOG: dict[str, ApiProviderDescriptor] = {
    "github": ApiProviderDescriptor(
        provider="github",
        display_name="GitHub Code Search",
        implementation_stage="implemented",
        default_env="GITHUB_TOKEN",
        expected_output_level="Can add API-enriched public code findings. Does not claim confirmed leak automatically.",
    ),
    "securitytrails": ApiProviderDescriptor(
        provider="securitytrails",
        display_name="SecurityTrails",
        implementation_stage="implemented",
        default_env="SECURITYTRAILS_API_KEY",
        expected_output_level="Can add API-enriched subdomain and access-surface candidates. Does not create employee exposure on its own.",
    ),
    "urlscan": ApiProviderDescriptor(
        provider="urlscan",
        display_name="urlscan",
        implementation_stage="planned",
        default_env="URLSCAN_API_KEY",
        expected_output_level="Planned only. No evidence is created today.",
    ),
    "hibp": ApiProviderDescriptor(
        provider="hibp",
        display_name="HIBP",
        implementation_stage="planned",
        default_env="HIBP_API_KEY",
        expected_output_level="Planned only. No evidence is created today.",
    ),
    "shodan": ApiProviderDescriptor(
        provider="shodan",
        display_name="Shodan",
        implementation_stage="planned",
        default_env="SHODAN_API_KEY",
        expected_output_level="Planned only. No evidence is created today.",
    ),
    "censys": ApiProviderDescriptor(
        provider="censys",
        display_name="Censys",
        implementation_stage="planned",
        default_env="CENSYS_API_ID",
        expected_output_level="Planned only. No evidence is created today.",
    ),
}

SUPPORTED_API_PROVIDERS = tuple(_PROVIDER_CATALOG.keys())


def get_api_provider_catalog() -> dict[str, ApiProviderDescriptor]:
    return dict(_PROVIDER_CATALOG)


@dataclass
class ApiProviderStatus:
    provider: str
    display_name: str
    requested: bool
    enabled: bool
    api_key_env: str | None
    key_available: bool | None
    key_status: str
    implemented: bool
    implementation_stage: str
    status: str
    evidence_count: int = 0
    max_queries_per_domain: int | None = None
    max_results: int | None = None
    queries_planned: int = 0
    queries_executed: int = 0
    cache_hits: int = 0
    results_returned: int = 0
    expected_output_level: str | None = None
    warning: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "display_name": self.display_name,
            "requested": self.requested,
            "enabled": self.enabled,
            "api_key_env": self.api_key_env,
            "key_available": self.key_available,
            "key_status": self.key_status,
            "implemented": self.implemented,
            "implementation_stage": self.implementation_stage,
            "status": self.status,
            "evidence_count": self.evidence_count,
            "max_queries_per_domain": self.max_queries_per_domain,
            "max_results": self.max_results,
            "queries_planned": self.queries_planned,
            "queries_executed": self.queries_executed,
            "cache_hits": self.cache_hits,
            "results_returned": self.results_returned,
            "expected_output_level": self.expected_output_level,
            "warning": self.warning,
        }


@dataclass
class ApiEnrichmentResult:
    statuses: list[ApiProviderStatus] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    evidence: list[ExposureEvidence] = field(default_factory=list)
    provenance_label: str = "api_enriched"
    source_label: str = "third_party_observed"

    def to_dict(self) -> dict[str, Any]:
        total_queries_executed = sum(status.queries_executed for status in self.statuses)
        total_queries_planned = sum(status.queries_planned for status in self.statuses)
        total_cache_hits = sum(status.cache_hits for status in self.statuses)
        total_results = sum(status.results_returned for status in self.statuses)
        return {
            "enabled": bool(self.statuses),
            "provenance_label": self.provenance_label,
            "source_label": self.source_label,
            "warnings": self.warnings,
            "evidence_count": len(self.evidence),
            "budget_summary": {
                "queries_planned": total_queries_planned,
                "queries_executed": total_queries_executed,
                "cache_hits": total_cache_hits,
                "results_returned": total_results,
            },
            "providers": [status.to_dict() for status in self.statuses],
        }


@dataclass
class _ProviderExecutionResult:
    status: str
    evidence: list[ExposureEvidence] = field(default_factory=list)
    warning: str | None = None
    queries_planned: int = 0
    queries_executed: int = 0
    cache_hits: int = 0
    results_returned: int = 0


class GitHubCodeSearchProvider:
    """Opt-in public GitHub code search enrichment."""

    def __init__(
        self,
        token: str,
        timeout_secs: float = 5.0,
        max_queries_per_domain: int = 8,
        max_results: int = 5,
    ) -> None:
        self.token = token
        self.timeout_secs = timeout_secs
        self.max_queries_per_domain = max(1, int(max_queries_per_domain))
        self.max_results = max(1, int(max_results))
        self._query_cache: dict[str, dict[str, Any]] = {}

    def collect(self, domain: str) -> _ProviderExecutionResult:
        queries = _github_queries(domain)
        planned_queries = queries[: self.max_queries_per_domain]
        queries_executed = 0
        cache_hits = 0
        try:
            evidence: list[ExposureEvidence] = []
            for query in planned_queries:
                if query in self._query_cache:
                    cache_hits += 1
                else:
                    queries_executed += 1
                payload = self._search_query(query)
                evidence.extend(_github_payload_to_evidence(domain, query, payload))
            deduped = _dedupe_evidence(evidence)[: self.max_results]
            return _ProviderExecutionResult(
                status="ok",
                evidence=deduped,
                queries_planned=len(planned_queries),
                queries_executed=queries_executed,
                cache_hits=cache_hits,
                results_returned=len(deduped),
            )
        except HTTPError as exc:
            if exc.code == 401:
                return _ProviderExecutionResult(
                    status="unauthorized",
                    warning="GitHub API rejected the token with HTTP 401. Continuing with local assessment only.",
                    queries_planned=len(planned_queries),
                    queries_executed=queries_executed or 1,
                    cache_hits=cache_hits,
                )
            if exc.code == 403:
                return _ProviderExecutionResult(
                    status="rate_limited",
                    warning="GitHub API returned HTTP 403, which may indicate quota, rate limit, or access restrictions. Continuing with local assessment only.",
                    queries_planned=len(planned_queries),
                    queries_executed=queries_executed or 1,
                    cache_hits=cache_hits,
                )
            if exc.code == 429:
                return _ProviderExecutionResult(
                    status="rate_limited",
                    warning="GitHub API returned HTTP 429 rate limiting. Continuing with local assessment only.",
                    queries_planned=len(planned_queries),
                    queries_executed=queries_executed or 1,
                    cache_hits=cache_hits,
                )
            return _ProviderExecutionResult(
                status="http_error",
                warning=f"GitHub API returned HTTP {exc.code}. Continuing with local assessment only.",
                queries_planned=len(planned_queries),
                queries_executed=queries_executed or 1,
                cache_hits=cache_hits,
            )
        except socket.timeout:
            return _ProviderExecutionResult(
                status="timeout",
                warning="GitHub API request timed out. Continuing with local assessment only.",
                queries_planned=len(planned_queries),
                queries_executed=queries_executed or 1,
                cache_hits=cache_hits,
            )
        except URLError as exc:
            return _ProviderExecutionResult(
                status="network_error",
                warning=f"GitHub API network error: {exc.reason}. Continuing with local assessment only.",
                queries_planned=len(planned_queries),
                queries_executed=queries_executed or 1,
                cache_hits=cache_hits,
            )
        except Exception as exc:  # pragma: no cover - defensive path
            return _ProviderExecutionResult(
                status="error",
                warning=f"GitHub enrichment failed: {exc}. Continuing with local assessment only.",
                queries_planned=len(planned_queries),
                queries_executed=queries_executed,
                cache_hits=cache_hits,
            )

    def _search_query(self, query: str) -> dict[str, Any]:
        cached = self._query_cache.get(query)
        if cached is not None:
            return cached
        request = Request(
            f"https://api.github.com/search/code?q={quote(query)}&per_page={self.max_results}",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github.text-match+json, application/vnd.github+json",
                "User-Agent": "cti-triage-github-enrichment/0.1",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urlopen(request, timeout=self.timeout_secs) as response:
            payload = json.loads(response.read().decode("utf-8"))
        self._query_cache[query] = payload
        return payload


class SecurityTrailsSubdomainProvider:
    """Opt-in SecurityTrails subdomain enrichment for domain-first discovery."""

    def __init__(
        self,
        api_key: str,
        timeout_secs: float = 5.0,
        max_queries_per_domain: int = 1,
        max_results: int = 10,
    ) -> None:
        self.api_key = api_key
        self.timeout_secs = timeout_secs
        self.max_queries_per_domain = max(1, int(max_queries_per_domain))
        self.max_results = max(1, int(max_results))
        self._cache: dict[str, dict[str, Any]] = {}

    def collect(self, domain: str) -> _ProviderExecutionResult:
        queries_planned = 1
        try:
            payload = self._fetch_subdomains(domain)
            evidence = _securitytrails_payload_to_evidence(domain, payload, self.max_results)
            deduped = _dedupe_evidence(evidence)[: self.max_results]
            return _ProviderExecutionResult(
                status="ok",
                evidence=deduped,
                queries_planned=queries_planned,
                queries_executed=1,
                cache_hits=0,
                results_returned=len(deduped),
            )
        except HTTPError as exc:
            if exc.code == 401:
                return _ProviderExecutionResult(
                    status="unauthorized",
                    warning="SecurityTrails API rejected the key with HTTP 401. Continuing with local assessment only.",
                    queries_planned=queries_planned,
                    queries_executed=1,
                )
            if exc.code == 403:
                return _ProviderExecutionResult(
                    status="forbidden",
                    warning="SecurityTrails API returned HTTP 403, which may indicate quota, rate limit, or access restrictions. Continuing with local assessment only.",
                    queries_planned=queries_planned,
                    queries_executed=1,
                )
            if exc.code == 429:
                return _ProviderExecutionResult(
                    status="rate_limited",
                    warning="SecurityTrails API returned HTTP 429 rate limiting. Continuing with local assessment only.",
                    queries_planned=queries_planned,
                    queries_executed=1,
                )
            return _ProviderExecutionResult(
                status="http_error",
                warning=f"SecurityTrails API returned HTTP {exc.code}. Continuing with local assessment only.",
                queries_planned=queries_planned,
                queries_executed=1,
            )
        except socket.timeout:
            return _ProviderExecutionResult(
                status="timeout",
                warning="SecurityTrails API request timed out. Continuing with local assessment only.",
                queries_planned=queries_planned,
                queries_executed=1,
            )
        except URLError as exc:
            return _ProviderExecutionResult(
                status="network_error",
                warning=f"SecurityTrails API network error: {exc.reason}. Continuing with local assessment only.",
                queries_planned=queries_planned,
                queries_executed=1,
            )
        except Exception as exc:  # pragma: no cover - defensive path
            return _ProviderExecutionResult(
                status="error",
                warning=f"SecurityTrails enrichment failed: {exc}. Continuing with local assessment only.",
                queries_planned=queries_planned,
                queries_executed=1,
            )

    def _fetch_subdomains(self, domain: str) -> dict[str, Any]:
        normalized = domain.strip().lower().rstrip(".")
        cached = self._cache.get(normalized)
        if cached is not None:
            return cached
        request = Request(
            f"https://api.securitytrails.com/v1/domain/{quote(normalized)}/subdomains",
            headers={
                "APIKEY": self.api_key,
                "Accept": "application/json",
                "User-Agent": "cti-triage-securitytrails-enrichment/0.1",
            },
        )
        with urlopen(request, timeout=self.timeout_secs) as response:
            payload = json.loads(response.read().decode("utf-8"))
        self._cache[normalized] = payload
        return payload


class ApiEnrichmentCoordinator:
    """Resolves opt-in API enrichment intent without making APIs mandatory."""

    def __init__(self, config: ApiConfig, env_overrides: dict[str, str] | None = None) -> None:
        self.config = config
        self.env_overrides = env_overrides or {}

    def run(self, domain: str, requested: list[str] | None = None) -> ApiEnrichmentResult:
        normalized_requested = [item.strip().lower() for item in (requested or []) if item and item.strip()]
        result = ApiEnrichmentResult()
        selected = normalized_requested or self._configured_providers()
        if not selected:
            return result

        for provider in selected:
            descriptor = _PROVIDER_CATALOG.get(provider)
            if descriptor is None:
                warning = f"API enrichment provider '{provider}' is not recognized. Continuing with local-only assessment."
                result.warnings.append(warning)
                result.statuses.append(
                    ApiProviderStatus(
                        provider=provider,
                        display_name=provider,
                        requested=provider in normalized_requested,
                        enabled=False,
                        api_key_env=None,
                        key_available=False,
                        key_status="not_applicable",
                        implemented=False,
                        implementation_stage="unsupported",
                        status="unsupported",
                        max_queries_per_domain=None,
                        max_results=None,
                        warning=warning,
                    )
                )
                continue

            provider_config = self._provider_config(provider)
            explicit_request = provider in normalized_requested
            effective_enabled = bool((self.config.enabled and provider_config and provider_config.enabled) or explicit_request)
            key_env = self.env_overrides.get(provider) or getattr(provider_config, "api_key_env", None) or descriptor.default_env
            key_available = bool(key_env and os.getenv(key_env))
            key_status = "available" if key_available else ("missing" if key_env else "missing_env_name")

            if descriptor.implementation_stage == "planned":
                warning = f"{descriptor.display_name} is planned but not implemented yet. Continuing with local assessment only."
                result.warnings.append(warning)
                result.statuses.append(
                    ApiProviderStatus(
                        provider=provider,
                        display_name=descriptor.display_name,
                        requested=explicit_request,
                        enabled=effective_enabled,
                        api_key_env=key_env,
                        key_available=key_available,
                        key_status=key_status,
                        implemented=False,
                        implementation_stage="planned",
                        status="planned_not_implemented",
                        max_queries_per_domain=getattr(provider_config, "max_queries_per_domain", None),
                        max_results=getattr(provider_config, "max_results", None),
                        expected_output_level=descriptor.expected_output_level,
                        warning=warning,
                    )
                )
                continue

            if not effective_enabled:
                result.statuses.append(
                    ApiProviderStatus(
                        provider=provider,
                        display_name=descriptor.display_name,
                        requested=explicit_request,
                        enabled=False,
                        api_key_env=key_env,
                        key_available=key_available,
                        key_status=key_status,
                        implemented=descriptor.implementation_stage == "implemented",
                        implementation_stage=descriptor.implementation_stage,
                        status="disabled",
                        max_queries_per_domain=getattr(provider_config, "max_queries_per_domain", None),
                        max_results=getattr(provider_config, "max_results", None),
                        expected_output_level=descriptor.expected_output_level,
                    )
                )
                continue

            if not key_env:
                warning = (
                    f"API enrichment for '{provider}' was requested, but no environment variable name is configured. "
                    "Continuing with local-only assessment."
                )
                result.warnings.append(warning)
                result.statuses.append(
                    ApiProviderStatus(
                        provider=provider,
                        display_name=descriptor.display_name,
                        requested=explicit_request,
                        enabled=True,
                        api_key_env=None,
                        key_available=False,
                        key_status="missing_env_name",
                        implemented=descriptor.implementation_stage == "implemented",
                        implementation_stage=descriptor.implementation_stage,
                        status="missing_key_env",
                        max_queries_per_domain=getattr(provider_config, "max_queries_per_domain", None),
                        max_results=getattr(provider_config, "max_results", None),
                        expected_output_level=descriptor.expected_output_level,
                        warning=warning,
                    )
                )
                continue

            if not key_available:
                warning = (
                    f"API enrichment for '{provider}' was requested, but the environment variable '{key_env}' is not set. "
                    "Continuing with local-only assessment."
                )
                result.warnings.append(warning)
                result.statuses.append(
                    ApiProviderStatus(
                        provider=provider,
                        display_name=descriptor.display_name,
                        requested=explicit_request,
                        enabled=True,
                        api_key_env=key_env,
                        key_available=False,
                        key_status="missing",
                        implemented=descriptor.implementation_stage == "implemented",
                        implementation_stage=descriptor.implementation_stage,
                        status="missing_key",
                        max_queries_per_domain=getattr(provider_config, "max_queries_per_domain", None),
                        max_results=getattr(provider_config, "max_results", None),
                        expected_output_level=descriptor.expected_output_level,
                        warning=warning,
                    )
                )
                continue

            if descriptor.implementation_stage == "stub":
                warning = (
                    f"API enrichment for '{provider}' is configured, but the provider boundary is still a stub. "
                    "Continuing with local-only assessment."
                )
                result.warnings.append(warning)
                result.statuses.append(
                    ApiProviderStatus(
                        provider=provider,
                        display_name=descriptor.display_name,
                        requested=explicit_request,
                        enabled=True,
                        api_key_env=key_env,
                        key_available=True,
                        key_status="available",
                        implemented=False,
                        implementation_stage="stub",
                        status="not_implemented",
                        max_queries_per_domain=getattr(provider_config, "max_queries_per_domain", None),
                        max_results=getattr(provider_config, "max_results", None),
                        expected_output_level=descriptor.expected_output_level,
                        warning=warning,
                    )
                )
                continue

            execution = self._run_provider(provider, domain, os.getenv(key_env, ""), provider_config)
            if execution.warning:
                result.warnings.append(execution.warning)
            result.evidence.extend(execution.evidence)
            result.statuses.append(
                ApiProviderStatus(
                    provider=provider,
                    display_name=descriptor.display_name,
                    requested=explicit_request,
                    enabled=True,
                    api_key_env=key_env,
                    key_available=True,
                    key_status="available",
                    implemented=True,
                    implementation_stage="implemented",
                    status=execution.status,
                    evidence_count=len(execution.evidence),
                    max_queries_per_domain=getattr(provider_config, "max_queries_per_domain", None),
                    max_results=getattr(provider_config, "max_results", None),
                    queries_planned=execution.queries_planned,
                    queries_executed=execution.queries_executed,
                    cache_hits=execution.cache_hits,
                    results_returned=execution.results_returned,
                    expected_output_level=descriptor.expected_output_level,
                    warning=execution.warning,
                )
            )
        return result

    def _configured_providers(self) -> list[str]:
        if not self.config.enabled:
            return []
        configured: list[str] = []
        for provider, descriptor in _PROVIDER_CATALOG.items():
            provider_config = self._provider_config(provider)
            if provider_config and provider_config.enabled and descriptor.implementation_stage in {"implemented", "stub"}:
                configured.append(provider)
        return configured

    def _provider_config(self, provider: str) -> ApiProviderConfig | None:
        return getattr(self.config, provider, None)

    def _run_provider(
        self,
        provider: str,
        domain: str,
        token: str,
        provider_config: ApiProviderConfig | None,
    ) -> _ProviderExecutionResult:
        timeout = provider_config.timeout_secs if provider_config else self.config.request_timeout_secs
        max_queries = getattr(provider_config, "max_queries_per_domain", 8)
        max_results = getattr(provider_config, "max_results", 5)
        if provider == "github":
            return GitHubCodeSearchProvider(
                token=token,
                timeout_secs=timeout,
                max_queries_per_domain=max_queries,
                max_results=max_results,
            ).collect(domain)
        if provider == "securitytrails":
            return SecurityTrailsSubdomainProvider(
                api_key=token,
                timeout_secs=timeout,
                max_queries_per_domain=max_queries,
                max_results=max_results,
            ).collect(domain)
        return _ProviderExecutionResult(
            status="not_implemented",
            warning=f"Provider '{provider}' is not implemented yet. Continuing with local assessment only.",
        )


def _github_queries(domain: str) -> list[str]:
    normalized_domain = domain.strip().lower().rstrip(".")
    queries = [
        f'"{normalized_domain}"',
        f'"@{normalized_domain}"',
    ]
    for term in _INTERNAL_SURFACE_TERMS:
        queries.append(f'"{normalized_domain}" "{term}"')
    for term in _SECRET_TERMS:
        queries.append(f'"@{normalized_domain}" "{term}"')
        queries.append(f'"{normalized_domain}" "{term}"')
    deduped: list[str] = []
    seen = set()
    for query in queries:
        if query in seen:
            continue
        seen.add(query)
        deduped.append(query)
    return deduped


def _github_payload_to_evidence(domain: str, query: str, payload: dict[str, Any]) -> list[ExposureEvidence]:
    items = payload.get("items")
    if not isinstance(items, list):
        return []

    evidence: list[ExposureEvidence] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        fragments = _github_fragments(item)
        for fragment in fragments:
            built = _github_fragment_to_evidence(domain, query, item, fragment)
            if built is not None:
                evidence.append(score_evidence(built))
    return evidence


def _securitytrails_payload_to_evidence(domain: str, payload: dict[str, Any], max_results: int) -> list[ExposureEvidence]:
    subdomains = payload.get("subdomains")
    if not isinstance(subdomains, list):
        return []

    records = payload.get("records")
    record_count = int(records) if isinstance(records, int) else len(subdomains)
    evidence: list[ExposureEvidence] = []
    for subdomain in subdomains[:max_results]:
        label = str(subdomain).strip().lower().strip(".")
        if not label:
            continue
        fqdn = f"{label}.{domain.strip().lower().rstrip('.')}"
        record_match = next(
            (item for item in payload.get("records", []) if isinstance(item, dict) and str(item.get("hostname", "") or "").strip().lower() == fqdn),
            None,
        ) if isinstance(payload.get("records"), list) else None
        surface_class, signals = detect_surface(value=fqdn, provider_metadata=record_match or {"hostname": fqdn, "provider": "securitytrails"})
        if not surface_class:
            continue
        description = (
            f"API-enriched observed candidate from SecurityTrails for {fqdn}. "
            f"It matched the {surface_label(surface_class)} surface class via {summarize_surface_signals(signals, limit=2)}. "
            "Validate asset ownership and external exposure before escalating."
        )
        evidence.append(
            score_evidence(
                ExposureEvidence(
                    evidence_type=EvidenceType.EXPOSED_SERVICE,
                    target_domain=domain,
                    affected_asset=fqdn,
                    source_category=SourceCategory.OSINT,
                    source_name="securitytrails_subdomains",
                    confidence=0.58,
                    legality_flag="review_required",
                    tags=["api_enriched", "securitytrails", surface_class],
                    title=f"{fqdn} from SecurityTrails",
                    description=description,
                    metadata={
                        "discovery_tier": "api_enriched",
                        "source_family": "SecurityTrails",
                        "source_summary": "opt-in API enrichment (SecurityTrails subdomains)",
                        "api_provider": "securitytrails",
                        "api_observation_type": "third_party_observed",
                        "securitytrails_record_count": record_count,
                        "employee_evidence_schema_observations": ["internal_url_observation"],
                        "known_employee": False,
                        "company_domain_identity": False,
                        "surface_class": surface_class,
                        "surface_detection_signals": signals,
                    },
                )
            )
        )
    return evidence


def _github_fragments(item: dict[str, Any]) -> list[str]:
    fragments: list[str] = []
    for match in item.get("text_matches", []) or []:
        if not isinstance(match, dict):
            continue
        fragment = str(match.get("fragment", "") or "").strip()
        if fragment:
            fragments.append(fragment)
    return fragments


def _github_fragment_to_evidence(
    domain: str,
    query: str,
    item: dict[str, Any],
    fragment: str,
) -> ExposureEvidence | None:
    identity = _extract_company_domain_email(fragment, domain)
    asset = _extract_internal_asset(fragment, domain)
    secret_type, secret_value = _extract_secret_context(fragment)

    if not identity and not asset and not secret_value:
        return None

    observation_types = _github_observation_types(identity, asset, secret_type)
    evidence_type = EvidenceType.SOURCE_CODE_EXPOSURE if secret_value or identity else EvidenceType.EXPOSED_SERVICE
    confidence = 0.62 if secret_value else (0.56 if identity or asset else 0.5)
    repo = item.get("repository") if isinstance(item.get("repository"), dict) else {}
    repo_name = str(repo.get("full_name", "") or "").strip()
    source_url = str(item.get("html_url", "") or repo.get("html_url", "") or "").strip() or None
    masked_secret = mask_secret(secret_value) if secret_value else None
    masked_fragment = _mask_fragment(fragment, secret_value, masked_secret)
    surface_terms = sorted({term for term in _INTERNAL_SURFACE_TERMS if term in masked_fragment.lower()})
    surface_class, signals = detect_surface(
        value=asset,
        github_context=masked_fragment,
        provider_metadata={"path": str(item.get("path", "") or "").strip(), "repository": repo_name},
        tags=surface_terms,
    )
    description = _github_description(identity, asset, secret_type, surface_terms, surface_class, signals)

    return ExposureEvidence(
        evidence_type=evidence_type,
        target_domain=domain,
        affected_asset=asset,
        affected_identity=identity,
        secret_type=secret_type,
        secret_value=secret_value,
        masked_secret=masked_secret,
        source_category=SourceCategory.GITHUB,
        source_name="github_code_search",
        source_url=source_url,
        confidence=confidence,
        legality_flag="review_required",
        tags=["api_enriched", "github", "github_code_search"] + ([surface_class] if surface_class else []),
        title=_github_title(identity, asset, repo_name),
        description=description,
        metadata={
            "discovery_tier": "api_enriched",
            "source_family": "GitHub Code Search",
            "source_summary": "opt-in API enrichment (GitHub Code Search)",
            "api_provider": "github",
            "api_observation_type": "third_party_observed",
            "employee_evidence_schema_observations": observation_types,
            "github_query": query,
            "github_repository": repo_name,
            "github_path": str(item.get("path", "") or "").strip(),
            "github_fragment_excerpt": masked_fragment,
            "company_domain_identity": bool(identity),
            "github_match_reason": _github_match_reason(identity, asset, secret_type),
            "known_employee": False,
            "surface_class": surface_class or "",
            "surface_detection_signals": signals,
        },
    )


def _extract_company_domain_email(fragment: str, domain: str) -> str | None:
    pattern = re.compile(rf"(?i)\b[A-Z0-9._%+\-]+@{re.escape(domain)}\b")
    match = pattern.search(fragment)
    return match.group(0).lower() if match else None


def _extract_internal_asset(fragment: str, domain: str) -> str | None:
    url_pattern = re.compile(rf"(?i)\bhttps?://[^\s'\"<>]*{re.escape(domain)}[^\s'\"<>]*")
    host_pattern = re.compile(rf"(?i)\b[a-z0-9._-]+\.{re.escape(domain)}\b")
    url_match = url_pattern.search(fragment)
    if url_match:
        candidate = url_match.group(0).rstrip(".,);]")
        if any(term in candidate.lower() for term in _INTERNAL_SURFACE_TERMS):
            return candidate
    host_match = host_pattern.search(fragment)
    if host_match:
        candidate = host_match.group(0).rstrip(".,);]")
        if any(term in candidate.lower() for term in _INTERNAL_SURFACE_TERMS):
            return candidate
    return None


def _extract_secret_context(fragment: str) -> tuple[str | None, str | None]:
    match = _SECRET_ASSIGNMENT_RE.search(fragment)
    if not match:
        return None, None
    secret_type = match.group(1).lower().replace("-", "_")
    if secret_type == "apikey":
        secret_type = "api_key"
    return secret_type, match.group(2)


def _mask_fragment(fragment: str, secret_value: str | None, masked_secret: str | None) -> str:
    text = fragment.strip()
    if secret_value and masked_secret:
        text = text.replace(secret_value, masked_secret)
    return text[:240]


def _github_match_reason(identity: str | None, asset: str | None, secret_type: str | None) -> str:
    reasons: list[str] = []
    if identity:
        reasons.append("company-domain identity")
    if asset:
        reasons.append("internal URL or surface reference")
    if secret_type:
        reasons.append(f"{secret_type} context")
    return ", ".join(reasons) if reasons else "public code search context"


def _github_observation_types(identity: str | None, asset: str | None, secret_type: str | None) -> list[str]:
    observations: list[str] = []
    if identity:
        observations.append("company_domain_identity_observation")
    if asset:
        observations.append("internal_url_observation")
    if secret_type:
        observations.append("secret_like_context")
    if secret_type or identity:
        observations.append("source_code_exposure")
    return observations


def _github_description(
    identity: str | None,
    asset: str | None,
    secret_type: str | None,
    surface_terms: list[str],
    surface_class: str | None,
    signals: list[dict[str, str]],
) -> str:
    parts = ["API-enriched observed candidate from public GitHub code search."]
    if identity:
        parts.append(f"It references company-domain identity {identity}.")
    if asset:
        parts.append(f"It also references internal surface {asset}.")
    if surface_class:
        parts.append(f"The matched surface class is {surface_label(surface_class)}.")
    if secret_type:
        parts.append(f"Secret-like {secret_type} context was observed in the matched code fragment.")
    elif signals:
        parts.append(f"Detection signals include {summarize_surface_signals(signals, limit=2)}.")
    elif surface_terms:
        parts.append(f"Matched surface terms include {', '.join(surface_terms[:4])}.")
    parts.append("Validate ownership and exposure before escalating this as employee exposure.")
    return " ".join(parts)


def _github_title(identity: str | None, asset: str | None, repo_name: str) -> str:
    target = identity or asset or "GitHub code search finding"
    if repo_name:
        return f"{target} in {repo_name}"
    return str(target)


def _dedupe_evidence(evidence: list[ExposureEvidence]) -> list[ExposureEvidence]:
    deduped: list[ExposureEvidence] = []
    seen: set[tuple[str, str, str, str]] = set()
    for item in evidence:
        key = (
            (item.source_url or "").strip().lower(),
            (item.affected_identity or "").strip().lower(),
            (item.affected_asset or "").strip().lower(),
            (item.masked_secret or "").strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped
