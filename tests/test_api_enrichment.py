from __future__ import annotations

import json
import socket
from io import BytesIO
from unittest.mock import patch
from urllib.error import HTTPError

from cti_triage.adapters.api_enrichment import (
    ApiEnrichmentCoordinator,
    GitHubCodeSearchProvider,
    SecurityTrailsSubdomainProvider,
)
from cti_triage.types.config import ApiConfig


def test_github_code_search_provider_normalizes_findings():
    payload = {
        "items": [
            {
                "html_url": "https://github.com/example/repo/blob/main/config.env",
                "path": "config.env",
                "repository": {
                    "full_name": "example/repo",
                    "html_url": "https://github.com/example/repo",
                },
                "text_matches": [
                    {
                        "fragment": "vpn-admin@dbins.co.kr\nVPN_URL=https://vpn.dbins.co.kr/login\napi_key=ghp_TESTVALUE123456",
                    }
                ],
            }
        ]
    }

    provider = GitHubCodeSearchProvider(token="test-token", timeout_secs=1.0)
    with patch.object(provider, "_search_query", return_value=payload):
        result = provider.collect("dbins.co.kr")

    assert result.status == "ok"
    assert len(result.evidence) >= 1
    item = result.evidence[0]
    assert item.source_name == "github_code_search"
    assert item.source_category.value == "github"
    assert item.affected_identity == "vpn-admin@dbins.co.kr"
    assert item.affected_asset == "https://vpn.dbins.co.kr/login"
    assert item.masked_secret is not None
    assert item.secret_value is not None
    assert item.metadata["discovery_tier"] == "api_enriched"
    assert item.metadata["source_family"] == "GitHub Code Search"
    assert item.metadata["api_provider"] == "github"
    assert item.metadata["surface_class"] in {"remote_access", "gateway_portal", "identity_auth", "admin_management", "mail_collaboration", "vdi_rdp", ""}
    assert isinstance(item.metadata["surface_detection_signals"], list)
    assert "company_domain_identity_observation" in item.metadata["employee_evidence_schema_observations"]
    assert "internal_url_observation" in item.metadata["employee_evidence_schema_observations"]
    assert "secret_like_context" in item.metadata["employee_evidence_schema_observations"]
    assert "source_code_exposure" in item.metadata["employee_evidence_schema_observations"]
    assert "ghp_TESTVALUE123456" not in item.metadata["github_fragment_excerpt"]


def test_github_code_search_provider_caches_duplicate_queries():
    payload = {"items": []}
    provider = GitHubCodeSearchProvider(token="test-token", timeout_secs=1.0)
    response_bytes = json.dumps(payload).encode("utf-8")

    class _FakeResponse:
        status = 200

        def __enter__(self):
            self._stream = BytesIO(response_bytes)
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self):
            return self._stream.read()

    with patch("cti_triage.adapters.api_enrichment._github_queries", return_value=['"dbins.co.kr"', '"dbins.co.kr"']):
        with patch("cti_triage.adapters.api_enrichment.urlopen", return_value=_FakeResponse()) as mocked_open:
            result = provider.collect("dbins.co.kr")

    assert result.status == "ok"
    assert result.queries_executed == 1
    assert result.cache_hits == 1
    assert mocked_open.call_count == 1


def test_github_code_search_provider_timeout_is_non_fatal():
    provider = GitHubCodeSearchProvider(token="test-token", timeout_secs=1.0)
    with patch.object(provider, "_search_query", side_effect=socket.timeout()):
        result = provider.collect("dbins.co.kr")

    assert result.status == "timeout"
    assert result.warning is not None


def test_github_code_search_provider_unauthorized_is_non_fatal():
    provider = GitHubCodeSearchProvider(token="test-token", timeout_secs=1.0)
    error = HTTPError("https://api.github.com/search/code", 401, "Unauthorized", {}, None)
    with patch.object(provider, "_search_query", side_effect=error):
        result = provider.collect("dbins.co.kr")

    assert result.status == "unauthorized"
    assert result.warning is not None


def test_api_enrichment_coordinator_missing_github_key_is_non_fatal():
    config = ApiConfig(enabled=False)
    coordinator = ApiEnrichmentCoordinator(config, {"github": "GITHUB_TOKEN"})
    result = coordinator.run("dbins.co.kr", ["github"])

    assert result.evidence == []
    assert result.statuses[0].provider == "github"
    assert result.statuses[0].status == "missing_key"
    assert result.statuses[0].key_status == "missing"
    assert result.statuses[0].warning is not None


def test_securitytrails_provider_normalizes_surface_candidates():
    payload = {
        "subdomains": ["vpn", "sso", "admin", "cdn", "mail", "random"],
        "records": 6,
    }
    provider = SecurityTrailsSubdomainProvider(api_key="test-key", timeout_secs=1.0)
    with patch.object(provider, "_fetch_subdomains", return_value=payload):
        result = provider.collect("dbins.co.kr")

    assert result.status == "ok"
    assert len(result.evidence) == 4
    assets = {item.affected_asset for item in result.evidence}
    assert "vpn.dbins.co.kr" in assets
    assert "sso.dbins.co.kr" in assets
    assert "admin.dbins.co.kr" in assets
    assert "mail.dbins.co.kr" in assets
    item = next(item for item in result.evidence if item.affected_asset == "vpn.dbins.co.kr")
    assert item.source_name == "securitytrails_subdomains"
    assert item.metadata["discovery_tier"] == "api_enriched"
    assert item.metadata["source_family"] == "SecurityTrails"
    assert item.metadata["api_provider"] == "securitytrails"
    assert item.metadata["employee_evidence_schema_observations"] == ["internal_url_observation"]
    assert item.metadata["known_employee"] is False
    assert item.metadata["surface_class"] in {"remote_access", "identity_auth", "admin_management", "mail_collaboration"}
    assert isinstance(item.metadata["surface_detection_signals"], list)


def test_securitytrails_provider_caches_domain_lookup():
    payload = {"subdomains": ["vpn"], "records": 1}
    response_bytes = json.dumps(payload).encode("utf-8")
    provider = SecurityTrailsSubdomainProvider(api_key="test-key", timeout_secs=1.0)

    class _FakeResponse:
        def __enter__(self):
            self._stream = BytesIO(response_bytes)
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self):
            return self._stream.read()

    with patch("cti_triage.adapters.api_enrichment.urlopen", return_value=_FakeResponse()) as mocked_open:
        first = provider.collect("dbins.co.kr")
        second = provider.collect("dbins.co.kr")

    assert first.status == "ok"
    assert second.status == "ok"
    assert mocked_open.call_count == 1


def test_securitytrails_provider_unauthorized_is_non_fatal():
    provider = SecurityTrailsSubdomainProvider(api_key="test-key", timeout_secs=1.0)
    error = HTTPError("https://api.securitytrails.com/v1/domain/dbins.co.kr/subdomains", 401, "Unauthorized", {}, None)
    with patch.object(provider, "_fetch_subdomains", side_effect=error):
        result = provider.collect("dbins.co.kr")

    assert result.status == "unauthorized"
    assert result.warning is not None


def test_api_enrichment_coordinator_marks_planned_provider_without_evidence():
    config = ApiConfig(enabled=False)
    coordinator = ApiEnrichmentCoordinator(config)
    result = coordinator.run("dbins.co.kr", ["urlscan"])

    assert result.evidence == []
    assert result.statuses[0].provider == "urlscan"
    assert result.statuses[0].implementation_stage == "planned"
    assert result.statuses[0].status == "planned_not_implemented"
