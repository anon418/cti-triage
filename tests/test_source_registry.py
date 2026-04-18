"""Source registry tests."""

from __future__ import annotations

from cti_triage.source_registry import list_planned_source_entries, resolve_source_entry


def test_source_registry_has_core_entries():
    internal_seed = resolve_source_entry("internal-seed")
    github = resolve_source_entry("github")
    assert internal_seed is not None
    assert resolve_source_entry("subfinder") is not None
    assert resolve_source_entry("amass") is not None
    assert resolve_source_entry("certificate_transparency") is not None
    assert resolve_source_entry("spiderfoot") is not None
    assert github is not None
    assert resolve_source_entry("securitytrails") is not None
    assert internal_seed.license_risk == "low"
    assert internal_seed.coverage_tier == "tier_0_seed_local_only"
    assert "safe_to_import" in internal_seed.commercial_use_posture
    assert github.coverage_tier == "tier_2_opt_in_official_api"
    assert "customer_key_required" in github.api_cost_posture


def test_source_registry_lists_planned_sources_without_marking_them_implemented():
    planned = {entry.source_name: entry for entry in list_planned_source_entries()}
    assert "urlscan" in planned
    assert "hibp" in planned
    assert planned["urlscan"].implementation_status == "planned"
    assert planned["urlscan"].license_risk == "low"
    assert planned["urlscan"].coverage_tier == "tier_2_opt_in_official_api"
