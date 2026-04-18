# License And Dependency Policy

This document defines how CTI Triage should handle external tools, APIs, licensing, and commercial-readiness boundaries.

CTI Triage is a **standalone local-first CTI and OSINT triage workbench**.

It is designed to work without paid API dependencies by default, while remaining extensible through opt-in APIs and external tool imports.

## Product Boundary

The product is strongest when it behaves like this:

- local-first by default
- standalone for core demo and beta workflows
- extensible through imports, runners, and opt-in APIs
- explicit about source provenance, cost, and claim strength

It should not become:

- a broad crawler
- a dark web scraper
- an API-limit bypass tool
- a random wrapper around unrelated tools
- a product that bundles large external codebases unnecessarily

## Commercial Integration Model

Use this order of preference:

1. local evidence and local file import
2. external open-source runner or export import
3. official API provider as opt-in enrichment
4. planned only until there is a clear product reason

This is the commercial-safe default because:

- local and open-source import paths work without paid API access
- official APIs remain BYOK and opt-in
- provider failures remain non-fatal
- provider budgets and in-run cache control cost and operator surprise

## License Posture

General posture:

- MIT and Apache-style tools can generally be used commercially with attribution and license notice
- GPL and AGPL tools should not be bundled or linked into a proprietary core without legal review
- prefer `runner` or `import` boundaries for copyleft tools
- do not copy large external codebases into this project
- keep [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for bundled or distributed components when packaging requires it

The working notice list for currently referenced open-source tools is maintained in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Use that file as the distribution-oriented companion to this policy and to the code-level source registry.

If the project is not bundled and is only used through:

- local export import
- external binary execution
- user-provided API keys

the commercial posture is usually safer than embedding or redistributing upstream code.

## API Dependency Strategy

Current API strategy:

- local and open-source import works without paid API access
- official APIs are opt-in enrichment only
- BYOK is the default commercial model
- provider failures are non-fatal
- provider budget and cache controls are required
- raw API keys are never stored in config, reports, history, or logs
- API limits must not be bypassed through scraping or unauthorized collection

This means the product can be sold as:

- standalone for local-first triage
- extensible for customers who already have API subscriptions

It should not be sold as:

- dependent on a mandatory paid API stack
- equivalent to a dark web monitoring platform

## Current Source Policy

The code-level registry in [cti_triage/source_registry.py](cti_triage/source_registry.py) is the current source of truth for source posture.

For distribution and attribution posture, pair it with [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The key commercial-readiness fields are:

- `integration_type`
- `implementation_status`
- `license_risk`
- `commercial_use_posture`
- `api_cost_posture`
- `max_claim_level`

## Source Posture Summary

| Source | integration mode | license risk | commercial use posture | API cost posture |
|---|---|---|---|---|
| internal-seed | import-style internal generator | low | `safe_to_import` | `free` |
| Subfinder | runner | medium | `safe_to_run_external`, `avoid_bundling` | `free` |
| Amass | runner | medium | `safe_to_run_external`, `avoid_bundling` | `free` |
| CT / certificate | import | low | `safe_to_import` | `free_with_limits` |
| SpiderFoot CSV | runner/import | medium | `safe_to_run_external`, `avoid_bundling`, `legal_review_required` | `free` |
| sn0int | runner | medium | `safe_to_run_external`, `avoid_bundling`, `legal_review_required` | `free` |
| GitHub | API | low | `legal_review_required` | `customer_key_required`, `free_with_limits` |
| SecurityTrails | API | low | `legal_review_required` | `customer_key_required`, `paid` |
| MISP-style local JSON | import | medium | `safe_to_import`, `legal_review_required` | `free` |
| urlscan | planned API | low | `legal_review_required` | `customer_key_required`, `free_with_limits` |
| HIBP | planned API | low | `legal_review_required` | `customer_key_required`, `paid` |
| Shodan | planned API | low | `legal_review_required` | `customer_key_required`, `paid` |
| Censys | planned API | low | `legal_review_required` | `customer_key_required`, `paid` |
| VirusTotal | planned API | low | `legal_review_required` | `customer_key_required`, `paid` |
| OpenCTI export | planned import | medium | `safe_to_import`, `legal_review_required` | `free` |
| SpiderFoot JSON | planned import | medium | `safe_to_import`, `avoid_bundling`, `legal_review_required` | `free` |
| CloakQuest3r | planned | unknown | `legal_review_required`, `avoid_bundling` | `unknown` |
| CloudRip | planned | unknown | `legal_review_required`, `avoid_bundling` | `unknown` |

## Source Sufficiency

Current implemented sources are enough for:

- demo-complete and beta-complete employee and internal exposure triage
- local-first domain assessment
- open-source assisted passive discovery
- narrow opt-in API enrichment
- evidence-backed employee exposure when real supporting evidence exists

Current implemented sources are **not** enough to claim:

- Luminar-level dark web coverage
- instant messaging and underground marketplace coverage
- broad enterprise leak monitoring
- universal threat-intel or CTI-platform replacement

If that level of coverage is needed later, a Luminar-style or other enterprise feed can be added as an **optional source provider**, not as the default product identity.

## Coverage And Claim Semantics

Source coverage should be described in tiers:

- `baseline`
  - internal-seed only
- `open_source_enriched`
  - external open-source or local import sources contributed
- `api_enriched`
  - opt-in API providers contributed
- `enterprise_feed_enriched`
  - reserved for future enterprise feed integrations

Current default caveat:

- `No dark web/IM enterprise feed configured`

This caveat should remain visible so the product does not overclaim monitoring breadth.

## Commercial Positioning

Honest claim:

`standalone local-first CTI/OSINT triage workbench for employee exposure and internal access surface prioritization`

Also honest:

- standalone by default
- extensible through imports, runners, and BYOK APIs
- not dependent on a hosted SaaS backend

Not honest:

- instant dark web coverage
- marketplace or messaging coverage by default
- universal crawler
- full CTI platform
