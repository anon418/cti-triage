# Coverage Positioning

CTI Triage is a standalone local-first CTI/OSINT triage workbench.

Its value is not that it owns every data source.
Its value is that it can take domain seeds, open-source findings, optional API enrichment, and local evidence, then normalize them into one evidence model, reduce noise, prioritize internal access surfaces and employee-linked exposure, and produce clear reports and history.

This document explains what the current product can claim now, what it cannot claim without higher-tier feeds, and how to position the product honestly against Luminar-level coverage.

## Coverage Tiers

### Tier 0: seed/local-only

Examples:

- `internal-seed`
- local-only deterministic candidate generation

What it provides:

- estimated internal access surface candidates
- estimated employee-domain identity candidates
- deterministic domain-first starting point

What it does not provide:

- passive confirmation
- exposed-service coverage
- employee breach confirmation
- dark web, instant messaging, or marketplace coverage

Safe claim level:

- `estimated candidate`

### Tier 1: open-source imports

Examples:

- Subfinder
- Amass
- CT / certificate-derived inputs
- SpiderFoot exports
- sn0int outputs
- CloakQuest3r
- CloudRip

What it provides:

- broader passive discovery for subdomains and internal access surfaces
- externally observed candidate coverage from analyst-run or imported open-source outputs
- useful beta-level domain and surface triage without requiring paid SaaS

What it does not provide by itself:

- strong employee breach claims
- dark web / Telegram / marketplace coverage
- broad exposed-service search at internet scale

Safe claim level:

- `externally observed candidate`

### Tier 2: opt-in official APIs

Examples:

- GitHub
- SecurityTrails
- urlscan
- HIBP
- Shodan
- Censys
- VirusTotal
- OTX

What it provides:

- broader third-party observed context
- more realistic domain-only discovery when the user has customer-managed keys
- selective enrichment for code exposure, passive subdomain observation, or exposed-service context

What it does not provide by itself:

- confirmed compromise
- automatic employee exposure without real supporting evidence
- enterprise dark web / instant messaging / stealer log coverage

Safe claim level:

- `api-enriched observed candidate`

### Tier 3: CTI platform/export

Examples:

- MISP exports
- OpenCTI exports
- customer CTI exports

What it provides:

- customer-owned intelligence context
- structured import from analyst workflows or existing CTI platforms
- better continuity between intelligence operations and employee/internal exposure triage

What it does not provide by itself:

- live collection coverage
- enterprise feed breadth
- automatic proof of current exploitation

Safe claim level:

- usually `externally observed candidate`
- stronger claim only if the imported evidence itself contains real supporting context

### Tier 4: enterprise feed providers

Examples:

- Luminar
- dark web feed providers
- stealer log providers
- ransomware leak site providers
- instant messaging monitoring providers

What it provides:

- broader breach and leak marketplace coverage
- higher-tier dark web and instant messaging visibility
- stronger employee exposure support when licensed and legally authorized

What it does not automatically provide:

- sound prioritization
- internal access surface scoring
- clean executive reporting
- deterministic local evidence handling

Those remain CTI Triage product responsibilities.

## Standalone Positioning

CTI Triage works standalone without Luminar.

Current standalone/open-source coverage is enough for:

- demo and beta domain assessment
- internal access surface triage
- passive subdomain and hostname review
- employee exposure triage when the user has real local evidence
- evidence-based reporting and history

Current standalone/open-source coverage is not enough to claim:

- Luminar-level dark web coverage
- instant messaging coverage
- marketplace coverage
- stealer log coverage
- ransomware leak site coverage
- enterprise breach intelligence breadth

Luminar or other enterprise feed providers can become optional source providers later, but they are not required for the current standalone product to be useful.

## Source Sufficiency Guidance

### Subdomain and internal access surface discovery

For beta positioning, the following is acceptable:

- Tier 1 open-source imports
- plus SecurityTrails when the customer opts in

This is enough to support useful domain-driven internal surface prioritization.

### Employee breach exposure

For stronger employee breach claims, one of the following is needed:

- HIBP
- enterprise feed provider
- customer-owned evidence with real supporting context

Without that, the product should stay conservative and avoid overclaiming employee breach coverage.

### Dark web / Telegram / marketplace coverage

This requires:

- enterprise feed provider
- or an equivalent licensed provider with explicit authorization and terms support

Open-source imports and basic APIs are not enough for this claim.

### Exposed service coverage

For stronger exposed-service coverage, the product needs:

- Shodan
- Censys
- or an equivalent read-only exposed-service provider

Without that, the product can still prioritize likely internal access surfaces, but should not imply full internet-wide exposed-service coverage.

## Recommended Report Wording

When no enterprise feed is configured, the report should say:

`No enterprise dark web / instant messaging feed configured. Results are based on open-source imports, optional APIs, and local evidence.`

That wording is intentionally conservative.
It helps management understand that the product is already useful while preventing Luminar-level overclaiming.

## Product Positioning Against Luminar

CTI Triage should be positioned as:

- a standalone local-first CTI/OSINT triage workbench
- an employee exposure triage and internal access surface prioritization layer
- a normalization, noise-reduction, and reporting product

It should not be positioned as:

- a Luminar replacement
- a universal dark web collector
- a real-time instant messaging monitor
- a marketplace coverage platform
- a universal crawler

## Why The Product Still Matters Without Enterprise Feeds

Even without Tier 4 feeds, CTI Triage still solves an important problem:

- many teams already have seeds, exports, passive discovery outputs, local evidence, or customer CTI exports
- those inputs are noisy and hard to turn into a decision-ready report
- the product makes them usable, explainable, and repeatable

That is the core value:

- source registry
- evidence schema
- noise reduction
- surface taxonomy
- employee and internal exposure scoring
- report generation
- history and diff

## Implementation Notes

The code-level source registry in [cti_triage/source_registry.py](cti_triage/source_registry.py) should carry a `coverage_tier` per source.

The `assess-domain` output should continue to:

- show `sources_used`
- show `sources_configured_but_not_run`
- show `planned_sources`
- show max claim levels per source family
- show a coverage gap warning when enterprise feeds are not configured

This keeps the product honest while still making the current standalone pipeline feel complete and usable.
