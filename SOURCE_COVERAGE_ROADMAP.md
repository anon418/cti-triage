# Source Coverage Roadmap

This document is the working source registry and roadmap for **CTI Triage** as a **local-first employee exposure triage / internal exposure intelligence workbench**.

It is not a roadmap for turning the product into:

- a generic CTI platform
- a broad crawler
- a dark web scraper
- a full ASM replacement

The goal of source coverage is to improve the existing workflow:

`domain -> internal-seed -> passive-import -> optional live-probe -> optional API enrichment -> optional employee evidence -> optional employee directory -> report/history`

Additional sources should improve one or more of these:

- higher-confidence internal access surface discovery
- stronger employee-evidence ingestion
- better repeated local analysis
- clearer analyst and executive reporting

## Source Registry

| Source | integration_type | implementation_status | license_note | requires_api_key | cost_profile | output_format | max_claim_level | legal_caveat |
|---|---|---|---|---|---|---|---|---|
| Subfinder | `runner_import` | implemented | review upstream license before bundling; import compatibility preferred | no inside CTI Triage | low inside CTI Triage; upstream source cost depends on analyst setup | JSONL | `passive_observed` | use authorized passive collection only |
| Amass | `runner_import` | implemented | review upstream license before bundling; import compatibility preferred | no inside CTI Triage | low inside CTI Triage; upstream passive/active choices are external | text | `passive_observed` | active use is outside CTI Triage and requires authorization |
| CT / certificate | `file_import` | implemented | certificate data source terms should be reviewed upstream | no | low | JSON | `passive_observed` | public certificate data still requires careful claim wording |
| SpiderFoot | `runner_import` | implemented in narrow CSV export scope | review upstream license before bundling; do not copy modules | no inside CTI Triage | low inside CTI Triage; upstream module cost varies | CSV today, JSON planned | `passive_observed` | import only authorized exports; upstream module legality varies |
| sn0int | `runner_import` | implemented | review upstream license before distribution; keep as external tool boundary | no inside CTI Triage | low inside CTI Triage; upstream sources vary | sn0int JSON export | `passive_observed` | module behavior varies by source and jurisdiction |
| CloakQuest3r | `planned` | planned | review upstream license before any integration decision | unknown | unknown | unknown | `passive_observed` at most unless stronger evidence exists | tool purpose and authorization scope require review |
| CloudRip | `planned` | planned | review upstream license before any integration decision | unknown | unknown | unknown | `passive_observed` at most unless stronger evidence exists | cloud enumeration use must stay authorized and scoped |
| GitHub | `api_provider` | implemented | governed by GitHub API terms; keep integration narrow | yes | medium; query and rate-limit budgeted | GitHub Code Search API JSON -> normalized evidence | `api_enriched` or real evidence only when supporting context exists | public code search only; never store raw secrets; not confirmed compromise |
| SecurityTrails | `api_provider` | implemented | governed by provider terms; no raw API data bundling | yes | medium; budgeted by query and results caps | API JSON -> normalized surface candidates | `api_enriched` | third-party observed surface discovery only |
| urlscan | `api_provider` | planned | review provider terms before implementation | likely yes | medium | API JSON | `api_enriched` | use public results only; do not turn into crawler behavior |
| HIBP | `api_provider` | planned | privacy, consent, and provider terms require review | yes | medium | API JSON | evidence-backed identity context only when supported | sensitive identity data requires strict wording and policy |
| Shodan | `api_provider` | planned | review provider terms before implementation | yes | medium to high | API JSON | `api_enriched` | read-only use only; avoid ASM overclaiming |
| Censys | `api_provider` | planned | review provider terms before implementation | yes | medium to high | API JSON | `api_enriched` | read-only use only; avoid ASM overclaiming |
| VirusTotal | `api_provider` | planned | review provider terms and redistribution restrictions | yes | medium to high | API JSON | `api_enriched` | avoid sending sensitive data by default |
| OTX | `api_provider` | planned for live use; local parser exists | review provider terms for live API; local import already supported | optional for live API | low to medium | OTX-like JSON | `passive_observed` from local import; `api_enriched` if live provider exists later | community CTI context must not be overstated |
| MISP export | `file_import` | partially implemented via parser | export handling and sharing rules must be reviewed | no in export mode | low | MISP event JSON | `passive_observed` or local evidence depending on content | respect sharing, sensitivity, and redistribution limits |
| OpenCTI export | `file_import` | planned; STIX-oriented import exists nearby | review upstream terms and export sensitivity | no in export mode | low | export / STIX-like JSON | `passive_observed` at most unless stronger evidence exists | treat as customer export import, not live connector by default |

## Current Implemented Sources

- GitHub
- SecurityTrails
- Subfinder import
- Amass import
- CT / certificate-derived JSON import
- SpiderFoot CSV import
- sn0int output
- MISP-style local JSON parsing
- employee evidence schema
- employee directory matching

## Planned Top Sources

### urlscan

- What it collects:
  - scanned public web pages, URLs, redirect chains, titles, and public web observations
- API key:
  - likely yes for durable product use
- Expected finding types:
  - internal URL observation
  - externally observed public login or portal candidate
  - branding or exposure context around auth surfaces
- Evidence schema mapping:
  - internal URL and access-surface context
  - `api_enriched` observed candidate
- Rate-limit / quota caveat:
  - service quota and query limits apply
- Legal / authorization caveat:
  - only use public results and avoid turning the product into a crawler
- Priority:
  - High

### HIBP

- What it collects:
  - breach-oriented identity exposure signals tied to email addresses
- API key:
  - yes
- Expected finding types:
  - company-domain identity observation
  - breach-linked identity evidence
- Evidence schema mapping:
  - company-domain identity observation
  - evidence-backed identity context only when policy and supporting context permit
- Rate-limit / quota caveat:
  - API and commercial use limits apply
- Legal / authorization caveat:
  - privacy, customer consent, and wording must be reviewed carefully
- Priority:
  - High

### Shodan

- What it collects:
  - exposed hosts, services, ports, titles, banners, and protocol metadata
- API key:
  - yes
- Expected finding types:
  - externally observed service candidates
  - login and remote access surface observations
- Evidence schema mapping:
  - service validation context
  - `api_enriched` observed candidate
- Rate-limit / quota caveat:
  - credit usage can become expensive quickly
- Legal / authorization caveat:
  - read-only provider use only; avoid broad ASM positioning
- Priority:
  - Medium

### Censys

- What it collects:
  - exposed hosts, certificates, service metadata, and banners
- API key:
  - yes
- Expected finding types:
  - third-party observed infrastructure
  - hostname and certificate context
- Evidence schema mapping:
  - infrastructure observation
  - certificate-derived host evidence
- Rate-limit / quota caveat:
  - quota limits apply
- Legal / authorization caveat:
  - read-only provider use only; avoid broad ASM positioning
- Priority:
  - Medium

### VirusTotal

- What it collects:
  - domain, URL, and reputation-linked enrichment
- API key:
  - yes
- Expected finding types:
  - URL observation
  - domain observation
  - passive enrichment metadata
- Evidence schema mapping:
  - `api_enriched` passive context
- Rate-limit / quota caveat:
  - public vs premium behavior differs materially
- Legal / authorization caveat:
  - avoid sending sensitive data by default
- Priority:
  - Low to Medium

### OTX

- What it collects:
  - threat intel pulses, indicators, and community observations
- API key:
  - optional depending on mode
- Expected finding types:
  - indicator context
  - passive domain or URL references
- Evidence schema mapping:
  - supporting CTI context
  - passive or API-enriched context only
- Rate-limit / quota caveat:
  - API limits may apply
- Legal / authorization caveat:
  - community-sourced intelligence must not be overstated as direct exposure proof
- Priority:
  - Low

### MISP export

- What it collects:
  - structured threat intel and exposure-relevant observables from exported MISP data
- API key:
  - no in export mode
- Expected finding types:
  - indicators
  - domains
  - URLs
  - identities
- Evidence schema mapping:
  - local import to normalized evidence or IoC pipeline
- Rate-limit / quota caveat:
  - none in local export mode
- Legal / authorization caveat:
  - export sharing rules and sensitive event handling still apply
- Priority:
  - High

### OpenCTI export

- What it collects:
  - structured intelligence exports from an existing CTI knowledge base
- API key:
  - no in export mode
- Expected finding types:
  - observables
  - entities
  - infrastructure context
- Evidence schema mapping:
  - local import to normalized evidence and IoC records
- Rate-limit / quota caveat:
  - none in local export mode
- Legal / authorization caveat:
  - export sensitivity and access policy still matter
- Priority:
  - Medium

### SpiderFoot JSON export

- What it collects:
  - richer SpiderFoot export format with more structured results than CSV
- API key:
  - no inside CTI Triage
- Expected finding types:
  - hostname observations
  - URLs
  - identities
  - service hints
- Evidence schema mapping:
  - local passive observations
  - possible identity and URL evidence records depending on export richness
- Rate-limit / quota caveat:
  - none inside CTI Triage when importing local exports
- Legal / authorization caveat:
  - source legality depends on what SpiderFoot modules were used upstream
- Priority:
  - Medium to High

### sn0int output

- What it collects:
  - local OSINT workflow results depending on the modules the analyst ran
- API key:
  - no inside CTI Triage, though upstream modules may depend on external sources
- Expected finding types:
  - identities
  - hostnames
  - URLs
  - account-related context
- Evidence schema mapping:
  - local import of analyst-curated outputs
- Rate-limit / quota caveat:
  - depends on upstream sources used by the analyst
- Legal / authorization caveat:
  - module behavior may vary by source and jurisdiction
- Priority:
  - Medium

## Recommended Next 3 Sources

### 1. MISP export import

Why first:

- strongest alignment with local-first product direction
- no mandatory external API dependency
- useful for organizations already operating CTI programs
- easy to position as import and correlation, not a platform rewrite

### 2. urlscan

Why second:

- improves externally observed login, portal, and public auth-surface context
- complements GitHub and SecurityTrails without turning the product into a scanner
- adds realistic public-web evidence for executive reporting

### 3. SpiderFoot JSON export

Why third:

- extends an already-compatible open-source path
- improves structure and fidelity over CSV
- fits the "bring your own collection, triage locally" product model

## Why Not Implement Everything At Once

Implementing every available source at once would hurt the product:

- it would blur the product into a generic CTI platform
- it would increase provider, rate-limit, and legal complexity before the core buying story is fully validated
- it would make trust semantics harder to keep honest
- it would make demo and beta workflows harder to explain
- it would create more maintenance cost than near-term customer value

The current product wins by being narrow and useful:

- company-domain focused
- employee exposure aware
- local-first
- deterministic
- report-ready

## Recommended Source Strategy

Use three lanes:

### Lane 1: Local imports first

Prioritize sources that can be exported externally and imported locally:

- Amass
- Subfinder
- CT / certificate JSON
- SpiderFoot exports
- MISP export
- OpenCTI export
- sn0int output

### Lane 2: Narrow, high-value API enrichment

Prioritize only the APIs that clearly improve the employee exposure workflow:

- GitHub
- SecurityTrails
- urlscan
- HIBP

### Lane 3: Optional infrastructure context

Treat as secondary:

- Shodan
- Censys
- VirusTotal
- OTX

## Product Position Reminder

Every source should be evaluated against the same product question:

> Does this source improve local-first employee exposure triage and internal exposure intelligence without pushing the product toward a generic CTI platform?

If the answer is unclear, the source should remain lower priority.
