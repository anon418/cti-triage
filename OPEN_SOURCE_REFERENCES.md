# OPEN_SOURCE_REFERENCES.md

This document records the actual current state of open-source and CTI/OSINT ecosystem references in CTI Triage.

Do not describe a project as "referenced" without saying whether it is currently a dependency, API, external tool, format support, inspiration only, or planned.

Status vocabulary:

- `dependency`: listed in `pyproject.toml` or imported as an installed Python dependency.
- `API`: live API/client integration exists in this repository.
- `external tool`: CTI Triage shells out to or wraps a separately installed tool.
- `format support`: CTI Triage parses or renders a compatible export/data format.
- `inspiration only`: product or architecture reference only; no code integration.
- `planned`: not implemented yet.

Default rule: external APIs, network collection, and live connectors are off unless explicitly implemented and enabled.

## Input Channel Policy

CTI Triage is not a universal crawler. It is a seed-or-evidence local-first CTI/OSINT exposure workbench.

Input channels are grouped as follows:

| Input channel | Current implementation | Cost / terms / legal risk | Sensitive data leakage risk | Suitable product phase | Default |
|---|---|---|---|---|---|
| User-provided evidence/export | Implemented for local files, pasted evidence, CSV/JSON/STIX/MISP/OTX/sn0int-style parsing, exposure upload/analyze, and seed-only baseline | Lowest when user has authorization; sharing labels and redistribution restrictions still apply | Medium because exports may contain credentials, tokens, internal assets, source URLs, or customer data | Now | On |
| Opt-in API connectors | Implemented in narrow scope for GitHub Code Search and SecurityTrails. Other providers remain planned. All are opt-in only and off by default | Medium/high due to API terms, credentials, quotas, redistribution, and service contracts | High if raw sensitive evidence is transmitted externally | Now for narrow GitHub/SecurityTrails enrichment; later for broader source set | Off |
| External tool results | Implemented for sn0int runner/export parser and local import of Amass/Subfinder/SpiderFoot-style exports. httpx/Nuclei/theHarvester remain planned or inspiration only | Medium because each external tool and source has separate license/terms; active probing needs authorization | Medium because results can expose assets, identities, and infrastructure | Now for explicit sn0int use and authorized local imports | Off except explicit command/import |
| Limited public-source ingestion | Not implemented | Medium/high because public data can still have terms, robots, privacy, and jurisdiction constraints | Medium because public-source data may include employee or infrastructure details | Later, only with policy/legal review | Off |

Deep web and dark web direct crawling are excluded from the default strategy. Use contracted feeds, customer-provided exports, retained evidence, or authorized external tool results instead.

Commercial priority: local export import must be productized before live API connectors.

## Runtime Dependencies

### FastAPI

- Current status: `dependency`
- Current code reflection: used by `cti_triage/server.py` for HTTP routes including `/api/triage`, `/api/baseline`, `/api/exposure`, and exposure history/diff.
- Legal/license caution: verify package license from installed package metadata before distribution.
- Network/terms dependency: no third-party service terms. Network exposure depends on how the local server is deployed.
- Differentiation point: supports a local-first workbench API without requiring a hosted SaaS backend.

### Typer / Rich

- Current status: `dependency`
- Current code reflection: used by `cti_triage/cli.py` for CLI commands: `triage`, `baseline`, `exposure`, `serve`, `watch`, `collect`, `sn0int`.
- Legal/license caution: verify package licenses from installed package metadata before distribution.
- Network/terms dependency: none by itself.
- Differentiation point: keeps analyst workflows scriptable and local, which is important before a full commercial UI is mature.

### Pydantic

- Current status: `dependency`
- Current code reflection: used across `cti_triage/types/`, including IoC, config, exposure, provenance, profile, and baseline models.
- Legal/license caution: verify package license from installed package metadata before distribution.
- Network/terms dependency: none.
- Differentiation point: gives structured local data contracts for evidence, baseline, reports, and API payloads.

### Jinja2

- Current status: `dependency`
- Current code reflection: used in `cti_triage/output/template.py`; template files exist under `templates/`.
- Legal/license caution: verify package license from installed package metadata before distribution.
- Network/terms dependency: none.
- Differentiation point: supports future branded executive/analyst report templates without changing core triage logic.

### rapidfuzz

- Current status: `dependency`
- Current code reflection: used by `cti_triage/dedup/fuzzy.py` for fuzzy deduplication when available.
- Legal/license caution: verify package license from installed package metadata before distribution.
- Network/terms dependency: none.
- Differentiation point: helps low-noise triage by reducing repeated or near-duplicate inputs locally.

### httpx

- Current status: `dependency`
- Current code reflection: imported by optional LLM code in `cti_triage/scoring/llm.py`. No default external API path should depend on it.
- Legal/license caution: verify package license from installed package metadata before distribution.
- Network/terms dependency: network use depends on optional LLM/API configuration; external provider terms apply if enabled.
- Differentiation point: keeps future opt-in API/LLM calls possible while preserving default local-first behavior.

## CTI / OSINT Ecosystem Items

### MISP / PyMISP

- Current status: `format support`, `planned`
- Current code reflection: `cti_triage/ingest/misp.py` parses MISP-like event JSON. `cti_triage/adapters/misp.py` exists as a collector skeleton/adapter boundary. PyMISP is not listed in `pyproject.toml`; no live MISP API client is implemented.
- Legal/license caution: MISP core license and PyMISP license must be verified before any bundled client or distribution decision. Sharing group, community, and redistribution restrictions may apply to event data.
- Network/terms dependency: current parser has no network dependency. Any future MISP API connector would require URL, API key, rate handling, and sharing policy controls.
- Differentiation point: CTI Triage does not replace MISP. It converts MISP/exported evidence into low-noise triage, exposure reporting, and executive-ready outputs.

### OpenCTI

- Current status: `planned`, `inspiration only`
- Current code reflection: `cti_triage/adapters/opencti.py` exists as an adapter boundary, but no live OpenCTI API integration is implemented. STIX ingest/output can accept ecosystem-compatible exports, but that is STIX support rather than OpenCTI-specific support.
- Legal/license caution: OpenCTI Community/Enterprise files may have different license headers. Verify official docs and repository license headers before use.
- Network/terms dependency: no current network dependency. A future OpenCTI connector would require API URL, token, pagination, rate limits, and source policy.
- Differentiation point: OpenCTI is a CTI knowledge graph. CTI Triage is a lighter decision/reporting workbench for turning exports into baseline, low-noise triage, report history, and diff.

### Yeti

- Current status: `planned`, `inspiration only`
- Current code reflection: no Yeti parser, connector, dependency, or API client exists in the repository.
- Legal/license caution: verify current Yeti repository license before implementing any dependency or code reuse.
- Network/terms dependency: none currently. Any future Yeti API/export support would depend on customer deployment and access policy.
- Differentiation point: Yeti is a CTI/DFIR observable repository concept. CTI Triage would only consume exported observables/evidence and produce decision-ready reporting.

### MITRE ATT&CK / MITRE CTI

- Current status: `inspiration only`, `format support`
- Current code reflection: `cti_triage/scoring/context.py` maps context to MITRE-like TTPs. There is no bundled ATT&CK dataset, no MITRE API client, and no actor attribution engine.
- Legal/license caution: verify ATT&CK terms and data license before bundling any official dataset. Avoid unsupported attribution claims.
- Network/terms dependency: none currently.
- Differentiation point: CTI Triage uses ATT&CK-style context to explain risk, not to claim threat actor attribution without evidence.

### STIX / TAXII / OASIS CTI Ecosystem

- Current status: `format support`, `planned`
- Current code reflection: `cti_triage/ingest/stix.py` parses STIX-like indicators/observables. `cti_triage/output/stix.py` renders STIX-like output. No TAXII client is implemented.
- Legal/license caution: verify any future STIX/TAXII library license before adding a dependency. Feed terms may restrict redistribution.
- Network/terms dependency: current STIX parser/output has no network dependency. TAXII pull is planned only and would require opt-in server/API configuration.
- Differentiation point: CTI Triage turns STIX-like exports into local scoring, filtering, exposure evidence, and executive-ready reports.

### AlienVault OTX / OTX Format

- Current status: `format support`, `planned`
- Current code reflection: `cti_triage/ingest/otx.py` parses OTX pulse-like JSON. No live OTX API connector or SDK dependency exists.
- Legal/license caution: verify OTX SDK license and OTX API/data terms before implementing live connector support.
- Network/terms dependency: current parser has no network dependency. Future OTX API use would require key, quota, and redistribution review.
- Differentiation point: CTI Triage treats OTX as one evidence source, not final truth; it normalizes and prioritizes signals locally.

### sn0int

- Current status: `external tool`, `format support`
- Current code reflection: `cti_triage/sn0int_runner.py` shells out to a separately installed `sn0int` binary. `cti_triage/adapters/sn0int.py` exposes it through the adapter layer. `cti_triage/ingest/sn0int.py` parses sn0int export JSON.
- Legal/license caution: verify current sn0int license before distribution. Do not copy sn0int modules into this repository without legal review.
- Network/terms dependency: CTI Triage itself does not define sn0int source terms. Running sn0int modules may use external sources and must be authorized by the user.
- Differentiation point: CTI Triage does not become a recon framework. It consumes sn0int output and turns it into triage/report evidence.

### SpiderFoot

- Current status: `format support`, `planned`
- Current code reflection: narrow CSV export import is supported through the passive import path. No live SpiderFoot API client or embedded module support exists.
- Legal/license caution: verify current SpiderFoot license before any integration. Do not copy modules blindly.
- Network/terms dependency: none currently. SpiderFoot-style scanning can touch many external sources and would require explicit scope/terms controls if ever integrated.
- Differentiation point: SpiderFoot is broad OSINT automation. CTI Triage should focus on low-noise evidence triage, history/diff, and executive-ready reporting.

### theHarvester

- Current status: `planned`
- Current code reflection: no theHarvester dependency, parser, API client, or CLI wrapper exists.
- Legal/license caution: GPL-licensed code should not be copied or linked into this MIT project without legal review.
- Network/terms dependency: none currently. If used as an external CLI, upstream source/API terms and authorized scope must be respected.
- Differentiation point: CTI Triage would ingest discovered emails/hosts as evidence candidates and explain risk; it would not implement email/domain harvesting itself.

### OWASP Amass

- Current status: `format support`
- Current code reflection: Amass-style text export import is supported through the passive import path. No embedded Amass dependency or live wrapper is bundled.
- Legal/license caution: verify current repository license and data source terms before packaging or recommending workflows.
- Network/terms dependency: none currently. Amass can query many external data sources; user authorization and source terms are required if used externally.
- Differentiation point: CTI Triage should consume Amass exports as authorized asset evidence and report business risk, not run continuous ASM by default.

### ProjectDiscovery Subfinder

- Current status: `format support`
- Current code reflection: Subfinder JSONL export import is supported through the passive import path. No embedded Subfinder dependency or live wrapper is bundled.
- Legal/license caution: verify current ProjectDiscovery repository license before packaging. Respect passive source/API restrictions.
- Network/terms dependency: none currently. Running Subfinder can depend on configured sources and their terms.
- Differentiation point: Subfinder can create seed expansion externally; CTI Triage turns output into scoped evidence, gaps, and reports.

### ProjectDiscovery httpx

- Current status: `planned`
- Current code reflection: no ProjectDiscovery httpx CLI wrapper or JSON parser exists. The Python `httpx` dependency is unrelated and only used for optional HTTP client paths.
- Legal/license caution: verify ProjectDiscovery httpx license before packaging or distributing integration workflows.
- Network/terms dependency: none currently. Running httpx against targets must be authorized.
- Differentiation point: CTI Triage would consume probing output as exposed-service evidence and prioritize it with leak/context signals.

### ProjectDiscovery Nuclei

- Current status: `planned`
- Current code reflection: no Nuclei dependency, parser, API client, or CLI wrapper exists.
- Legal/license caution: verify Nuclei license and template licensing/usage terms before supporting direct integration.
- Network/terms dependency: none currently. Running templates against targets requires explicit authorization.
- Differentiation point: CTI Triage would consume validated finding output and convert it into action-oriented exposure reporting.

### VirusTotal vt-py / vt-cli

- Current status: `planned`
- Current code reflection: no VirusTotal dependency, API client, parser, or CLI wrapper exists.
- Legal/license caution: verify vt-py/vt-cli license before adding dependencies. API terms, quotas, sample upload privacy, and redistribution limits are critical.
- Network/terms dependency: none currently. Any future connector would require explicit API key and privacy controls.
- Differentiation point: CTI Triage would treat VirusTotal as optional reputation context, never as silent default enrichment or final truth.

### CISA Malcolm

- Current status: `inspiration only`, `planned`
- Current code reflection: no Malcolm dependency, parser, API client, or integration exists.
- Legal/license caution: CISA Malcolm docs indicate Apache-2.0, but verify before distribution or integration.
- Network/terms dependency: none currently.
- Differentiation point: Malcolm is network security monitoring. CTI Triage could ingest exported Zeek/Suricata/alert summaries as evidence but should not embed the suite.

### Shodan

- Current status: `planned`
- Current code reflection: no Shodan dependency, API client, parser, or connector exists.
- Legal/license caution: Shodan client license and Shodan service terms are separate; verify both before implementation.
- Network/terms dependency: none currently. Any future connector requires explicit API key, quota handling, and redistribution review.
- Differentiation point: CTI Triage would use Shodan results as opt-in exposed-service evidence and combine them with local triage/reporting.

### Censys

- Current status: `planned`
- Current code reflection: no Censys dependency, API client, parser, or connector exists.
- Legal/license caution: Censys client license and service terms must be reviewed before implementation.
- Network/terms dependency: none currently. Future use requires explicit credentials and data usage policy review.
- Differentiation point: CTI Triage would not compete with Censys search; it would turn exported exposure context into prioritized reports.

### SecurityTrails

- Current status: `API`
- Current code reflection: opt-in SecurityTrails subdomain enrichment exists in `cti_triage/adapters/api_enrichment.py`. It is off by default, key-based, budget-controlled, and non-fatal.
- Legal/license caution: service terms and redistribution rules must be reviewed before implementation.
- Network/terms dependency: none currently. Future use requires explicit API configuration.
- Differentiation point: CTI Triage would use domain/DNS context as one opt-in evidence channel in a broader workbench.

### urlscan

- Current status: `planned`
- Current code reflection: no urlscan dependency, API client, parser, or connector exists.
- Legal/license caution: client license and urlscan service terms are separate; verify before implementation.
- Network/terms dependency: none currently. Future use requires explicit API key/terms review and privacy controls.
- Differentiation point: CTI Triage would use urlscan output to support phishing/impersonation evidence, not to silently submit URLs.

### GitHub Search / Code Scanning Exports

- Current status: `API`
- Current code reflection: opt-in GitHub Code Search enrichment exists in `cti_triage/adapters/api_enrichment.py`. It is off by default, token-based, budget-controlled, and non-fatal.
- Legal/license caution: GitHub API terms and secret handling policies must be reviewed. Do not display raw secrets in reports.
- Network/terms dependency: none currently. Future API use requires explicit token/rate handling; export ingest can remain local.
- Differentiation point: CTI Triage would turn source exposure results into masked, executive-ready findings and remediation actions.

## Product Boundary

CTI Triage should not be a universal crawler.

Allowed direction:

- ingest local files and exports,
- shell out only to explicitly configured external tools,
- ingest contracted deep/dark web feed exports or already secured results,
- add live API connectors only as opt-in,
- map all inputs into `RawIoC` or `ExposureEvidence`,
- preserve source, confidence, legality flag, and masking behavior.

Disallowed direction:

- hidden scraping,
- default deep web or dark web crawling,
- default network collection,
- copying GPL/AGPL code into this MIT project without legal review,
- claiming compromise or attribution without evidence,
- sending sensitive evidence to external APIs or LLMs by default.

## Dependency License Inventory TODO

Before distribution, generate and review a dependency license inventory for:

- `pydantic`
- `typer`
- `rich`
- `fastapi`
- `uvicorn`
- `httpx`
- `rapidfuzz`
- `jinja2`
- `python-multipart`

## Sources To Recheck Before Distribution

These links are starting points, not final legal review:

- MISP license overview: https://www.misp-project.org/license/
- MISP GitHub: https://github.com/MISP/MISP
- PyMISP GitHub: https://github.com/MISP/PyMISP
- OpenCTI documentation: https://docs.opencti.io/latest/administration/enterprise/
- Yeti documentation: https://yeti-platform.io/
- MITRE ATT&CK GitHub: https://github.com/mitre-attack
- OASIS CTI Python STIX/TAXII projects: https://github.com/oasis-open/cti-python-stix2
- SpiderFoot GitHub: https://github.com/smicallef/spiderfoot
- theHarvester GitHub: https://github.com/laramies/theHarvester
- sn0int package/license references: https://archlinux.org/packages/extra/x86_64/sn0int/
- OWASP Amass: https://owasp.org/www-project-amass/
- ProjectDiscovery Subfinder docs: https://docs.projectdiscovery.io/opensource/subfinder/overview
- ProjectDiscovery repositories: https://github.com/projectdiscovery
- VirusTotal vt-py: https://github.com/VirusTotal/vt-py
- CISA Malcolm: https://cisagov.github.io/Malcolm/
