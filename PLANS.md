# PLANS.md

This document is the working plan for CTI Triage. It is intentionally tied to the current repository state.

## Current Product Definition

CTI Triage is a local-first CTI/OSINT exposure workbench.

It should not become a universal crawler by default. Its strongest market position is:

> Start from a seed or evidence, reduce noisy inputs locally, track changes over time, and generate executive-ready CTI exposure reports.

This revises the earlier "bring your own evidence" message. Evidence-only remains the safest operating mode, but the product should also provide minimum value when the user only has a domain, IP, email, organization name, or brand term.

The product starts from seed or evidence. It does not make direct deep web or dark web crawling part of the default strategy. Deep/dark web value should come from contracted feeds, customer-provided exports, retained evidence, or authorized external tool results.

The product roadmap is now ranked by commercial value rather than technical novelty.

Commercial evaluation criteria:

- time saved for analysts and managers,
- low-noise triage,
- repeated analysis through history and diff,
- local-first data governance,
- executive-ready reporting,
- opt-in connector extensibility.

## Input Channels

| Input channel | Current implementation | Cost / terms / legal risk | Sensitive data leakage risk | Suitable product phase | Default |
|---|---|---|---|---|---|
| User-provided evidence/export | Implemented for local files, pasted text, CSV/JSON/STIX/MISP/OTX/sn0int-style inputs, exposure uploads, and seed baseline | Lowest when customer has rights to process/share the data; still must respect source labels and redistribution limits | Medium: may include credentials, cookies, tokens, source URLs, internal assets, customer data | Now | On |
| Opt-in API connectors | Planned; MISP/OpenCTI adapter boundaries exist but live third-party connectors are not productized | Medium/high: API terms, quotas, credentials, service contracts, redistribution limits | High: sending raw evidence externally can violate privacy/security expectations | Later, after local export import | Off |
| External tool results | sn0int explicit runner/parser exists; Amass/Subfinder/httpx/Nuclei/SpiderFoot/theHarvester are planned or inspiration only | Medium: upstream tool licenses and source terms; active probing needs authorization | Medium: results can expose assets, identities, services | Now only for explicit sn0int; later for other tool outputs | Off except explicit command |
| Limited public-source ingestion | Not implemented | Medium/high: public data can still have robots, terms, privacy, and jurisdiction constraints | Medium: may collect personal or sensitive infrastructure hints | Later, after legal/policy design | Off |

Channel priority:

1. Productize user-provided evidence/export.
2. Productize local export directory import.
3. Add saved target profiles/history around local imports.
4. Add opt-in API connectors only after export import proves commercial value.
5. Consider limited public-source ingestion only with strict scope, terms, and privacy controls.

## Buying Value

Paid reasons to buy:

- Reduce repeated CTI/OSINT report preparation time.
- Keep sensitive breach and exposure evidence local by default.
- Run recurring assessments with history and diff instead of one-off files.

Still missing for external sales:

- a complete non-developer workbench UI,
- guided local export import across common upstream tools,
- packaged recurring assessment and branded deliverable workflows.

## Empty-Start Problem

Weak message:

> Upload evidence, then CTI Triage reports on it.

This is useful for consulting, MSSP, and analyst workflows, but it can look too passive for buyers who expect a product to help them start.

Strong message:

> Enter a seed, choose authorized input channels, and CTI Triage builds the first evidence set locally before reporting.

This is more marketable because it gives value before the customer has a mature evidence pipeline. It still avoids a universal crawler because every collection path is opt-in, scoped, and source-specific.

Minimum value without evidence:

- create a target scope from a domain/IP/email/org seed,
- show what evidence categories are missing,
- recommend safe collection paths,
- ingest local or external tool exports,
- optionally run approved CLI/API connectors,
- generate a baseline report with "not observed" and "needs evidence" sections instead of fabricating findings.

Non-goals:

- no default dark web crawling,
- no default deep web crawling,
- no hidden scraping,
- no breach claims without evidence,
- no external API calls unless the user explicitly enables a connector.

## What Exists Now

Implemented areas:

- IoC ingest for CSV, JSON, STIX, MISP, OTX, sn0int, stdin.
- IoC normalization, deduplication, filtering, scoring, MITRE mapping.
- Output renderers for table, JSON, Markdown, STIX, webhook.
- Seed-only baseline report for domain, IP, email, organization, and brand seeds.
- Exposure evidence models and parsers.
- Exposure report builder and Markdown renderer.
- IoC-to-exposure bridge in `cti_triage/exposure/ioc_bridge.py`.
- FastAPI server with dashboard UI.
- Exposure APIs including text, upload, combined analysis, and local history.
- SQLite exposure report history in `cti_triage/storage/exposure_history.py`.
- Report diff helper in `cti_triage/exposure/diff.py`.
- Exposure history diff API.
- Sample data in `fixtures/`.
- Tests under `tests/`.

## Near-Term Plan

Priority rule:

Every feature must improve at least one commercial criterion: time saved, low-noise triage, repeated operation, local-first governance, executive readiness, or opt-in connector reach.

### Phase 1: Sellable Workflow Surface

Goal: make the current baseline -> import -> report -> diff flow understandable enough for a paid trial.

Security and product boundary tasks:

- Keep `serve` localhost-first for local mode.
- Keep CORS limited to local origins by default.
- Restrict `/api/import/local` to configured allowed roots.
- Treat server-side local import as privileged local-workbench behavior.
- Keep history storage explicit through `save=true`.
- Document retention and deletion policy before adding more history features.

Tasks:

- Fix user-visible encoding artifacts in CLI strings and older renderers.
- Show baseline, confirmed evidence, collection gaps, and recommended next input in one workflow.
- Keep report diff between two exposure history records small and evidence-based.
- Keep `save=true` as the explicit gate for local report history.
- Add download buttons or API support for saved Markdown reports.
- Ensure dashboard can clearly show evidence count, new findings, and immediate actions.

Exit criteria:

- `python -m compileall cti_triage tests` passes.
- Exposure text, upload, analyze, history routes pass TestClient checks.
- README commands match actual CLI/API behavior.

### Guided Workflow UI Preparation

Goal: make the trial experience understandable to non-developers without expanding collection scope.

First-screen flow:

1. Enter a seed: domain, IP, email, organization, or brand.
2. Generate a non-assertive baseline and scope summary.
3. Import local evidence/export files from allowed roots.
4. Review low-noise findings and collection gaps.
5. Generate executive-ready report.
6. Save intentionally and compare with previous history when needed.

UI principles:

- Start with workflow status, not a generic dashboard.
- Separate "confirmed evidence" from "not observed" and "collection gap".
- Show local-first and external-call status clearly.
- Make `save=true` an explicit user action with retention notice.
- Keep raw secret display out of the default view.

Implementation preparation:

- Keep current static files under `cti_triage/web/`.
- Avoid new routes until server route ownership is split.
- Next route split should separate baseline/import/exposure/history/config handlers from `server.py`.
- Route split should preserve current paths and PoC smoke behavior.

### Phase 2: Report Diff

Status: initial implementation exists.

Goal: compare two saved exposure reports for the same target.

Implemented API:

```http
GET /api/exposure/history/{old_id}/diff/{new_id}
```

Current output:

- new evidence,
- removed evidence,
- changed risk score,
- changed severity,
- changed evidence counts by type,
- recommended follow-up actions.

Notes:

- Compare stable evidence fingerprints, not UUIDs.
- Fingerprint should use evidence type, target domain, affected asset/identity, source name, and source URL where present.
- Do not compare raw secret values.

Commercial value:

- reduces comparison time,
- creates recurring assessment workflows,
- supports "what changed since last report?" executive briefings.

### Phase 3: Local Export Import

Goal: ingest customer-owned exports before live API connectors.

Tasks:

- Guided import from a local directory.
- Per-file source summary and parse errors.
- Mapping into `RawIoC` or `ExposureEvidence`.
- Saved target profile can remember common local import paths.

Out of scope for now:

- direct dark web crawling,
- always-on SaaS alerting,
- takedown workflow,
- external data resale.

Commercial value:

- works with customer data they already have,
- avoids API procurement blockers,
- makes OpenCTI/MISP/Shodan/GitHub/ProjectDiscovery export workflows faster to operationalize.

This phase must be productized before live API connectors. It has lower procurement friction, lower data egress risk, and better alignment with local-first governance.

### Phase 4: Monitoring Lite

Goal: lightweight recurring operation without pretending to be a large CTI SaaS.

Tasks:

- Scheduled local import from a directory.
- Save report history per target.
- Generate diff from last report.
- Optional webhook alert when high-risk new evidence appears.

Commercial value:

- supports MSSP retainers and monthly exposure reviews,
- makes history/diff operational,
- creates renewal value beyond one-off report generation.

### Phase 5: Optional Connectors

Goal: opt-in connectors for existing customer tools and lawful APIs.

Candidates:

- MISP API via PyMISP or raw REST.
- OpenCTI STIX/API export ingest.
- Shodan/Censys/SecurityTrails export ingest.
- GitHub search result ingest.
- ProjectDiscovery/Amass CLI output ingest.

Rules:

- No connector is enabled by default.
- API keys must come from environment/config, not source code.
- Connector output must become `ExposureEvidence` or IoC input.
- License and service terms must be documented.
- Sensitive values must not be sent to external APIs unless explicitly configured and reviewed.
- Deep/dark web sources should enter through contracted feeds or retained results, not default crawling.

Commercial value:

- improves stickiness after local import proves value,
- reduces manual export steps for mature teams,
- keeps specialized upstream tools in place while CTI Triage owns the decision/reporting layer.

### Phase 6: Starter Channels

Status: phase 1 seed-only baseline exists for CLI and API.

Goal: solve the "no evidence yet" perception without building a universal crawler.

Starter channels:

- Seed intake: domain, IP, email, organization, brand terms.
- Local directory import: watch or import user-provided exports.
- Passive discovery import: Subfinder, Amass, sn0int output.
- CTI platform import: MISP, OpenCTI, STIX/TAXII export.
- External attack surface import: Shodan/Censys/SecurityTrails export or opt-in API result.
- Reputation import: OTX, VirusTotal, urlscan export/API result.
- Source exposure import: GitHub search or code scanning export.

Rules:

- Every channel must declare whether it makes network calls.
- Network calls are off by default.
- Each connector must map output into `RawIoC` or `ExposureEvidence`.
- The report must separate "confirmed evidence" from "collection gaps" and "recommended next collection".
- API keys must never be required for basic local operation.

Exit criteria:

- A seed-only report can be generated without claiming compromise.
- A user can see which inputs would improve confidence.
- At least one local export channel works end-to-end before any live API connector is added.

## Product Guardrails

Do:

- prioritize paid workflow value over technical novelty,
- emphasize evidence-based reporting,
- provide opt-in seed-to-evidence starter channels,
- keep local-first defaults,
- keep LLM off by default,
- support non-developer workflows,
- store history only when explicitly requested.

Do not:

- claim fully automated breach attribution,
- generate facts not backed by evidence,
- bundle GPL/AGPL projects into this codebase,
- store unmasked secrets in user-facing reports,
- make external API calls in default execution paths.

## Current Diff Suggestions

Potential updates to existing docs:

- `ARCHITECTURE.md`: document the diff helper and endpoint.
- `SOLUTION_ASSESSMENT.md`: update Section 19/20 with verification notes.
- `README.md`: add a fuller report diff example when UI support exists.
