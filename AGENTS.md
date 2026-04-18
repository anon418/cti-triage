# AGENTS.md

This document defines how coding agents should work in this repository.

## Project Identity

CTI Triage is a local-first internal exposure intelligence workbench.

It is not a universal crawler and should not be developed as one by default.

The current product direction is:

- start from a company domain, seed, or evidence,
- discover internal exposure candidates locally,
- normalize IoCs and exposure evidence,
- reduce noise,
- support repeated analysis through history and diff,
- score risk with deterministic local logic,
- generate evidence-based, executive-ready reports for security teams and executives.

Default assumptions:

- LLM is off unless explicitly enabled in config.
- External APIs are opt-in only.
- Uploaded files are untrusted input.
- Sensitive values should be masked in reports.
- Evidence without source context should not be overstated.

## Commercial Product Criteria

Treat this repository as a product workbench, not just a collection of useful features.

Before adding or prioritizing a feature, check whether it improves at least one of these:

- Time saved for analysts, managers, MSSPs, or consultants.
- Low-noise triage from messy CTI/OSINT exports.
- Repeated operation through saved targets, history, diff, recurring reports, or alerts.
- Local-first data governance for sensitive breach or exposure evidence.
- Executive-ready reporting and handoff quality.
- Opt-in connector extensibility without becoming a crawler.

Prefer product work that helps a paid trial:

- guided `baseline -> import -> triage -> report -> diff` workflow,
- guided `domain -> internal-seed -> passive-import -> optional live-probe -> report -> history` workflow,
- local export import before live API connectors,
- saved target profiles and assessment history,
- report diff UI and recurring summaries,
- branded executive export and analyst appendix.

Avoid technical novelty that does not improve adoption, revenue, trust, or repeated use.

## Product Guardrails

Before adding any new feature, check:

- Does it improve security boundaries?
- Does it improve guided workflow for non-developers?
- Does it improve repeated operation through history, diff, or target profile?
- Does it improve paid-trial clarity?

Avoid:

- adding live connectors too early,
- expanding server surface without access control,
- adding routes without ownership boundaries,
- storing sensitive history without policy,
- growing `server.py` without modularization,
- technical features that do not improve purchaseability.

## Demo-Critical Completion Criteria

For the current milestone, the goal is not a full commercial platform.
The goal is a demo-ready beta that proves the core product value locally.

The milestone is considered complete only if all of the following work:

1. A deterministic local demo flow works end-to-end:
   `baseline or import -> triage -> exposure report -> save/history or diff`

2. The product can analyze sample inputs without requiring external SaaS or live connectors by default.

3. Risk scoring clearly prioritizes internal exposure signals over generic company mentions.

4. The system produces a usable Markdown or JSON exposure report suitable for analyst and executive review.

5. At least one persistence path is verified end-to-end:
   - save + history
   - or diff between two saved reports

6. The demo path is documented with exact commands or UI steps.

Features outside this milestone must not block completion.

## Internal Exposure Scoring Priority

For the current product milestone, prioritize employee-centric internal exposure over broad external brand monitoring.

High-priority signals include:

- employee email addresses under company domains
- internal company URLs and subdomains
- VPN / SSO / OWA / mail / VDI / admin / gateway endpoints
- credentials, passwords, tokens, API keys, cookies, sessions, secrets
- combinations of company identifiers and access mechanisms

Generic company name mentions, news references, or low-context mentions should score significantly lower unless backed by exposure evidence.

Scoring must remain deterministic, explainable, and local by default.

## Current Execution Priority

When working on the repository for the current milestone, prioritize in this order:

P0:
- end-to-end local demo path
- internal exposure scoring
- exposure report generation
- save/history or diff verification
- demo-safe sample inputs

P1:
- dashboard workflow clarity
- encoding cleanup in user-visible text
- clear error handling for demo flows

P2:
- polish, UX improvements, and low-risk refinements

Do not expand into broad live connector work unless it directly fixes the demo-critical flow.

## Current Repository Shape

Important root files:

- `README.md`: user-facing overview and commands.
- `ARCHITECTURE.md`: package structure, API surface, responsibility boundaries.
- `SOLUTION_ASSESSMENT.md`: current product assessment and scope.
- `PRODUCT_STRATEGY.md`: paid buying reasons, competitive position, commercialization priority.
- `OPEN_SOURCE_REFERENCES.md`: open-source reference and license strategy.
- `DEMO.md`: current CLI-first demo commands.
- `TESTING.md`: smoke and verification commands.
- `default.toml`: default runtime configuration.
- `pyproject.toml`: Python package metadata and dependencies.

Important packages:

- `cti_triage/cli.py`: Typer CLI entrypoint.
- `cti_triage/server.py`: FastAPI app and route registration.
- `cti_triage/adapters/`: upstream collection and validation boundaries.
- `cti_triage/pipeline/`: IoC triage orchestration.
- `cti_triage/ingest/`: CSV, JSON, STIX, MISP, OTX, sn0int, stdin parsers.
- `cti_triage/local_import/`: local export import summaries without live collection.
- `cti_triage/exposure/`: exposure evidence parsing, scoring, report building, IoC bridge.
- `cti_triage/output/`: JSON, Markdown, STIX, webhook, exposure report renderers.
- `cti_triage/storage/`: SQLite history and cache modules.
- `cti_triage/web/`: dashboard HTML, CSS, and JavaScript.
- `tests/`: test suite.
- `fixtures/`: sample inputs and demo fixtures.
- `output/`: generated artifacts and local runtime output. Do not treat as source of truth.

## Execution Entry Points

CLI:

```powershell
python -m cti_triage -f fixtures\sample_feed.json -o json
python -m cti_triage triage fixtures\sample_feed.json -o json
python -m cti_triage baseline --domain example.com -o markdown
python -m cti_triage import-dir fixtures -o json
python -m cti_triage collect dbins.co.kr --collector internal-seed -o json
python -m cti_triage collect dbins.co.kr --collector passive-import --passive-root fixtures -o json
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures -o markdown
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --live-probe -o json
python -m cti_triage exposure example.com -f fixtures\sample_exposure.json -o markdown
python -m cti_triage exposure example.com --ioc-file fixtures\sample_feed.json --parser json -o markdown
python -m cti_triage exposure-history list --history-db output\demo_history.db -o json
python -m cti_triage serve
python -m cti_triage watch --dir ./feeds
python -m cti_triage sn0int all
```

Current domain assessment workflow:

```text
domain
  -> internal-seed
  -> passive-import
  -> optional live-probe
  -> triage
  -> ioc_bridge
  -> exposure report
  -> history
```

Provenance tiers:

- `seed-derived`
- `passive-observed`
- `live-validated`

Server routes currently include:

- `GET /`
- `GET /favicon.ico`
- `GET /health`
- `GET /api/config`
- `POST /api/config/features`
- `GET /api/stats`
- `POST /api/baseline`
- `POST /api/import/local`
- `POST /api/triage`
- `POST /triage`
- `POST /api/triage/upload`
- `POST /api/exposure`
- `POST /api/exposure/upload`
- `POST /api/exposure/analyze`
- `GET /api/exposure/history`
- `GET /api/exposure/history/{report_id}`
- `GET /api/exposure/history/{old_id}/diff/{new_id}`
- `DELETE /api/exposure/history/{report_id}`

Notes:

- `assess-domain` is currently CLI-first, not an API route.
- `/api/import/local` is a local privileged workflow, not a remote collection API.

## Engineering Rules

### Keep IoC and Exposure Responsibilities Separate

Do not merge `PipelineOutput` and `ExposureReport`.

- IoC triage belongs in `pipeline/`, `ingest/`, `normalize/`, `scoring/`, `output/`.
- Exposure reporting belongs in `exposure/`, `types/exposure.py`, `output/exposure_markdown.py`.
- The bridge between them is `cti_triage/exposure/ioc_bridge.py`.

If a new feature combines IoC and exposure data, add a thin adapter or API orchestration layer rather than changing the core IoC pipeline model.

### Treat Input as Untrusted

All uploaded files and pasted text are untrusted.

- Keep size limits enforced in `server.py`.
- Avoid executing uploaded content.
- Parse with structured parsers where possible.
- Preserve source metadata.
- Return controlled errors rather than tracebacks.

### Default Local-First Behavior

Do not add external calls to default paths.

- LLM enrichment remains disabled by default.
- MISP/OpenCTI/Shodan/GitHub/VirusTotal/urlscan-style integrations must be opt-in.
- If adding a connector, document API keys, rate limits, source policy, and legality flag handling.

### Sensitive Data Handling

- Do not print full passwords, cookies, tokens, API keys, card data, or session data in reports.
- Use `cti_triage/exposure/redact.py` or add a similarly explicit redaction helper.
- If raw sensitive data must be stored for local analysis, document why and gate it behind an explicit option.

### UI/UX Direction

The UI should be workflow-first, not dashboard-first.

Users should quickly understand:

1. what to input,
2. what the tool analyzes,
3. what risks were found,
4. what to do next,
5. what report was generated.

Keep non-developer language in the UI. Prefer "증거 파일", "위험 점수", "즉시 조치", "근거 표" over internal implementation terms.

### Open Source Use

Prefer:

- format ingest,
- API clients as optional dependencies,
- CLI wrappers,
- export import.

Avoid:

- copying GPL/AGPL code into this MIT project,
- bundling external tools without license review,
- scraping services in ways that violate terms.

See `OPEN_SOURCE_REFERENCES.md`.

## Editing Guidance

- Keep changes scoped to the requested work.
- Do not rewrite generated files in `output/` unless the task is explicitly about generated samples.
- Do not commit `.pyc`, `__pycache__`, `.pytest_cache`, local SQLite DBs, or runtime output.
- If a document describes a command or route, verify it exists or mark it as `TODO`.
- If a claim depends on current external project licensing, cite the source or mark it as requiring review.

## Known Current Issues

- `python -m pytest` cannot run unless `pytest` is installed in the active environment.
- On Windows CP949 consoles, some Rich/Typer help output can fail with `UnicodeEncodeError`. Use UTF-8 terminal settings or avoid relying on root `--help` as the only smoke test.
- Several source comments and old strings still show encoding artifacts. Prefer fixing user-visible text before product demos.
