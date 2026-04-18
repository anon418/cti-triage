# Architecture

This document describes the current codebase as it exists today.

The repository is organized around a local-first internal exposure intelligence workflow, not a broad generic CTI platform.

## Product Shape

Current workflow:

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

Supporting workflows also exist for:

- seed-only baseline,
- local export import summary,
- direct evidence-to-report generation,
- IoC-file-to-report generation.

Default architectural assumptions:

- local-first processing,
- external APIs off by default,
- LLM off by default,
- explicit save for report history,
- evidence without source context is not overstated.

## Execution Entry Points

```text
python -m cti_triage
python -m cti_triage triage
python -m cti_triage baseline
python -m cti_triage import-dir
python -m cti_triage exposure
python -m cti_triage collect
python -m cti_triage assess-domain
python -m cti_triage exposure-history
python -m cti_triage serve
python -m cti_triage watch
python -m cti_triage sn0int
```

## Main Packages

```text
cti_triage/
  adapters/      Upstream collection and validation boundaries.
  dedup/         Exact and fuzzy merge logic.
  exposure/      Evidence parsing, scoring, report building, ioc_bridge.
  filter/        Allowlist, age, and reputation filters.
  ingest/        CSV, JSON, STIX, MISP, OTX, sn0int, and text parsers.
  local_import/  Local export import summaries.
  normalize/     Defang/refang and IoC normalization.
  output/        JSON, Markdown, STIX, webhook, and exposure renderers.
  pipeline/      IoC triage orchestration.
  scoring/       Deterministic local scoring and mapping.
  storage/       SQLite-backed local storage and history.
  types/         Shared models and schemas.
  web/           Dashboard template and static assets.
```

Important current upstream adapters:

- `internal_seed.py`
- `passive_import.py`
- `live_probe.py`

## Domain Assessment Flow

The current upstream domain assessment path lives primarily in the CLI.

```text
domain seed
  -> adapters.internal_seed
  -> adapters.passive_import
  -> optional adapters.live_probe
  -> Pipeline
  -> exposure.ioc_bridge
  -> build_exposure_report
  -> ExposureHistory
```

Provenance tiers:

- `seed-derived`
- `passive-observed`
- `live-validated`

Validation signals currently include:

- scheme
- status code
- title
- redirect target
- login/auth keywords

## IoC Triage Flow

```text
input files or text
  -> IngestRegistry
  -> normalization
  -> dedup
  -> filters
  -> heuristic scoring
  -> MITRE mapping
  -> Admiralty evaluation
  -> PipelineOutput
```

Core models:

- `RawIoC`
- `NormalizedIoC`
- `ScoredIoC`
- `PipelineOutput`

## Exposure Report Flow

```text
exposure evidence
  -> exposure.parser
  -> ExposureEvidence
  -> exposure.scoring
  -> ExposureReport
  -> ExposureMarkdownRenderer
```

Optional bridge from IoC triage:

```text
IoC file or domain assessment output
  -> PipelineOutput
  -> exposure.ioc_bridge
  -> ExposureEvidence
  -> ExposureReport
```

Core models:

- `ExposureEvidence`
- `ExposureReportStats`
- `ExposureReport`

## Responsibility Boundaries

`PipelineOutput` and `ExposureReport` remain separate.

- IoC triage belongs in `pipeline/`, `ingest/`, `normalize/`, `filter/`, `scoring/`, and `output/`.
- Exposure reporting belongs in `exposure/`, `types/exposure.py`, and `output/exposure_markdown.py`.
- The bridge between them is `cti_triage/exposure/ioc_bridge.py`.

This separation keeps the current product narrow and makes the domain assessment workflow reuse the existing downstream core instead of replacing it.

## Server Surface

Current routes:

- `GET /`
- `GET /favicon.ico`
- `GET /health`
- `GET /api/config`
- `POST /api/config/features`
- `GET /api/stats`
- `POST /api/triage`
- `POST /triage`
- `POST /api/triage/upload`
- `POST /api/baseline`
- `POST /api/import/local`
- `POST /api/exposure`
- `POST /api/exposure/upload`
- `POST /api/exposure/analyze`
- `GET /api/exposure/history`
- `GET /api/exposure/history/{report_id}`
- `GET /api/exposure/history/{old_id}/diff/{new_id}`
- `DELETE /api/exposure/history/{report_id}`

Implementation notes:

- Route registration is split across `cti_triage/server_routes/`.
- Shared helpers live in `cti_triage/server_helpers.py`.
- `assess-domain` is not currently exposed as an API route.
- `/api/import/local` is a local import workflow with root restrictions, not a remote connector surface.

## Current Features Vs Future Work

Current product features:

- local-first domain assessment through seed, passive import, and optional live probe
- local IoC triage
- baseline reporting
- local import summary
- exposure reporting
- report save, history, diff, and delete

Partial or experimental surfaces:

- web dashboard for guided local workflows
- STIX and webhook outputs
- connector boundaries for MISP and OpenCTI

Future roadmap, not current architecture:

- broad live connector coverage
- generic CTI platform behavior
- default external passive DNS or SaaS enrichment
- broad scanning orchestration as a primary product identity

## Verification Commands

```powershell
python -m compileall cti_triage tests
python -m cti_triage triage fixtures\sample_feed.json -o json
python -m cti_triage exposure example.com -f fixtures\sample_exposure.json -o markdown
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures -o markdown
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --live-probe -o json
```

If `pytest` is installed:

```powershell
python -m pytest
```
