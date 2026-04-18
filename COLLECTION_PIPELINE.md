# Collection Pipeline

This document explains how to build a local-first collection pipeline around the current `assess-domain` workflow without turning CTI Triage into a generic CTI platform or a random wrapper around external tools.

## Product Boundary

CTI Triage is a local-first employee exposure triage and internal exposure intelligence workbench.

The collection pipeline is intentionally narrow:

- external open-source tools can run outside the product
- their exported results can be imported locally
- imported findings become `passive_observed` candidates
- opt-in API provider findings become `api_enriched` observed candidates
- employee evidence and employee directory inputs can upgrade findings only when real supporting evidence exists

It is not intended to be a broad crawler or a universal CTI ingestion layer.

## Current Collection Path

```text
domain
  -> internal-seed
  -> passive-import
  -> optional live-probe
  -> optional API enrichment
  -> optional employee evidence ingest
  -> optional employee directory matching
  -> exposure report
  -> history / diff
```

## Integration Types

The collection pipeline uses four integration types:

- `runner_import`
  - an analyst runs an external open-source tool and imports the resulting file locally
- `file_import`
  - CTI Triage reads a local export or evidence file directly
- `api_provider`
  - an opt-in official API enrichment provider adds external context
- `local_evidence`
  - user-provided employee evidence and employee directory inputs

Report semantics follow these boundaries:

- runner/import findings are `passive_observed` unless stronger evidence exists
- API findings are `api_enriched` observed candidates, not confirmed compromise
- local evidence can upgrade findings only with real supporting context

## Supported Local Passive Imports

### 1. Subfinder JSONL

Integration type: `runner_import`

Install hint:

```powershell
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

Run Subfinder externally and save JSONL output locally.

Example:

```powershell
subfinder -d dbins.co.kr -oJ > output\dbins_subfinder.jsonl
python -m cti_triage assess-domain dbins.co.kr --passive-root output -o markdown
```

Expected input shape:

```json
{"host":"sso.dbins.co.kr","input":"dbins.co.kr","source":"crtsh"}
```

Expected source family:

- `subfinder`

Finding level mapping:

- `passive_observed`

### 2. Amass Text

Integration type: `runner_import`

Install hint:

```powershell
go install -v github.com/owasp-amass/amass/v4/...@master
```

Run Amass externally and save a text file with one subdomain per line.

Example:

```powershell
amass enum -passive -d dbins.co.kr -o output\dbins_amass.txt
python -m cti_triage assess-domain dbins.co.kr --passive-root output -o markdown
```

Expected input shape:

```text
vpn.dbins.co.kr
mail.dbins.co.kr
admin.dbins.co.kr
```

Expected source family:

- `amass`

Finding level mapping:

- `passive_observed`

### 3. CT / Certificate JSON

Integration type: `file_import`

Import local certificate-transparency or certificate-derived JSON that contains CN or SAN-style values.

Example:

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root output -o json
```

Expected supported fields include:

- `common_name`
- `name_value`
- `dns_names`
- `names`
- `san`
- `subject_alt_names`

Expected source family:

- `certificate_transparency`

Finding level mapping:

- `passive_observed`

### 4. SpiderFoot Export

Integration type: `runner_import`

Install hint:

- run SpiderFoot externally using your own authorized module set
- export findings to CSV in a dedicated local import folder

SpiderFoot exports can be imported locally in narrow scope when they contain domain, URL, or email findings for the target domain.

Example CSV:

```text
Type,Data,Source
INTERNET_NAME,vpn.dbins.co.kr,SpiderFoot
URL,https://admin.dbins.co.kr/,SpiderFoot
EMAILADDR,security@dbins.co.kr,SpiderFoot
```

Example command:

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root output -o markdown
```

Notes:

- SpiderFoot imports are treated as `passive_observed` candidates
- SpiderFoot alone does not create employee exposure
- unrelated strings that merely contain the domain token are ignored

Expected source family:

- `spiderfoot`

Finding level mapping:

- `passive_observed`

## Other Open-Source Boundaries

### sn0int

Integration type:

- `runner_import`

Current state:

- explicit CLI runner and JSON parsing path exist

Notes:

- use sn0int externally and import or route results through the bounded adapter path
- sn0int is an analyst-driven collection boundary, not a default crawler inside CTI Triage

### MISP Export

Integration type:

- `file_import`

Current state:

- local MISP-style event JSON parsing exists
- live MISP API is not the default path

### OpenCTI Export

Integration type:

- `file_import`

Current state:

- local OpenCTI-specific export import is still planned
- STIX-oriented import support exists, but OpenCTI should still be positioned as export/import first

## API Enrichment

Current real opt-in providers:

- GitHub Code Search
- SecurityTrails subdomains

Example GitHub API-only run:

```powershell
python -m cti_triage assess-domain dbins.co.kr --env-file .env --enrich github --api-key-env github=GITHUB_TOKEN -o markdown
```

Example SecurityTrails API-only run:

```powershell
python -m cti_triage assess-domain dbins.co.kr --env-file .env --enrich securitytrails --api-key-env securitytrails=SECURITYTRAILS_API_KEY -o markdown
```

How these are labeled:

- Subfinder / Amass / CT / SpiderFoot imports -> `passive_observed`
- GitHub / SecurityTrails provider results -> `api_enriched`

API-only observations are still not confirmed employee exposure by themselves.

API provider behavior:

- opt-in only
- env var key only
- provider budget controls apply
- duplicate queries are cached within a run
- failures remain non-fatal
- raw secrets are never stored in reports, config, history, or logs

## Employee Evidence Upgrade Path

Employee exposure requires real evidence.

Upgrade inputs:

- `--evidence-file` for employee evidence records
- `--employee-directory` for local employee identity context

Example:

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --evidence-file fixtures\demo_dbins_employee_exposure.json --employee-directory fixtures\demo_employee_directory.csv -o markdown
```

Important semantics:

- company-domain identity alone is not exposure
- employee directory match alone is not exposure
- privileged role or inactive status is context only
- evidence-backed employee exposure requires real exposure evidence such as credentials, sessions, tokens, API keys, source-code exposure, or internal access surface correlation with supporting evidence

## Collection Breadth Summary

`assess-domain` now summarizes collection breadth in JSON and Markdown.

Summary includes:

- source families used
- findings per source
- unique assets
- internal access surfaces
- company-domain identities
- secret-like or source-code findings
- evidence-backed employee exposures

Source coverage should be read by integration type:

- `runner_import` / `file_import` -> passive observed breadth
- `api_provider` -> opt-in enrichment breadth
- `local_evidence` -> evidence-backed upgrade path

## Save / History Verification

Example end-to-end path:

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --evidence-file fixtures\demo_dbins_employee_exposure.json --employee-directory fixtures\demo_employee_directory.csv --save --history-db output\collection_pipeline_history.db -o json
python -m cti_triage exposure-history list --history-db output\collection_pipeline_history.db -o json
```

Success means:

- `history_id` is returned by `assess-domain`
- the same report appears in `exposure-history list`
- the same DB path can be used with `show` and `diff`
