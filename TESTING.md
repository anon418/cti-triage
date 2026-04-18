# TESTING.md

This document describes how to validate the current repository.

The current product is a local-first internal exposure intelligence workbench, so the highest-value checks are the CLI-first local workflows.

## Current Test Areas

Tests live in `tests/`.

Current areas include:

- `test_pipeline.py`: IoC pipeline behavior
- `test_cli.py`: CLI behavior
- `test_baseline.py`: baseline builder, CLI, and API behavior
- `test_server.py`: FastAPI routes and upload behavior
- `test_exposure.py`: exposure parsing, rendering, and CLI exposure path
- `test_storage.py`: local storage and history behavior
- `test_security.py`: basic security-oriented checks
- `test_adapters.py`: collector and adapter behavior
- `test_audience.py`: audience renderers
- `test_output.py`: output renderers
- `test_watch.py`: directory watch behavior
- `test_types.py`: model behavior

## Required Environment

Python:

```text
requires-python = >=3.11
```

Package metadata is in `pyproject.toml`.

Development test dependency:

```text
pytest>=7.4
```

Known current environment issue:

- `python -m pytest` fails if `pytest` is not installed in the active interpreter.

## Primary Smoke Tests

Compile all Python files:

```powershell
python -m compileall cti_triage tests scripts
```

IoC triage:

```powershell
python -m cti_triage -f fixtures\sample_feed.json -o json
python -m cti_triage triage fixtures\sample_feed.json -o json
```

Baseline:

```powershell
python -m cti_triage baseline --domain example.com -o markdown
python -m cti_triage baseline --ip 203.0.113.10 --email security@example.com -o json
```

Local import summary:

```powershell
python -m cti_triage import-dir fixtures -o json
python -m cti_triage import-dir fixtures --recursive -o markdown
```

Exposure report:

```powershell
python -m cti_triage exposure example.com -f fixtures\sample_exposure.json -o markdown
python -m cti_triage exposure example.com --ioc-file fixtures\sample_feed.json --parser json -o markdown
```

Current domain assessment flow:

```powershell
python -m cti_triage collect dbins.co.kr --collector internal-seed -o json
python -m cti_triage collect dbins.co.kr --collector passive-import --passive-root fixtures -o json
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures -o markdown
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --live-probe -o markdown
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --live-probe -o json --save --history-db output\dbins_assess_test.db
python -m cti_triage exposure-history list --history-db output\dbins_assess_test.db -o json
```

## Acceptance Checklist

These are the highest-value checks for the current demo-complete beta milestone.

### 1. Local-only assessment

```powershell
python -m cti_triage assess-domain dbins.co.kr -o json
```

Expected success:

- `assessment_mode = candidate_discovery`
- `authorization_status = no_allowlist_provided`
- `external_calls_allowed = true`
- `employee_evidence_provided = false`
- `employee_exposure_detected = false`
- finding levels are present in `discovery_stages`

### 2. API-only GitHub

```powershell
python -m cti_triage assess-domain dbins.co.kr --env-file .env --enrich github --api-key-env github=GITHUB_TOKEN -o markdown
```

Expected success:

- local-only execution still works if the token is missing or the provider fails
- provider status is reported under `api_enrichment.providers`
- findings remain honestly labeled as API-enriched observations
- no raw token is printed or stored

### 3. API-only SecurityTrails

```powershell
python -m cti_triage assess-domain dbins.co.kr --env-file .env --enrich securitytrails --api-key-env securitytrails=SECURITYTRAILS_API_KEY -o markdown
```

Expected success:

- provider failures remain non-fatal
- provider status and evidence counts are reported
- SecurityTrails alone does not create employee exposure

### 4. Local evidence plus employee directory

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --evidence-file fixtures\demo_dbins_employee_exposure.json --employee-directory fixtures\demo_employee_directory.csv -o json
```

Expected success:

- `assessment_mode = employee_exposure_triage`
- `employee_evidence_provided = true`
- `employee_directory_provided = true`
- `employee_exposure_detected = true`
- evidence-backed employee exposure appears only for findings with real supporting evidence

### 5. Hybrid local plus API

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --env-file .env --enrich github --api-key-env github=GITHUB_TOKEN -o json
```

Expected success:

- passive/local candidates and API-enriched observations can coexist
- provider failures are non-fatal
- finding levels remain separated

### 6. Unauthorized domain guard

```powershell
Set-Content -Path output\unauthorized_domains_test.txt -Value "lge.co.kr"
python -m cti_triage assess-domain dbins.co.kr --authorized-domains output\unauthorized_domains_test.txt --live-probe --enrich securitytrails --api-key-env securitytrails=SECURITYTRAILS_API_KEY -o json
```

Expected success:

- unauthorized targets block external API enrichment and live probing
- `authorization_status = unauthorized_external_calls_blocked` when the target is not allowed
- `external_calls_allowed = false`
- local-only assessment still runs
- blocked providers report a status such as `blocked_unauthorized_domain` with `key_status = not_checked_due_to_authorization`

### 7. Hybrid plus save and history

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --evidence-file fixtures\demo_dbins_employee_exposure.json --employee-directory fixtures\demo_employee_directory.csv --save --history-db output\dbins_assess_acceptance.db -o json
python -m cti_triage exposure-history list --history-db output\dbins_assess_acceptance.db -o json
```

Expected success:

- the report is saved locally
- `history_id` is returned
- history listing shows the saved assessment

### 8. Live probe trust semantics

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --live-probe -o json
```

Expected success:

- live-validated findings include `metadata.validation`
- TLS semantics are explicit with:
  - `tls_verified`
  - `tls_verification_mode`
- report wording does not imply certificate-verified validation when TLS was not verified

Passive import format coverage:

```powershell
python -m cti_triage collect dbins.co.kr --collector passive-import --passive-root fixtures -o json
```

Current supported local passive files include:

- Amass text output such as `fixtures\passive_dbins_amass.txt`
- Subfinder JSONL output such as `fixtures\passive_dbins_subfinder.jsonl`
- CT or certificate-derived JSON such as `fixtures\passive_dbins_ct.json`
- SpiderFoot CSV export containing domain, URL, or email findings for the target domain

Collection breadth check:

```powershell
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures -o json
```

Expected success:

- `collection_summary` is present
- `collection_summary.source_families_used` is populated
- `collection_summary.findings_per_source` is populated
- `collection_summary.unique_assets` is greater than zero

Local server:

```powershell
python -m cti_triage serve --host 127.0.0.1 --port 8080
```

Health check:

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8080/health
```

## Pytest

When pytest is installed:

```powershell
python -m pytest
```

Focused runs:

```powershell
python -m pytest tests\test_server.py tests\test_exposure.py -q
python -m pytest tests\test_pipeline.py -q
python -m pytest tests\test_cli.py -q
python -m pytest tests\test_adapters.py -q
```

## API Manual Assertions

Exposure JSON:

```powershell
python -c "from fastapi.testclient import TestClient; from cti_triage.server import create_app; from cti_triage.types.config import AppConfig; c=TestClient(create_app(AppConfig())); payload={'evidence':[{'evidence_type':'credential_leak','target_domain':'example.com','affected_identity':'admin@example.com','secret_value':'Password123!','source_name':'unit'}]}; r=c.post('/api/exposure?target=example.com&format=json', json=payload); assert r.status_code==200, r.text; assert r.json()['stats']['credential_leaks']==1; print('ok')"
```

Baseline JSON:

```powershell
python -c "from fastapi.testclient import TestClient; from cti_triage.server import create_app; from cti_triage.types.config import AppConfig; c=TestClient(create_app(AppConfig())); r=c.post('/api/baseline?format=json', json={'domain':['example.com']}); assert r.status_code==200, r.text; assert r.json()['assertion_level']=='non_assertive'; print('ok')"
```

Local import JSON:

```powershell
python -c "from fastapi.testclient import TestClient; from cti_triage.server import create_app; from cti_triage.types.config import AppConfig; c=TestClient(create_app(AppConfig())); r=c.post('/api/import/local?format=json', data={'root':'fixtures','max_files':'20'}); assert r.status_code==200, r.text; assert r.json()['supported_files'] >= 1; print('ok')"
```

Exposure analyze:

```powershell
python -c "from fastapi.testclient import TestClient; from cti_triage.server import create_app; from cti_triage.types.config import AppConfig; c=TestClient(create_app(AppConfig())); evidence=b'{\"evidence\":[{\"evidence_type\":\"credential_leak\",\"target_domain\":\"example.com\",\"affected_identity\":\"admin@example.com\",\"secret_value\":\"Password123!\",\"source_name\":\"unit\"}]}'; iocs=b'evil.example.com\nhxxps://phish[.]example.com/login\n'; files=[('evidence_files', ('evidence.json', evidence, 'application/json')), ('ioc_files', ('iocs.txt', iocs, 'text/plain'))]; r=c.post('/api/exposure/analyze?format=json', data={'target':'example.com','min_ioc_score':'0'}, files=files); assert r.status_code==200, r.text; assert r.json()['stats']['credential_leaks']==1; print('ok')"
```

Exposure history save, diff, and delete remain valid through the current API routes:

- `GET /api/exposure/history`
- `GET /api/exposure/history/{report_id}`
- `GET /api/exposure/history/{old_id}/diff/{new_id}`
- `DELETE /api/exposure/history/{report_id}`

## Fixtures

Current fixtures include:

- `fixtures/sample_feed.json`
- `fixtures/sample_exposure.json`
- `fixtures/demo_internal_exposure.json`
- `fixtures/demo_internal_iocs.txt`
- `fixtures/passive_dbins_assets.txt`
- `fixtures/passive_dbins_observed.json`
- `fixtures/live_probe_dbins_validation.json`

Generated output examples under `output/` are local artifacts and should not be treated as canonical source.

## Known Issues

- Root `python -m cti_triage --help` can fail on some Windows CP949 consoles because Rich and Typer may emit Unicode output.
- Some legacy source comments and user-facing strings still contain encoding artifacts.
- `pytest` is not available unless installed in the active environment.
