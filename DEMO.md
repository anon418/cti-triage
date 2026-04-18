# DEMO.md

This milestone is a demo-ready beta for a local-first employee exposure triage and internal exposure intelligence workbench.

The safest demo path is CLI-first.

## Core Demo Flow

Current product workflow:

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

## Recommended Demo Commands

Baseline and import flow:

```powershell
python -m cti_triage baseline --domain example.com --email vpn-admin@example.com -o markdown
python -m cti_triage import-dir fixtures --target demo_internal -o markdown
python -m cti_triage triage fixtures\demo_internal_iocs.txt -o json
python -m cti_triage exposure example.com -f fixtures\demo_internal_exposure.json --ioc-file fixtures\demo_internal_iocs.txt -o markdown
python -m cti_triage exposure example.com -f fixtures\demo_internal_exposure.json --ioc-file fixtures\demo_internal_iocs.txt -o json --save --history-db output\demo_history.db
python -m cti_triage exposure-history list --history-db output\demo_history.db -o json
```

Domain-driven assessment flow:

```powershell
python -m cti_triage collect dbins.co.kr --collector internal-seed -o json
python -m cti_triage collect dbins.co.kr --collector passive-import --passive-root fixtures -o json
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures -o markdown
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --live-probe -o markdown
python -m cti_triage assess-domain dbins.co.kr --passive-root fixtures --live-probe -o json --save --history-db output\dbins_assess_p2.db
python -m cti_triage exposure-history list --history-db output\dbins_assess_p2.db -o json
```

Optional API enrichment control examples:

```powershell
python -m cti_triage assess-domain dbins.co.kr --env-file .env --enrich github --api-key-env github=GITHUB_TOKEN -o markdown
python -m cti_triage assess-domain dbins.co.kr --env-file .env --passive-root fixtures --enrich securitytrails --api-key-env securitytrails=SECURITYTRAILS_API_KEY -o markdown
python -m cti_triage assess-domain dbins.co.kr --env-file .env --passive-root fixtures --enrich github --api-key-env github=GITHUB_TOKEN -o json
```

Current API behavior:

- local-only remains the default
- `.env` is not auto-loaded; use `--env-file` only when you want to load keys for the current run
- if no `--evidence-file` is provided, `assess-domain` remains in `candidate_discovery` mode
- `candidate_discovery` mode does not claim employee exposure
- API enrichment is opt-in and non-fatal
- keys must be provided through environment variables, not hardcoded
- missing keys or provider failures should warn and continue
- GitHub Code Search is the first implemented opt-in provider
- SecurityTrails subdomain enrichment is implemented, and `urlscan`, `HIBP`, `Shodan`, and `Censys` remain planned only

Authorization and provider notes:

- use `config\authorized_domains.example.txt` as the template location for external-call allowlists
- do not commit real authorized domain lists if they are sensitive
- GitHub and SecurityTrails may hit quota or rate limits; those failures remain non-fatal
- the assessment plan shows whether external calls are allowed and which providers will make them

Sample passive discovery input formats under `--passive-root`:

```text
passive_dbins_amass.txt
  vpn.dbins.co.kr
  mail.dbins.co.kr

passive_dbins_subfinder.jsonl
  {"host":"sso.dbins.co.kr","input":"dbins.co.kr","source":"crtsh"}

passive_dbins_ct.json
  {"observed":[{"common_name":"owa.dbins.co.kr","name_value":["owa.dbins.co.kr","webmail.dbins.co.kr"]}]}
```

Diff between two saved exposure reports:

```powershell
python -m cti_triage exposure example.com -f fixtures\demo_internal_exposure.json -o json --save --history-db output\demo_history.db
python -m cti_triage exposure example.com -f fixtures\demo_internal_exposure.json --ioc-file fixtures\demo_internal_iocs.txt -o json --save --history-db output\demo_history.db
python -m cti_triage exposure-history diff <old_report_id> <new_report_id> --history-db output\demo_history.db
```

## Provenance For The Demo

The demo should explain the current finding levels in plain language:

- `estimated candidate`
  - Internal name: `seed-derived`
  - Generated from the company domain and common internal access patterns
  - This is not exposure by itself
- `externally observed candidate`
  - Internal name: `passive-observed`
  - Found in local passive import files under `--passive-root`
  - This is passive evidence, not confirmed compromise
- `validated surface`
  - Internal name: `live-validated`
  - Supported by optional validation signals from `--live-probe`
  - This means the surface was locally validated as reachable or behaving like an auth surface
- `evidence-backed employee exposure`
  - Internal name: `evidence_backed_employee_exposure`
  - Requires real employee evidence such as company-domain email, credential, session, token, API key, or correlated internal access surface evidence
  - This is the strongest current employee-exposure finding level and still should not be described as a confirmed breach

Current validation signals include:

- scheme
- status code
- title
- redirect target
- login or auth keywords

The demo should explain that higher confidence does not automatically mean confirmed compromise. Seed-only and passive-only findings remain candidate-oriented, and employee exposure should only be claimed when real supporting evidence exists.

## Current Demo Value

The current demo proves:

- domain-driven internal exposure candidate discovery
- local-first employee evidence ingestion and employee exposure triage
- local-first passive enrichment without mandatory external SaaS
- deterministic scoring for auth, admin, mail, VPN, SSO, OWA, portal, gateway, and related surfaces
- evidence-based Markdown and JSON exposure reporting
- local save, history, and diff workflows

## What Is Not Claimed In The Demo

- This is not a generic CTI platform demo.
- This is not a universal crawler demo.
- This is not a real-time leak monitoring demo.
- This is not a dark web crawler demo.
- This is not a confirmed-compromise scanner.
- Broad live connector coverage is not part of the default milestone.
- API enrichment is not mandatory and is not required for the demo path.
- `assess-domain` is currently CLI-first and is not yet an API route.

Collector strategy note:

- official API providers are preferred for third-party services
- crawling is allowed only for authorized public pages and must not be used to bypass API limits or access controls
- MCP and agent orchestration help run workflows, but they do not replace real provider data sources
