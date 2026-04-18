# Employee Evidence Schema

This document defines the supported local employee evidence schema for `assess-domain --evidence-file`.

The product is a local-first employee exposure triage and internal exposure intelligence workbench.
This schema is meant to keep evidence ingestion consistent, explainable, and ready for future opt-in provider normalization.

## Purpose

Use this schema when you want to import local employee-related evidence such as:

- company-domain identity observations
- credential leaks
- session or cookie findings
- API key or source-code exposure
- internal URL or access-surface observations

The parser remains flexible, but these canonical fields are the supported product schema.

## Finding Rules

- A company-domain email alone is a `company-domain identity`, not a confirmed employee.
- A local employee directory match upgrades that identity to `known employee match`.
- Privileged or sensitive department, role, or criticality raises priority.
- `evidence-backed employee exposure` requires real supporting evidence such as:
  - company-domain identity
  - credential, session, token, or API key evidence
  - internal access surface correlation
  - or a combination of these
- Seed-only or passive-only candidate generation does not create employee exposure by itself.

## Supported Wrapper

JSON files may use either:

```json
[
  { "...": "..." }
]
```

or:

```json
{
  "evidence": [
    { "...": "..." }
  ]
}
```

Supported wrapper keys:

- `evidence`
- `exposures`
- `items`
- `results`
- `data`

## Canonical Fields

### Required Fields

- `evidence_type`
  - supported values:
    - `credential_leak`
    - `session_cookie`
    - `source_code_exposure`
    - `exposed_service`
    - `phishing_domain`
    - `telegram_post`
    - `financial_data`
    - `darkweb_listing`
    - `other`
- `target_domain`
  - company domain under assessment
  - if omitted, the CLI target domain is used when available
- `source_name`
  - short local source label such as `local_employee_credential_import`

### Strongly Recommended Fields

- `affected_identity`
  - usually a company-domain email if identity evidence exists
- `affected_asset`
  - internal URL, host, repository, or observed asset
- `source_category`
  - supported values include:
    - `internal`
    - `manual`
    - `osint`
    - `github`
    - `darkweb`
    - `other`
- `observed_at`
  - ISO 8601 timestamp
- `confidence`
  - `0.0` to `1.0`, or percentage-like value that can be normalized

### Optional Secret Fields

- `secret_type`
  - examples:
    - `password`
    - `session`
    - `cookie`
    - `token`
    - `api_key`
- `masked_secret`
  - preferred for product-safe local imports
- `secret_value`
  - supported for local analysis, but should be handled carefully
- `source_url`
  - evidence page or reference URL

### Optional Context Fields

- `tags`
- `title`
- `description`
- `first_seen`
- `last_seen`
- `raw_snapshot_ref`
- `legality_flag`

### Optional Metadata Container

You may place extra context in:

- `metadata`
- `attributes`
- `context`

Nested values from those objects are preserved in `evidence.metadata`.

## Supported Alias Fields

The parser also normalizes these aliases into canonical fields:

- `identity_email` -> `affected_identity`
- `employee_email` -> `affected_identity`
- `company_email` -> `affected_identity`
- `internal_url` -> `affected_asset`
- `asset_url` -> `affected_asset`
- `secret_masked` -> `masked_secret`
- `secret_excerpt` -> `masked_secret`
- `provider_url` -> `source_url`
- `evidence_url` -> `source_url`
- `observed_url` -> `source_url`

## Example Records

### 1. Credential Leak

```json
{
  "evidence_type": "credential_leak",
  "target_domain": "dbins.co.kr",
  "affected_identity": "vpn-admin@dbins.co.kr",
  "affected_asset": "https://vpn.dbins.co.kr/login",
  "secret_type": "password",
  "masked_secret": "Wi*********24!",
  "source_category": "darkweb",
  "source_name": "local_employee_credential_import",
  "source_url": "https://evidence.local/dbins/cred-001",
  "observed_at": "2026-04-16T09:00:00+00:00",
  "confidence": 0.95,
  "tags": ["employee_access", "vpn", "admin", "plaintext_password"]
}
```

### 2. Session Cookie

```json
{
  "evidence_type": "session_cookie",
  "target_domain": "dbins.co.kr",
  "affected_identity": "analyst@dbins.co.kr",
  "affected_asset": "https://sso.dbins.co.kr/auth/login",
  "secret_type": "session",
  "masked_secret": "se************id",
  "source_category": "internal",
  "source_name": "local_employee_session_import",
  "observed_at": "2026-04-16T11:30:00+00:00",
  "confidence": 0.90,
  "tags": ["employee_access", "sso", "session"]
}
```

### 3. API Key Or Source-Code Exposure

```json
{
  "evidence_type": "source_code_exposure",
  "target_domain": "dbins.co.kr",
  "affected_identity": "security@dbins.co.kr",
  "affected_asset": "https://admin.dbins.co.kr/",
  "secret_type": "api_key",
  "masked_secret": "sk************42",
  "source_category": "github",
  "source_name": "local_employee_token_import",
  "observed_at": "2026-04-15T13:00:00+00:00",
  "confidence": 0.86,
  "tags": ["employee_access", "admin", "api_key", "token"]
}
```

### 4. Internal URL Observation

```json
{
  "evidence_type": "exposed_service",
  "target_domain": "dbins.co.kr",
  "affected_asset": "https://mail.dbins.co.kr/owa",
  "source_category": "osint",
  "source_name": "local_internal_url_observation",
  "observed_at": "2026-04-16T12:00:00+00:00",
  "confidence": 0.75,
  "tags": ["mail", "owa", "employee_access"]
}
```

### 5. Employee Identity Only

```json
{
  "evidence_type": "other",
  "target_domain": "dbins.co.kr",
  "affected_identity": "staff@dbins.co.kr",
  "source_category": "manual",
  "source_name": "local_identity_observation",
  "observed_at": "2026-04-16T12:30:00+00:00",
  "confidence": 0.60,
  "tags": ["employee_access"]
}
```

This last example should remain a company-domain identity unless stronger supporting evidence exists.

## CSV Support

CSV files should use canonical field names as headers when possible.

Recommended headers:

- `evidence_type`
- `target_domain`
- `affected_identity`
- `affected_asset`
- `secret_type`
- `masked_secret`
- `source_category`
- `source_name`
- `source_url`
- `observed_at`
- `confidence`
- `tags`
- `description`

## Report Interpretation

The report distinguishes:

- `company-domain identity`
- `known employee match`
- `privileged or sensitive role`
- `credential, session, token, or API key evidence`
- `internal access surface correlation`

Those are not all equal.
A company-domain identity alone is weaker than a directory-matched employee with token evidence tied to VPN, SSO, mail, or admin surfaces.

## GitHub Provider Preparation

Future GitHub provider results should normalize into this schema.

Planned scope:

- opt-in only
- environment variable token only
- public code search only
- search company domain and selected internal-surface terms
- extract company-domain identity, internal URL, and secret-like context
- mask secret-like values before ingestion
- convert results into this employee evidence schema
- never claim confirmed leak automatically
