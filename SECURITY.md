# SECURITY.md

This document describes security expectations for CTI Triage.

## Security Model

CTI Triage processes potentially sensitive CTI, OSINT, and breach exposure evidence. The default security posture is:

- local-first processing,
- external APIs opt-in only,
- LLM disabled by default,
- uploaded files treated as untrusted,
- sensitive values masked in reports.

## Sensitive Data

Potentially sensitive inputs include:

- leaked accounts,
- passwords,
- cookies,
- session tokens,
- API keys,
- private URLs,
- internal hostnames,
- customer names,
- source URLs,
- raw snapshots from leak sources.

Rules:

- Do not display raw secrets in reports.
- Use `cti_triage/exposure/redact.py` for masking.
- Prefer `masked_secret` over `secret_value` in rendered output.
- Do not send raw sensitive values to LLM or external APIs unless explicitly configured and approved.
- If history saving is used, understand that report JSON and Markdown are stored locally in SQLite.

## Upload Handling

Server upload endpoints:

- `POST /api/triage/upload`
- `POST /api/exposure/upload`
- `POST /api/exposure/analyze`

Current limits:

- request body limit for text triage: `MAX_BODY_SIZE = 10 * 1024 * 1024`
- per uploaded file limit: `MAX_UPLOAD_SIZE = 50 * 1024 * 1024`

Rules:

- Treat all uploaded content as untrusted.
- Never execute uploaded content.
- Decode text defensively with replacement behavior where implemented.
- Return HTTP 4xx errors for invalid input.
- Avoid leaking stack traces in API responses.

TODO:

- Add structured malware-safe file handling guidance if binary uploads are introduced.
- Add authentication/authorization before exposing the server outside localhost or trusted networks.

## Local Import Boundaries

`POST /api/import/local` reads files from the server machine and must be treated as a privileged local-workbench capability, not a general remote API.

Current controls:

- `config.local_import.allowed_roots` restricts server-side local import roots. The default is `["."]`, resolved relative to the server process working directory.
- `config.local_import.max_files` caps the number of supported files processed per request.
- `config.local_import.max_file_size_mb` skips oversized local files before parsing.
- The CLI `import-dir` command is still a direct local operator action and does not make network calls.

Operational rules:

- Do not expose `/api/import/local` to untrusted users without authentication and per-user path policy.
- Do not add recursive import defaults that scan broad home, system, or drive roots.
- Keep local import focused on customer-owned exports and retained tool results, not hidden collection.

## Server Exposure

The CLI `serve` command defaults to host `127.0.0.1` and port `8080`.

Operational guidance:

- Keep local workbench use on `127.0.0.1` unless there is an explicit deployment plan.
- Do not expose the FastAPI server directly to the internet.
- Add authentication, TLS termination, and access controls before multi-user deployment.
- Review CORS settings before production use. Default CORS is limited to `http://127.0.0.1:8080` and `http://localhost:8080`.
- Docker or shared-server deployments that bind `0.0.0.0` are server mode and need access control.

## External APIs and LLM

Configuration:

- `default.toml` has `[general].offline_mode = true`.
- `[llm].enabled = false` by default.
- `anonymize_before_send = true` is configured for LLM enrichment.

Rules:

- Do not enable external APIs by default.
- API keys must not be committed.
- Use environment variables or private config files.
- Record source name, source category, and confidence for external data.
- Respect API terms, quotas, and data redistribution restrictions.

## Report History

Exposure report history is stored only when `save=true` is provided to exposure APIs.

Routes:

- `GET /api/exposure/history`
- `GET /api/exposure/history/{report_id}`
- `GET /api/exposure/history/{old_id}/diff/{new_id}`
- `DELETE /api/exposure/history/{report_id}`

Storage:

- Uses `config.storage.sqlite_path`.
- Default path in config is `cti_history.db`.
- `config.storage.retention_days` defines the intended local retention period.
- `.gitignore` excludes `*.db`.

Security note:

- Saved history may include report JSON and Markdown with masked secrets.
- Diff output compares stable evidence fields and must not compare raw secret values.
- Do not assume history is safe for broad sharing.
- Keep local DB files out of source control.
- Retention cleanup runs against saved exposure history before save/list/detail/diff operations.
- Individual saved reports can be deleted through `DELETE /api/exposure/history/{report_id}`.

## Open Source and License Security

Do not copy external tool code into this repository without license review.

Preferred integration:

- API,
- CLI wrapper,
- JSON/CSV/STIX/MISP export ingest,
- optional connector.

See `OPEN_SOURCE_REFERENCES.md`.

## Reporting Security Issues

TODO: define the private contact or issue process for reporting vulnerabilities.

Until then, avoid posting sensitive findings, leaked data, or credentials in public issues or pull requests.
