# fixtures

This directory contains sample inputs, passive-import snapshots, and demo fixtures.

These files support local testing and demo workflows.
They are not a live collection source and should not be presented as product source of truth.

Examples include:

- baseline and exposure samples
- demo IoC files
- passive discovery snapshots
- live-probe validation snapshots
- employee evidence schema examples

Current passive discovery examples:

- `passive_dbins_amass.txt`: Amass-style text output with one subdomain per line
- `passive_dbins_subfinder.jsonl`: Subfinder-style JSONL output with fields such as `host`, `input`, and `source`
- `passive_dbins_ct.json`: certificate-derived JSON with fields such as `common_name`, `name_value`, and `dns_names`

Current employee evidence examples:

- `demo_dbins_employee_exposure.json`: canonical employee evidence examples for credential leak, session cookie, and API key or source-code exposure
- `demo_employee_directory.csv`: local employee directory for known employee matching
- See [EMPLOYEE_EVIDENCE_SCHEMA.md](../EMPLOYEE_EVIDENCE_SCHEMA.md) for the supported evidence schema
