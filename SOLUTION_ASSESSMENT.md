# SOLUTION_ASSESSMENT.md

Written: 2026-04-17

This document is a current-state product assessment, not a broad vision memo.

## Current Product Assessment

CTI Triage is currently best understood as a local-first internal exposure intelligence workbench.

It is not a universal crawler.
It is not a broad generic CTI platform.

The product already has a working downstream core:

```text
triage
  -> ioc_bridge
  -> exposure report
  -> history
```

The current upstream value now extends that core into a domain-driven workflow:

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

## What Is Truly Implemented

- local IoC triage
- exposure evidence parsing and report generation
- report save, history, diff, and delete
- seed-only baseline reporting
- local export import summary
- domain-driven assessment through `assess-domain`
- local seed-derived candidate generation through `internal-seed`
- local passive candidate enrichment through `passive-import`
- optional local validation through `--live-probe`
- provenance tiers:
  - `seed-derived`
  - `passive-observed`
  - `live-validated`

## What Is Partial Or Supporting

- web dashboard for guided local workflows
- STIX and webhook outputs
- MISP and OpenCTI collector boundaries
- ecosystem documentation for future optional integrations

These exist, but they are not the center of the current product.

## What Is Not Yet The Product

- a broad live-connector platform
- a default SaaS-enrichment workflow
- a generic CTI platform
- a crawler-first platform
- a confirmed-compromise scanner

## Current Product Strength

The repository now demonstrates a coherent internal-exposure-oriented flow:

- start from a company domain or local evidence,
- derive and merge likely internal access surfaces,
- prioritize employee-centric exposure signals,
- explain provenance and validation,
- render a report suitable for analyst and executive review,
- store the result locally and compare it later.

This is a meaningful product nucleus for demos, consulting workflows, and paid-trial conversations.

## Current Product Limits

- live validation is optional and intentionally narrow
- external APIs remain optional and are not the default path
- the CLI path is more mature than the API or UI for domain assessment
- the repository still contains adjacent surfaces that can make it look broader than the current product really is

## Current Decision

For the current milestone, the right product framing is:

> A local-first internal exposure intelligence workbench for domain-driven discovery, low-noise triage, evidence-based reporting, and repeated assessment through history and diff.

Future work should be evaluated against that framing rather than against a generic CTI platform roadmap.
