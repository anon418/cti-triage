# COMMERCIAL_READINESS.md

This document defines the current product state and the criteria for moving from a demo-complete beta toward commercial readiness.

It is a readiness and gap document, not the primary onboarding doc.

For onboarding and daily usage:

- start with [README.md](README.md)
- use [DEMO.md](DEMO.md) for the demo path
- use [TESTING.md](TESTING.md) for verification commands

## Current Product Definition

CTI Triage is a local-first employee exposure triage and internal exposure intelligence workbench.

Current strong path:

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

It is not:

- a generic CTI platform
- a broad crawler
- a dark web scraper
- a confirmed breach detector
- a paid-API-dependent ASM replacement
- an LLM-first analyzer

## Current Implemented Capabilities

- CLI-first `assess-domain` workflow
- deterministic internal-seed candidate generation
- local passive import support for Amass, Subfinder, and certificate-derived inputs
- optional live probe with explicit TLS-verification semantics
- opt-in GitHub and SecurityTrails enrichment
- local employee evidence ingestion
- local employee directory matching
- evidence-backed employee exposure promotion only when real exposure evidence exists
- authorized domain guard for external API calls and live probing
- scoped `--env-file` secret loading
- JSON and Markdown reporting
- local history, save, show, and diff
- interactive CLI wizard

## Demo-Complete Beta Criteria

The product is demo-complete beta only when all of the following are true:

- local-only assessment works from a company domain without external APIs
- API enrichment remains opt-in and non-fatal
- employee exposure is not claimed without real supporting evidence
- estimated, externally observed, validated, API-enriched, and evidence-backed finding levels are clearly separated
- reports are executive-readable and analyst-usable
- save/history or diff works end to end
- exact demo commands are documented and repeatable

## Internal Pilot Criteria

The product is ready for an internal pilot when:

- CLI demo paths are stable on a clean environment
- focused tests cover trust semantics and provider normalization
- authorized domain guard is enforced for external calls
- secret handling avoids raw key persistence
- evidence and employee-directory schemas are documented
- sample runs can be reproduced by another engineer without code changes

## Product Beta Criteria

The product is product-beta, not just demo-beta, when:

- CLI-first workflows are stable for repeated use
- API-only, local-only, evidence-backed, and hybrid modes all behave consistently
- focused CI coverage exists for the core trust semantics
- docs align with actual behavior
- provider failures, rate limits, and missing keys are handled cleanly
- report/history outputs are stable enough for repeated analyst use

## Commercial Readiness Criteria

The product is commercially ready only when the following gaps are addressed:

- access control and RBAC
- audit logging and operator accountability
- packaging and installer quality
- test and CI reliability
- real provider validation against live environments
- data retention and deletion policy
- privacy and legal review
- provider terms and usage policy review
- user documentation and support material
- operational guidance for local storage and sensitive evidence handling

## Current Gaps

- UI:
  CLI-first is strong, but the web path is not the primary finished workflow.
- Tests and CI:
  focused tests exist, but environment-wide `pytest` and CI confidence are still incomplete.
- Real API validation:
  provider behavior is implemented, but live production validation still depends on operator environment and network access.
- RBAC:
  no user or role boundaries yet.
- Audit log:
  no dedicated operator audit trail.
- Packaging:
  no polished installer or packaged distribution flow.
- Docs:
  current docs are aligned, but still CLI- and engineer-oriented.
- Legal and privacy:
  provider terms, data retention, and privacy handling need formal review.

## Competitive Positioning

### OpenCTI

OpenCTI is a CTI operations platform.
CTI Triage is a local-first employee/internal exposure triage and reporting workbench.

### MISP

MISP is strong for sharing and event-centric intelligence operations.
CTI Triage is stronger for local evidence correlation, internal access surface triage, and executive-ready exposure reporting.

### SpiderFoot

SpiderFoot is strong at broad discovery.
CTI Triage is intentionally narrower and stronger at deterministic prioritization, employee evidence framing, and repeatable reporting.

### SecurityTrails

SecurityTrails is a data provider.
CTI Triage uses SecurityTrails-style inputs or enrichment as one source among many and adds local triage, correlation, and reporting.

### HIBP

HIBP is a breach-oriented identity data source.
CTI Triage is a local-first analysis layer that correlates identity signals with internal surfaces, local evidence, and directory context.

## Why Customers Would Use This Product

- It reduces noisy domain and employee exposure signals into a smaller, explainable set of prioritized findings.
- It works locally by default for sensitive evidence handling.
- It combines domain-based candidate discovery with employee evidence and directory context.
- It generates executive-readable outputs without forcing a large CTI platform rollout.
- It supports repeated operation through save, history, and diff.

## What Not To Claim

Do not claim that the product is:

- real-time leak monitoring
- a dark web crawler
- a confirmed breach detector
- a full CTI platform
- a complete ASM replacement
- proof of employee compromise without supporting evidence

The honest claim is:

`local-first employee exposure triage / internal exposure intelligence workbench`
