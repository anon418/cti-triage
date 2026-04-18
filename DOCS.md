# Documentation Guide

This repository has several documents because it covers product definition, engineering boundaries, demo operation, and source strategy.

The easiest way to reduce confusion is to treat the docs by **job**, not by filename.

## Read This First

If you are new to the repository, read these in order:

1. [README.md](README.md)
   - product definition
   - current workflow
   - main CLI commands
2. [DEMO.md](DEMO.md)
   - safest CLI-first demo path
3. [TESTING.md](TESTING.md)
   - smoke tests
   - acceptance checklist

If you only need to understand the product and run it, you can usually stop there.

## Product Docs

- [PRODUCT_STRATEGY.md](PRODUCT_STRATEGY.md)
  - who the product is for
  - why someone would pay for it
  - what the current buying story is
- [SOLUTION_ASSESSMENT.md](SOLUTION_ASSESSMENT.md)
  - honest current-state assessment
  - what is implemented vs partial vs not yet the product
- [COMMERCIAL_READINESS.md](COMMERCIAL_READINESS.md)
  - what must be true to move from demo-complete beta to internal pilot, product beta, and commercial readiness

## Engineering Docs

- [ARCHITECTURE.md](ARCHITECTURE.md)
  - execution entry points
  - package boundaries
  - what belongs where
- [COLLECTION_PIPELINE.md](COLLECTION_PIPELINE.md)
  - how external tool outputs and evidence feed into `assess-domain`
- [EMPLOYEE_EVIDENCE_SCHEMA.md](EMPLOYEE_EVIDENCE_SCHEMA.md)
  - canonical employee evidence shape
  - supported fields and examples

## Source And Integration Docs

- [INTEGRATION_STRATEGY.md](INTEGRATION_STRATEGY.md)
  - when to use runner/import vs API provider
  - what not to scrape
  - why the product should not own every source
- [LICENSE_AND_DEPENDENCY_POLICY.md](LICENSE_AND_DEPENDENCY_POLICY.md)
  - commercial-safe integration posture
  - licensing and API dependency rules
  - what can and cannot be claimed from the current source set
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
  - open-source tool notice list
  - bundled vs not-bundled posture
  - distribution and legal review reminders
- [SOURCE_COVERAGE_ROADMAP.md](SOURCE_COVERAGE_ROADMAP.md)
  - current source registry
  - implemented vs planned sources
  - next source priorities
- [COVERAGE_POSITIONING.md](COVERAGE_POSITIONING.md)
  - coverage tiers from seed-only through enterprise feeds
  - what the current standalone product can and cannot claim
  - how to explain the gap between open-source/API coverage and Luminar-level feeds
- [OPEN_SOURCE_REFERENCES.md](OPEN_SOURCE_REFERENCES.md)
  - dependency and ecosystem reference
  - legal, license, and attribution review notes
- [cti_triage/source_registry.py](cti_triage/source_registry.py)
  - code-level source registry used by `assess-domain`
  - source families, integration type, product role, and max claim level

## Internal Contributor Docs

- [AGENTS.md](AGENTS.md)
  - repository-specific coding agent rules
  - product guardrails
  - execution priorities

## Recommended Reading Paths

If you are doing product or demo work:

1. [README.md](README.md)
2. [DEMO.md](DEMO.md)
3. [COMMERCIAL_READINESS.md](COMMERCIAL_READINESS.md)

If you are changing code:

1. [README.md](README.md)
2. [ARCHITECTURE.md](ARCHITECTURE.md)
3. [COLLECTION_PIPELINE.md](COLLECTION_PIPELINE.md)
4. [EMPLOYEE_EVIDENCE_SCHEMA.md](EMPLOYEE_EVIDENCE_SCHEMA.md)
5. [AGENTS.md](AGENTS.md)

If you are evaluating new sources:

1. [INTEGRATION_STRATEGY.md](INTEGRATION_STRATEGY.md)
2. [SOURCE_COVERAGE_ROADMAP.md](SOURCE_COVERAGE_ROADMAP.md)
3. [OPEN_SOURCE_REFERENCES.md](OPEN_SOURCE_REFERENCES.md)

## Practical Rule

Do not try to read every document on every task.

For most day-to-day work:

- use `README.md` for product shape
- use `DEMO.md` or `TESTING.md` for commands
- use `ARCHITECTURE.md` for code boundaries
- use the specialized docs only when the task needs them
