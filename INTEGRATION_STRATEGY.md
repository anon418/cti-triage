# Integration Strategy

This document explains how CTI Triage integrates open-source tools, local evidence, and official APIs without turning the product into a generic CTI platform.

CTI Triage is a **local-first employee exposure triage / internal exposure intelligence workbench**.

Its core value is:

`source registry -> evidence schema -> noise reduction -> surface taxonomy -> employee/internal exposure scoring -> report/history`

The product does **not** need to own every data source. It needs to reliably normalize, prioritize, explain, and preserve evidence from authorized sources.

## Hybrid Integration Model

CTI Triage uses a hybrid model:

1. Open-source tools are integrated primarily through `runner/import/export` boundaries.
2. Official APIs are integrated as opt-in enrichment providers.
3. Local evidence and employee directory inputs remain first-class product inputs.

This keeps the product:

- local-first by default
- legally narrower than a crawler-first product
- more explainable than a random wrapper around other tools
- easier to position as a managed triage pipeline rather than a generic CTI platform

## When To Use Open-Source Runner / Import

Prefer `runner_import` or `file_import` when:

- the upstream tool already solves data collection well
- the output can be exported locally and imported deterministically
- the customer wants local governance over raw evidence
- the value is in triage, correlation, scoring, and reporting rather than reimplementing collection
- licensing or source terms make bundling or embedding unattractive

Good fits:

- Subfinder export
- Amass export
- CT / certificate JSON
- SpiderFoot export
- sn0int output
- MISP export
- OpenCTI export

Why this is the default open-source path:

- it keeps CTI Triage local-first
- it avoids broad crawling inside the product
- it reduces API cost and provider lock-in
- it lets analysts bring their own authorized collection outputs

## When To Use Official API Providers

Prefer `api_provider` when:

- the source is fundamentally an API product
- there is no good local export workflow for the narrow product need
- the API improves domain-only usefulness for real users
- the enrichment can stay opt-in, budget-controlled, and non-fatal

Current real API fits:

- GitHub Code Search
- SecurityTrails subdomains

API provider rules:

- opt-in only
- env var key only
- provider budget controls must apply
- failures must remain non-fatal
- raw secrets must never be stored in reports, config, history, or logs

## When Not To Scrape

Do **not** scrape when:

- an official API exists for the same product need
- scraping would bypass rate limits, terms, or access controls
- the source is not clearly authorized public content
- the product would drift into crawler behavior rather than triage behavior

Crawling is only acceptable in a narrow future scope when all of the following are true:

- the page is public
- the customer is authorized to evaluate it
- crawling does not bypass API limits or access controls
- the legal and source-policy stance is explicit

CTI Triage is **not** a dark web crawler, not a broad scraper, and not a stealth recon framework.

## Licensing And Attribution Rules

CTI Triage should not copy large open-source codebases into this repository.

Use this order of preference:

1. local file import
2. external runner / wrapper
3. narrow opt-in API provider
4. planned only

For each source, keep:

- source name
- integration type
- implementation status
- output format
- max claim level
- legal caveat

License handling rules:

- do not copy GPL or AGPL code into this MIT project without legal review
- prefer import compatibility over bundling upstream code
- preserve source attribution in metadata and reports
- mark upstream license details as `review before distribution` unless already confirmed in repository documentation

## Why The Product Core Is Not "Owning Every Source"

Customers do not buy this product because it can imitate every OSINT or CTI tool.

They use it because it can:

- take mixed local exports and optional API enrichment
- normalize them into one evidence model
- reduce noise
- classify internal access surfaces consistently
- distinguish candidate vs observed vs evidence-backed findings honestly
- correlate employee evidence and internal assets
- produce repeatable Markdown and JSON reports and saved history

That is the product.

Collection breadth should strengthen that core, not replace it.

## Report And Claim Semantics

CTI Triage groups sources by integration type and claim strength.

Expected source semantics:

- `runner_import` / `file_import`
  - usually become `passive_observed`
  - should be described as passive or imported observation unless stronger evidence exists
- `api_provider`
  - become `api_enriched` observed candidates
  - should not be described as confirmed compromise
- `local_evidence`
  - can upgrade findings when there is real supporting evidence
- `employee_directory`
  - adds context only
  - does not create exposure by itself

Current finding-level discipline:

- estimated candidate
- externally observed candidate
- validated surface
- evidence-backed employee exposure

## Product Boundary Reminder

The product should look like a managed CTI and OSINT triage pipeline:

- domain input
- local imports
- optional API enrichment
- evidence schema
- taxonomy
- scoring
- report/history

It should **not** look like:

- a random wrapper around other tools
- a universal crawler
- a dark web monitor
- a generic CTI platform
- an LLM-first analyzer
