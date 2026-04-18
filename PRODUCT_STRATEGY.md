# PRODUCT_STRATEGY.md

This document frames CTI Triage as a product workbench that someone would pay for.

## Product Definition

CTI Triage is a local-first internal exposure intelligence workbench.

It helps security teams start from a company domain, local exports, or existing evidence, then turn noisy findings into a defensible internal-exposure assessment with report history and diff.

It is not a universal crawler.
It is not a broad generic CTI platform.
It does not need to replace MISP, OpenCTI, Shodan, Censys, or ProjectDiscovery tools to be commercially useful.

Current value chain:

```text
domain / seed / export / evidence
  -> local discovery and triage
  -> internal exposure assessment
  -> report history and diff
  -> executive-ready action report
```

## Who It Is For

- internal security teams
- MSSPs
- security consultants
- IR and CTI analysts
- managers who need repeated, defensible exposure summaries

## Why Someone Pays For It

1. Time-to-report drops.

   Teams often spend time cleaning exports, ranking noisy findings, masking sensitive evidence, and rewriting similar summaries. CTI Triage compresses that work into a repeatable local workflow.

2. Local-first governance reduces adoption friction.

   Internal exposure evidence can include employee emails, cookies, tokens, credentials, auth portals, and internal service hints. Keeping the default workflow local makes security review and stakeholder trust easier.

3. It creates a repeatable operational loop.

   Save, history, and diff turn one-off reporting into a recurring assessment workflow.

## Current Product Workflow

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

The current milestone is optimized for employee-centric internal exposure:

- employee email addresses under company domains
- internal URLs and subdomains
- VPN, SSO, OWA, mail, VDI, admin, gateway, portal, auth, and login surfaces
- leaked credentials, tokens, cookies, sessions, and API keys

## Current Features

- local domain-driven candidate generation
- local passive import support
- optional local live validation
- deterministic internal-exposure-oriented scoring
- exposure report generation in Markdown and JSON
- save, history, diff, and delete for reports
- baseline and local import support for adjacent workflows

## Partial Or Experimental Features

- web dashboard for guided local workflows
- STIX and webhook outputs
- connector boundaries for MISP and OpenCTI
- broader ecosystem references for future optional upstream integrations

These are not the core commercial story for the current milestone.

## Roadmap, Not Current Product

- broad live connector coverage
- default SaaS enrichment workflows
- generic CTI platform positioning
- large-scale crawling or scanning identity
- fully packaged recurring assessment management and target portfolio views

## Competitive Position

The product should sit between upstream tooling and decision-makers.

Upstream tools are good at collection, search, graphing, scanning, or enrichment.
CTI Triage should be good at:

- local discovery orchestration,
- low-noise prioritization,
- evidence-to-report conversion,
- repeated report comparison,
- executive-ready delivery.

The product wins when a team already has data or can collect it locally, but still spends too much time converting that data into a clear internal exposure answer.

## Commercial Priority

1. Improve the guided local workflow for domain assessment, import, reporting, and diff.
2. Strengthen local passive import before broad live connectors.
3. Make report history, diff, and recurring assessment workflows clearer.
4. Keep external APIs optional and off by default.
5. Add polish only where it increases trust, adoption, or repeat use.
