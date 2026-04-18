# Third-Party Notices

This document tracks third-party open-source tools and source types referenced by CTI Triage.

CTI Triage is a standalone local-first CTI/OSINT triage workbench.
It does not bundle large external codebases by default.
The preferred integration model is:

- external runner boundary
- file import boundary
- optional official API provider

This document is a product and distribution aid, not a final legal opinion.
If packaging, redistribution, or commercial bundling changes, legal review should confirm current upstream licenses and notice obligations.

## Notice Scope

Included here:

- implemented open-source runner/import sources
- planned open-source runner/import sources
- certificate-derived public data sources used as passive import context

Not included here:

- official paid APIs such as GitHub or SecurityTrails
- customer-owned local evidence files
- internal deterministic generators such as `internal-seed`

## Implemented And Referenced Open-Source Tools

| Project | License from current local docs | Integration mode | Commercial posture | Bundled | Legal review note |
|---|---|---|---|---|---|
| Subfinder | review required from upstream before bundling; current local posture assumes external use only | external runner / file import | `safe_to_run_external`, `avoid_bundling` | not bundled | keep at runner/import boundary; verify upstream license before any redistribution |
| Amass | review required from upstream before bundling; current local posture assumes external use only | external runner / file import | `safe_to_run_external`, `avoid_bundling` | not bundled | active or expanded upstream use remains outside CTI Triage and requires authorization |
| CT / certificate-derived sources | source terms vary by upstream provider | file import | `safe_to_import` | not bundled | certificate-derived hostnames remain passive observations and require careful claim wording |
| SpiderFoot | review required from upstream before bundling; current local posture uses narrow export import only | external runner / file import | `safe_to_run_external`, `avoid_bundling`, `legal_review_required` | not bundled | do not copy modules into this repository; module legality depends on upstream source mix |
| sn0int | review required from upstream before distribution; current local posture assumes external binary boundary | external runner / file import | `safe_to_run_external`, `avoid_bundling`, `legal_review_required` | not bundled | do not bundle modules or copy source without legal review; module behavior depends on source and jurisdiction |

## Planned Open-Source Tools

| Project | License from current local docs | Integration mode | Commercial posture | Bundled | Legal review note |
|---|---|---|---|---|---|
| CloakQuest3r | unknown from current local docs | planned | `legal_review_required`, `avoid_bundling` | not bundled | verify upstream license, product fit, and authorization scope before any integration |
| CloudRip | unknown from current local docs | planned | `legal_review_required`, `avoid_bundling` | not bundled | verify upstream license, cloud enumeration scope, and authorized use boundaries before any integration |
| SpiderFoot JSON | same upstream posture as SpiderFoot; review required before bundling | planned file import | `safe_to_import`, `avoid_bundling`, `legal_review_required` | not bundled | richer import path is acceptable only through export/import boundary, not embedded module use |

## Referenced Open-Source Ecosystem Items

These are referenced in docs or strategy, but are not current bundled dependencies:

| Project | License from current local docs | Integration mode | Commercial posture | Bundled | Legal review note |
|---|---|---|---|---|---|
| OpenCTI export | review required from upstream before bundling or live integration | planned file import | `safe_to_import`, `legal_review_required` | not bundled | customer export import is safer than live connector by default |
| MISP-style local JSON | review required from upstream and event-sharing terms | file import | `safe_to_import`, `legal_review_required` | not bundled | respect sharing restrictions and customer export policies |

## Certificate / Public Data Note

Certificate-derived inputs are treated as passive import context, not proof of compromise.

Current posture:

- import public or customer-provided certificate-derived JSON
- preserve source context
- keep claim level at `passive_observed` unless stronger evidence exists

## Commercial-Safe Default

The current commercial-safe posture is:

- do not bundle large third-party recon frameworks
- do not copy external code into the proprietary core
- prefer runner/import boundaries for copyleft or uncertain-license tools
- prefer official APIs as opt-in BYOK enrichment when a third-party service is commercial
- keep provider failures non-fatal
- keep raw API keys and raw secrets out of reports, history, config, and logs

## Distribution Note

If CTI Triage moves from internal/demo use to packaged commercial distribution:

1. verify current upstream license texts
2. verify notice and attribution obligations
3. confirm whether any external binary is bundled or only user-installed
4. update this file and [LICENSE_AND_DEPENDENCY_POLICY.md](LICENSE_AND_DEPENDENCY_POLICY.md)
5. add any required bundled notices or license texts before release
