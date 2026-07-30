---
title: "Competitor Analysis"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product Marketing
updated: 2026-07-29
classification: Internal
---

# Competitor Analysis

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product Marketing |
| **Last updated** | 2026-07-29 |

---


## Method

Competitors are assessed on publicly available information: documentation, pricing pages,
analyst reports and hands-on evaluation where a trial is obtainable. Assessments are
deliberately generous to competitors — a strategy built on flattering comparisons fails
on first contact with a real evaluation.

## Direct competitors

### CrowdStrike Falcon

| Dimension | Assessment |
| --- | --- |
| Strengths | Best-in-class EDR telemetry and threat hunting. Exceptional threat intelligence. Strong brand trust with boards. Genuinely good agent performance. |
| Weaknesses | Price escalates steeply with modules. Complex SKU structure. Limited native remote access. Governance and policy provenance are shallow. |
| Typical cost | $60–185 per endpoint per year depending on modules |
| Where we win | Total cost across a consolidated stack; policy provenance; native remote access; MSP multi-tenancy |
| Where we lose | Pure EDR depth; threat intelligence breadth; enterprise references above 10,000 seats |
| Honest verdict | Superior detection product. We compete on scope and cost, not on out-detecting them. |

### SentinelOne Singularity

| Dimension | Assessment |
| --- | --- |
| Strengths | Strong autonomous response and rollback. Good Linux support. Storyline correlation is genuinely useful. Competitive pricing versus CrowdStrike. |
| Weaknesses | Console complexity. Identity and access governance are thin. Reporting requires significant configuration. |
| Typical cost | $45–130 per endpoint per year |
| Where we win | Unified identity and access; audit provability; simpler operation |
| Where we lose | Autonomous rollback maturity; established EDR reputation |
| Honest verdict | The closest technical competitor in the mid-market. Differentiation must be governance, not detection claims. |

### Sophos Central

| Dimension | Assessment |
| --- | --- |
| Strengths | Broad module coverage in one console. Excellent MSP programme. Strong mid-market channel presence. Reasonable pricing. |
| Weaknesses | Modules integrate at the console rather than at the data layer. Policy is per-product. Audit trail is fragmented across modules. |
| Typical cost | $30–90 per endpoint per year |
| Where we win | Genuine unification versus console aggregation; provenance; cross-module policy |
| Where we lose | Channel maturity; breadth of existing integrations; brand recognition |
| Honest verdict | The most similar in ambition. Our claim must be that unification at the data layer is materially different from unification at the UI layer — and we must be able to demonstrate it. |

### Microsoft Defender for Business / E5

| Dimension | Assessment |
| --- | --- |
| Strengths | Effectively free if E5 is already licensed. Deep Windows integration. Improving rapidly. Identity integration through Entra is excellent. |
| Weaknesses | Weak on Linux and macOS. Licensing complexity is notorious. Multi-tenancy for MSPs is awkward. Difficult to extract evidence for non-Microsoft auditors. |
| Typical cost | Bundled, or $3–12 per user per month standalone |
| Where we win | Cross-platform parity; MSP multi-tenancy; independence from Microsoft licensing; unified evidence |
| Where we lose | Price when E5 is already owned; Windows depth; Entra integration |
| Honest verdict | The hardest competitor to displace when E5 is already purchased. Target organisations with meaningful Linux or macOS estates, or those wanting independence from a single vendor. |

### TSplus (remote access incumbent)

| Dimension | Assessment |
| --- | --- |
| Strengths | Very low cost with perpetual licensing. Fast deployment. Large installed base. Simple for basic scenarios. |
| Weaknesses | Five separate products with separate config stores and separate logs. No public API. No RBAC beyond AD group mapping. No per-user configuration. Windows only. |
| Typical cost | $180–600 perpetual per server |
| Where we win | Everything on governance: per-user policy, unified audit, RBAC, API, cross-platform |
| Where we lose | Absolute price; perpetual licensing preference; simplicity for very small deployments |
| Honest verdict | Not a competitor so much as a migration source. The buyer who has outgrown TSplus is our ideal early customer. |

## Adjacent competitors

| Vendor | Category | Overlap | Threat level |
| --- | --- | --- | --- |
| Palo Alto Cortex XSIAM | XDR/SIEM | Detection stack | High at the top of our range |
| Wazuh | Open-source SIEM/XDR | SIEM, EDR basics | Medium — free, but operationally expensive |
| ConnectWise / N-able | MSP RMM + security | MSP channel | High in the channel |
| Citrix / Parallels RAS | Remote access | Access module only | Medium |
| Rapid7 InsightIDR | SIEM/VM | SIEM, vulnerability | Medium |
| Splunk | SIEM | SIEM only | Low in mid-market on price |
| Okta / JumpCloud | Identity | Identity module | Medium |
| Wiz / Orca | CSPM | Cloud module | Medium — deeper but cloud-only |

## Structural advantages and their durability

| Advantage | Durability | How it could be eroded |
| --- | --- | --- |
| Policy provenance chain | High — 18+ months to replicate | A competitor rebuilding their config layer from scratch |
| Hash-chained audit | Medium — 9 months | Straightforward to copy once someone decides it matters |
| Two-axis RBAC | Medium — 6 months | Copyable, but requires a data-model change |
| Cross-platform parity | High — sustained investment | A competitor committing equivalent Linux/macOS engineering |
| Cross-tenant herd immunity | High — network effect | Only replicable at comparable tenant scale |
| Price position | Low | Any competitor can discount |

The honest reading: our defensible advantages are provenance, cross-platform parity and
the MSP network effect. Everything else is a head start rather than a moat, and the
roadmap must keep extending the durable three.

## Objection handling

| Objection | Response |
| --- | --- |
| "CrowdStrike detects more" | Probably true for pure EDR. Compare total controls at total cost, and ask them to produce a provenance chain for a policy value. |
| "We already have Microsoft E5" | Then keep it for Windows. Ask what your Linux and macOS coverage looks like, and how you produce cross-platform evidence for an auditor. |
| "You are a small vendor" | Correct. Here is our SOC 2 report, our escrow arrangement, and our data export tooling. Evaluate the risk honestly. |
| "Sophos already does everything in one console" | One console, several databases. Ask to see one audit query spanning three of their modules. |
| "Too good to be true at this price" | Our cost base is lower: one data layer instead of six, no acquired-product integration debt, and channel-led distribution. |

