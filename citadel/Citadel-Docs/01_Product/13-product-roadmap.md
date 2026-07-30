---
title: "Product Roadmap"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product
updated: 2026-07-29
classification: Internal
---

# Product Roadmap

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product |
| **Last updated** | 2026-07-29 |

---


## Sequencing logic

Modules are sequenced by three criteria in priority order:

1. **Dependency** — a module cannot ship before what it depends on
2. **Revenue unlock** — modules that open a new edition tier come earlier
3. **Evidence value** — modules that strengthen the governance story are favoured over those that add coverage breadth

## Phase overview

| Phase | Modules | Count |
| --- | --- | --- |
| Phase 1 | Endpoint Security, AI Antivirus, Identity Security, Remote Access, Dashboard | 5 |
| Phase 2 | Endpoint Detection & Response, Patch Management, Vulnerability Management, Reporting | 4 |
| Phase 3 | Extended Detection & Response, SIEM, Device Control, Threat Intelligence | 4 |
| Phase 4 | SOAR, SOC Operations, Browser Security, Web Control | 4 |
| Phase 5 | Cloud Security (CSPM/CWPP), Mobile Device Management, AI Copilot | 3 |
| Phase 6 | Web Application Firewall | 1 |

## Detailed roadmap

### Phase 1 — Foundation (months 0–6)
**Theme:** The core plus enough capability to sell Essentials.

| Module | Deliverable | Exit criterion |
| --- | --- | --- |
| Identity Security | Directory integration, two-axis RBAC, JIT elevation, MFA | Separation of duties enforced at the database layer |
| Remote Access | HTML5 and native clients, policy provenance, cross-platform provisioning | Point-in-time config reconstruction demonstrable |
| Endpoint Security | Agent for Windows, Linux, macOS with real-time protection | Agent survives local administrator tamper attempts |
| AI Antivirus | Static ML classification with explainability | Blocks a novel sample and explains why |
| Dashboard | Role-based defaults with drill-through | Renders in under 2 seconds at p95 |

**Phase 1 gate:** 10 design-partner tenants in production, SOC 2 Type I achieved.

### Phase 2 — Hygiene (months 6–11)
**Theme:** The controls auditors ask about first.

| Module | Deliverable | Exit criterion |
| --- | --- | --- |
| Patch Management | Ring-based rollout with automatic halt and rollback | Zero patch-caused outages across the design-partner fleet |
| Vulnerability Management | Continuous assessment with risk-based prioritisation | Findings reconcile automatically with available patches |
| EDR | Telemetry collection, hunt, process tree, response actions | 30-day search returns in under 5 seconds |
| Reports | Compliance packs and scheduled delivery | Reproducible output for an identical period |

**Phase 2 gate:** 100 paying tenants, SOC 2 Type II achieved, Professional edition launched.

### Phase 3 — Detection (months 11–17)
**Theme:** Credible detection and response.

| Module | Deliverable | Exit criterion |
| --- | --- | --- |
| SIEM | Multi-source ingestion, tiered retention, correlation | 100,000 EPS sustained with sub-30-second lag |
| Threat Intelligence | Multi-source aggregation, scoring, retro-hunt | Distribution to enforcement in under 5 minutes |
| XDR | Cross-domain correlation into incidents | 80% alert reduction demonstrated |
| Device Control | Peripheral policy and transfer logging | Full transfer log with hashes |

**Phase 3 gate:** Enterprise edition launched, first MSSP partner in production.

### Phase 4 — Response and web (months 17–23)
**Theme:** Close the loop and cover the browser.

| Module | Deliverable | Exit criterion |
| --- | --- | --- |
| SOAR | Visual playbooks, dry-run, approval steps | 60% of tier-1 actions automated at a reference customer |
| SOC Operations | Case management, SLA, shift handover | 95% SLA attainment at a reference MSSP |
| Browser Security | Phishing block, credential reuse prevention, extension control | Credential reuse blocked without transmitting passwords |
| Web Control | Category filtering on and off network | Under 20 ms added latency |

### Phase 5 — Coverage (months 23–30)
**Theme:** Complete the estate and add the Copilot.

| Module | Deliverable | Exit criterion |
| --- | --- | --- |
| Cloud Security | CSPM for AWS, Azure, GCP with benchmark mapping | Drift detected within 15 minutes |
| MDM | Enrolment, profiles, compliance, selective wipe | BYOD selective wipe verified to leave personal data intact |
| AI Copilot | Grounded natural language with citations | 100% of factual claims cited; zero cross-tenant leakage |

**Phase 5 gate:** Ultimate edition launched, 500 tenants.

### Phase 6 — Perimeter (months 30–36)
**Theme:** Application protection and platform maturity.

| Module | Deliverable | Exit criterion |
| --- | --- | --- |
| WAF | OWASP rule set, virtual patching, bot control | Under 10 ms added latency, sub-0.1% false positives |

## Cross-cutting workstreams

These run continuously rather than in phases:

| Workstream | Cadence | Owner |
| --- | --- | --- |
| Cross-platform parity | Every module ships all three platforms or does not ship | Engineering |
| API completeness | Every console action has an API; enforced in CI | Platform |
| Audit coverage | Every mutation emits an event; enforced by test | Platform |
| Performance budgets | Regression gates in CI | Engineering |
| Compliance certification | SOC 2 Type I → Type II → ISO 27001 → sector-specific | Security |
| Accessibility | WCAG 2.2 AA on every new screen | Design |

## What we have explicitly deferred

| Capability | Why deferred | Revisit |
| --- | --- | --- |
| Email security | Crowded, and Microsoft bundles it effectively | Year 3 if channel demand justifies it |
| Data loss prevention (full) | Requires content classification we do not yet have | Phase 6 as an extension of device and web control |
| Network detection and response | Requires network appliances; different deployment motion | Year 3 via partnership |
| Deception technology | Narrow demand in the mid-market | Opportunistic |
| Attack surface management | Adjacent to vulnerability management; overlapping value | Year 3 |
| Physical security integration | Outside our competence | Never |

