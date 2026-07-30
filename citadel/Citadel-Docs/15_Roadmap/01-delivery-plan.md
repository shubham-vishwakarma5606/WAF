---
title: "Delivery Plan"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Delivery Plan

> Phase gates, dependencies and go/no-go criteria.

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


## Phase gates

A phase does not begin until the prior gate is passed. Gates are go/no-go decisions made
by product and engineering jointly, recorded with evidence.


### Phase 1

| Module | Code | Edition | MUST reqs | AC |
| --- | --- | --- | --- | --- |
| Endpoint Security | EPS | Essentials | 8 | 6 |
| AI Antivirus | AAV | Essentials | 7 | 6 |
| Identity Security | IDS | Essentials | 7 | 6 |
| Remote Access | RMA | Essentials | 8 | 6 |
| Dashboard | DSH | Essentials | 6 | 5 |

**Gate criteria**

- All 36 MUST requirements implemented
- All 29 acceptance criteria automated and passing
- Cross-platform parity verified where host-resident
- Performance budgets met with regression gates in place
- Security review closed with no high or critical findings
- Documentation complete: FRS, API reference, runbooks
- 10 design-partner tenants in production; SOC 2 Type I


### Phase 2

| Module | Code | Edition | MUST reqs | AC |
| --- | --- | --- | --- | --- |
| Endpoint Detection & Response | EDR | Professional | 7 | 6 |
| Patch Management | PTM | Professional | 6 | 5 |
| Vulnerability Management | VLM | Professional | 5 | 5 |
| Reporting | RPT | Essentials | 5 | 4 |

**Gate criteria**

- All 23 MUST requirements implemented
- All 20 acceptance criteria automated and passing
- Cross-platform parity verified where host-resident
- Performance budgets met with regression gates in place
- Security review closed with no high or critical findings
- Documentation complete: FRS, API reference, runbooks
- 100 paying tenants; SOC 2 Type II; Professional edition launched


### Phase 3

| Module | Code | Edition | MUST reqs | AC |
| --- | --- | --- | --- | --- |
| Extended Detection & Response | XDR | Enterprise | 6 | 5 |
| SIEM | SIM | Enterprise | 8 | 6 |
| Device Control | DVC | Professional | 5 | 5 |
| Threat Intelligence | TIP | Professional | 6 | 5 |

**Gate criteria**

- All 25 MUST requirements implemented
- All 21 acceptance criteria automated and passing
- Cross-platform parity verified where host-resident
- Performance budgets met with regression gates in place
- Security review closed with no high or critical findings
- Documentation complete: FRS, API reference, runbooks
- Enterprise edition launched; first MSSP partner in production


### Phase 4

| Module | Code | Edition | MUST reqs | AC |
| --- | --- | --- | --- | --- |
| SOAR | SOR | Enterprise | 8 | 6 |
| SOC Operations | SOC | Enterprise | 4 | 5 |
| Browser Security | BRW | Professional | 4 | 4 |
| Web Control | WEB | Professional | 5 | 4 |

**Gate criteria**

- All 21 MUST requirements implemented
- All 19 acceptance criteria automated and passing
- Cross-platform parity verified where host-resident
- Performance budgets met with regression gates in place
- Security review closed with no high or critical findings
- Documentation complete: FRS, API reference, runbooks
- 60% tier-1 automation at a reference customer


### Phase 5

| Module | Code | Edition | MUST reqs | AC |
| --- | --- | --- | --- | --- |
| Cloud Security (CSPM/CWPP) | CSP | Enterprise | 5 | 5 |
| Mobile Device Management | MDM | Professional | 6 | 5 |
| AI Copilot | CPL | Ultimate | 8 | 6 |

**Gate criteria**

- All 19 MUST requirements implemented
- All 16 acceptance criteria automated and passing
- Cross-platform parity verified where host-resident
- Performance budgets met with regression gates in place
- Security review closed with no high or critical findings
- Documentation complete: FRS, API reference, runbooks
- Ultimate edition launched; 500 tenants


### Phase 6

| Module | Code | Edition | MUST reqs | AC |
| --- | --- | --- | --- | --- |
| Web Application Firewall | WAF | Enterprise | 4 | 4 |

**Gate criteria**

- All 4 MUST requirements implemented
- All 4 acceptance criteria automated and passing
- Cross-platform parity verified where host-resident
- Performance budgets met with regression gates in place
- Security review closed with no high or critical findings
- Documentation complete: FRS, API reference, runbooks
- 2,000 tenants; analyst recognition


## Dependency graph

| Module | Depends on | Blocks |
| --- | --- | --- |
| Endpoint Security | IDS, TIP | AAV, EDR, PTM, VLM, DVC |
| AI Antivirus | EPS, TIP | — |
| Endpoint Detection & Response | EPS, TIP, SIM | XDR, SOR |
| Extended Detection & Response | EDR, SIM, IDS, CSP | SOR, SOC, CPL |
| SIEM | TIP | EDR, XDR, RPT, CPL |
| SOAR | XDR, EDR, IDS, CPL | SOC, CPL |
| SOC Operations | XDR, SOR | — |
| Cloud Security (CSPM/CWPP) | IDS, VLM | XDR |
| Identity Security | — | EPS, XDR, SOR, CSP, MDM, RMA |
| Patch Management | VLM, EPS | VLM |
| Vulnerability Management | EPS, TIP, PTM | CSP, PTM |
| Mobile Device Management | IDS, DVC | — |
| Remote Access | IDS | — |
| Device Control | EPS | MDM |
| Browser Security | WEB, TIP | WEB |
| Web Control | BRW, TIP | BRW |
| Web Application Firewall | TIP | — |
| Reporting | SIM, DSH | DSH, CPL |
| Dashboard | RPT | RPT |
| Threat Intelligence | — | EPS, AAV, EDR, SIM, VLM, BRW, WEB, WAF |
| AI Copilot | SIM, XDR, SOR, RPT | SOR |

## Critical path

1. **Identity Security** blocks everything — it is the identity graph the platform is built on
2. **Endpoint Security** blocks AI Antivirus, EDR, Vulnerability Management and Device Control
3. **Threat Intelligence** blocks credible detection in EDR, XDR and the network modules
4. **SIEM** blocks XDR correlation and the AI Copilot grounding
5. **XDR** blocks SOAR and SOC Operations

Delay in Identity or Endpoint cascades through the entire plan. These carry the most
senior engineers and the earliest schedule buffer.

## Capacity assumptions

| Phase | Engineers | Duration | Parallel modules |
| --- | --- | --- | --- |
| 1 | 8 | 6 months | 3 |
| 2 | 12 | 5 months | 3 |
| 3 | 16 | 6 months | 4 |
| 4 | 18 | 6 months | 4 |
| 5 | 20 | 7 months | 3 |
| 6 | 20 | 6 months | 2 |

Parallelism is capped at four modules regardless of headcount. Beyond that, coordination
cost exceeds throughput gain and the core becomes a contention point.

## Risk register for delivery

| Risk | Phase | Mitigation |
| --- | --- | --- |
| Cross-platform effort underestimated | 1 | Abstraction built once in Phase 1; parity enforced by test from the start |
| Detection efficacy questioned publicly | 3 | Independent third-party testing before Phase 3 launch |
| SIEM scale harder than modelled | 3 | Load testing at 10× target from Phase 2 |
| SOAR safety incidents | 4 | Dry-run mandatory; destructive steps always gated |
| AI hallucination in production | 5 | Citation validation; claims without grounding are stripped |
| Team scaling dilutes standards | All | Engineering handbook; pair on all core work |

