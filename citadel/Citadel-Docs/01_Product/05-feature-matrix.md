---
title: "Feature Matrix"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product
updated: 2026-07-29
classification: Internal
---

# Feature Matrix

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product |
| **Last updated** | 2026-07-29 |

---


## Module coverage by edition

| Module | Code | Pillar | Minimum edition | Priority | Delivery | MUST reqs | Total reqs |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Endpoint Security | EPS | Endpoint Protection | Essentials | P0 | Phase 1 | 8 | 12 |
| AI Antivirus | AAV | Endpoint Protection | Essentials | P0 | Phase 1 | 7 | 12 |
| Endpoint Detection & Response | EDR | Detection & Response | Professional | P0 | Phase 2 | 7 | 12 |
| Extended Detection & Response | XDR | Detection & Response | Enterprise | P1 | Phase 3 | 6 | 10 |
| SIEM | SIM | Detection & Response | Enterprise | P1 | Phase 3 | 8 | 12 |
| SOAR | SOR | Detection & Response | Enterprise | P1 | Phase 4 | 8 | 12 |
| SOC Operations | SOC | Detection & Response | Enterprise | P2 | Phase 4 | 4 | 8 |
| Cloud Security (CSPM/CWPP) | CSP | Posture & Hygiene | Enterprise | P2 | Phase 5 | 5 | 11 |
| Identity Security | IDS | Identity & Access | Essentials | P0 | Phase 1 | 7 | 11 |
| Patch Management | PTM | Posture & Hygiene | Professional | P1 | Phase 2 | 6 | 10 |
| Vulnerability Management | VLM | Posture & Hygiene | Professional | P1 | Phase 2 | 5 | 9 |
| Mobile Device Management | MDM | Endpoint Protection | Professional | P2 | Phase 5 | 6 | 11 |
| Remote Access | RMA | Identity & Access | Essentials | P0 | Phase 1 | 8 | 13 |
| Device Control | DVC | Endpoint Protection | Professional | P2 | Phase 3 | 5 | 8 |
| Browser Security | BRW | Network & Web | Professional | P2 | Phase 4 | 4 | 8 |
| Web Control | WEB | Network & Web | Professional | P2 | Phase 4 | 5 | 8 |
| Web Application Firewall | WAF | Network & Web | Enterprise | P3 | Phase 6 | 4 | 8 |
| Reporting | RPT | Platform Services | Essentials | P1 | Phase 2 | 5 | 9 |
| Dashboard | DSH | Platform Services | Essentials | P1 | Phase 1 | 6 | 10 |
| Threat Intelligence | TIP | Detection & Response | Professional | P1 | Phase 3 | 6 | 10 |
| AI Copilot | CPL | Platform Services | Ultimate | P2 | Phase 5 | 8 | 12 |

## Edition entitlement matrix

| Capability | Essentials | Professional | Enterprise | Ultimate |
| --- | --- | --- | --- | --- |
| Remote access and application publishing | ✔ | ✔ | ✔ | ✔ |
| Identity security and two-axis RBAC | ✔ | ✔ | ✔ | ✔ |
| Policy provenance and simulation | ✔ | ✔ | ✔ | ✔ |
| Hash-chained audit | ✔ | ✔ | ✔ | ✔ |
| Cross-platform local user provisioning | ✔ | ✔ | ✔ | ✔ |
| Endpoint security and AI antivirus | ✔ | ✔ | ✔ | ✔ |
| Dashboard and standard reports | ✔ | ✔ | ✔ | ✔ |
| Patch management | — | ✔ | ✔ | ✔ |
| Vulnerability management | — | ✔ | ✔ | ✔ |
| Device control | — | ✔ | ✔ | ✔ |
| Mobile device management | — | ✔ | ✔ | ✔ |
| Browser and web control | — | ✔ | ✔ | ✔ |
| Threat intelligence | — | ✔ | ✔ | ✔ |
| EDR | — | Add-on | ✔ | ✔ |
| SIEM | — | — | ✔ | ✔ |
| XDR | — | — | ✔ | ✔ |
| SOAR | — | — | ✔ | ✔ |
| SOC operations | — | — | ✔ | ✔ |
| Cloud security posture | — | — | ✔ | ✔ |
| Web application firewall | — | — | ✔ | ✔ |
| AI Copilot | — | — | Add-on | ✔ |
| MSP multi-tenancy | — | — | ✔ | ✔ |
| White-label branding | — | — | — | ✔ |
| Private or on-premises AI | — | — | — | ✔ |
| Telemetry retention | 7 days | 30 days | 90 days | 365 days |
| Support | Business hours | Business hours | 24×5 | 24×7 |
| API rate limit (req/min) | 600 | 1,200 | 6,000 | Unlimited |

## Capability comparison against competitors

| Capability | CITADEL | CrowdStrike | SentinelOne | Sophos | Microsoft | TSplus |
| --- | --- | --- | --- | --- | --- | --- |
| Unified data layer | Full | Partial | Partial | Console only | Partial | None |
| Policy provenance chain | Full | None | None | None | None | None |
| Two-axis RBAC | Full | Partial | Partial | Partial | Full | None |
| Hash-chained audit | Full | None | None | None | None | None |
| Policy simulation with blast radius | Full | None | None | None | Partial | None |
| Point-in-time config reconstruction | Full | None | None | None | None | None |
| Native remote access | Full | None | None | Partial | Partial | Full |
| Cross-platform local user provisioning | Full | None | None | None | Partial | None |
| Linux parity | Full | Full | Full | Partial | Partial | None |
| macOS parity | Full | Full | Partial | Partial | Partial | None |
| EDR depth | Good | Excellent | Excellent | Good | Good | None |
| Threat intelligence breadth | Good | Excellent | Good | Good | Excellent | None |
| MSP multi-tenancy | Full | Partial | Partial | Full | Partial | None |
| Cross-tenant threat correlation | Full | Partial | None | Partial | None | None |
| Public API completeness | Full | Full | Full | Partial | Full | None |
| Terraform provider | Full | Partial | None | None | Full | None |
| AI with citation grounding | Full | Partial | Partial | None | Partial | None |
| On-premises AI option | Full | None | None | None | None | None |

Ratings: **Full** = complete and documented · **Good** = production-capable, not category-leading ·
**Partial** = present with material gaps · **None** = absent.

## Requirement statistics

| Artefact | Count |
| --- | --- |
| Modules specified | 21 |
| Business rules | 115 |
| User stories | 106 |
| Functional requirements | 216 |
| Acceptance criteria | 109 |
| Permissions | 126 |
| Error conditions | 107 |
| Notification types | 101 |
| Standard reports | 109 |
| Audit event types | 219 |
| API operations | 138 |
| Future enhancements | 79 |
| Success metrics | 78 |
| **Total specification items** | 1524 |

