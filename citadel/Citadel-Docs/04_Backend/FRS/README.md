---
title: "FRS Index"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# FRS Index

> Every module specified against a fixed 13-section template.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


## How to read this volume

Each module is documented in its own file using an identical structure, so a reader who
learns one module knows how to navigate all of them. The sections are:

1. **Purpose** — why the module exists and what it is accountable for
2. **Business Rules** — invariants that MUST hold regardless of implementation
3. **User Stories** — who needs what, and why
4. **Functional Requirements** — what the system does, with MUST/SHOULD/COULD priority
5. **Acceptance Criteria** — given/when/then statements that gate release
6. **Navigation** — where the capability lives in the interface
7. **Permissions** — the permission keys the module introduces, with risk classification
8. **Error Handling** — every error condition and the required behaviour
9. **Notifications** — what the system tells whom, through which channel
10. **Reporting** — the standard reports the module provides
11. **Audit Events** — every event the module emits
12. **API Requirements** — the operations the module exposes
13. **Future Enhancements** — deliberately deferred capability

## Module index

| Module | Code | Pillar | Edition | Priority | Delivery | Reqs | AC | Events | APIs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [Endpoint Security](./modules/endpoint-security.md) | EPS | Endpoint Protection | Essentials | P0 | Phase 1 | 12 | 6 | 16 | 15 |
| [AI Antivirus](./modules/ai-antivirus.md) | AAV | Endpoint Protection | Essentials | P0 | Phase 1 | 12 | 6 | 10 | 6 |
| [Endpoint Detection & Response](./modules/edr.md) | EDR | Detection & Response | Professional | P0 | Phase 2 | 12 | 6 | 15 | 9 |
| [Extended Detection & Response](./modules/xdr.md) | XDR | Detection & Response | Enterprise | P1 | Phase 3 | 10 | 5 | 9 | 6 |
| [SIEM](./modules/siem.md) | SIM | Detection & Response | Enterprise | P1 | Phase 3 | 12 | 6 | 11 | 7 |
| [SOAR](./modules/soar.md) | SOR | Detection & Response | Enterprise | P1 | Phase 4 | 12 | 6 | 12 | 6 |
| [SOC Operations](./modules/soc.md) | SOC | Detection & Response | Enterprise | P2 | Phase 4 | 8 | 5 | 10 | 6 |
| [Cloud Security (CSPM/CWPP)](./modules/cloud-security.md) | CSP | Posture & Hygiene | Enterprise | P2 | Phase 5 | 11 | 5 | 10 | 7 |
| [Identity Security](./modules/identity-security.md) | IDS | Identity & Access | Essentials | P0 | Phase 1 | 11 | 6 | 17 | 8 |
| [Patch Management](./modules/patch-management.md) | PTM | Posture & Hygiene | Professional | P1 | Phase 2 | 10 | 5 | 12 | 6 |
| [Vulnerability Management](./modules/vulnerability-management.md) | VLM | Posture & Hygiene | Professional | P1 | Phase 2 | 9 | 5 | 9 | 6 |
| [Mobile Device Management](./modules/mdm.md) | MDM | Endpoint Protection | Professional | P2 | Phase 5 | 11 | 5 | 10 | 6 |
| [Remote Access](./modules/remote-access.md) | RMA | Identity & Access | Essentials | P0 | Phase 1 | 13 | 6 | 19 | 10 |
| [Device Control](./modules/device-control.md) | DVC | Endpoint Protection | Professional | P2 | Phase 3 | 8 | 5 | 8 | 5 |
| [Browser Security](./modules/browser-security.md) | BRW | Network & Web | Professional | P2 | Phase 4 | 8 | 4 | 7 | 5 |
| [Web Control](./modules/web-control.md) | WEB | Network & Web | Professional | P2 | Phase 4 | 8 | 4 | 7 | 5 |
| [Web Application Firewall](./modules/waf.md) | WAF | Network & Web | Enterprise | P3 | Phase 6 | 8 | 4 | 8 | 5 |
| [Reporting](./modules/reports.md) | RPT | Platform Services | Essentials | P1 | Phase 2 | 9 | 4 | 6 | 5 |
| [Dashboard](./modules/dashboard.md) | DSH | Platform Services | Essentials | P1 | Phase 1 | 10 | 5 | 5 | 4 |
| [Threat Intelligence](./modules/threat-intelligence.md) | TIP | Detection & Response | Professional | P1 | Phase 3 | 10 | 5 | 9 | 6 |
| [AI Copilot](./modules/ai-copilot.md) | CPL | Platform Services | Ultimate | P2 | Phase 5 | 12 | 6 | 9 | 5 |

## Requirement priority definitions

| Priority | Meaning | Release impact |
| --- | --- | --- |
| MUST | Mandatory. The module cannot ship without it. | Blocks release |
| SHOULD | Expected. Omission requires documented justification. | Blocks GA, not beta |
| COULD | Desirable. Included if capacity allows. | No release impact |

## Permission risk classification

| Risk | Meaning | Enforcement |
| --- | --- | --- |
| normal | Routine operation | Permission check only |
| sensitive | Meaningful consequence; audited prominently | Permission check plus audit |
| critical | Severe or irreversible consequence | Permission check, four-eyes approval, durable audit |

## Volume statistics

| Artefact | Count |
| --- | --- |
| modules | 21 |
| businessRules | 115 |
| stories | 106 |
| functional | 216 |
| acceptance | 109 |
| permissions | 126 |
| errors | 107 |
| notifications | 101 |
| reports | 109 |
| events | 219 |
| apis | 138 |
| future | 79 |
| metrics | 78 |

