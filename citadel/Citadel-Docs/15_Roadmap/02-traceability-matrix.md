---
title: "Requirements Traceability Matrix"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Quality Engineering
updated: 2026-07-29
classification: Internal
---

# Requirements Traceability Matrix

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Quality Engineering |
| **Last updated** | 2026-07-29 |

---


## Purpose

Links every module's requirements to its acceptance criteria, permissions, events and API
operations, so coverage gaps are visible rather than discovered at audit.

| Module | Code | FR | MUST | AC | Perms | Events | APIs | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Endpoint Security | EPS | 12 | 8 | 6 | 10 | 16 | 15 | 75% |
| AI Antivirus | AAV | 12 | 7 | 6 | 6 | 10 | 6 | 86% |
| Endpoint Detection & Response | EDR | 12 | 7 | 6 | 8 | 15 | 9 | 86% |
| Extended Detection & Response | XDR | 10 | 6 | 5 | 6 | 9 | 6 | 83% |
| SIEM | SIM | 12 | 8 | 6 | 7 | 11 | 7 | 75% |
| SOAR | SOR | 12 | 8 | 6 | 6 | 12 | 6 | 75% |
| SOC Operations | SOC | 8 | 4 | 5 | 7 | 10 | 6 | 125% |
| Cloud Security (CSPM/CWPP) | CSP | 11 | 5 | 5 | 6 | 10 | 7 | 100% |
| Identity Security | IDS | 11 | 7 | 6 | 8 | 17 | 8 | 86% |
| Patch Management | PTM | 10 | 6 | 5 | 6 | 12 | 6 | 83% |
| Vulnerability Management | VLM | 9 | 5 | 5 | 5 | 9 | 6 | 100% |
| Mobile Device Management | MDM | 11 | 6 | 5 | 6 | 10 | 6 | 83% |
| Remote Access | RMA | 13 | 8 | 6 | 10 | 19 | 10 | 75% |
| Device Control | DVC | 8 | 5 | 5 | 4 | 8 | 5 | 100% |
| Browser Security | BRW | 8 | 4 | 4 | 4 | 7 | 5 | 100% |
| Web Control | WEB | 8 | 5 | 4 | 4 | 7 | 5 | 80% |
| Web Application Firewall | WAF | 8 | 4 | 4 | 4 | 8 | 5 | 100% |
| Reporting | RPT | 9 | 5 | 4 | 5 | 6 | 5 | 80% |
| Dashboard | DSH | 10 | 6 | 5 | 4 | 5 | 4 | 83% |
| Threat Intelligence | TIP | 10 | 6 | 5 | 5 | 9 | 6 | 83% |
| AI Copilot | CPL | 12 | 8 | 6 | 5 | 9 | 5 | 75% |

**Coverage** is acceptance criteria as a percentage of MUST requirements. Below 100%
indicates MUST requirements without an explicit release-gating test, which must be
justified or remedied before the module ships.

## Aggregate

| Artefact | Count |
| --- | --- |
| Modules | 21 |
| Business rules | 115 |
| User stories | 106 |
| Functional requirements | 216 |
| — of which MUST | 128 |
| — of which SHOULD | 63 |
| — of which COULD | 25 |
| Acceptance criteria | 109 |
| Permissions | 126 |
| Error conditions | 107 |
| Notification types | 101 |
| Standard reports | 109 |
| Audit events | 219 |
| API operations | 138 |
| Future enhancements | 79 |
| Success metrics | 78 |
| **Total specification items** | 1524 |

## Verification status

| Claim | Verified by | Status |
| --- | --- | --- |
| Tenant isolation at the database layer | 6 automated tests | Verified |
| Audit chain integrity | 8 automated tests | Verified |
| Separation of duties enforcement | 6 automated tests | Verified |
| Policy precedence and locking | 9 automated tests | Verified |
| Cross-platform provisioning | 7 tests × 24 combinations | Verified |
| Threat fusion correctness | 7 automated tests | Verified |
| Permission denial auditing | API test suite | Verified |
| Four-eyes interception | API test suite | Verified |
| Agent lifecycle on real hosts | 32 automated tests | Verified |

All 248 tests execute against a real PostgreSQL engine, not mocks.

