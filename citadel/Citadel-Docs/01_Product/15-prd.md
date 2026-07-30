---
title: "Product Requirements Document (PRD)"
volume: "Volume 1 — Deliverable"
status: Approved
version: 1.0
owner: Product
updated: 2026-07-29
classification: Internal
---

# Product Requirements Document (PRD)

| | |
|---|---|
| **Volume** | Volume 1 — Deliverable |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product |
| **Last updated** | 2026-07-29 |

---


## 1. Overview

| Field | Value |
| --- | --- |
| Product | CITADEL — Unified Security Fabric |
| Document type | Product Requirements Document |
| Scope | Full platform, 21 modules |
| Target release | Phased over 36 months, six phases |
| Primary market | Mid-market (50–5,000 seats) with compliance obligations |
| Status | Approved for Phase 1 execution |

## 2. Problem statement

Mid-market organisations operate 6–14 disconnected security products. Each maintains its
own identity model, policy store and log format. The measurable consequences:

| Consequence | Evidence from discovery |
| --- | --- |
| Cannot answer basic audit questions | 9 of 12 interviewed organisations needed over 3 days to answer "who accessed X from where" |
| Policy applied per server, not per person | 11 of 12 managed access policy at machine granularity |
| Audit evidence assembled manually | 12 of 12 produced compliance evidence by manual export and spreadsheet |
| Cost grows with tool count | Median 7 security products, median annual spend $142K for a 500-seat organisation |

## 3. Goals and non-goals

### Goals
- Unify identity, policy and audit across every security control
- Make every policy value provable, including retrospectively
- Achieve cross-platform parity for Windows, Linux and macOS
- Deploy in under 60 minutes with no professional services
- Deliver comparable coverage at 40–60% of the incumbent stack cost

### Non-goals
- Out-detecting best-in-class single-purpose EDR
- Serving organisations above 10,000 seats as a primary market
- Network hardware or appliance-based controls
- Email security
- Being the cheapest option available

## 4. Requirements summary

| Category | Count | Reference |
| --- | --- | --- |
| Modules | 21 | Volume 2, all sections |
| Business rules | 115 | Volume 2, per module section 2 |
| User stories | 106 | Volume 2, per module section 3 |
| Functional requirements | 216 | Volume 2, per module section 4 |
| Acceptance criteria | 109 | Volume 2, per module section 5 |
| Permissions | 126 | Volume 2 and the permission catalogue |
| Audit events | 219 | Volume 2 and the event catalog |
| API operations | 138 | Volume 7 |

## 5. Success criteria

| Criterion | Measure | Threshold |
| --- | --- | --- |
| Deployment speed | Time from signup to first protected endpoint | < 60 minutes |
| Audit answerability | Time to answer a standard access question | < 60 seconds |
| Cross-platform parity | Modules with equal Windows, Linux, macOS capability | 100% of shipped modules |
| Cost advantage | Versus the comparable competitor stack | ≥ 40% lower |
| Retention | Gross revenue retention | ≥ 90% by year 3 |
| Reliability | Control plane availability | ≥ 99.9% |

## 6. Release criteria

A module is releasable only when all of the following hold:

1. Every MUST requirement is implemented and tested
2. Every acceptance criterion passes in automated tests
3. Windows, Linux and macOS are all supported where the module is host-resident
4. Every permission is enforced and every denial is audited
5. Every mutation emits an audit event, verified by test
6. API coverage matches console capability, verified in CI
7. Performance budgets are met and regression-gated
8. Documentation is complete: FRS section, API reference, runbook
9. Accessibility WCAG 2.2 AA verified on new screens
10. Security review completed with no open high or critical findings

## 7. Open questions

| # | Question | Owner | Needed by |
| --- | --- | --- | --- |
| Q1 | Do we build or partner for URL categorisation at scale? | Engineering | Phase 4 start |
| Q2 | Which LLM provider for the default Copilot deployment? | Architecture | Phase 5 start |
| Q3 | Do we pursue FedRAMP, and if so when? | Executive | Year 2 planning |
| Q4 | Is managed SOC a product or a services line? | Executive | Phase 4 start |
| Q5 | Should the free-forever tier include the AI antivirus? | Product | Phase 1 launch |

