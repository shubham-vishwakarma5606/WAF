---
title: "Business Requirements Document (BRD)"
volume: "Volume 1 — Deliverable"
status: Approved
version: 1.0
owner: Business
updated: 2026-07-29
classification: Internal
---

# Business Requirements Document (BRD)

| | |
|---|---|
| **Volume** | Volume 1 — Deliverable |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Business |
| **Last updated** | 2026-07-29 |

---


## 1. Business context

CITADEL addresses a structural gap: mid-market organisations face enterprise-grade
compliance obligations with small-business budgets and headcount. The addressable problem
is not insufficient security capability — adequate controls are cheaply available — but
the inability to *demonstrate* that those controls are correctly configured and
consistently applied.

## 2. Business objectives

| # | Objective | Measure | Target | Timeframe |
| --- | --- | --- | --- | --- |
| BO1 | Establish a sustainable revenue base | ARR | $5M | 36 months |
| BO2 | Prove product-market fit | Gross revenue retention | ≥ 90% | 30 months |
| BO3 | Build a scalable distribution channel | Partner-sourced revenue share | ≥ 40% | 24 months |
| BO4 | Maintain healthy unit economics | LTV:CAC | ≥ 4:1 | Continuous |
| BO5 | Achieve credibility with regulated buyers | SOC 2 Type II and ISO 27001 | Both achieved | 24 months |
| BO6 | Reduce cost to serve | Support cost per tenant per month | < $20 blended | 30 months |

## 3. Stakeholders

| Stakeholder | Interest | Influence | Engagement |
| --- | --- | --- | --- |
| CEO / founders | Company viability and valuation | Decisive | Weekly |
| Engineering | Technical feasibility and quality | High | Daily |
| Sales | Sellability and competitive position | High | Weekly |
| Channel partners | Margin and operability | High | Monthly |
| Design partners | Fitness for their actual problems | High | Fortnightly |
| Investors | Growth and capital efficiency | Medium | Quarterly |
| Compliance auditors | Control effectiveness | Medium | Annually |
| End users | Not being obstructed by security | Low individually, high collectively | Via design partners |

## 4. Scope

### In scope
- 21 security and platform modules as specified in Volume 2
- Windows, Linux and macOS agent support
- Multi-tenant SaaS with an on-premises option at Ultimate
- MSP hierarchical tenancy and white labelling
- Public REST and GraphQL APIs with a Terraform provider
- Compliance evidence for ISO 27001, SOC 2, PCI-DSS, HIPAA, GDPR and India's DPDP Act

### Out of scope
- Network hardware, firewalls and appliances
- Email security gateways
- Physical security systems
- Managed services delivery (partner-provided)
- Custom development for individual customers

## 5. Business rules (platform-wide)

| # | Rule |
| --- | --- |
| BR-01 | Security controls MUST NOT be disabled by licence state; commercial disputes never create security incidents. |
| BR-02 | Every mutation MUST emit an audit event; there are no unaudited state changes. |
| BR-03 | Critical actions MUST require two distinct people; self-approval is impossible by construction. |
| BR-04 | Tenant data MUST be isolated at the database layer, not the application layer. |
| BR-05 | Customer data MUST NOT be used for model training without explicit, revocable opt-in. |
| BR-06 | Data export MUST be available in open formats at any time, including after cancellation. |
| BR-07 | Every console capability MUST have an API equivalent. |
| BR-08 | Degraded coverage MUST be reported explicitly; the interface never implies completeness it cannot verify. |
| BR-09 | Retention commitments are contractual; data MUST NOT expire early under operational pressure. |
| BR-10 | Every module MUST support Windows, Linux and macOS equally where it is host-resident. |

## 6. Assumptions

| # | Assumption | Risk if false |
| --- | --- | --- |
| A1 | Compliance pressure on the mid-market continues to increase | Core differentiation loses urgency; compete on price |
| A2 | Buyers will consolidate vendors when given a credible option | Longer sales cycles; expansion revenue weakens |
| A3 | MSPs will adopt a new platform if margin and operability are right | Channel strategy fails; direct-only economics do not work |
| A4 | Cross-platform parity is achievable within budget | Coverage advantage lost; higher engineering cost |
| A5 | Open-source components remain available under current licences | Storage and search costs increase materially |

## 7. Constraints

| Type | Constraint |
| --- | --- |
| Budget | Engineering headcount limits parallel module development to roughly three concurrent |
| Time | SOC 2 Type II must complete before enterprise sales can scale |
| Technical | Agent must operate within 1% CPU on the oldest supported hardware |
| Regulatory | Data residency required for EU and Indian tenants |
| Commercial | Cannot discount below 60% of list without destroying published-pricing credibility |
| Organisational | No professional services team; the product must deploy itself |

## 8. Risks

| # | Risk | Probability | Impact | Mitigation |
| --- | --- | --- | --- | --- |
| R1 | A major vendor adds provenance and audit chaining | Medium | High | Extend the lead into cross-platform and MSP network effects |
| R2 | Scope explosion across 21 modules | High | High | Phase gates with explicit go/no-go; deferred list is published and defended |
| R3 | Cross-platform engineering exceeds budget | Medium | High | Shared abstraction layer built once in Phase 1; parity enforced by test |
| R4 | Detection efficacy is publicly questioned | Medium | High | Independent third-party testing before Phase 3 launch |
| R5 | Channel does not adopt | Medium | High | Free partner sandbox; no minimum commitment at entry tier |
| R6 | Key person dependency in architecture | Medium | Medium | Architecture decision records; pair design on all core components |
| R7 | Cloud infrastructure cost outpaces revenue | Medium | Medium | Tiered storage from day one; per-tenant cost telemetry |
| R8 | A security incident in our own platform | Low | Critical | The platform secures itself with its own controls; annual penetration testing; bug bounty |

## 9. Dependencies

| Dependency | Type | Owner | Criticality |
| --- | --- | --- | --- |
| Supabase or equivalent managed Postgres | Technical | Engineering | High |
| ClickHouse for telemetry storage | Technical | Engineering | High |
| Malware signature feed licensing | Commercial | Business Development | High |
| Threat intelligence feed licensing | Commercial | Business Development | Medium |
| URL categorisation provider | Commercial | Business Development | Medium |
| LLM provider agreement | Commercial | Business Development | Medium |
| Code signing certificates (three platforms) | Operational | Engineering | High |
| Apple MDM vendor enrolment | Operational | Engineering | Medium |
| SOC 2 auditor engagement | Commercial | Security | High |

