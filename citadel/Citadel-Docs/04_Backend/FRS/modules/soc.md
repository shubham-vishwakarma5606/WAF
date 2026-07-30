---
title: "SOC Operations (SOC)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# SOC Operations (SOC)

> Provide the operational layer a security team actually works in: case management, shift handover, SLA tracking, escalation paths and analyst performance visibility.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 21 API operations · 7/7 permissions seeded · 5/10 rules referenced by tests

## 1. Purpose

Provide the operational layer a security team actually works in: case management, shift handover, SLA tracking, escalation paths and analyst performance visibility. Detection without an operating model produces alerts nobody owns.

### Intended outcomes

- Every incident has a named owner and an SLA clock from creation
- Shift handover loses no context
- SLA breaches are predicted before they occur, not reported after
- Analyst workload is visible and balanced

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | SOC |
| Pillar | Detection & Response |
| Minimum edition | Enterprise |
| Priority | P2 |
| Delivery phase | Phase 4 |
| Depends on | Extended Detection & Response, SOAR |
| Functional requirements | 8 |
| Acceptance criteria | 5 |
| Audit events | 10 |
| API operations specified | 6 |
| **API operations built** | **21** |
| **Permissions seeded** | **7 of 7** |
| **Rules referenced by tests** | **5 of 10** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| SOC-BR-01 | Every case MUST have exactly one accountable owner at all times. |
| SOC-BR-02 | SLA clocks start at case creation, not at first human touch. |
| SOC-BR-03 | Handover MUST require explicit acceptance by the incoming shift. |
| SOC-BR-04 | Escalation paths MUST be defined per severity and MUST NOT depend on a single individual. |
| SOC-BR-05 | Case notes are append-only; corrections are additions, never edits. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| SOC-US-01 | analyst | see only the cases assigned to me, ordered by SLA risk | I always know what to work on next |
| SOC-US-02 | shift lead | hand over open cases with context and have it acknowledged | nothing is dropped at shift change |
| SOC-US-03 | SOC manager | be warned before an SLA breaches | I can reassign in time |
| SOC-US-04 | analyst | escalate a case and know who picked it up | escalation is not a black hole |
| SOC-US-05 | manager | see per-analyst throughput and quality | coaching is based on data |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| SOC-FR-01 | Case management with ownership, state machine and append-only notes. | MUST |
| SOC-FR-02 | SLA definition per severity with predictive breach warning. | MUST |
| SOC-FR-03 | Shift handover with explicit acceptance. | MUST |
| SOC-FR-04 | Escalation matrix by severity with on-call rotation integration. | MUST |
| SOC-FR-05 | Analyst queue with workload balancing suggestions. | SHOULD |
| SOC-FR-06 | Case templates for common incident types. | SHOULD |
| SOC-FR-07 | Quality review sampling of closed cases. | SHOULD |
| SOC-FR-08 | Customer-facing case portal for MSP clients. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 4 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**SOC-AC-01** — Given a case is created, when no owner is assigned within the configured window, then it auto-assigns per the escalation matrix.

**SOC-AC-02** — Given a shift handover, when the incoming shift has not accepted, then the outgoing owner remains accountable.

**SOC-AC-03** — Given a case at 80% of its SLA, when the threshold is crossed, then the owner and shift lead are notified.

**SOC-AC-04** — Given a case note is submitted, when a correction is needed, then a new note is appended and the original remains visible.

**SOC-AC-05** — Given an escalation, when the primary on-call does not acknowledge, then the secondary is notified automatically.

---

## 6. Navigation

Where this module's capability appears in the console.

- SOC › My Queue — assigned cases by SLA risk
- SOC › All Cases — searchable case list
- SOC › Handover — shift board and acceptance
- SOC › SLA — breach risk and historical performance
- SOC › Team — workload distribution and quality metrics

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| soc.case.view | normal | View cases |
| soc.case.own | normal | Take ownership of a case |
| soc.case.assign | sensitive | Assign cases to others |
| soc.case.close | normal | Close a case with disposition |
| soc.sla.write | sensitive | Configure SLA definitions |
| soc.handover | normal | Perform or accept a shift handover |
| soc.quality.review | sensitive | Perform quality review on closed cases |



---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| SOC-E-001 | NO_OWNER | Case has no accountable owner. | Auto-assign via escalation matrix; alert the shift lead. |
| SOC-E-002 | HANDOVER_UNACCEPTED | Handover was not accepted before shift end. | Retain accountability with the outgoing owner; escalate. |
| SOC-E-003 | SLA_BREACH | A case exceeded its SLA. | Record the breach with cause; notify management. |
| SOC-E-004 | ESCALATION_UNACKNOWLEDGED | On-call did not acknowledge. | Escalate to secondary, then to manager. |
| SOC-E-005 | CLOSE_WITHOUT_DISPOSITION | Close attempted without a disposition. | Reject with valid options. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Case assigned to you | info | in-app, email, mobile push |
| SLA breach predicted | warning | in-app, email |
| SLA breached | critical | in-app, email, manager escalation |
| Handover pending acceptance | warning | in-app, mobile push |
| Escalation unacknowledged | critical | PagerDuty |

---

## 10. Reporting

- SLA attainment by severity and team
- Case volume, ageing and backlog trend
- Analyst throughput and quality scores
- Escalation frequency and acknowledgement latency
- Handover completeness and rejection rate

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `soc.case_created` | soc |
| `soc.case_assigned` | soc |
| `soc.case_note_added` | soc |
| `soc.case_escalated` | soc |
| `soc.case_closed` | soc |
| `soc.sla_warning` | soc |
| `soc.sla_breached` | soc |
| `soc.handover_initiated` | soc |
| `soc.handover_accepted` | soc |
| `soc.quality_review_completed` | soc |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/soc/cases` | List cases |
| POST | `/v1/soc/cases/{id}/assign` | Assign ownership |
| POST | `/v1/soc/cases/{id}/notes` | Append a note |
| POST | `/v1/soc/cases/{id}/escalate` | Escalate a case |
| POST | `/v1/soc/handover` | Initiate a shift handover |
| GET | `/v1/soc/sla` | SLA configuration and attainment |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- AI-drafted case summaries at handover
- Predictive workload balancing across shifts
- Automatic case-template selection from incident type
- Client-facing SLA transparency portal

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| SLA attainment | ≥ 95% | monthly |
| Cases with owner within 5 min | 100% | daily |
| Handover acceptance rate | 100% | per shift |
| Mean case age (open) | < 24 h | daily |

