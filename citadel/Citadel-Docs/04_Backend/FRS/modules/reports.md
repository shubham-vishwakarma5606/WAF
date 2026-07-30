---
title: "Reporting (RPT)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Reporting (RPT)

> Turn platform data into evidence: scheduled and ad-hoc reports for executives, auditors and operators, with consistent definitions so the same metric means the same thing everywhere.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 4 API operations · 4/5 permissions seeded · 2/9 rules referenced by tests

## 1. Purpose

Turn platform data into evidence: scheduled and ad-hoc reports for executives, auditors and operators, with consistent definitions so the same metric means the same thing everywhere.

### Intended outcomes

- Provide audit-ready compliance packs for major frameworks
- Allow any dashboard view to be scheduled as a report
- Guarantee metric definitions are consistent and documented
- Support white-labelled reports for MSP clients

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | RPT |
| Pillar | Platform Services |
| Minimum edition | Essentials |
| Priority | P1 |
| Delivery phase | Phase 2 |
| Depends on | SIEM, Dashboard |
| Functional requirements | 9 |
| Acceptance criteria | 4 |
| Audit events | 6 |
| API operations specified | 5 |
| **API operations built** | **4** |
| **Permissions seeded** | **4 of 5** |
| **Rules referenced by tests** | **2 of 9** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| RPT-BR-01 | Every metric MUST have a single documented definition used by all reports and dashboards. |
| RPT-BR-02 | Reports MUST state their generation time, data window and tenant scope. |
| RPT-BR-03 | Compliance reports MUST be reproducible: the same period always yields the same result. |
| RPT-BR-04 | Report generation and export are audited events. |
| RPT-BR-05 | Scheduled reports MUST respect the recipient permissions, not the creator permissions. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| RPT-US-01 | compliance officer | generate an ISO 27001 evidence pack for a date range | audit preparation takes minutes |
| RPT-US-02 | MSP partner | send clients a branded monthly security report automatically | reporting is a product feature rather than manual work |
| RPT-US-03 | executive | receive a one-page monthly posture summary | I understand risk without reading dashboards |
| RPT-US-04 | analyst | save an ad-hoc query as a recurring report | investigation becomes monitoring |
| RPT-US-05 | auditor | verify a report was not altered after generation | evidence integrity is provable |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| RPT-FR-01 | Report template library covering compliance, operations and executive audiences. | MUST |
| RPT-FR-02 | Scheduled generation and delivery by email or webhook. | MUST |
| RPT-FR-03 | Export formats: PDF, CSV, JSON and Parquet. | MUST |
| RPT-FR-04 | Permission-aware content honouring recipient scope. | MUST |
| RPT-FR-05 | Documented metric catalogue with single definitions. | MUST |
| RPT-FR-06 | White-label branding per tenant. | SHOULD |
| RPT-FR-07 | Ad-hoc report builder from saved queries. | SHOULD |
| RPT-FR-08 | Report integrity signature for audit evidence. | SHOULD |
| RPT-FR-09 | Natural-language report generation via the AI Copilot. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 5 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**RPT-AC-01** — Given the same compliance report is generated twice for an identical period, when outputs are compared, then they are identical.

**RPT-AC-02** — Given a scheduled report is sent to a recipient with limited scope, when it renders, then it contains only data that recipient may see.

**RPT-AC-03** — Given a report is generated, when the audit log is inspected, then generation and any export are both recorded.

**RPT-AC-04** — Given a white-label tenant, when a report is produced, then it carries the partner branding with no platform marks.

---

## 6. Navigation

Where this module's capability appears in the console.

- Reports › Library — templates by audience and framework
- Reports › Scheduled — recurring reports and recipients
- Reports › Builder — ad-hoc report construction
- Reports › History — generated reports and integrity status
- Reports › Metrics — the metric definition catalogue

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| report.view | normal | View and run reports |
| report.schedule | normal | Create scheduled reports |
| report.export | sensitive | Export report data |
| report.template.write | sensitive | Create or edit templates |
| report.branding | sensitive | Configure white-label branding |



---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| RPT-E-001 | DATA_INCOMPLETE | Requested period includes a data gap. | Render with an explicit gap annotation; never imply completeness. |
| RPT-E-002 | GENERATION_TIMEOUT | Report exceeded its generation budget. | Offer async generation with notification on completion. |
| RPT-E-003 | PERMISSION_SCOPE_EMPTY | Recipient may see no data in this report. | Do not send an empty report; notify the owner. |
| RPT-E-004 | DELIVERY_FAILED | Report could not be delivered. | Retry with backoff; alert the owner after final failure. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Scheduled report delivered | info | email |
| Report generation failed | warning | in-app, email to owner |
| Compliance report ready | info | in-app, email |
| Data gap in report period | warning | in-app |

---

## 10. Reporting

- Report usage and popularity
- Scheduled report delivery success rate
- Metric definition change history
- Export activity by user and destination

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `report.generated` | report |
| `report.exported` | report |
| `report.scheduled` | report |
| `report.delivery_failed` | report |
| `report.template_created` | report |
| `report.branding_changed` | report |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/reports/templates` | Template library |
| POST | `/v1/reports/generate` | Generate a report |
| GET | `/v1/reports/history` | Generated report history |
| POST | `/v1/reports/schedule` | Create a schedule |
| GET | `/v1/reports/metrics` | Metric definition catalogue |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Natural-language report requests
- Automated narrative commentary on trends
- Benchmarking against anonymised peer data

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Scheduled delivery success | ≥ 99% | monthly |
| Report reproducibility | 100% | per release |
| Generation p95 | < 30 s | continuous |

