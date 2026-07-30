---
title: "Dashboard (DSH)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Dashboard (DSH)

> Give every role an immediately useful default view and the ability to build their own, with live data, honest loading states and drill-through to the underlying records.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 7 API operations · 4/4 permissions seeded · 3/9 rules referenced by tests

## 1. Purpose

Give every role an immediately useful default view and the ability to build their own, with live data, honest loading states and drill-through to the underlying records.

### Intended outcomes

- Role-appropriate default dashboards with no configuration required
- Sub-2-second initial render
- Every visual drills through to source records
- Live updates without a full page refresh

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | DSH |
| Pillar | Platform Services |
| Minimum edition | Essentials |
| Priority | P1 |
| Delivery phase | Phase 1 |
| Depends on | Reporting |
| Functional requirements | 10 |
| Acceptance criteria | 5 |
| Audit events | 5 |
| API operations specified | 4 |
| **API operations built** | **7** |
| **Permissions seeded** | **4 of 4** |
| **Rules referenced by tests** | **3 of 9** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| DSH-BR-01 | A widget MUST show its data freshness; stale data is never presented as live. |
| DSH-BR-02 | Widgets MUST respect viewer permissions; a shared dashboard shows each viewer only their scope. |
| DSH-BR-03 | Every visual MUST support drill-through to the underlying records. |
| DSH-BR-04 | Loading and empty states MUST be distinguishable from zero values. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| DSH-US-01 | analyst | land on a queue-focused dashboard by default | I start working immediately |
| DSH-US-02 | executive | see posture at a glance without technical detail | I can act on the summary |
| DSH-US-03 | administrator | build a dashboard for my team and share it | everyone sees the same picture |
| DSH-US-04 | user | click a chart segment and see the records behind it | I can always get to the evidence |
| DSH-US-05 | MSP operator | see all tenants on one dashboard | I manage the estate rather than one client |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| DSH-FR-01 | Role-based default dashboards. | MUST |
| DSH-FR-02 | Widget library: counters, time series, distributions, tables, maps, status grids. | MUST |
| DSH-FR-03 | Drill-through from any visual to source records. | MUST |
| DSH-FR-04 | Live updates via server-sent events or websockets. | MUST |
| DSH-FR-05 | Data-freshness indicator per widget. | MUST |
| DSH-FR-06 | Permission-aware rendering per viewer. | MUST |
| DSH-FR-07 | Custom dashboard builder with drag-and-drop layout. | SHOULD |
| DSH-FR-08 | Cross-tenant dashboards for MSP operators. | SHOULD |
| DSH-FR-09 | Dashboard sharing with scoped links. | SHOULD |
| DSH-FR-10 | TV or wallboard mode with auto-rotation. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 6 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**DSH-AC-01** — Given a dashboard with ten widgets, when it loads, then initial render completes in under 2 seconds at p95.

**DSH-AC-02** — Given a widget whose data is 10 minutes old, when it renders, then the freshness indicator shows the age.

**DSH-AC-03** — Given a shared dashboard, when two users with different scopes view it, then each sees only their permitted data.

**DSH-AC-04** — Given a widget with no data, when it renders, then the empty state is visually distinct from a zero value.

**DSH-AC-05** — Given a chart segment is clicked, when drill-through executes, then the underlying records are listed with the filter applied.

---

## 6. Navigation

Where this module's capability appears in the console.

- Dashboard › Home — role default
- Dashboard › My Dashboards — personal and shared
- Dashboard › Builder — layout and widget configuration
- Dashboard › Fleet — cross-tenant view for MSP operators

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| dashboard.view | normal | View dashboards |
| dashboard.create | normal | Create personal dashboards |
| dashboard.share | normal | Share a dashboard |
| dashboard.default.write | sensitive | Change role default dashboards |



---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| DSH-E-001 | WIDGET_LOAD_FAILED | A widget query failed. | Show a per-widget error; never fail the whole dashboard. |
| DSH-E-002 | DATA_STALE | Underlying data is older than the freshness threshold. | Show the age prominently and offer a refresh. |
| DSH-E-003 | PERMISSION_PARTIAL | Viewer may see only part of the widget data. | Indicate that the view is filtered by permission. |
| DSH-E-004 | LAYOUT_INVALID | Saved layout is incompatible with the current widget set. | Fall back to the default layout and warn. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Dashboard shared with you | info | in-app |
| Widget data source unavailable | warning | in-app |
| Default dashboard changed | info | in-app |

---

## 10. Reporting

- Dashboard usage by role
- Widget performance and error rates
- Most-used widgets and drill-through paths

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `dashboard.viewed` | dashboard |
| `dashboard.created` | dashboard |
| `dashboard.shared` | dashboard |
| `dashboard.default_changed` | dashboard |
| `dashboard.widget_error` | dashboard |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/dashboards` | List accessible dashboards |
| POST | `/v1/dashboards` | Create a dashboard |
| GET | `/v1/dashboards/{id}/data` | Widget data payload |
| GET | `/v1/stream/dashboard` | Live update stream |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- AI-suggested widgets based on role and behaviour
- Anomaly highlighting directly on charts
- Mobile-optimised dashboard layouts

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Initial render p95 | < 2 s | continuous |
| Widget error rate | < 0.5% | daily |
| Live update latency | < 3 s | continuous |

