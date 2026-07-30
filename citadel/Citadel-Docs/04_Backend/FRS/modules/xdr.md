---
title: "Extended Detection & Response (XDR)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Extended Detection & Response (XDR)

> Correlate signals across endpoint, identity, cloud, network and email into a single incident narrative.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 11 API operations · 5/6 permissions seeded · 4/10 rules referenced by tests

## 1. Purpose

Correlate signals across endpoint, identity, cloud, network and email into a single incident narrative. XDR exists because attackers cross domains and single-domain tools cannot see the whole chain — a suspicious logon, an odd process and an unusual egress become one story.

### Intended outcomes

- Reduce alert volume by ≥ 80% through cross-domain correlation into incidents
- Attribute every incident to an attack chain with entry point and blast radius
- Cut analyst triage time per incident by half versus single-domain alerting
- Correlate signals arriving up to 7 days apart

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | XDR |
| Pillar | Detection & Response |
| Minimum edition | Enterprise |
| Priority | P1 |
| Delivery phase | Phase 3 |
| Depends on | Endpoint Detection & Response, SIEM, Identity Security, Cloud Security (CSPM/CWPP) |
| Functional requirements | 10 |
| Acceptance criteria | 5 |
| Audit events | 9 |
| API operations specified | 6 |
| **API operations built** | **11** |
| **Permissions seeded** | **5 of 6** |
| **Rules referenced by tests** | **4 of 10** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| XDR-BR-01 | An incident MUST identify its constituent signals and remain traceable to each source alert. |
| XDR-BR-02 | Correlation MUST NOT discard the original signals; incidents are a view, not a replacement. |
| XDR-BR-03 | Cross-domain correlation operates strictly within a tenant boundary unless MSP-wide correlation is explicitly enabled. |
| XDR-BR-04 | Incident severity is derived from the highest-severity constituent signal plus a correlation uplift, never lower than any member. |
| XDR-BR-05 | Closing an incident MUST require a disposition and MUST close or explicitly re-open its member signals. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| XDR-US-01 | SOC analyst | see one incident instead of forty related alerts | I spend my time investigating rather than de-duplicating |
| XDR-US-02 | analyst | view an attack chain across identity, endpoint and cloud | I understand the full scope before I act |
| XDR-US-03 | responder | take a single containment action that applies across domains | I close every door at once |
| XDR-US-04 | SOC manager | measure correlation effectiveness | I can justify the platform investment |
| XDR-US-05 | analyst | pivot from an incident to raw telemetry in any domain | correlation never hides the evidence |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| XDR-FR-01 | Signal normalisation from endpoint, identity, cloud, network and email into a common schema. | MUST |
| XDR-FR-02 | Entity resolution linking user, host, IP, file and account identities across domains. | MUST |
| XDR-FR-03 | Temporal and causal correlation with a configurable window up to 7 days. | MUST |
| XDR-FR-04 | Incident construction with attack-chain ordering and blast-radius calculation. | MUST |
| XDR-FR-05 | Cross-domain response orchestration from a single action. | MUST |
| XDR-FR-06 | Bidirectional pivot between incident view and raw domain telemetry. | MUST |
| XDR-FR-07 | Third-party signal ingestion via connector framework. | SHOULD |
| XDR-FR-08 | Incident similarity search against historical incidents. | SHOULD |
| XDR-FR-09 | AI-generated incident summary narrative. | SHOULD |
| XDR-FR-10 | Predictive next-step suggestion based on observed attack chain. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 6 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**XDR-AC-01** — Given 40 related alerts across three domains within one hour, when correlation runs, then a single incident is produced listing all 40 as members.

**XDR-AC-02** — Given an incident, when the analyst opens the attack chain, then events are ordered causally with the entry point identified.

**XDR-AC-03** — Given a cross-domain containment action, when executed, then the endpoint is isolated, the identity is disabled and the cloud session is revoked, each individually audited.

**XDR-AC-04** — Given signals arriving 5 days apart, when they share a resolved entity, then correlation still links them into one incident.

**XDR-AC-05** — Given an incident is closed, when no disposition is supplied, then the close is rejected.

---

## 6. Navigation

Where this module's capability appears in the console.

- Detect › Incidents — correlated incident queue
- Detect › Incident Detail — attack chain, entities, blast radius, timeline
- Detect › Correlation Rules — window, entity weighting, uplift configuration
- Detect › Connectors — third-party signal sources and health

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| xdr.view | normal | View incidents and attack chains |
| xdr.triage | normal | Assign, comment and change incident state |
| xdr.close | normal | Close an incident with a disposition |
| xdr.respond.crossdomain | critical | Execute a cross-domain containment |
| xdr.correlation.write | sensitive | Modify correlation rules |
| xdr.connector.write | sensitive | Configure third-party connectors |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `xdr.respond.crossdomain` — Execute a cross-domain containment


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| XDR-E-001 | ENTITY_AMBIGUOUS | Entity resolution produced multiple candidate matches. | Present candidates; require analyst confirmation; never guess silently. |
| XDR-E-002 | CONNECTOR_UNAVAILABLE | A third-party signal source is unreachable. | Mark the domain as degraded on affected incidents. |
| XDR-E-003 | CORRELATION_BACKLOG | Correlation lag exceeded the configured SLA. | Alert operations; shed lowest-severity correlation first. |
| XDR-E-004 | DISPOSITION_REQUIRED | Incident close attempted without a disposition. | Reject with the list of valid dispositions. |
| XDR-E-005 | PARTIAL_CONTAINMENT | One or more domains failed during cross-domain response. | Report per-domain outcome; never report overall success. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Critical incident created | critical | in-app, email, PagerDuty, SIEM |
| Incident severity escalated | warning | in-app, email |
| Correlation lag over SLA | warning | in-app to operations |
| Connector unhealthy | warning | in-app, daily digest |
| Partial containment | critical | in-app, email |

---

## 10. Reporting

- Alert-to-incident reduction ratio
- Incidents by attack chain pattern
- Mean time to triage and resolve by severity
- Cross-domain coverage: signals per domain per incident
- Connector health and ingestion volume

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `xdr.incident_created` | xdr |
| `xdr.incident_updated` | xdr |
| `xdr.incident_escalated` | xdr |
| `xdr.incident_closed` | xdr |
| `xdr.signals_correlated` | xdr |
| `xdr.entity_resolved` | xdr |
| `xdr.crossdomain_response` | xdr |
| `xdr.connector_configured` | xdr |
| `xdr.correlation_lag` | xdr |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/xdr/incidents` | List incidents |
| GET | `/v1/xdr/incidents/{id}` | Incident with attack chain and members |
| POST | `/v1/xdr/incidents/{id}/close` | Close with disposition |
| POST | `/v1/xdr/incidents/{id}/respond` | Cross-domain containment |
| GET | `/v1/xdr/entities/{id}` | Resolved entity and its appearances |
| GET | `/v1/xdr/connectors` | Connector inventory and health |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Attack simulation to validate correlation coverage
- Automatic playbook selection based on incident pattern
- Cross-tenant campaign detection for MSPs
- Business-impact scoring using asset criticality

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Alert reduction ratio | ≥ 80% | weekly |
| Correlation lag p95 | < 60 s | continuous |
| Entity resolution accuracy | ≥ 99% | monthly |
| Incidents with full attack chain | ≥ 90% | weekly |

