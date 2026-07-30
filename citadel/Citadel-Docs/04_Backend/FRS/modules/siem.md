---
title: "SIEM (SIM)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# SIEM (SIM)

> Ingest, normalise, retain and search security-relevant log data from every source in the estate, and evaluate correlation rules against it in near real time.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 17 API operations · 7/7 permissions seeded · 4/12 rules referenced by tests

## 1. Purpose

Ingest, normalise, retain and search security-relevant log data from every source in the estate, and evaluate correlation rules against it in near real time. SIEM is the system of record for security evidence and the substrate compliance reporting depends on.

### Intended outcomes

- Ingest 100,000 events per second per tenant with under 30 seconds end-to-end lag
- Retain 90 days hot and up to 7 years cold, with consistent search semantics
- Normalise every source to a documented common schema
- Evaluate correlation rules continuously without blocking ingestion

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | SIM |
| Pillar | Detection & Response |
| Minimum edition | Enterprise |
| Priority | P1 |
| Delivery phase | Phase 3 |
| Depends on | Threat Intelligence |
| Functional requirements | 12 |
| Acceptance criteria | 6 |
| Audit events | 11 |
| API operations specified | 7 |
| **API operations built** | **17** |
| **Permissions seeded** | **7 of 7** |
| **Rules referenced by tests** | **4 of 12** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| SIM-BR-01 | Ingested events are immutable; enrichment adds fields but MUST NOT alter the original payload. |
| SIM-BR-02 | Retention tiers are contractual: expiry MUST NOT occur early even under storage pressure. |
| SIM-BR-03 | Every ingestion pipeline MUST report a parse-failure rate; silent drops are prohibited. |
| SIM-BR-04 | Search over cold storage MAY be slower but MUST return identical results to hot search. |
| SIM-BR-05 | Log sources MUST be authenticated; anonymous ingestion is never permitted. |
| SIM-BR-06 | Legal hold overrides all retention policy and MUST be recorded with its authorising principal. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| SIM-US-01 | analyst | search all logs across all sources with one query language | I do not learn a different syntax per product |
| SIM-US-02 | compliance officer | prove logs were retained unaltered for the required period | audits become evidence retrieval, not archaeology |
| SIM-US-03 | engineer | onboard a new log source with a guided parser | integration takes hours rather than weeks |
| SIM-US-04 | analyst | write a correlation rule that fires on a pattern across sources | I detect things no single source reveals |
| SIM-US-05 | operations lead | see ingestion health and parse failures per source | I notice a broken feed before an auditor does |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| SIM-FR-01 | Multi-protocol ingestion: syslog, CEF, LEEF, JSON, Windows Event Log, cloud audit APIs. | MUST |
| SIM-FR-02 | Normalisation to a documented common information model. | MUST |
| SIM-FR-03 | Tiered retention (hot, warm, cold) with uniform search semantics. | MUST |
| SIM-FR-04 | Query language supporting filter, aggregate, join and time-series. | MUST |
| SIM-FR-05 | Streaming correlation rule evaluation with sub-minute latency. | MUST |
| SIM-FR-06 | Parse-failure tracking and dead-letter inspection per source. | MUST |
| SIM-FR-07 | Authenticated ingestion with per-source credentials and rate limits. | MUST |
| SIM-FR-08 | Legal hold at index, source or query-result granularity. | MUST |
| SIM-FR-09 | Guided parser builder with sample-driven field extraction. | SHOULD |
| SIM-FR-10 | Scheduled searches producing alerts or reports. | SHOULD |
| SIM-FR-11 | Enrichment pipeline: geo-IP, asset criticality, identity context, threat intel. | SHOULD |
| SIM-FR-12 | Federated search across archived tenants for MSPs. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 8 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**SIM-AC-01** — Given a sustained 100,000 EPS ingestion load, when events are queried, then end-to-end lag stays under 30 seconds at p95.

**SIM-AC-02** — Given a malformed event, when parsing fails, then the raw event is preserved in the dead-letter store and the failure counter increments.

**SIM-AC-03** — Given the same query run against hot and cold tiers, when results are compared, then they are identical apart from latency.

**SIM-AC-04** — Given a legal hold on a source, when its retention period expires, then data is retained and the hold is shown on the source.

**SIM-AC-05** — Given an unauthenticated ingestion attempt, when it reaches the collector, then it is rejected and logged as a security event.

**SIM-AC-06** — Given a correlation rule spanning two sources, when the pattern occurs, then an alert fires within 60 seconds.

---

## 6. Navigation

Where this module's capability appears in the console.

- SIEM › Search — query editor with schema autocomplete
- SIEM › Sources — inventory, health, parse-failure rate
- SIEM › Parsers — guided builder and test harness
- SIEM › Correlation — rule editor and firing history
- SIEM › Retention — tier configuration and legal holds

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| siem.search | normal | Run searches over ingested data |
| siem.source.write | sensitive | Onboard or modify log sources |
| siem.parser.write | sensitive | Create or edit parsers |
| siem.rule.write | sensitive | Create or edit correlation rules |
| siem.retention.write | critical | Change retention configuration |
| siem.legalhold | critical | Apply or release a legal hold |
| siem.export | sensitive | Export search results |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `siem.retention.write` — Change retention configuration
- `siem.legalhold` — Apply or release a legal hold


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| SIM-E-001 | PARSE_FAILURE | Event did not match any parser. | Store raw in dead-letter; increment counter; never drop. |
| SIM-E-002 | INGEST_BACKPRESSURE | Ingestion rate exceeds capacity. | Buffer at the collector; shed lowest-priority sources last; alert operations. |
| SIM-E-003 | QUERY_TOO_BROAD | Query would scan beyond the resource budget. | Reject with a cost estimate and suggested narrowing. |
| SIM-E-004 | RETENTION_CONFLICT | Requested retention conflicts with an active legal hold. | Refuse; show the hold and its owner. |
| SIM-E-005 | SOURCE_UNAUTHENTICATED | Ingestion attempted without valid credentials. | Reject; raise a security event; rate-limit the origin. |
| SIM-E-006 | COLD_RESTORE_PENDING | Query targets cold data requiring rehydration. | Return hot results immediately; stream cold results as they restore. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Correlation rule fired | warning | in-app, email, SIEM forward |
| Source stopped sending | warning | in-app, email |
| Parse-failure rate over threshold | warning | in-app |
| Ingestion backpressure | critical | in-app, PagerDuty |
| Legal hold applied | notice | in-app, email to compliance |

---

## 10. Reporting

- Ingestion volume and lag by source
- Parse success and failure rates
- Storage consumption by tier and projected cost
- Correlation rule firing frequency and precision
- Log source coverage against the asset inventory
- Compliance evidence pack: retention proof by source

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `siem.source_onboarded` | siem |
| `siem.source_disabled` | siem |
| `siem.parser_created` | siem |
| `siem.parse_failure_spike` | siem |
| `siem.query_executed` | siem |
| `siem.query_exported` | siem |
| `siem.rule_fired` | siem |
| `siem.retention_changed` | siem |
| `siem.legalhold_applied` | siem |
| `siem.legalhold_released` | siem |
| `siem.backpressure` | siem |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| POST | `/v1/siem/search` | Execute a query |
| GET | `/v1/siem/sources` | List sources with health |
| POST | `/v1/siem/sources` | Onboard a source |
| POST | `/v1/siem/parsers/test` | Test a parser against samples |
| GET | `/v1/siem/rules` | List correlation rules |
| POST | `/v1/siem/legalhold` | Apply a legal hold |
| GET | `/v1/siem/retention` | Retention configuration and usage |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Natural-language to query translation via the AI Copilot
- Automatic parser generation from unstructured samples
- Cost-aware query planner with pre-execution estimates
- Streaming export to customer-owned data lakes

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Ingestion lag p95 | < 30 s | continuous |
| Parse success rate | ≥ 99.5% | daily |
| Search p95 (hot tier) | < 3 s | continuous |
| Ingestion loss | 0 | continuous |

