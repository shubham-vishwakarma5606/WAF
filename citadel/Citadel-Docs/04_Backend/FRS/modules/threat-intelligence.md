---
title: "Threat Intelligence (TIP)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Threat Intelligence (TIP)

> Aggregate, deduplicate, score and distribute indicators and adversary context from commercial, open-source, government and internal sources, so every other module makes decisions with current knowledge of what is actually being used against organisations like this one.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> 🟡 Partial · 10 API operations · 0/5 permissions seeded · 0/10 rules referenced by tests

## 1. Purpose

Aggregate, deduplicate, score and distribute indicators and adversary context from commercial, open-source, government and internal sources, so every other module makes decisions with current knowledge of what is actually being used against organisations like this one.

### Intended outcomes

- Deliver curated indicators to enforcement points within 5 minutes of ingestion
- Score and age indicators to prevent stale-intel false positives
- Attribute activity to known adversary groups where evidence supports it
- Feed internal observations back as first-party intelligence

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | TIP |
| Pillar | Detection & Response |
| Minimum edition | Professional |
| Priority | P1 |
| Delivery phase | Phase 3 |
| Depends on | No module dependencies |
| Functional requirements | 10 |
| Acceptance criteria | 5 |
| Audit events | 9 |
| API operations specified | 6 |
| **API operations built** | **10** |
| **Permissions seeded** | **0 of 5** |
| **Rules referenced by tests** | **0 of 10** |


> **This module is partial.** The requirements below describe the intended
> system. See [Delivery Status](../../../01_Product/16-delivery-status.md) for what is
> actually built.


---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| TIP-BR-01 | Indicators MUST carry a source, confidence and expiry; unaged intelligence is prohibited. |
| TIP-BR-02 | Internal observations MUST NOT be shared outside the tenant without explicit opt-in. |
| TIP-BR-03 | Conflicting verdicts across sources MUST be surfaced, not silently resolved. |
| TIP-BR-04 | Allow-listed organisational assets MUST never be blocked by third-party intelligence. |
| TIP-BR-05 | Attribution MUST state its confidence and evidence basis. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| TIP-US-01 | analyst | see why an indicator is considered malicious and by whom | I can weigh conflicting sources |
| TIP-US-02 | engineer | have indicators pushed to enforcement points automatically | intelligence produces protection, not reading material |
| TIP-US-03 | threat hunter | pivot from an indicator to every place it appeared in my estate | scoping is immediate |
| TIP-US-04 | CISO | know which adversary groups target my sector | defence is prioritised by relevance |
| TIP-US-05 | analyst | suppress an indicator that matches our own infrastructure | we do not block ourselves |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| TIP-FR-01 | Multi-source ingestion: commercial feeds, OSINT, ISAC, government and internal telemetry. | MUST |
| TIP-FR-02 | Deduplication and confidence scoring across sources. | MUST |
| TIP-FR-03 | Indicator ageing and automatic expiry. | MUST |
| TIP-FR-04 | Distribution to enforcement points within 5 minutes. | MUST |
| TIP-FR-05 | Organisational allow-list that overrides third-party intelligence. | MUST |
| TIP-FR-06 | Retro-hunting: match new indicators against historical telemetry. | MUST |
| TIP-FR-07 | Adversary profiles with technique mapping. | SHOULD |
| TIP-FR-08 | STIX and TAXII import and export. | SHOULD |
| TIP-FR-09 | Sector-relevant intelligence prioritisation. | SHOULD |
| TIP-FR-10 | Cross-tenant campaign detection for MSPs with consent. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 6 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**TIP-AC-01** — Given a new indicator is ingested, when distribution runs, then enforcement points have it within 5 minutes.

**TIP-AC-02** — Given an indicator reaches its expiry, when ageing runs, then it stops being enforced and is archived.

**TIP-AC-03** — Given an organisational asset appears in a third-party feed, when distribution runs, then it is not blocked and a conflict is raised.

**TIP-AC-04** — Given a new indicator, when retro-hunt runs, then historical matches from the retention window are reported.

**TIP-AC-05** — Given two sources disagree on an indicator, when it is displayed, then both verdicts and confidences are shown.

---

## 6. Navigation

Where this module's capability appears in the console.

- Intel › Indicators — searchable indicator store with scoring
- Intel › Sources — feed inventory, health and contribution
- Intel › Adversaries — group profiles and technique coverage
- Intel › Retro-Hunt — historical matching results
- Intel › Allow-list — organisational assets exempt from blocking

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| intel.view | normal | View indicators and adversary profiles |
| intel.source.write | sensitive | Configure intelligence sources |
| intel.allowlist | critical | Modify the organisational allow-list |
| intel.share | critical | Enable outbound intelligence sharing |
| intel.retrohunt | normal | Execute a retro-hunt |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `intel.allowlist` — Modify the organisational allow-list
- `intel.share` — Enable outbound intelligence sharing


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| TIP-E-001 | FEED_UNAVAILABLE | A source is unreachable. | Continue with remaining sources; mark coverage degraded. |
| TIP-E-002 | INDICATOR_CONFLICT | Sources disagree on a verdict. | Surface both; apply the configured tie-break; never hide the conflict. |
| TIP-E-003 | ALLOWLIST_COLLISION | A third-party indicator matches an organisational asset. | Suppress enforcement; raise a conflict for review. |
| TIP-E-004 | DISTRIBUTION_LAG | Distribution exceeded the latency target. | Alert operations; prioritise high-confidence indicators. |
| TIP-E-005 | RETROHUNT_TRUNCATED | Retro-hunt exceeded its budget. | Return partial results with an explicit marker. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| High-confidence indicator matched in estate | critical | in-app, email, SIEM |
| Retro-hunt found historical matches | warning | in-app, email |
| Intelligence source unavailable | warning | in-app |
| Allow-list collision detected | warning | in-app to security leads |
| New adversary targeting your sector | info | weekly digest |

---

## 10. Reporting

- Indicator inventory by type, source and confidence
- Source contribution and unique-value analysis
- Match rate and true-positive ratio per source
- Adversary technique coverage against detections
- Retro-hunt findings summary

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `intel.feed_ingested` | intel |
| `intel.indicator_added` | intel |
| `intel.indicator_expired` | intel |
| `intel.indicator_matched` | intel |
| `intel.distribution_completed` | intel |
| `intel.retrohunt_executed` | intel |
| `intel.allowlist_collision` | intel |
| `intel.conflict_raised` | intel |
| `intel.shared_outbound` | intel |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/intel/indicators` | Search indicators |
| POST | `/v1/intel/indicators` | Submit an indicator |
| GET | `/v1/intel/sources` | Source inventory and health |
| POST | `/v1/intel/retrohunt` | Execute a retro-hunt |
| GET | `/v1/intel/adversaries` | Adversary profiles |
| POST | `/v1/intel/allowlist` | Add an organisational asset |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Automated adversary attribution from behaviour clustering
- Predictive targeting based on sector and geography
- Bidirectional ISAC participation
- Intelligence-driven automatic policy tightening

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Distribution latency p95 | < 5 min | continuous |
| Indicator false-positive rate | < 0.5% | monthly |
| Source coverage | ≥ 8 active sources | continuous |
| Retro-hunt completion | < 10 min | per execution |

