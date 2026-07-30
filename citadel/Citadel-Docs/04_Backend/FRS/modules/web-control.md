---
title: "Web Control (WEB)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Web Control (WEB)

> Filter and inspect outbound web traffic by category, reputation and content, applying policy consistently whether the user is in the office, at home or travelling.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 16 API operations · 4/4 permissions seeded · 4/8 rules referenced by tests

## 1. Purpose

Filter and inspect outbound web traffic by category, reputation and content, applying policy consistently whether the user is in the office, at home or travelling.

### Intended outcomes

- Apply identical policy on and off the corporate network
- Block access to malicious and policy-violating categories
- Inspect encrypted traffic where legally and technically appropriate
- Keep added latency under 20 ms

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | WEB |
| Pillar | Network & Web |
| Minimum edition | Professional |
| Priority | P2 |
| Delivery phase | Phase 4 |
| Depends on | Browser Security, Threat Intelligence |
| Functional requirements | 8 |
| Acceptance criteria | 4 |
| Audit events | 7 |
| API operations specified | 5 |
| **API operations built** | **16** |
| **Permissions seeded** | **4 of 4** |
| **Rules referenced by tests** | **4 of 8** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| WEB-BR-01 | TLS inspection MUST be configurable to exclude categories such as health and finance for privacy and legal reasons. |
| WEB-BR-02 | Policy MUST be identical on-network and off-network. |
| WEB-BR-03 | Block pages MUST identify the category and offer an appeal route. |
| WEB-BR-04 | Category misclassification appeals MUST be actioned within one business day. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| WEB-US-01 | administrator | apply one web policy regardless of user location | protection does not depend on being in the office |
| WEB-US-02 | privacy officer | exclude banking and health sites from TLS inspection | we respect legal boundaries |
| WEB-US-03 | user | appeal a miscategorised block | legitimate work is not permanently obstructed |
| WEB-US-04 | analyst | see web activity that preceded a compromise | initial access is traceable |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| WEB-FR-01 | URL categorisation with a maintained taxonomy. | MUST |
| WEB-FR-02 | Policy by user, group, time and location. | MUST |
| WEB-FR-03 | Off-network enforcement via the endpoint agent. | MUST |
| WEB-FR-04 | Selective TLS inspection with category exclusions. | MUST |
| WEB-FR-05 | Block page with category, reason and appeal link. | MUST |
| WEB-FR-06 | Bandwidth control by category. | SHOULD |
| WEB-FR-07 | Cloud application discovery and shadow-IT reporting. | SHOULD |
| WEB-FR-08 | Inline data-loss inspection of uploads. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 5 |
| SHOULD | 2 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**WEB-AC-01** — Given a user moves off the corporate network, when they browse, then the same policy applies as on-network.

**WEB-AC-02** — Given a category is excluded from TLS inspection, when a site in that category is visited, then no decryption occurs.

**WEB-AC-03** — Given a page is blocked, when the block page renders, then it shows the category and an appeal link.

**WEB-AC-04** — Given web filtering is active, when latency is measured, then added latency stays under 20 ms at p95.

---

## 6. Navigation

Where this module's capability appears in the console.

- Web › Policy — category rules by user and group
- Web › Categories — taxonomy and custom categories
- Web › TLS Inspection — scope and exclusions
- Web › Activity — allowed and blocked requests
- Web › Shadow IT — discovered cloud applications

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| web.view | normal | View web policy and activity |
| web.policy.write | sensitive | Modify web policy |
| web.tls.configure | critical | Configure TLS inspection scope |
| web.category.override | sensitive | Override a category assignment |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `web.tls.configure` — Configure TLS inspection scope


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| WEB-E-001 | CATEGORY_UNKNOWN | A site could not be categorised. | Apply the configured default; queue for classification. |
| WEB-E-002 | TLS_INSPECTION_FAILED | Decryption failed, for example due to pinning. | Bypass with logging; never break the connection silently. |
| WEB-E-003 | POLICY_UNAVAILABLE | Endpoint could not retrieve current policy. | Enforce the last known-good policy. |
| WEB-E-004 | APPEAL_PENDING | A category appeal is under review. | Show status to the requesting user. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Malicious site blocked | warning | endpoint toast, SIEM |
| Category appeal submitted | info | in-app to administrators |
| Shadow IT application discovered | info | weekly digest |
| TLS inspection failure rate elevated | warning | in-app |

---

## 10. Reporting

- Web activity by category, user and outcome
- Blocked requests and appeal outcomes
- Shadow IT inventory with risk rating
- Bandwidth consumption by category
- TLS inspection coverage and bypass reasons

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `web.request_allowed` | web |
| `web.request_blocked` | web |
| `web.category_appealed` | web |
| `web.category_overridden` | web |
| `web.tls_bypassed` | web |
| `web.shadow_it_discovered` | web |
| `web.policy_changed` | web |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/web/policy` | Web policy |
| PUT | `/v1/web/policy` | Update policy |
| GET | `/v1/web/categories` | Category taxonomy |
| POST | `/v1/web/appeals` | Submit a category appeal |
| GET | `/v1/web/shadow-it` | Discovered cloud applications |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Full secure web gateway with SASE integration
- AI-based real-time page classification
- User-risk-adaptive policy tightening

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Added latency p95 | < 20 ms | continuous |
| Categorisation coverage | ≥ 99% | weekly |
| Appeal turnaround | < 1 business day | weekly |

