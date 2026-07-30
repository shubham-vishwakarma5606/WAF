---
title: "Web Application Firewall (WAF)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Web Application Firewall (WAF)

> Protect published web applications from injection, cross-site scripting, bot abuse and application-layer denial of service, with virtual patching for vulnerabilities that cannot be fixed in code immediately.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 15 API operations · 4/4 permissions seeded · 6/8 rules referenced by tests

## 1. Purpose

Protect published web applications from injection, cross-site scripting, bot abuse and application-layer denial of service, with virtual patching for vulnerabilities that cannot be fixed in code immediately.

### Intended outcomes

- Block OWASP Top 10 attack classes with a low false-positive rate
- Provide virtual patching for known application vulnerabilities
- Distinguish malicious bots from legitimate automation
- Keep added latency under 10 ms

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | WAF |
| Pillar | Network & Web |
| Minimum edition | Enterprise |
| Priority | P3 |
| Delivery phase | Phase 6 |
| Depends on | Threat Intelligence |
| Functional requirements | 8 |
| Acceptance criteria | 4 |
| Audit events | 8 |
| API operations specified | 5 |
| **API operations built** | **15** |
| **Permissions seeded** | **4 of 4** |
| **Rules referenced by tests** | **6 of 8** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| WAF-BR-01 | New rules MUST be deployable in detect-only mode before enforcement. |
| WAF-BR-02 | A blocked request MUST be traceable to the specific rule that blocked it. |
| WAF-BR-03 | Rate limits MUST be per-identity where identity is available, not only per IP. |
| WAF-BR-04 | Virtual patches MUST carry an expiry aligned to the real fix schedule. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| WAF-US-01 | application owner | deploy protection in detect-only mode first | I learn the false-positive profile without breaking production |
| WAF-US-02 | security engineer | virtually patch a vulnerability while development schedules the real fix | exposure closes today rather than next quarter |
| WAF-US-03 | analyst | see which rule blocked a request and the matching payload | tuning is evidence-based |
| WAF-US-04 | operations lead | rate-limit by user rather than IP | shared-NAT users are not collectively punished |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| WAF-FR-01 | OWASP Top 10 rule set with managed updates. | MUST |
| WAF-FR-02 | Detect-only mode per rule and per rule set. | MUST |
| WAF-FR-03 | Custom rule authoring. | MUST |
| WAF-FR-04 | Rate limiting by IP, identity and API key. | MUST |
| WAF-FR-05 | Bot detection and classification. | SHOULD |
| WAF-FR-06 | Virtual patching with expiry. | SHOULD |
| WAF-FR-07 | API schema validation from an OpenAPI document. | SHOULD |
| WAF-FR-08 | Application-layer DDoS mitigation. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 4 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**WAF-AC-01** — Given a SQL injection payload, when it reaches the WAF in enforce mode, then it is blocked and the rule identifier is recorded.

**WAF-AC-02** — Given a rule in detect-only mode, when it matches, then the request proceeds and a would-block event is logged.

**WAF-AC-03** — Given a virtual patch with an expiry, when the expiry passes, then the patch is removed and the owner is notified.

**WAF-AC-04** — Given WAF inspection is active, when latency is measured, then added latency stays under 10 ms at p95.

---

## 6. Navigation

Where this module's capability appears in the console.

- WAF › Applications — protected applications and mode
- WAF › Rules — managed and custom rule sets
- WAF › Events — blocked and would-block requests
- WAF › Rate Limits — limit configuration
- WAF › Virtual Patches — active patches and expiry

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| waf.view | normal | View WAF configuration and events |
| waf.rule.write | sensitive | Create or edit rules |
| waf.mode.enforce | critical | Switch a rule set to enforce |
| waf.virtualpatch | sensitive | Create a virtual patch |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `waf.mode.enforce` — Switch a rule set to enforce


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| WAF-E-001 | RULE_FALSE_POSITIVE | A rule blocked legitimate traffic. | Provide one-click exception with scope and expiry. |
| WAF-E-002 | BACKEND_UNAVAILABLE | Protected application is unreachable. | Return a maintenance page; do not mask as a security block. |
| WAF-E-003 | RULE_COMPILE_ERROR | A custom rule failed to compile. | Reject at save; show the syntax error. |
| WAF-E-004 | RATE_LIMIT_EXCEEDED | Client exceeded the configured rate. | Return 429 with Retry-After. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Attack campaign detected | critical | in-app, email, SIEM |
| Rule false-positive rate elevated | warning | in-app |
| Virtual patch expiring | warning | email to owner |
| Backend unavailable | critical | in-app, PagerDuty |

---

## 10. Reporting

- Blocked requests by rule and application
- Attack types over time
- False-positive rate by rule
- Bot traffic classification
- Virtual patch register

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `waf.request_blocked` | waf |
| `waf.would_block` | waf |
| `waf.rule_created` | waf |
| `waf.mode_changed` | waf |
| `waf.virtual_patch_created` | waf |
| `waf.virtual_patch_expired` | waf |
| `waf.rate_limited` | waf |
| `waf.bot_detected` | waf |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/waf/applications` | Protected applications |
| GET | `/v1/waf/rules` | Rule sets |
| POST | `/v1/waf/rules` | Create a custom rule |
| POST | `/v1/waf/virtual-patches` | Create a virtual patch |
| GET | `/v1/waf/events` | WAF event log |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- ML-based anomaly detection on request patterns
- Automatic rule tuning from observed traffic
- GraphQL-aware inspection
- Client-side supply-chain protection

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| OWASP Top 10 coverage | 100% | per release |
| Added latency p95 | < 10 ms | continuous |
| False-positive rate | < 0.1% | weekly |

