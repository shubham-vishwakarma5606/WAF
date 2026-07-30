---
title: "Browser Security (BRW)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Browser Security (BRW)

> Protect the browser as the primary application surface: block malicious pages and downloads, prevent credential reuse against phishing sites, control extensions, and isolate untrusted content without degrading the user experience.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 11 API operations · 4/4 permissions seeded · 3/8 rules referenced by tests

## 1. Purpose

Protect the browser as the primary application surface: block malicious pages and downloads, prevent credential reuse against phishing sites, control extensions, and isolate untrusted content without degrading the user experience.

### Intended outcomes

- Block phishing pages before credentials are submitted
- Prevent corporate password reuse on non-corporate sites
- Control browser extensions centrally
- Isolate risky content without blocking legitimate work

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | BRW |
| Pillar | Network & Web |
| Minimum edition | Professional |
| Priority | P2 |
| Delivery phase | Phase 4 |
| Depends on | Web Control, Threat Intelligence |
| Functional requirements | 8 |
| Acceptance criteria | 4 |
| Audit events | 7 |
| API operations specified | 5 |
| **API operations built** | **11** |
| **Permissions seeded** | **4 of 4** |
| **Rules referenced by tests** | **3 of 8** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| BRW-BR-01 | Credential-reuse detection MUST operate on hashes; plaintext passwords never leave the endpoint. |
| BRW-BR-02 | Blocking MUST present a clear reason and a request-access path. |
| BRW-BR-03 | Extension policy MUST be allow-list based for managed browsers. |
| BRW-BR-04 | Browsing history collection MUST be limited to security-relevant events and disclosed to users. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| BRW-US-01 | user | be warned before entering my corporate password on a phishing page | a moment of inattention is not a breach |
| BRW-US-02 | administrator | allow only approved browser extensions | the extension supply chain is controlled |
| BRW-US-03 | analyst | see which users visited a malicious domain | incident scoping is fast |
| BRW-US-04 | user | open an unknown link in an isolated session | I can do my job without taking the risk locally |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| BRW-FR-01 | Malicious URL and phishing page blocking. | MUST |
| BRW-FR-02 | Credential-reuse detection using hashed comparison. | MUST |
| BRW-FR-03 | Extension allow-listing and inventory. | MUST |
| BRW-FR-04 | Malicious download blocking with reputation and ML. | MUST |
| BRW-FR-05 | Remote browser isolation for untrusted content. | SHOULD |
| BRW-FR-06 | Data-loss controls: copy, paste, print and upload restrictions per site category. | SHOULD |
| BRW-FR-07 | Managed browser profile enforcement. | SHOULD |
| BRW-FR-08 | Browser vulnerability posture reporting. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 4 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**BRW-AC-01** — Given a known phishing page, when the user attempts to submit credentials, then submission is blocked and the user is warned.

**BRW-AC-02** — Given a corporate password is typed on a non-corporate site, when detection runs, then it triggers on hash comparison without transmitting the password.

**BRW-AC-03** — Given an extension is not allow-listed, when installation is attempted, then it is blocked and logged.

**BRW-AC-04** — Given an isolated browsing session, when the user downloads a file, then the file is scanned before release to the endpoint.

---

## 6. Navigation

Where this module's capability appears in the console.

- Browser › Policy — URL categories, extensions, isolation rules
- Browser › Extensions — inventory and allow-list
- Browser › Activity — blocked pages, downloads, credential events
- Browser › Isolation — isolated session usage

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| browser.view | normal | View browser policy and activity |
| browser.policy.write | sensitive | Modify browser policy |
| browser.extension.approve | sensitive | Approve an extension |
| browser.isolation.config | sensitive | Configure isolation rules |



---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| BRW-E-001 | PAGE_BLOCKED | Page blocked by policy or reputation. | Show category, reason and a request-access link. |
| BRW-E-002 | EXTENSION_BLOCKED | Extension not on the allow-list. | Log; offer the approval workflow. |
| BRW-E-003 | ISOLATION_UNAVAILABLE | Isolation service unreachable. | Fail closed for high-risk categories; warn for others. |
| BRW-E-004 | CREDENTIAL_REUSE | Corporate credential entered on an external site. | Block submission; force a password reset workflow. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Credential reuse blocked | critical | in-app, email to user and SOC |
| Phishing page blocked | warning | endpoint toast, in-app |
| Unapproved extension attempted | info | in-app |
| Malicious download blocked | warning | in-app, SIEM |

---

## 10. Reporting

- Blocked pages by category and user
- Credential reuse incidents
- Extension inventory and risk assessment
- Isolated session usage and cost
- Download blocking outcomes

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `browser.page_blocked` | browser |
| `browser.download_blocked` | browser |
| `browser.credential_reuse` | browser |
| `browser.extension_blocked` | browser |
| `browser.extension_approved` | browser |
| `browser.isolation_started` | browser |
| `browser.policy_changed` | browser |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/browser/policy` | Browser policy |
| PUT | `/v1/browser/policy` | Update policy |
| GET | `/v1/browser/extensions` | Extension inventory |
| POST | `/v1/browser/extensions/{id}/approve` | Approve an extension |
| GET | `/v1/browser/activity` | Browser security activity |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Full enterprise browser with built-in DLP
- AI-based zero-hour phishing detection on page render
- Session recording for high-risk web applications

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Phishing block rate | ≥ 99% | monthly |
| Credential reuse prevented | 100% of detections | continuous |
| False block rate | < 0.5% | weekly |

