---
title: "Identity Security (IDS)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Identity Security (IDS)

> Govern who can access what, prove it continuously, and detect identity-based attack techniques.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> 🟡 Partial · 10 API operations · 0/8 permissions seeded · 0/12 rules referenced by tests

## 1. Purpose

Govern who can access what, prove it continuously, and detect identity-based attack techniques. Identity is the primary attack surface in a perimeter-less estate, so this module owns authentication, authorisation, privileged access and identity threat detection.

### Intended outcomes

- Enforce MFA on 100% of privileged access
- Detect credential-based attacks within 60 seconds
- Eliminate standing privilege through just-in-time elevation
- Provide a complete, provable access review trail

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | IDS |
| Pillar | Identity & Access |
| Minimum edition | Essentials |
| Priority | P0 |
| Delivery phase | Phase 1 |
| Depends on | No module dependencies |
| Functional requirements | 11 |
| Acceptance criteria | 6 |
| Audit events | 17 |
| API operations specified | 8 |
| **API operations built** | **10** |
| **Permissions seeded** | **0 of 8** |
| **Rules referenced by tests** | **0 of 12** |


> **This module is partial.** The requirements below describe the intended
> system. See [Delivery Status](../../../01_Product/16-delivery-status.md) for what is
> actually built.


---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| IDS-BR-01 | Privileged access MUST be just-in-time and time-bounded; standing admin rights are prohibited by default. |
| IDS-BR-02 | MFA exemption is a critical permission requiring four-eyes approval and automatic expiry. |
| IDS-BR-03 | Separation of duties MUST be enforced in the data model, not only the interface. |
| IDS-BR-04 | Every authentication decision MUST be logged, including the policies evaluated. |
| IDS-BR-05 | Access reviews MUST be completed within their cycle; overdue reviews escalate automatically. |
| IDS-BR-06 | Service accounts MUST have an accountable human owner and a documented rotation schedule. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| IDS-US-01 | administrator | grant a contractor elevated rights that expire automatically | temporary access does not become permanent |
| IDS-US-02 | security officer | be unable to grant myself new permissions | separation of duties is real, not procedural |
| IDS-US-03 | auditor | see every access grant, who approved it and why | access review is evidence-based |
| IDS-US-04 | analyst | be alerted to impossible travel or credential stuffing | identity attacks surface immediately |
| IDS-US-05 | manager | certify my team access quarterly in one workflow | reviews are completed rather than avoided |
| IDS-US-06 | engineer | retrieve a service credential without ever seeing it | secrets do not spread through the organisation |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| IDS-FR-01 | Directory integration: Active Directory, Entra ID, Okta, LDAP, generic SAML and OIDC. | MUST |
| IDS-FR-02 | Multi-factor authentication: TOTP, WebAuthn/FIDO2, push, SMS and email. | MUST |
| IDS-FR-03 | Just-in-time privileged elevation with approval and automatic expiry. | MUST |
| IDS-FR-04 | Role-based access control with two axes: entitlement roles and administrative roles. | MUST |
| IDS-FR-05 | Separation-of-duties enforcement at the persistence layer. | MUST |
| IDS-FR-06 | Identity threat detection: impossible travel, credential stuffing, password spray, anomalous privilege use. | MUST |
| IDS-FR-07 | Access review campaigns with escalation on overdue items. | MUST |
| IDS-FR-08 | Credential vault with zero-knowledge retrieval for service accounts. | SHOULD |
| IDS-FR-09 | Passwordless authentication as the default option. | SHOULD |
| IDS-FR-10 | Session risk re-evaluation continuously, not only at logon. | SHOULD |
| IDS-FR-11 | Entitlement mining to recommend role definitions from observed access. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 7 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**IDS-AC-01** — Given a JIT elevation with a 4-hour window, when the window expires, then the elevated role is removed automatically and the removal is audited.

**IDS-AC-02** — Given a Security Officer attempts to grant themselves an admin role, when the request is submitted, then it is denied and the denial is audited.

**IDS-AC-03** — Given an MFA exemption request, when submitted, then it requires a second approver and carries a mandatory expiry.

**IDS-AC-04** — Given logons from two geographically impossible locations within 20 minutes, when the second occurs, then a critical identity detection is raised.

**IDS-AC-05** — Given an access review is overdue, when the grace period elapses, then it escalates to the reviewer manager automatically.

**IDS-AC-06** — Given a service credential is retrieved through the vault, when the retrieval completes, then the plaintext was never returned to the requesting user interface.

---

## 6. Navigation

Where this module's capability appears in the console.

- Identity › Users — directory-synced principals and attributes
- Identity › Roles — entitlement roles with inheritance and dynamic membership
- Identity › Admin Roles — permission matrix and scoped delegation
- Identity › Elevation — JIT requests, approvals and active elevations
- Identity › Reviews — access review campaigns
- Identity › Threats — identity-based detections
- Identity › Vault — service credentials and rotation schedule

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| identity.view | normal | View users, roles and assignments |
| identity.role.write | sensitive | Create or modify entitlement roles |
| identity.assign | sensitive | Assign roles to principals |
| identity.delegate | critical | Grant administrative roles |
| identity.mfa.exempt | critical | Grant an MFA exemption |
| identity.elevate.approve | sensitive | Approve a JIT elevation |
| identity.review.certify | sensitive | Certify an access review |
| identity.vault.read | critical | Retrieve a vaulted credential |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `identity.delegate` — Grant administrative roles
- `identity.mfa.exempt` — Grant an MFA exemption
- `identity.vault.read` — Retrieve a vaulted credential


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| IDS-E-001 | SELF_DELEGATION_DENIED | A principal attempted to grant themselves privilege. | Deny; audit as a security event; notify the security lead. |
| IDS-E-002 | MFA_REQUIRED | Access requires a second factor not yet satisfied. | Challenge; never bypass; log the challenge outcome. |
| IDS-E-003 | ELEVATION_EXPIRED | A JIT elevation lapsed mid-session. | Downgrade in place; notify; do not terminate work in progress destructively. |
| IDS-E-004 | DIRECTORY_UNREACHABLE | Identity provider is unavailable. | Use cached group membership within the configured grace window; deny new privilege grants. |
| IDS-E-005 | REVIEW_OVERDUE | An access review passed its due date. | Escalate; optionally auto-revoke per policy. |
| IDS-E-006 | SOD_VIOLATION | Requested combination violates separation of duties. | Reject with the conflicting entitlements named. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Impossible travel detected | critical | in-app, email, PagerDuty |
| Privilege elevation requested | warning | in-app, email to approvers |
| MFA exemption requested | critical | in-app, email to security leads |
| Access review due in 7 days | info | email to reviewer |
| Access review overdue | warning | email to reviewer and manager |
| Credential rotation due | warning | email to owner |

---

## 10. Reporting

- Privileged access: who holds what, and for how long
- MFA coverage by user population
- Access review completion and revocation outcomes
- Identity threat detections by technique
- Standing privilege trend (target: zero)
- Service account inventory with owner and rotation status

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `identity.auth_success` | identity |
| `identity.auth_failure` | identity |
| `identity.mfa_challenged` | identity |
| `identity.mfa_success` | identity |
| `identity.mfa_failure` | identity |
| `identity.role_assigned` | identity |
| `identity.role_revoked` | identity |
| `identity.elevation_requested` | identity |
| `identity.elevation_granted` | identity |
| `identity.elevation_expired` | identity |
| `identity.delegation_denied` | identity |
| `identity.review_started` | identity |
| `identity.review_certified` | identity |
| `identity.review_overdue` | identity |
| `identity.vault_accessed` | identity |
| `identity.sod_violation` | identity |
| `identity.threat_detected` | identity |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/principals` | List principals |
| GET | `/v1/principals/{id}/roles` | Effective roles with derivation reason |
| POST | `/v1/access-roles` | Create an entitlement role |
| POST | `/v1/access-roles/{id}/members` | Assign, optionally time-bounded |
| GET | `/v1/me/permissions` | Caller effective permissions |
| POST | `/v1/identity/elevate` | Request JIT elevation |
| GET | `/v1/identity/reviews` | Access review campaigns |
| POST | `/v1/identity/vault/retrieve` | Retrieve a vaulted credential |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Continuous authentication using behavioural biometrics
- Entitlement mining and automatic role recommendation
- Decentralised identity and verifiable credential support
- Cross-cloud permission unification

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| MFA coverage (privileged) | 100% | daily |
| Standing privileged accounts | 0 | daily |
| Access review completion | ≥ 98% on time | per cycle |
| Identity detection latency | < 60 s | continuous |

