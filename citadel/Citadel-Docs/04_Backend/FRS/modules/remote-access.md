---
title: "Remote Access (RMA)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Remote Access (RMA)

> Deliver Windows, Linux and macOS desktops and published applications to any device through a browser or native client, with policy resolved per identity rather than per server.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> 🟡 Partial · 15 API operations · 10/10 permissions seeded · 0/12 rules referenced by tests

## 1. Purpose

Deliver Windows, Linux and macOS desktops and published applications to any device through a browser or native client, with policy resolved per identity rather than per server. This is the module the platform was founded on and it remains the primary access path.

### Intended outcomes

- Publish applications and desktops without RDS client access licences
- Resolve configuration per user with full provenance
- Deliver sessions to any device via HTML5 with no client install
- Prove months later exactly what policy applied to any past session

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | RMA |
| Pillar | Identity & Access |
| Minimum edition | Essentials |
| Priority | P0 |
| Delivery phase | Phase 1 |
| Depends on | Identity Security |
| Functional requirements | 13 |
| Acceptance criteria | 6 |
| Audit events | 19 |
| API operations specified | 10 |
| **API operations built** | **15** |
| **Permissions seeded** | **10 of 10** |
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
| RMA-BR-01 | Configuration resolves per identity: system, then role, then group, then user, then device. |
| RMA-BR-02 | A locked setting at a higher scope MUST NOT be overridable at a lower one. |
| RMA-BR-03 | The effective configuration MUST be stored on the session record for later proof. |
| RMA-BR-04 | Session admission MUST pass licence, geography and risk gates in that order. |
| RMA-BR-05 | Recording playback is itself an audited event. |
| RMA-BR-06 | Local server accounts MUST be provisioned through the platform, never by hand on the host. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| RMA-US-01 | user | reach my Windows application from a browser on any device | I can work without a managed laptop |
| RMA-US-02 | administrator | set an idle timeout for the Finance role and see which users it affects | policy changes are predictable |
| RMA-US-03 | auditor | prove a contractor could not download files on a specific past date | compliance questions have definitive answers |
| RMA-US-04 | administrator | create a local service account on a Linux host from the same console I use for Windows | I do not learn three tools |
| RMA-US-05 | security officer | terminate a session automatically when risk rises mid-session | access decisions are continuous |
| RMA-US-06 | helpdesk agent | shadow a session with the user consent prompt | support is effective and respectful |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| RMA-FR-01 | HTML5 browser access with no plugin or client installation. | MUST |
| RMA-FR-02 | Native clients for Windows, macOS, Linux, iOS and Android. | MUST |
| RMA-FR-03 | Application publishing and full desktop delivery. | MUST |
| RMA-FR-04 | Per-identity configuration resolution with provenance chain. | MUST |
| RMA-FR-05 | Effective configuration persisted on the session record. | MUST |
| RMA-FR-06 | Cross-platform local user provisioning for Windows, Linux and macOS. | MUST |
| RMA-FR-07 | Gateway with single sign-on, load balancing and failover. | MUST |
| RMA-FR-08 | Session shadowing with configurable consent. | MUST |
| RMA-FR-09 | Session recording with searchable metadata. | SHOULD |
| RMA-FR-10 | Universal and virtual printing. | SHOULD |
| RMA-FR-11 | Policy simulation showing blast radius before saving. | SHOULD |
| RMA-FR-12 | Point-in-time configuration reconstruction. | SHOULD |
| RMA-FR-13 | Linux and macOS session publishing at parity with Windows. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 8 |
| SHOULD | 4 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**RMA-AC-01** — Given a user in the Finance role, when the effective configuration is requested, then the winning value and the full candidate chain are returned.

**RMA-AC-02** — Given a setting locked at system scope, when a role attempts to override it, then the system value still applies.

**RMA-AC-03** — Given a session started 90 days ago, when its effective configuration is queried, then the exact values that applied are returned from the session record.

**RMA-AC-04** — Given a connection from a country outside the role allow-list, when admission is evaluated, then it is denied and the denial is durably audited.

**RMA-AC-05** — Given a local user creation targeting a macOS host, when the job is planned, then dscl-based commands are generated rather than useradd or New-LocalUser.

**RMA-AC-06** — Given a policy change is simulated, when the result is returned, then affected user count and breaking session count are both reported.

---

## 6. Navigation

Where this module's capability appears in the console.

- Access › Sessions — live sessions with telemetry and risk
- Access › Applications — published applications and grants
- Access › Hosts — host pools, health and capacity
- Access › Policy — role configuration with provenance
- Access › Local Users — cross-platform account provisioning
- Access › Recordings — session recordings and search

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| session.view | normal | View live and historical sessions |
| session.shadow | sensitive | Shadow a live session |
| session.control | sensitive | Take input control |
| session.disconnect | normal | Disconnect or log off a session |
| recording.view | sensitive | Play back a recording |
| recording.delete | critical | Delete a recording |
| localuser.create | sensitive | Create local server users |
| localuser.admin_group | critical | Add a local user to an administrative group |
| policy.write | sensitive | Modify access policy |
| app.publish | normal | Publish applications |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `recording.delete` — Delete a recording
- `localuser.admin_group` — Add a local user to an administrative group


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| RMA-E-001 | LICENSE_DENIED | No licence covers the requested module or seats are exhausted. | Refuse admission; state the reason; audit durably. |
| RMA-E-002 | GEO_BLOCKED | Source country is outside the allow-list. | Refuse; audit durably; show the effective allow-list to admins only. |
| RMA-E-003 | RISK_BLOCKED | Fused risk score exceeded the termination threshold. | Refuse or terminate; record the full signal breakdown. |
| RMA-E-004 | HOST_UNAVAILABLE | No healthy host in the target pool. | Fail over; if none, queue with an honest wait estimate. |
| RMA-E-005 | POLICY_CONFLICT | Two bindings at equal precedence disagree. | Refuse the save; show both and require explicit priority. |
| RMA-E-006 | PROVISIONING_FAILED | A local user job failed on the host. | Report the platform error; leave state as pending; never mark enabled. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Session terminated by risk | critical | in-app, email, SIEM |
| Geo-blocked access attempt | warning | in-app, SIEM |
| Host pool capacity warning | warning | in-app, email |
| Local user provisioning failed | warning | in-app |
| Session shadow started | notice | in-app to security leads |
| Licence seats near limit | warning | in-app, email |

---

## 10. Reporting

- Session volume by user, host, client type and geography
- Digital employee experience score distribution
- Policy provenance report: which scope set each value
- Local account register across all platforms with rotation status
- Access denials by cause: licence, geography, risk
- Recording inventory and playback audit

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `session.requested` | session |
| `session.started` | session |
| `session.reconnected` | session |
| `session.ended` | session |
| `session.killed` | session |
| `session.shadowed` | session |
| `session.control_taken` | session |
| `session.recording_started` | session |
| `security.geo_blocked` | security |
| `security.risk_elevated` | security |
| `policy.setting_changed` | policy |
| `policy.simulated` | policy |
| `localuser.created` | localuser |
| `localuser.deleted` | localuser |
| `localuser.password_reset` | localuser |
| `app.published` | app |
| `infra.host_registered` | infra |
| `provisioning.succeeded` | provisioning |
| `provisioning.failed` | provisioning |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/sessions` | List sessions |
| POST | `/v1/sessions` | Broker a new session |
| POST | `/v1/sessions/{id}/disconnect` | Disconnect |
| POST | `/v1/sessions/{id}/shadow` | Shadow a session |
| GET | `/v1/settings/effective` | Effective configuration with provenance |
| POST | `/v1/settings/simulate` | Simulate a policy change |
| GET | `/v1/policy/as-of` | Historical configuration reconstruction |
| POST | `/v1/local-users` | Provision a local account on any platform |
| POST | `/v1/local-users/plan` | Preview platform-specific commands |
| GET | `/v1/hosts` | Host inventory |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Full Linux and macOS session publishing parity
- Adaptive codec selection with AV1 support
- Browser-isolated publishing for untrusted endpoints
- GPU allocation per role for design workloads

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Session admission latency p95 | < 3 s | continuous |
| Policy resolution correctness | 100% | per release |
| Provisioning success rate | ≥ 98% | weekly |
| DEX score median | ≥ 85 | daily |

