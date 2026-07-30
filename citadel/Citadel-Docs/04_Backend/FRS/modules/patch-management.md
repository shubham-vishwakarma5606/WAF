---
title: "Patch Management (PTM)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Patch Management (PTM)

> Close the window between vulnerability disclosure and remediation across operating systems and third-party applications, with staged rollout and reliable rollback so patching does not itself become the outage.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 8 API operations · 6/6 permissions seeded · 2/10 rules referenced by tests

## 1. Purpose

Close the window between vulnerability disclosure and remediation across operating systems and third-party applications, with staged rollout and reliable rollback so patching does not itself become the outage.

### Intended outcomes

- Patch 95% of critical vulnerabilities within 7 days of release
- Zero unplanned outages caused by patch deployment
- Provide rollback for any deployed patch
- Cover Windows, Linux and macOS plus common third-party applications

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | PTM |
| Pillar | Posture & Hygiene |
| Minimum edition | Professional |
| Priority | P1 |
| Delivery phase | Phase 2 |
| Depends on | Vulnerability Management, Endpoint Security |
| Functional requirements | 10 |
| Acceptance criteria | 5 |
| Audit events | 12 |
| API operations specified | 6 |
| **API operations built** | **8** |
| **Permissions seeded** | **6 of 6** |
| **Rules referenced by tests** | **2 of 10** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| PTM-BR-01 | Patches MUST progress through rings: test, pilot, broad, with automatic halt on failure-rate regression. |
| PTM-BR-02 | Maintenance windows MUST be respected; emergency patching outside a window requires explicit authorisation. |
| PTM-BR-03 | A patch that fails on more than the configured threshold of hosts MUST halt automatically. |
| PTM-BR-04 | Reboot-required patches MUST honour user deferral limits and communicate deadlines. |
| PTM-BR-05 | Patch approval and deployment MUST be separable duties. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| PTM-US-01 | IT administrator | deploy patches in rings with automatic halt on failure | a bad patch affects ten machines rather than ten thousand |
| PTM-US-02 | user | defer a reboot up to a stated deadline | patching does not interrupt a critical task |
| PTM-US-03 | security lead | see which vulnerabilities remain unpatched and their exposure | I can prioritise by risk rather than count |
| PTM-US-04 | administrator | roll back a patch that caused a regression | recovery does not require reimaging |
| PTM-US-05 | compliance officer | evidence patch SLA attainment | we can demonstrate control effectiveness |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| PTM-FR-01 | OS patch management for Windows, Linux distributions and macOS. | MUST |
| PTM-FR-02 | Third-party application patching for a maintained catalogue. | MUST |
| PTM-FR-03 | Ring-based staged deployment with automatic halt. | MUST |
| PTM-FR-04 | Maintenance window enforcement with emergency override. | MUST |
| PTM-FR-05 | Reboot orchestration with user deferral and deadline. | MUST |
| PTM-FR-06 | Patch rollback where the platform supports it. | MUST |
| PTM-FR-07 | Vulnerability-to-patch correlation for risk-based prioritisation. | SHOULD |
| PTM-FR-08 | Bandwidth-aware distribution with site-local caching. | SHOULD |
| PTM-FR-09 | Pre-deployment compatibility testing against a golden image. | COULD |
| PTM-FR-10 | Automatic patch scheduling driven by exploit-in-the-wild signals. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 6 |
| SHOULD | 2 |
| COULD | 2 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**PTM-AC-01** — Given a patch fails on 10% of the pilot ring, when the threshold is evaluated, then the rollout halts and owners are notified.

**PTM-AC-02** — Given a maintenance window of 22:00–02:00, when a non-emergency patch is scheduled, then it does not execute outside that window.

**PTM-AC-03** — Given a reboot-required patch with a 72-hour deferral limit, when the limit is reached, then the reboot is enforced with prior user warning.

**PTM-AC-04** — Given a deployed patch is rolled back, when rollback completes, then the prior version is restored and the state is reported accurately.

**PTM-AC-05** — Given a critical CVE with an available patch, when 7 days elapse without deployment, then an SLA breach is recorded.

---

## 6. Navigation

Where this module's capability appears in the console.

- Patch › Overview — compliance posture and SLA attainment
- Patch › Catalogue — available patches with severity and CVE mapping
- Patch › Deployments — active and historical rollouts by ring
- Patch › Rings — ring membership and promotion criteria
- Patch › Windows — maintenance window configuration

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| patch.view | normal | View patch status and catalogue |
| patch.approve | sensitive | Approve a patch for deployment |
| patch.deploy | sensitive | Deploy an approved patch |
| patch.emergency | critical | Deploy outside a maintenance window |
| patch.rollback | critical | Roll back a deployed patch |
| patch.ring.write | sensitive | Modify ring membership |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `patch.emergency` — Deploy outside a maintenance window
- `patch.rollback` — Roll back a deployed patch


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| PTM-E-001 | PATCH_FAILED | Installation failed on an endpoint. | Record the failure code; retry once; exclude from ring promotion. |
| PTM-E-002 | REBOOT_DEFERRED | User deferred a required reboot. | Track against the deferral limit; escalate as the deadline nears. |
| PTM-E-003 | WINDOW_MISSED | Deployment could not complete within the window. | Pause; resume in the next window; never overrun silently. |
| PTM-E-004 | ROLLBACK_UNSUPPORTED | The platform does not support rolling back this patch. | State this before deployment, not after. |
| PTM-E-005 | DEPENDENCY_MISSING | A prerequisite patch is absent. | Resolve the chain automatically or report the required order. |
| PTM-E-006 | RING_HALTED | Failure rate exceeded the halt threshold. | Stop promotion; notify; require explicit resume. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Critical patch available | warning | in-app, email |
| Rollout halted on failure rate | critical | in-app, email |
| Reboot required by deadline | warning | endpoint toast, email |
| Patch SLA breach | warning | in-app, email to security lead |
| Rollback completed | info | in-app |

---

## 10. Reporting

- Patch compliance by OS, ring and business unit
- SLA attainment for critical and high severity
- Deployment success and failure rates by patch
- Reboot deferral distribution
- Unpatched critical vulnerabilities with exposure context

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `patch.catalogue_updated` | patch |
| `patch.approved` | patch |
| `patch.deployment_started` | patch |
| `patch.deployment_completed` | patch |
| `patch.installed` | patch |
| `patch.failed` | patch |
| `patch.ring_halted` | patch |
| `patch.rollback_started` | patch |
| `patch.rollback_completed` | patch |
| `patch.reboot_deferred` | patch |
| `patch.reboot_enforced` | patch |
| `patch.sla_breached` | patch |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/patches` | Patch catalogue |
| POST | `/v1/patches/{id}/approve` | Approve for deployment |
| POST | `/v1/patches/{id}/deploy` | Deploy to a ring |
| POST | `/v1/patches/{id}/rollback` | Roll back |
| GET | `/v1/patches/compliance` | Compliance posture |
| GET | `/v1/patches/rings` | Ring configuration |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Exploit-prediction-driven automatic prioritisation
- Virtual patching via compensating controls where patching is impossible
- Compatibility prediction from fleet-wide telemetry
- Firmware and BIOS patching

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Critical patch SLA (7 days) | ≥ 95% | monthly |
| Patch-caused incidents | 0 | monthly |
| Deployment success rate | ≥ 98% | per rollout |
| Mean time to patch (critical) | < 72 h | monthly |

