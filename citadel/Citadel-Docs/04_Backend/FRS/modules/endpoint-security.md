---
title: "Endpoint Security (EPS)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Endpoint Security (EPS)

> Provide the resident protection layer on every managed Windows, Linux and macOS host: on-access file scanning, behavioural process monitoring, exploit mitigation, device firewall orchestration and tamper-resistant self-defence.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 24 API operations · 10/10 permissions seeded · 8/17 rules referenced by tests

## 1. Purpose

Provide the resident protection layer on every managed Windows, Linux and macOS host: on-access file scanning, behavioural process monitoring, exploit mitigation, device firewall orchestration and tamper-resistant self-defence. Endpoint Security is the sensor and the enforcement point that every other detection module depends on.

### Intended outcomes

- Block known malware before execution with < 1% CPU steady-state overhead
- Detect and halt unknown malicious behaviour within 200 ms of the triggering syscall
- Guarantee the agent cannot be stopped, unloaded or deleted by a local administrator
- Maintain protection when the host is offline for up to 30 days

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | EPS |
| Pillar | Endpoint Protection |
| Minimum edition | Essentials |
| Priority | P0 |
| Delivery phase | Phase 1 |
| Depends on | Identity Security, Threat Intelligence |
| Functional requirements | 12 |
| Acceptance criteria | 6 |
| Audit events | 16 |
| API operations specified | 15 |
| **API operations built** | **24** |
| **Permissions seeded** | **10 of 10** |
| **Rules referenced by tests** | **8 of 17** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| EPS-BR-01 | An endpoint MUST NOT report "protected" unless real-time scanning, behavioural monitoring and self-defence are all active. |
| EPS-BR-02 | Quarantine is always reversible for 30 days; destructive delete requires a separate, four-eyes-approved action. |
| EPS-BR-03 | Scan exclusions are a sensitive permission and MUST be justified, time-bounded and re-reviewed every 90 days. |
| EPS-BR-04 | The agent MUST fail closed on policy: if it cannot reach the control plane it continues enforcing the last known-good policy indefinitely. |
| EPS-BR-05 | Signature content older than 72 hours raises a posture warning; older than 7 days marks the endpoint non-compliant. |
| EPS-BR-06 | Self-protection MUST survive local admin: service stop, driver unload, file deletion and registry tampering are all blocked and audited. |
| EPS-BR-07 | Any detection that results in a block MUST emit an audit event even when the control plane is unreachable (spooled locally, replayed on reconnect). |
| FLT-BR-01 | A host MUST appear in the fleet inventory from the moment it enrols, before it has reported any protection state. An agent that enrolled and is then invisible is a failed deployment that looks like a success. |
| FLT-BR-02 | Connectivity MUST be derived from heartbeat age, never read from a stored status column: a host recorded as healthy that last reported two days ago is unreachable, not healthy. |
| FLT-BR-03 | Retiring a host revokes its agent and is therefore a critical, four-eyes action. |
| FLT-BR-04 | Retirement is soft: the host record and its full audit history survive, because a machine that was compromised and then decommissioned is exactly the one an investigator returns for. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| EPS-US-01 | security administrator | define a single protection policy and target it at a dynamic group of endpoints | I do not have to touch machines individually when standards change |
| EPS-US-02 | SOC analyst | see exactly which detection engine blocked a file and why | I can judge quickly whether it is a true positive |
| EPS-US-03 | endpoint user | continue working while a scheduled scan runs | security does not cost me productivity |
| EPS-US-04 | IT administrator | add a scan exclusion for a line-of-business application with an expiry date | a temporary workaround does not become a permanent hole |
| EPS-US-05 | compliance officer | prove that every endpoint had protection enabled on a given past date | I can satisfy an auditor without screenshots |
| EPS-US-06 | incident responder | isolate a host from the network but keep my own management channel | I can investigate without the threat spreading |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| EPS-FR-01 | Real-time on-access scanning of file create, write, rename and execute events. | MUST |
| EPS-FR-02 | Scheduled and on-demand scans with configurable scope, throttling and idle-time triggers. | MUST |
| EPS-FR-03 | Behavioural process monitoring covering process ancestry, injection, credential access and persistence. | MUST |
| EPS-FR-04 | Quarantine with encrypted storage, metadata retention and one-click restore. | MUST |
| EPS-FR-05 | Agent self-protection: service, driver, file and configuration tamper resistance. | MUST |
| EPS-FR-06 | Host firewall policy orchestration abstracting Windows Filtering Platform, nftables and macOS PF. | MUST |
| EPS-FR-07 | Device isolation preserving the management channel. | MUST |
| EPS-FR-08 | Offline operation with locally cached policy and content, spooled telemetry and replay on reconnect. | MUST |
| EPS-FR-09 | Exploit mitigation: ROP, heap spray, stack pivot detection for browsers and Office processes. | SHOULD |
| EPS-FR-10 | Removable-media scanning on mount with configurable block-until-clean behaviour. | SHOULD |
| EPS-FR-11 | Per-policy CPU and I/O budget enforcement with automatic back-off under user load. | SHOULD |
| EPS-FR-12 | Bandwidth-aware content distribution with peer-to-peer caching inside a site. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 8 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**EPS-AC-01** — Given an EICAR test file is written to disk, when on-access scanning is enabled, then the write is blocked and a detection event is emitted within 500 ms.

**EPS-AC-02** — Given the agent service is stopped by a local administrator, when self-protection is enabled, then the stop fails and a tamper event is recorded.

**EPS-AC-03** — Given an endpoint has been offline for 14 days, when it reconnects, then all spooled events are replayed in original order with no sequence gaps.

**EPS-AC-04** — Given a scan exclusion with a 30-day expiry, when the expiry passes, then the exclusion stops applying and the owner is notified.

**EPS-AC-05** — Given a host is isolated, when an analyst connects over the management channel, then the session succeeds while all other egress is denied.

**EPS-AC-06** — Given a scheduled scan is running, when the user starts an interactive application, then scan I/O throttles to the configured budget within 5 seconds.

---

## 6. Navigation

Where this module's capability appears in the console.

- Endpoints › Overview — fleet posture, protection coverage, content freshness
- Endpoints › Devices — searchable inventory, per-device drill-down
- Endpoints › Policies — protection policy editor with inheritance preview
- Endpoints › Quarantine — quarantined items, restore and delete workflow
- Endpoints › Exclusions — active exclusions, expiry, justification, review queue

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| endpoint.view | normal | View endpoint inventory and posture |
| endpoint.policy.write | sensitive | Create and edit protection policies |
| endpoint.scan.trigger | normal | Trigger on-demand scans |
| endpoint.quarantine.restore | sensitive | Restore a quarantined item |
| endpoint.quarantine.delete | critical | Permanently delete quarantined evidence |
| endpoint.exclusion.write | critical | Add or modify scan exclusions |
| endpoint.isolate | sensitive | Isolate or release a host |
| endpoint.selfprotect.disable | critical | Temporarily disable agent self-protection |
| fleet.view | normal | View the agent fleet inventory |
| fleet.retire | critical | Retire a host and revoke its agent |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `endpoint.quarantine.delete` — Permanently delete quarantined evidence
- `endpoint.exclusion.write` — Add or modify scan exclusions
- `endpoint.selfprotect.disable` — Temporarily disable agent self-protection
- `fleet.retire` — Retire a host and revoke its agent


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| EPS-E-001 | AGENT_UNREACHABLE | Endpoint has not checked in within the heartbeat window. | Show last-seen time; queue the action for delivery on reconnect. |
| EPS-E-002 | POLICY_CONFLICT | Two policies at equal precedence set contradictory values. | Block the save; show both bindings and require an explicit priority. |
| EPS-E-003 | QUARANTINE_FULL | Local quarantine store has reached its size cap. | Evict oldest restorable items after upload; alert the administrator. |
| EPS-E-004 | CONTENT_STALE | Signature content is older than the compliance threshold. | Mark non-compliant; force an out-of-band content pull. |
| EPS-E-005 | SELFPROTECT_VIOLATION | A tamper attempt was detected and blocked. | Raise a high-severity detection; notify the SOC channel. |
| EPS-E-006 | SCAN_TIMEOUT | A scan exceeded its maximum permitted duration. | Abort, record partial coverage, reschedule off-hours. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Malware blocked | critical | in-app, email, webhook, SIEM |
| Tamper attempt detected | critical | in-app, email, PagerDuty |
| Content out of date | warning | in-app, daily digest |
| Exclusion expiring in 7 days | info | email to owner |
| Scan completed with findings | warning | in-app, digest |
| Endpoint offline > 7 days | warning | weekly digest |

---

## 10. Reporting

- Protection coverage by OS, site and business unit
- Detections over time, split by engine and disposition
- Top infected endpoints and top detected threats
- Content freshness distribution across the fleet
- Exclusion register with justification, owner and expiry
- Scan completion and failure rates

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `endpoint.enrolled` | endpoint |
| `endpoint.policy_applied` | endpoint |
| `endpoint.scan_started` | endpoint |
| `endpoint.scan_completed` | endpoint |
| `endpoint.malware_detected` | endpoint |
| `endpoint.malware_blocked` | endpoint |
| `endpoint.quarantine_added` | endpoint |
| `endpoint.quarantine_restored` | endpoint |
| `endpoint.quarantine_deleted` | endpoint |
| `endpoint.exclusion_added` | endpoint |
| `endpoint.exclusion_expired` | endpoint |
| `endpoint.tamper_attempt` | endpoint |
| `endpoint.isolated` | endpoint |
| `endpoint.released` | endpoint |
| `endpoint.content_updated` | endpoint |
| `endpoint.offline` | endpoint |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/endpoints` | List endpoints with posture and filters |
| GET | `/v1/endpoints/{id}` | Endpoint detail including engine states |
| POST | `/v1/endpoints/{id}/scan` | Trigger an on-demand scan |
| POST | `/v1/endpoints/{id}/isolate` | Isolate the host |
| POST | `/v1/endpoints/{id}/release` | Release from isolation |
| GET | `/v1/endpoints/policies` | List protection policies |
| PUT | `/v1/endpoints/policies/{id}` | Update a protection policy |
| GET | `/v1/quarantine` | List quarantined items |
| POST | `/v1/quarantine/{id}/restore` | Restore a quarantined item |
| POST | `/v1/endpoints/exclusions` | Create a time-bounded exclusion |
| GET | `/v1/fleet` | Agent fleet inventory — every host with the agent installed |
| GET | `/v1/fleet/summary` | Fleet rollup: deployed, online, silent, version spread |
| GET | `/v1/fleet/versions` | Agent version spread, to surface an upgrade backlog |
| GET | `/v1/fleet/{id}` | One machine: platform, agent, jobs, scans, audit trail |
| POST | `/v1/fleet/{id}/retire` | Retire a host and revoke its agent (four-eyes) |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Peer-to-peer content distribution to cut WAN usage at large sites
- Kernel-level eBPF sensor on Linux replacing the current LSM hooks
- Hardware-assisted detection via Intel TDT where available
- Automatic exclusion recommendation from observed false-positive patterns

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Protection coverage | ≥ 99% of enrolled endpoints | daily |
| Mean detection latency | < 200 ms | continuous |
| Agent CPU overhead (idle) | < 1% | continuous |
| False-positive rate | < 0.1% of detections | weekly |

