---
title: "Endpoint Detection & Response (EDR)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Endpoint Detection & Response (EDR)

> Record a continuous, queryable history of endpoint activity — process, file, registry, network and authentication — so analysts can detect intrusions that evade prevention, reconstruct exactly what happened, and respond remotely without touching the machine.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 18 API operations · 8/8 permissions seeded · 5/12 rules referenced by tests

## 1. Purpose

Record a continuous, queryable history of endpoint activity — process, file, registry, network and authentication — so analysts can detect intrusions that evade prevention, reconstruct exactly what happened, and respond remotely without touching the machine.

### Intended outcomes

- Retain 30 days of full endpoint telemetry, searchable in under 5 seconds
- Reconstruct a complete process ancestry tree for any detection
- Contain a compromised host within 60 seconds of analyst decision
- Map every detection to MITRE ATT&CK technique

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | EDR |
| Pillar | Detection & Response |
| Minimum edition | Professional |
| Priority | P0 |
| Delivery phase | Phase 2 |
| Depends on | Endpoint Security, Threat Intelligence, SIEM |
| Functional requirements | 12 |
| Acceptance criteria | 6 |
| Audit events | 15 |
| API operations specified | 9 |
| **API operations built** | **18** |
| **Permissions seeded** | **8 of 8** |
| **Rules referenced by tests** | **5 of 12** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| EDR-BR-01 | Telemetry retention is a licensed capability; downgrade MUST NOT silently delete data still inside its paid window. |
| EDR-BR-02 | Remote shell access is a critical permission, always recorded, and always visible to the endpoint owner in the audit trail. |
| EDR-BR-03 | Detections MUST carry a MITRE ATT&CK mapping or an explicit "unmapped" justification. |
| EDR-BR-04 | Containment MUST preserve the management channel so the analyst never loses the host. |
| EDR-BR-05 | Evidence collected for an investigation is subject to legal hold and is exempt from routine retention expiry. |
| EDR-BR-06 | Detection rules MUST be versioned and tested against a historical corpus before fleet enablement. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| EDR-US-01 | SOC analyst | search all endpoint telemetry for an IOC across 30 days | I can scope an incident in minutes rather than days |
| EDR-US-02 | incident responder | view the full process tree that led to a detection | I understand the initial access vector |
| EDR-US-03 | responder | kill a process, quarantine a file and isolate a host from one console | containment does not require three tools |
| EDR-US-04 | threat hunter | write a custom detection rule and backtest it against historical data | I know its noise level before I enable it |
| EDR-US-05 | analyst | open a remote shell on a host under investigation | I can collect volatile evidence before it is lost |
| EDR-US-06 | manager | see mean time to detect and mean time to respond | I can demonstrate the team is improving |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| EDR-FR-01 | Continuous telemetry collection: process, file, registry, network, module load, authentication. | MUST |
| EDR-FR-02 | Full-text and structured search across telemetry with sub-5-second p95. | MUST |
| EDR-FR-03 | Process ancestry reconstruction with parent, children and injected threads. | MUST |
| EDR-FR-04 | Detection rule engine with versioning, testing and staged enablement. | MUST |
| EDR-FR-05 | MITRE ATT&CK mapping on every detection. | MUST |
| EDR-FR-06 | Response actions: kill process, quarantine file, isolate host, delete persistence, collect artefact. | MUST |
| EDR-FR-07 | Remote shell with full command capture. | MUST |
| EDR-FR-08 | Rule backtesting against historical telemetry. | SHOULD |
| EDR-FR-09 | Automatic incident grouping of related detections into a single case. | SHOULD |
| EDR-FR-10 | Live memory acquisition for offline forensics. | SHOULD |
| EDR-FR-11 | Timeline export in a format accepted by common forensic tooling. | COULD |
| EDR-FR-12 | Attack-path visualisation across multiple hosts. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 7 |
| SHOULD | 3 |
| COULD | 2 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**EDR-AC-01** — Given 30 days of telemetry for 10,000 endpoints, when an analyst searches for a file hash, then results return in under 5 seconds at p95.

**EDR-AC-02** — Given a detection on a child process, when the analyst opens the process tree, then the full ancestry to the root process is displayed with command lines.

**EDR-AC-03** — Given an analyst isolates a host, when isolation completes, then all egress except the management channel is blocked within 60 seconds and an audit event is written.

**EDR-AC-04** — Given a new detection rule, when it is backtested over 7 days of history, then the expected alert volume and sample matches are shown before enablement.

**EDR-AC-05** — Given an analyst opens a remote shell, when any command is executed, then the command and its output are captured in the audit stream.

**EDR-AC-06** — Given evidence is placed on legal hold, when its retention period expires, then it is retained and flagged rather than deleted.

---

## 6. Navigation

Where this module's capability appears in the console.

- Detect › Detections — triage queue with severity and ATT&CK mapping
- Detect › Hunt — telemetry search with saved queries
- Detect › Process Explorer — ancestry tree and timeline
- Detect › Rules — detection rule editor, versions, backtest results
- Detect › Response — action history and pending containments

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| edr.view | normal | View detections and telemetry |
| edr.hunt | normal | Run telemetry searches |
| edr.rule.write | sensitive | Create and edit detection rules |
| edr.respond.kill | sensitive | Kill a remote process |
| edr.respond.isolate | sensitive | Isolate or release a host |
| edr.shell | critical | Open a remote shell |
| edr.evidence.export | sensitive | Export collected evidence |
| edr.evidence.delete | critical | Delete collected evidence |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `edr.shell` — Open a remote shell
- `edr.evidence.delete` — Delete collected evidence


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| EDR-E-001 | TELEMETRY_GAP | A period of missing telemetry was detected for a host. | Flag the gap in the timeline; never present it as clean. |
| EDR-E-002 | SEARCH_TIMEOUT | Query exceeded the execution budget. | Return partial results with an explicit truncation marker and suggest narrowing. |
| EDR-E-003 | ACTION_FAILED | A response action could not be executed on the endpoint. | Retry with backoff; surface failure prominently; never report success optimistically. |
| EDR-E-004 | RULE_SYNTAX_ERROR | Detection rule failed validation. | Reject at save time with line and column detail. |
| EDR-E-005 | RETENTION_EXCEEDED | Requested time range is outside the licensed retention window. | Return the available range and offer an upgrade path. |
| EDR-E-006 | SHELL_DENIED | Remote shell blocked by policy or missing permission. | Log the attempt as a denial; show the required permission. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Critical detection raised | critical | in-app, email, PagerDuty, SIEM |
| Host isolated | warning | in-app, email |
| Telemetry gap detected | warning | in-app |
| Remote shell opened | notice | in-app to security leads |
| Response action failed | warning | in-app, email |
| New rule enabled fleet-wide | info | in-app |

---

## 10. Reporting

- Detections by ATT&CK tactic and technique
- Mean time to detect and mean time to respond
- Top hosts and users by detection volume
- Telemetry coverage and gap analysis
- Response action outcomes and failure rates
- Rule performance: alerts raised versus true positives

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `edr.detection_raised` | edr |
| `edr.detection_triaged` | edr |
| `edr.detection_closed` | edr |
| `edr.hunt_query_executed` | edr |
| `edr.rule_created` | edr |
| `edr.rule_enabled` | edr |
| `edr.rule_backtested` | edr |
| `edr.process_killed` | edr |
| `edr.host_isolated` | edr |
| `edr.host_released` | edr |
| `edr.shell_opened` | edr |
| `edr.shell_command` | edr |
| `edr.evidence_collected` | edr |
| `edr.evidence_exported` | edr |
| `edr.telemetry_gap` | edr |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/edr/detections` | List detections with filters |
| GET | `/v1/edr/detections/{id}` | Detection detail with ATT&CK mapping |
| POST | `/v1/edr/hunt` | Execute a telemetry search |
| GET | `/v1/edr/process-tree/{pid}` | Process ancestry for a detection |
| POST | `/v1/edr/respond/kill` | Kill a process |
| POST | `/v1/edr/respond/isolate` | Isolate a host |
| POST | `/v1/edr/shell` | Open a remote shell session |
| GET | `/v1/edr/rules` | List detection rules |
| POST | `/v1/edr/rules/backtest` | Backtest a rule against history |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Cross-host attack-path graph with lateral movement inference
- Automated root-cause narrative generated by the AI Copilot
- Deception assets (honey tokens) integrated into the telemetry stream
- Hardware-level telemetry from TPM and firmware attestation

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Telemetry search p95 | < 5 s | continuous |
| Containment time | < 60 s | per action |
| ATT&CK mapping coverage | 100% of detections | continuous |
| Telemetry ingestion loss | < 0.01% | continuous |

