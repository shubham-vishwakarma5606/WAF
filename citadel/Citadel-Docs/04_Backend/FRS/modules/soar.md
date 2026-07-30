---
title: "SOAR (SOR)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# SOAR (SOR)

> Automate repetitive response work through versioned playbooks, so analysts spend their time on judgement rather than mechanics.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 25 API operations · 6/6 permissions seeded · 7/12 rules referenced by tests

## 1. Purpose

Automate repetitive response work through versioned playbooks, so analysts spend their time on judgement rather than mechanics. Every automated action carries the same audit weight as a human one, and destructive steps still require human authorisation.

### Intended outcomes

- Automate ≥ 60% of tier-1 response actions
- Cut mean time to respond by 70% for playbook-covered incident types
- Guarantee every automated action is reversible or explicitly flagged as not
- Provide a dry-run mode for every playbook

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | SOR |
| Pillar | Detection & Response |
| Minimum edition | Enterprise |
| Priority | P1 |
| Delivery phase | Phase 4 |
| Depends on | Extended Detection & Response, Endpoint Detection & Response, Identity Security, AI Copilot |
| Functional requirements | 12 |
| Acceptance criteria | 6 |
| Audit events | 12 |
| API operations specified | 6 |
| **API operations built** | **25** |
| **Permissions seeded** | **6 of 6** |
| **Rules referenced by tests** | **7 of 12** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| SOR-BR-01 | A playbook step that is destructive and irreversible MUST require human approval regardless of automation level. |
| SOR-BR-02 | Playbooks are versioned; a running execution continues on the version it started with. |
| SOR-BR-03 | Every playbook MUST be executable in dry-run mode showing the actions it would take. |
| SOR-BR-04 | Automated actions are audited with the playbook identity as actor plus the triggering human or rule. |
| SOR-BR-05 | A playbook that fails mid-execution MUST leave the system in a documented state and surface a remediation path. |
| SOR-BR-06 | Loops and external calls MUST have hard timeouts and iteration caps to prevent runaway executions. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| SOR-US-01 | SOC manager | automate the first ten minutes of every phishing response | analysts start from an enriched case rather than a raw email |
| SOR-US-02 | analyst | dry-run a playbook before enabling it | I see its blast radius safely |
| SOR-US-03 | responder | have a playbook pause for my approval before disabling an account | automation does not lock out an executive at 3am |
| SOR-US-04 | engineer | build a playbook visually and test it against a past incident | I do not need to write code for common workflows |
| SOR-US-05 | auditor | see exactly which actions were automated versus human | accountability survives automation |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| SOR-FR-01 | Visual playbook designer with branching, loops and parallel steps. | MUST |
| SOR-FR-02 | Playbook versioning with execution pinned to the launch version. | MUST |
| SOR-FR-03 | Dry-run mode producing the full planned action list. | MUST |
| SOR-FR-04 | Human-approval steps with timeout and escalation. | MUST |
| SOR-FR-05 | Action library covering endpoint, identity, network, cloud and ticketing. | MUST |
| SOR-FR-06 | Execution timeouts and iteration caps. | MUST |
| SOR-FR-07 | Full audit of every step with inputs, outputs and duration. | MUST |
| SOR-FR-08 | Trigger sources: detection, incident, schedule, webhook, manual. | MUST |
| SOR-FR-09 | Playbook testing against historical incidents. | SHOULD |
| SOR-FR-10 | Custom action authoring with a sandboxed runtime. | SHOULD |
| SOR-FR-11 | AI-assisted playbook generation from a natural-language description. | SHOULD |
| SOR-FR-12 | Playbook marketplace with community and vendor content. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 8 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**SOR-AC-01** — Given a playbook with a destructive step, when it executes without approval configured, then validation fails at save time.

**SOR-AC-02** — Given a playbook is edited while an execution is running, when the execution continues, then it uses the version it started with.

**SOR-AC-03** — Given a dry-run, when it completes, then no external side effects occurred and a full planned-action list is produced.

**SOR-AC-04** — Given an approval step times out, when the timeout elapses, then the playbook escalates per configuration and does not proceed silently.

**SOR-AC-05** — Given a playbook step fails, when the failure is unrecoverable, then execution halts, state is recorded and a remediation path is presented.

**SOR-AC-06** — Given any automated action, when the audit log is inspected, then the playbook, version, execution id and triggering entity are all present.

---

## 6. Navigation

Where this module's capability appears in the console.

- Automate › Playbooks — library with version and enablement state
- Automate › Designer — visual editor and validation
- Automate › Executions — run history, step timeline, dry-run results
- Automate › Approvals — pending human-approval steps
- Automate › Actions — action library and custom action registry

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| soar.view | normal | View playbooks and executions |
| soar.playbook.write | sensitive | Create or edit playbooks |
| soar.playbook.enable | sensitive | Enable a playbook for live triggering |
| soar.execute | sensitive | Manually execute a playbook |
| soar.approve | sensitive | Approve a paused playbook step |
| soar.action.custom | critical | Register a custom action with code execution |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `soar.action.custom` — Register a custom action with code execution


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| SOR-E-001 | STEP_TIMEOUT | A step exceeded its timeout. | Halt; record partial state; notify the owner. |
| SOR-E-002 | APPROVAL_EXPIRED | An approval step was not actioned in time. | Escalate per policy; never auto-approve. |
| SOR-E-003 | ACTION_UNAVAILABLE | A required integration is unreachable. | Retry with backoff; then halt with a clear cause. |
| SOR-E-004 | LOOP_CAP_EXCEEDED | Iteration cap reached. | Halt; flag the playbook for review. |
| SOR-E-005 | VALIDATION_FAILED | Playbook failed pre-save validation. | Reject with the offending step highlighted. |
| SOR-E-006 | PARTIAL_ROLLBACK | Compensating actions only partially succeeded. | Report exactly which steps were reversed and which were not. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Approval required | warning | in-app, email, mobile push |
| Playbook execution failed | critical | in-app, email |
| Playbook completed with findings | info | in-app |
| Approval expired and escalated | critical | in-app, PagerDuty |
| Custom action registered | notice | in-app to security leads |

---

## 10. Reporting

- Automation coverage: percentage of incidents with a playbook
- Time saved per playbook versus manual baseline
- Execution success and failure rates by playbook
- Approval latency distribution
- Most-used actions and integration reliability

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `soar.playbook_created` | soar |
| `soar.playbook_versioned` | soar |
| `soar.playbook_enabled` | soar |
| `soar.execution_started` | soar |
| `soar.execution_completed` | soar |
| `soar.execution_failed` | soar |
| `soar.step_executed` | soar |
| `soar.approval_requested` | soar |
| `soar.approval_granted` | soar |
| `soar.approval_expired` | soar |
| `soar.dryrun_executed` | soar |
| `soar.custom_action_registered` | soar |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/soar/playbooks` | List playbooks |
| POST | `/v1/soar/playbooks` | Create a playbook |
| POST | `/v1/soar/playbooks/{id}/execute` | Execute (live or dry-run) |
| GET | `/v1/soar/executions/{id}` | Execution detail with step timeline |
| POST | `/v1/soar/approvals/{id}/approve` | Approve a paused step |
| GET | `/v1/soar/actions` | Action library |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Natural-language playbook authoring via the AI Copilot
- Automatic playbook suggestion from incident pattern
- Cross-tenant playbook distribution for MSPs
- Formal verification of playbook safety properties

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Tier-1 automation coverage | ≥ 60% | monthly |
| MTTR reduction | ≥ 70% | quarterly |
| Execution success rate | ≥ 95% | weekly |
| Approval latency p50 | < 10 min | weekly |

