---
title: "Cloud Security (CSPM/CWPP) (CSP)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Cloud Security (CSPM/CWPP) (CSP)

> Continuously assess cloud configuration against benchmarks, detect drift and risky permissions, and protect cloud workloads.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 16 API operations · 6/6 permissions seeded · 5/10 rules referenced by tests

## 1. Purpose

Continuously assess cloud configuration against benchmarks, detect drift and risky permissions, and protect cloud workloads. Most cloud breaches are misconfiguration, not exploitation, so posture management is the highest-leverage cloud control.

### Intended outcomes

- Detect a misconfiguration within 15 minutes of it being introduced
- Map every finding to CIS, NIST or the relevant benchmark control
- Provide safe auto-remediation for well-understood finding classes
- Cover AWS, Azure and GCP with consistent semantics

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | CSP |
| Pillar | Posture & Hygiene |
| Minimum edition | Enterprise |
| Priority | P2 |
| Delivery phase | Phase 5 |
| Depends on | Identity Security, Vulnerability Management |
| Functional requirements | 11 |
| Acceptance criteria | 5 |
| Audit events | 10 |
| API operations specified | 7 |
| **API operations built** | **16** |
| **Permissions seeded** | **6 of 6** |
| **Rules referenced by tests** | **5 of 10** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| CSP-BR-01 | Read-only assessment is the default; write access for remediation is opt-in per account. |
| CSP-BR-02 | Auto-remediation MUST be allow-listed per finding type and per account, never global by default. |
| CSP-BR-03 | Every finding MUST cite the specific benchmark control it violates. |
| CSP-BR-04 | Cloud credentials MUST use short-lived, role-assumed access; long-lived keys are prohibited. |
| CSP-BR-05 | Suppressions MUST carry justification, owner and expiry. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| CSP-US-01 | cloud engineer | see misconfigurations mapped to the benchmark control | I know exactly what to fix and why it matters |
| CSP-US-02 | security lead | auto-remediate public S3 buckets but not IAM changes | automation is applied where it is safe |
| CSP-US-03 | auditor | export CIS benchmark compliance status | certification evidence is one click |
| CSP-US-04 | engineer | suppress a finding with a justification and expiry | accepted risk is tracked, not forgotten |
| CSP-US-05 | architect | see identity permission blast radius in cloud accounts | I can reduce over-privilege |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| CSP-FR-01 | Multi-cloud configuration assessment for AWS, Azure and GCP. | MUST |
| CSP-FR-02 | Benchmark mapping: CIS, NIST 800-53, PCI-DSS, ISO 27001. | MUST |
| CSP-FR-03 | Continuous drift detection with sub-15-minute latency. | MUST |
| CSP-FR-04 | Short-lived role-assumed credentials only. | MUST |
| CSP-FR-05 | Finding suppression with justification, owner and expiry. | MUST |
| CSP-FR-06 | Allow-listed auto-remediation per finding type per account. | SHOULD |
| CSP-FR-07 | IAM permission analysis and blast-radius visualisation. | SHOULD |
| CSP-FR-08 | Container and Kubernetes posture assessment. | SHOULD |
| CSP-FR-09 | Infrastructure-as-code scanning pre-deployment. | SHOULD |
| CSP-FR-10 | Cloud workload runtime protection agent. | COULD |
| CSP-FR-11 | Cost-anomaly correlation with security events. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 5 |
| SHOULD | 4 |
| COULD | 2 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**CSP-AC-01** — Given a storage bucket is made public, when the next assessment cycle runs, then a finding is raised within 15 minutes citing the benchmark control.

**CSP-AC-02** — Given auto-remediation is not allow-listed for a finding type, when that finding occurs, then no write action is attempted.

**CSP-AC-03** — Given a suppression reaches its expiry, when the assessment runs, then the finding reappears and the owner is notified.

**CSP-AC-04** — Given cloud credentials are configured, when the platform authenticates, then it uses a role assumption with a session under 60 minutes.

**CSP-AC-05** — Given an IaC template with a public resource, when it is scanned pre-deployment, then the pipeline receives a failing result with the offending line.

---

## 6. Navigation

Where this module's capability appears in the console.

- Cloud › Posture — findings by severity, account and benchmark
- Cloud › Accounts — connected cloud accounts and permission scope
- Cloud › Benchmarks — compliance status per framework
- Cloud › Remediation — auto-remediation allow-list and history
- Cloud › Suppressions — active suppressions with expiry

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| cloud.view | normal | View cloud posture and findings |
| cloud.account.connect | sensitive | Connect a cloud account |
| cloud.remediate | critical | Execute a remediation action |
| cloud.remediate.autolist | critical | Modify the auto-remediation allow-list |
| cloud.suppress | sensitive | Suppress a finding |
| cloud.export | normal | Export compliance evidence |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `cloud.remediate` — Execute a remediation action
- `cloud.remediate.autolist` — Modify the auto-remediation allow-list


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| CSP-E-001 | CREDENTIAL_EXPIRED | Assumed role session expired. | Re-assume; if refused, mark the account degraded and alert. |
| CSP-E-002 | PERMISSION_INSUFFICIENT | Missing read permission for a service. | Report partial coverage explicitly; never imply full assessment. |
| CSP-E-003 | REMEDIATION_DENIED | Remediation blocked by allow-list or permission. | Log the attempt; present the manual remediation steps. |
| CSP-E-004 | RATE_LIMITED | Cloud provider API throttled the assessment. | Back off exponentially; extend the cycle; report delayed coverage. |
| CSP-E-005 | SUPPRESSION_EXPIRED | A suppression lapsed and the finding returned. | Notify the owner; require re-justification. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Critical misconfiguration detected | critical | in-app, email, SIEM |
| Public exposure detected | critical | in-app, email, PagerDuty |
| Benchmark compliance dropped | warning | in-app, weekly digest |
| Suppression expiring in 7 days | info | email to owner |
| Cloud account coverage degraded | warning | in-app |

---

## 10. Reporting

- Benchmark compliance by framework and account
- Finding trend by severity and service
- Mean time to remediate by finding class
- Suppression register with justification and expiry
- IAM over-privilege summary
- Coverage: assessed services versus available services

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `cloud.account_connected` | cloud |
| `cloud.assessment_completed` | cloud |
| `cloud.finding_raised` | cloud |
| `cloud.finding_resolved` | cloud |
| `cloud.remediation_executed` | cloud |
| `cloud.remediation_denied` | cloud |
| `cloud.suppression_created` | cloud |
| `cloud.suppression_expired` | cloud |
| `cloud.drift_detected` | cloud |
| `cloud.iac_scan_failed` | cloud |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/cloud/findings` | List posture findings |
| GET | `/v1/cloud/accounts` | Connected accounts and coverage |
| POST | `/v1/cloud/accounts` | Connect an account |
| POST | `/v1/cloud/findings/{id}/remediate` | Execute remediation |
| POST | `/v1/cloud/findings/{id}/suppress` | Suppress with justification |
| GET | `/v1/cloud/benchmarks/{framework}` | Compliance status |
| POST | `/v1/cloud/iac/scan` | Scan an IaC template |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Runtime workload protection with eBPF sensors
- Attack-path analysis combining posture and identity
- Automated least-privilege policy generation
- Multi-cloud unified asset graph

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Drift detection latency | < 15 min | continuous |
| Benchmark control coverage | ≥ 95% | per release |
| Auto-remediation success rate | ≥ 98% | monthly |
| Assessment completeness | ≥ 99% of services | daily |

