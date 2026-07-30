---
title: "AI Antivirus (AAV)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# AI Antivirus (AAV)

> Replace signature-only detection with a layered engine stack: static ML classification of binaries pre-execution, dynamic behavioural scoring during execution, and cloud reputation lookup.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 20 API operations · 6/6 permissions seeded · 4/12 rules referenced by tests

## 1. Purpose

Replace signature-only detection with a layered engine stack: static ML classification of binaries pre-execution, dynamic behavioural scoring during execution, and cloud reputation lookup. The goal is to catch never-before-seen malware without the false-positive burden that makes heuristics unusable in production.

### Intended outcomes

- Detect ≥ 98% of previously unseen malware samples in offline evaluation
- Hold false positives below 1 in 10,000 clean files
- Deliver a verdict in under 50 ms for a typical 2 MB executable
- Operate at full fidelity with no cloud connectivity

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | AAV |
| Pillar | Endpoint Protection |
| Minimum edition | Essentials |
| Priority | P0 |
| Delivery phase | Phase 1 |
| Depends on | Endpoint Security, Threat Intelligence |
| Functional requirements | 12 |
| Acceptance criteria | 6 |
| Audit events | 10 |
| API operations specified | 6 |
| **API operations built** | **20** |
| **Permissions seeded** | **6 of 6** |
| **Rules referenced by tests** | **4 of 12** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| AAV-BR-01 | A local model verdict MUST be explainable: every block records the top contributing features. |
| AAV-BR-02 | Cloud reputation MAY raise confidence but MUST NOT be required for a block decision. |
| AAV-BR-03 | Model rollout is staged: canary 1%, then 10%, then fleet, with automatic rollback on FP-rate regression. |
| AAV-BR-04 | Any analyst false-positive verdict feeds the training set and triggers re-evaluation of similar recent detections. |
| AAV-BR-05 | Model artefacts MUST be signed; an unsigned or unverifiable model is never loaded. |
| AAV-BR-06 | Customer file content MUST NOT leave the tenant boundary unless explicit sample submission is enabled. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| AAV-US-01 | SOC analyst | see which features drove an ML verdict | I can defend the decision to an application owner |
| AAV-US-02 | security administrator | run a new model in shadow mode before enforcing it | I learn its false-positive profile without disrupting users |
| AAV-US-03 | analyst | mark a detection as a false positive and have similar detections re-scored | one correction fixes a class of errors |
| AAV-US-04 | CISO | know that no file content leaves our tenant | we satisfy data-residency obligations |
| AAV-US-05 | administrator | pin a specific model version | a validated environment stays stable through an audit window |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| AAV-FR-01 | Static ML classification of PE, ELF and Mach-O binaries pre-execution. | MUST |
| AAV-FR-02 | Dynamic behavioural scoring with a rolling risk value per process tree. | MUST |
| AAV-FR-03 | Explainability output: ranked feature contributions per verdict. | MUST |
| AAV-FR-04 | Signed model artefacts with verification before load. | MUST |
| AAV-FR-05 | Shadow (detect-only) mode per model version. | MUST |
| AAV-FR-06 | Staged rollout with automatic rollback on FP-rate regression. | MUST |
| AAV-FR-07 | Offline-capable inference with no cloud dependency. | MUST |
| AAV-FR-08 | Cloud reputation lookup by hash with a privacy-preserving protocol. | SHOULD |
| AAV-FR-09 | Analyst feedback loop feeding the training pipeline. | SHOULD |
| AAV-FR-10 | Script and macro analysis for PowerShell, bash, VBA and JavaScript. | SHOULD |
| AAV-FR-11 | Memory-resident (fileless) payload detection. | SHOULD |
| AAV-FR-12 | Per-tenant model fine-tuning on locally observed benign software. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 7 |
| SHOULD | 4 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**AAV-AC-01** — Given a novel malware sample not present in any signature set, when it is written to disk, then the static model blocks it and records the top 5 contributing features.

**AAV-AC-02** — Given a model is deployed in shadow mode, when it would have blocked a file, then the event is recorded as would-block and execution proceeds.

**AAV-AC-03** — Given a canary model exceeds the configured FP-rate threshold, when the rollout controller evaluates it, then the rollout halts and the previous version is restored automatically.

**AAV-AC-04** — Given a model artefact fails signature verification, when the agent attempts to load it, then the load is refused and the previous model remains active.

**AAV-AC-05** — Given an analyst marks a detection as a false positive, when the feedback is submitted, then similar detections from the last 30 days are re-scored and listed for review.

**AAV-AC-06** — Given the endpoint has no internet connectivity, when a file is executed, then a full static verdict is still produced locally.

---

## 6. Navigation

Where this module's capability appears in the console.

- Protection › AI Engine — model versions, rollout state, live FP rate
- Protection › Detections — verdicts with explainability panel
- Protection › Model Registry — versions, signatures, deployment rings
- Protection › Feedback Queue — analyst false-positive submissions

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| aav.view | normal | View AI engine state and detections |
| aav.model.deploy | sensitive | Promote a model to a deployment ring |
| aav.model.pin | sensitive | Pin or roll back a model version |
| aav.shadow.toggle | sensitive | Switch a model between shadow and enforce |
| aav.feedback.submit | normal | Submit false-positive feedback |
| aav.engine.disable | critical | Disable an AI detection engine |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `aav.engine.disable` — Disable an AI detection engine


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| AAV-E-001 | MODEL_SIGNATURE_INVALID | Model artefact failed verification. | Refuse load; keep prior model; raise a critical alert. |
| AAV-E-002 | MODEL_LOAD_FAILED | Model could not be loaded into the inference runtime. | Fall back to previous version; report degraded capability. |
| AAV-E-003 | INFERENCE_TIMEOUT | Verdict exceeded the latency budget. | Allow with monitoring; record for tuning; never block on timeout. |
| AAV-E-004 | FP_RATE_REGRESSION | Canary false-positive rate exceeded threshold. | Halt rollout; auto-revert; notify owners. |
| AAV-E-005 | REPUTATION_UNAVAILABLE | Cloud reputation service unreachable. | Proceed on local verdict alone; do not degrade protection. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Novel malware blocked by ML | critical | in-app, email, SIEM |
| Model rollout auto-reverted | critical | in-app, email, PagerDuty |
| New model available | info | in-app |
| FP feedback processed | info | in-app to submitter |
| Model signature verification failed | critical | in-app, email, PagerDuty |

---

## 10. Reporting

- Detection volume by engine (static ML, behavioural, reputation, signature)
- Model performance: precision, recall and FP rate by version
- Shadow-mode would-block analysis before promotion
- Explainability summary: most common contributing features
- Analyst feedback throughput and resulting model changes

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `aav.model_deployed` | aav |
| `aav.model_rolled_back` | aav |
| `aav.model_pinned` | aav |
| `aav.verdict_block` | aav |
| `aav.verdict_allow` | aav |
| `aav.shadow_would_block` | aav |
| `aav.false_positive_reported` | aav |
| `aav.signature_verification_failed` | aav |
| `aav.engine_disabled` | aav |
| `aav.inference_timeout` | aav |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/ai/models` | List model versions and ring assignment |
| POST | `/v1/ai/models/{id}/promote` | Promote a model to the next ring |
| POST | `/v1/ai/models/{id}/rollback` | Roll back to a prior version |
| GET | `/v1/ai/verdicts/{id}` | Verdict detail with feature attribution |
| POST | `/v1/ai/feedback` | Submit false-positive feedback |
| GET | `/v1/ai/metrics` | Precision, recall and FP rate by version |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- On-device fine-tuning against the tenant benign corpus
- Federated learning across tenants with differential privacy
- Adversarial-robustness testing in the release pipeline
- GPU-accelerated inference for large-file analysis

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Detection rate (unseen malware) | ≥ 98% | per release |
| False-positive rate | < 0.01% | continuous |
| Inference latency p95 | < 50 ms | continuous |
| Explainability coverage | 100% of blocks | continuous |

