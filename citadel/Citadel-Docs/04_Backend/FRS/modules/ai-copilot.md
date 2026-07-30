---
title: "AI Copilot (CPL)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# AI Copilot (CPL)

> Provide a natural-language interface to the platform that answers questions, summarises incidents, drafts playbooks and explains findings — always grounded in tenant data, always citing sources, and never taking action without explicit human confirmation.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 12 API operations · 5/5 permissions seeded · 6/13 rules referenced by tests

## 1. Purpose

Provide a natural-language interface to the platform that answers questions, summarises incidents, drafts playbooks and explains findings — always grounded in tenant data, always citing sources, and never taking action without explicit human confirmation.

### Intended outcomes

- Answer estate questions in natural language with cited evidence
- Cut incident summarisation time by 80%
- Draft playbooks and detection rules from a description
- Guarantee no tenant data leaks between tenants or to model training

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | CPL |
| Pillar | Platform Services |
| Minimum edition | Ultimate |
| Priority | P2 |
| Delivery phase | Phase 5 |
| Depends on | SIEM, Extended Detection & Response, SOAR, Reporting |
| Functional requirements | 12 |
| Acceptance criteria | 6 |
| Audit events | 9 |
| API operations specified | 5 |
| **API operations built** | **12** |
| **Permissions seeded** | **5 of 5** |
| **Rules referenced by tests** | **6 of 13** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| CPL-BR-01 | The Copilot MUST NOT execute any state-changing action without explicit human confirmation. |
| CPL-BR-02 | Every answer MUST cite the records it is grounded in. |
| CPL-BR-03 | Tenant data MUST NOT be used for model training and MUST NOT cross tenant boundaries. |
| CPL-BR-04 | The Copilot MUST operate strictly within the calling user permissions; it never sees more than the user. |
| CPL-BR-05 | Prompt injection defences MUST be applied to all ingested content. |
| CPL-BR-06 | Where confidence is low, the Copilot MUST say so rather than fabricate. |
| CPL-BR-07 | On-premises and private model deployment MUST be supported for regulated tenants. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| CPL-US-01 | analyst | ask who accessed a system from outside the country last month | I get an answer without writing a query |
| CPL-US-02 | analyst | get a plain-language incident summary | handover and escalation are faster |
| CPL-US-03 | engineer | describe a playbook and have a draft generated | automation starts from something rather than nothing |
| CPL-US-04 | CISO | be certain our data never trains a vendor model | we can use AI within our obligations |
| CPL-US-05 | analyst | see the records behind every Copilot claim | I can verify before acting |
| CPL-US-06 | administrator | run the Copilot against a private on-premises model | data residency is satisfied |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| CPL-FR-01 | Natural-language question answering grounded in tenant data. | MUST |
| CPL-FR-02 | Source citation on every factual claim. | MUST |
| CPL-FR-03 | Permission inheritance from the calling user. | MUST |
| CPL-FR-04 | Human confirmation required for any action. | MUST |
| CPL-FR-05 | Prompt-injection defence on ingested content. | MUST |
| CPL-FR-06 | Incident summarisation with timeline and impact. | MUST |
| CPL-FR-07 | LLM gateway supporting cloud, private cloud and on-premises models. | MUST |
| CPL-FR-08 | Playbook and detection-rule drafting. | SHOULD |
| CPL-FR-09 | Report narrative generation. | SHOULD |
| CPL-FR-10 | Query translation from natural language to the platform query language. | SHOULD |
| CPL-FR-11 | Guardrail policy engine with configurable refusal categories. | MUST |
| CPL-FR-12 | Conversation memory scoped to a session with explicit clearing. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 8 |
| SHOULD | 3 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**CPL-AC-01** — Given a user asks a question about data they cannot see, when the Copilot answers, then it reports no accessible data rather than revealing it.

**CPL-AC-02** — Given the Copilot proposes an action, when the user does not confirm, then no state change occurs.

**CPL-AC-03** — Given a factual answer, when it is displayed, then each claim links to the underlying records.

**CPL-AC-04** — Given content containing an injection attempt, when it is processed, then the instruction is neutralised and the attempt is logged.

**CPL-AC-05** — Given an on-premises model is configured, when a query is processed, then no data leaves the tenant network boundary.

**CPL-AC-06** — Given low retrieval confidence, when the Copilot answers, then it states its uncertainty explicitly.

---

## 6. Navigation

Where this module's capability appears in the console.

- Copilot › Chat — conversational interface with citations
- Copilot › Suggestions — contextual prompts within each module
- Copilot › Settings — model selection, guardrails, data residency
- Copilot › Audit — prompt and response history

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| copilot.use | normal | Use the Copilot |
| copilot.generate.playbook | sensitive | Generate playbook drafts |
| copilot.model.configure | critical | Change model provider or endpoint |
| copilot.guardrail.write | critical | Modify guardrail policy |
| copilot.audit.read | sensitive | Read Copilot prompt history |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `copilot.model.configure` — Change model provider or endpoint
- `copilot.guardrail.write` — Modify guardrail policy


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| CPL-E-001 | INSUFFICIENT_CONTEXT | Not enough grounded data to answer. | State the limitation; suggest what would help; never guess. |
| CPL-E-002 | MODEL_UNAVAILABLE | The configured model endpoint is unreachable. | Fail closed; do not silently fall back to another provider. |
| CPL-E-003 | GUARDRAIL_REFUSAL | The request violates guardrail policy. | Explain the category refused; log the attempt. |
| CPL-E-004 | INJECTION_DETECTED | Prompt injection detected in ingested content. | Neutralise; continue with sanitised content; raise a security event. |
| CPL-E-005 | CITATION_UNAVAILABLE | An answer could not be grounded. | Withhold the claim rather than present it uncited. |
| CPL-E-006 | RATE_LIMITED | Token or request budget exceeded. | Queue or refuse with a clear quota message. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Prompt injection attempt detected | critical | in-app, SIEM |
| Model endpoint unavailable | warning | in-app to administrators |
| Token budget 80% consumed | warning | in-app, email |
| Guardrail policy changed | notice | in-app to security leads |

---

## 10. Reporting

- Copilot usage by module and user
- Answer grounding rate and citation coverage
- Guardrail refusals by category
- Token consumption and cost by tenant
- Injection attempts detected

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `copilot.query_submitted` | copilot |
| `copilot.answer_returned` | copilot |
| `copilot.action_proposed` | copilot |
| `copilot.action_confirmed` | copilot |
| `copilot.action_declined` | copilot |
| `copilot.guardrail_refusal` | copilot |
| `copilot.injection_detected` | copilot |
| `copilot.model_changed` | copilot |
| `copilot.budget_exceeded` | copilot |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| POST | `/v1/copilot/query` | Submit a natural-language query |
| POST | `/v1/copilot/summarise` | Summarise an incident or case |
| POST | `/v1/copilot/generate/playbook` | Draft a playbook |
| GET | `/v1/copilot/history` | Prompt and response history |
| PUT | `/v1/copilot/settings` | Model and guardrail configuration |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Autonomous investigation with human checkpoints
- Multi-agent workflows for complex analysis
- Fine-tuned per-tenant models on private infrastructure
- Voice interface for hands-free operations

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Answer grounding rate | 100% | continuous |
| Cross-tenant leakage incidents | 0 | continuous |
| Summarisation time saved | ≥ 80% | quarterly |
| Injection detection rate | ≥ 99% | per release |

