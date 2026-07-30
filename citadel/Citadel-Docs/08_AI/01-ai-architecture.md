---
title: "AI Architecture"
volume: "Volume 9 — AI Architecture"
status: Approved
version: 1.0
owner: AI Engineering
updated: 2026-07-29
classification: Internal
---

# AI Architecture

| | |
|---|---|
| **Volume** | Volume 9 — AI Architecture |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | AI Engineering |
| **Last updated** | 2026-07-29 |

---


## Position on AI

AI in a security product is held to a higher standard than AI elsewhere, because a
confident wrong answer causes real harm. Our constraints:

1. **Grounded or silent.** Every factual claim cites the records it came from. An answer we cannot ground is not given.
2. **Never autonomous on state.** The Copilot proposes; a human disposes. No AI component changes state without explicit confirmation.
3. **Permission-inheriting.** The AI sees exactly what the calling user sees — never more.
4. **No training on customer data.** Ever, without explicit and revocable opt-in.
5. **Explainable detection.** An ML block records its top contributing features.
6. **Private deployment available.** Regulated tenants can run entirely on their own infrastructure.

## Component architecture

```
┌────────────────────────────────────────────────────────────┐
│  AI COPILOT (conversational)                               │
│  Intent → Retrieval → Grounding → Generation → Citation    │
└────────────────────────────────────────────────────────────┘
                            │
┌────────────────────────────────────────────────────────────┐
│  LLM GATEWAY                                               │
│  Routing · Guardrails · Injection defence · Budget · Audit │
└────────────────────────────────────────────────────────────┘
        │                │                  │
┌───────────────┐ ┌──────────────┐ ┌──────────────────┐
│ Cloud models  │ │ Private cloud│ │ On-premises      │
│ (default)     │ │ (dedicated)  │ │ (air-gap capable)│
└───────────────┘ └──────────────┘ └──────────────────┘

┌────────────────────────────────────────────────────────────┐
│  DETECTION MODELS (not conversational)                     │
│  Static classifier · Behavioural UEBA · Fusion engine      │
└────────────────────────────────────────────────────────────┘
```

## LLM gateway

The gateway is the only path to any language model. No service calls a model directly.

| Responsibility | Implementation |
| --- | --- |
| Provider routing | Per-tenant configuration selects cloud, private or on-premises |
| Guardrails | Pre and post-generation policy checks with configurable refusal categories |
| Injection defence | Ingested content is delimited, escaped and instruction-stripped |
| Permission propagation | The calling principal context travels with every retrieval |
| Budget enforcement | Token quotas per tenant with warning thresholds |
| Audit | Every prompt, response and refusal recorded |
| Fallback policy | Explicitly none — a model outage refuses rather than silently switching provider |

That last row matters: silently falling back to a different provider could send data to a
jurisdiction the tenant has excluded. We fail the request instead.

## Retrieval and grounding

1. **Intent classification** — determine which data domains are relevant
2. **Permission-scoped retrieval** — query only what the calling user may see
3. **Relevance ranking** — hybrid keyword and vector search
4. **Context assembly** — construct the grounding set with explicit record identifiers
5. **Generation** — the model receives grounding plus a citation instruction
6. **Citation validation** — every claim is checked against the grounding set; uncited claims are stripped
7. **Confidence assessment** — low retrieval confidence produces an explicit uncertainty statement

Step 6 is the one most implementations skip. Generating citations is easy; **validating
that the citations actually support the claim** is what prevents confident fabrication.

## Prompt templates

Templates are versioned artefacts, reviewed like code.

| Template | Purpose | Grounding source |
| --- | --- | --- |
| `incident.summarise` | Plain-language incident narrative | Incident, member signals, entity graph |
| `detection.explain` | Why this detection fired | Detection record, rule, ATT&CK mapping |
| `policy.explain` | Why this config value applies | Provenance chain from the resolver |
| `query.translate` | Natural language to query language | Schema catalogue, saved query examples |
| `playbook.draft` | Generate a playbook skeleton | Action library, similar playbooks |
| `report.narrate` | Commentary on report data | Report dataset only |
| `hunt.suggest` | Propose hunting hypotheses | Recent detections, threat intelligence |
| `triage.recommend` | Suggest a triage disposition | Similar closed cases, detection detail |

## Guardrails

| Category | Behaviour | Configurable |
| --- | --- | --- |
| Out-of-scope requests | Politely refuse and redirect | No |
| Requests for data outside permission | State that no accessible data matches | No |
| Destructive action requests | Propose, never execute; require confirmation | No |
| Credential or secret disclosure | Refuse absolutely | No |
| Speculation beyond evidence | State uncertainty explicitly | No |
| Offensive security guidance | Refuse by default | Yes — enabled for red teams |
| Legal or compliance advice | Refuse; direct to a professional | Yes |
| Content generation unrelated to security | Refuse | Yes |

## Prompt injection defence

Attack surface: any ingested content the model sees — file names, process command lines,
email subjects, web page titles, log messages. All of it is attacker-controllable.

| Defence layer | Mechanism |
| --- | --- |
| Structural delimitation | Ingested content is wrapped in unambiguous delimiters and marked as data |
| Instruction stripping | Imperative patterns in ingested content are neutralised |
| Privilege separation | The model never holds credentials; all actions route through permission checks |
| Output validation | Responses proposing actions are parsed structurally, never executed as text |
| Detection | Injection attempts raise a security event and are logged with the source |
| No self-modification | The model cannot alter its own system prompt or guardrails |

## Detection models

Distinct from the Copilot. These are not language models and they run on the endpoint.

| Model | Type | Location | Latency budget | Explainability |
| --- | --- | --- | --- | --- |
| Static classifier | Gradient-boosted trees over PE/ELF/Mach-O features | On endpoint | < 50 ms | Top-5 feature attribution |
| Behavioural scorer | Sequence model over syscall patterns | On endpoint | < 200 ms | Contributing behaviour list |
| UEBA baseline | Per-user statistical model | Cloud | < 1 s | Signal breakdown with weights |
| Fusion | Weighted combination with decisive floors | Cloud and endpoint | < 10 ms | Per-engine contribution |

### Fusion logic

```
fused = max(
    signature,                          // a definite IOC stands alone
    iprep if iprep >= 95,               // confirmed C2 needs no corroboration
    0.62·behavioural + 0.22·iprep + 0.16·signature
)
```

The second floor was added after testing revealed that a maximum-reputation botnet C2
address scored only 59 under pure weighting — below the termination threshold. A confirmed
hostile infrastructure hit should not require behavioural corroboration to act.

## Model lifecycle

| Stage | Gate | Rollback |
| --- | --- | --- |
| Training | Reproducible pipeline, versioned dataset | n/a |
| Validation | Precision, recall and FP rate against a held-out set | Rejected if below threshold |
| Signing | Artefact signed with an HSM key | Unsigned models never load |
| Shadow | Runs alongside production, decisions logged not enforced | Instant |
| Canary (1%) | FP rate monitored continuously | Automatic on regression |
| Ring 2 (10%) | Same gates | Automatic |
| Fleet | Full deployment | Manual, one command |

## Private and on-premises AI

Ultimate-edition tenants may run the entire AI stack on their own infrastructure.

| Deployment | Model hosting | Data flow | Suitable for |
| --- | --- | --- | --- |
| Cloud (default) | CITADEL-managed provider | Prompts leave the tenant boundary | Most tenants |
| Private cloud | Dedicated instance in the tenant cloud account | Stays in the tenant account | Data-residency requirements |
| On-premises | Customer hardware, open-weight model | Never leaves the customer network | Air-gapped and highly regulated |

On-premises deployment accepts lower model capability in exchange for absolute data
containment. We document that trade-off explicitly rather than pretending parity.

## Cost governance

| Control | Mechanism |
| --- | --- |
| Per-tenant token budget | Hard cap with warning at 80% |
| Response caching | Identical grounded queries within 5 minutes reuse the response |
| Model tiering | Simple intents route to smaller, cheaper models |
| Context trimming | Grounding sets capped by relevance score, not just token count |
| Streaming | Responses stream so users can stop generation early |

