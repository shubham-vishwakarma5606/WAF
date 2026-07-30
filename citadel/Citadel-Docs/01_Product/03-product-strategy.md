---
title: "Product Strategy"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product
updated: 2026-07-29
classification: Internal
---

# Product Strategy

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product |
| **Last updated** | 2026-07-29 |

---


## Strategic thesis

The mid-market does not have a security *tooling* problem. It has a security *evidence*
problem. Organisations of this size can buy adequate prevention cheaply; what they cannot
buy cheaply is the ability to prove that prevention was configured correctly, applied to
the right people, and remained in force.

CITADEL therefore leads with **governance and provability**, and treats the security
controls themselves as the delivery vehicle. This inverts the usual order — most platforms
build controls first and bolt reporting on afterwards, which is precisely why their audit
data is unconvincing.

## Wedge, expand, defend

### Wedge — Remote Access with provable policy

Remote access is the entry point because it is:

- **Urgently needed** — every organisation has remote workers and most are unhappy with what they have
- **Immediately demonstrable** — the provenance chain shows value in the first five minutes of a demo
- **Adjacent to compliance** — access control is the first thing every framework asks about
- **Low switching cost** — it can run alongside an incumbent during evaluation

### Expand — Add modules on the same core

Once the identity graph and policy engine hold a customer's data, each additional module
is a configuration change rather than a deployment project. Expansion economics are
excellent: the marginal cost of selling Endpoint Security to an existing Remote Access
tenant is a fraction of the initial sale.

Expansion sequence, chosen by dependency and demand:

| Order | Module | Why this order |
| --- | --- | --- |
| 1 | Identity Security | Already partly present; formalising it unlocks everything else |
| 2 | Endpoint Security + AI Antivirus | Highest standalone demand; replaces an existing line item |
| 3 | Patch & Vulnerability Management | Natural pairing; strong compliance pull |
| 4 | EDR | The step up from prevention to detection; significant price uplift |
| 5 | SIEM + Threat Intelligence | Required for the detection stack to be credible |
| 6 | XDR + SOAR + SOC | The full detection and response suite |
| 7 | Cloud, Browser, Web, WAF, MDM, Device Control | Coverage completion |
| 8 | AI Copilot | Differentiator once there is enough data to ground it |

### Defend — The switching cost is the audit chain

Once a tenant has two years of hash-chained audit history and their compliance evidence
depends on it, migration means abandoning provable history. This is a genuine moat and,
importantly, an honest one: it exists because the product did something valuable, not
because of contractual lock-in or proprietary formats. We publish export tooling precisely
because we are confident the retention argument holds anyway.

## Build, buy, partner

| Capability | Decision | Reasoning |
| --- | --- | --- |
| Policy engine, audit chain, identity graph | Build | This is the product; it cannot be outsourced |
| Endpoint sensor | Build | Core telemetry quality determines every downstream module |
| Malware signatures | Partner | Commodity; licensing beats maintaining a research team |
| ML detection models | Build on open foundations | Differentiation is in the fusion and explainability, not the base model |
| Threat intelligence feeds | Partner | Multi-source aggregation is the value; producing feeds is not |
| URL categorisation | Partner | Enormous corpus, thin differentiation |
| LLM inference | Partner with private option | Model quality moves too fast to own; the gateway and guardrails are ours |
| Log storage engine | Buy (ClickHouse) | Best-in-class open source; building it would be vanity |
| Certificate authority | Partner | Regulated, commoditised, high liability |

## Competitive posture by segment

| Segment | Primary competitor | Our position |
| --- | --- | --- |
| Under 100 seats | Point tools and Microsoft Defender | Consolidation and evidence they cannot produce |
| 100–1,000 seats | Sophos, SentinelOne, CrowdStrike Falcon Go | Governance depth at a comparable price |
| 1,000–5,000 seats | CrowdStrike, Palo Alto Cortex | One-third the cost, 80% of the capability, faster deployment |
| MSP channel | ConnectWise, N-able, Sophos Central | True multi-tenancy and cross-tenant threat correlation |
| Above 5,000 seats | CrowdStrike, Microsoft E5, Palo Alto | We do not lead here; we participate only where governance is the deciding factor |

## Platform bets

Three technical bets underpin the strategy. If any proves wrong the strategy needs revision:

1. **A single policy engine can serve every security domain.** If endpoint, network and cloud policy turn out to be irreducibly different, the unification argument weakens substantially.
2. **Provable audit is worth paying for in the mid-market.** If buyers treat compliance as a checkbox rather than a genuine requirement, the differentiation evaporates and we compete on price.
3. **Cross-platform parity is achievable at reasonable cost.** If Linux and macOS support consumes disproportionate engineering, we lose the coverage advantage.

Each bet has an explicit review point in the roadmap and a documented fallback.

