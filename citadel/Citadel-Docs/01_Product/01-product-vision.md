---
title: "Product Vision"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product
updated: 2026-07-29
classification: Internal
---

# Product Vision

> Why CITADEL exists, who it is for, and what it refuses to be.

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product |
| **Last updated** | 2026-07-29 |

---


## Vision statement

> **Security platforms today force an impossible choice: cheap tools that cannot prove
> anything, or enterprise suites that cost more than the risk they mitigate. CITADEL
> exists to collapse that choice — a unified security fabric where every control shares
> one identity model, one policy engine and one tamper-evident audit chain, priced so
> that a 200-person company can afford what a 20,000-person company gets.**

## The problem, stated precisely

Mid-market organisations — 50 to 5,000 seats — run somewhere between six and fourteen
separate security products. Each has its own console, its own notion of a user, its own
policy store and its own log format. The consequences are structural, not cosmetic:

1. **Nobody can answer "who did what, where, when, on which device."** Answering it
   requires correlating four exports by hand.
2. **Policy is per-server, not per-person.** Changing a rule for the Finance team means
   touching every machine Finance touches.
3. **Audit evidence is assembled retrospectively** from logs that were never designed to
   be evidence, and which a local administrator could have edited.
4. **Cost scales with the number of tools**, not with the amount of risk reduced.

The incumbent responses are equally unsatisfying. Point tools are cheap and prove nothing.
Enterprise suites prove a great deal and cost twelve times as much, with a deployment
timeline measured in quarters.

## What CITADEL is

A single platform with **one core and many modules**. The core is not a dashboard that
aggregates other products — it is an identity graph, a policy resolver and an event bus
that every module is built on top of. This is the difference between integration and
unification, and it is the whole basis of the product.

Because config resolution and audit are properties of the core rather than each module:

- A policy written once applies to endpoint, access, browser and cloud consistently.
- An event from any module lands in the same hash-chained ledger.
- A permission check has the same semantics whether you are killing a process or issuing
  a licence.
- Adding a module is additive; it does not create a new silo.

## What CITADEL refuses to be

Deliberate exclusions matter as much as inclusions. We will not build:

- **A SIEM that only ingests.** If we store the data we will correlate it and act on it.
- **A platform that requires professional services to deploy.** If it needs a consultant,
  the design has failed.
- **A tool that logs successes and shrugs at failures.** Blocked attempts, denied
  permissions and refused policies are first-class events.
- **An AI feature that cannot cite its evidence.** Ungrounded output is worse than none.
- **A product where the UI can do something the API cannot.**

## Design principles

1. **Config follows the identity, not the server.** Policy resolves per person, per device, per context — never per box.
2. **Everything is provable.** Every value shows where it came from; every event chains to the last.
3. **Failures are logged as richly as successes.** The denial is the interesting event.
4. **Critical actions need two people.** Separation of duties is enforced in the data model, not in a process document.
5. **The API is the product.** The console is its first client.
6. **Fail closed on security, fail open on availability.** Never the reverse.
7. **No silent behaviour.** Degraded coverage is reported, never hidden behind a green tick.
8. **Cross-platform means equal, not tolerated.** Linux and macOS get first-class treatment, not a compatibility note.

## Three-year outcome

By the end of year three CITADEL should be the obvious answer to a specific question:
*"We need real security governance, we have a compliance deadline, and we cannot afford
Palo Alto."* Success looks like:

| Horizon | Outcome | Measure |
| --- | --- | --- |
| Year 1 | Credible unified platform for the core modules | 100 paying tenants, 3 reference customers in regulated sectors |
| Year 2 | Full detection stack; MSP channel established | 500 tenants, 40% of revenue through partners |
| Year 3 | Category-recognised mid-market alternative | 2,000 tenants, analyst recognition, 90% gross retention |

## Why now

- **Regulatory pressure has reached the mid-market.** India's DPDP Act, NIS2 in Europe and SEC disclosure rules have pushed evidence requirements down to organisations that previously had none.
- **Tool consolidation is the dominant buying pattern.** Budgets are flat while the number of required controls grows; buyers are actively cutting vendor count.
- **AI has made detection affordable.** Behavioural models that needed a data-science team five years ago now ship as an artefact.
- **Remote work made identity the perimeter.** The control point moved from the network to the person, which is exactly where a policy-resolution engine is strongest.

