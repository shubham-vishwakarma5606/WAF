---
title: "CITADEL Engineering Handbook"
volume: "Companion"
status: Approved
version: 1.0
owner: Engineering
updated: 2026-07-29
classification: Internal
---

# CITADEL Engineering Handbook

> How we build, decide and operate. Read this before your first commit.

| | |
|---|---|
| **Volume** | Companion |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Engineering |
| **Last updated** | 2026-07-29 |

---


## What this is

The handbook is the shortest path from "new here" to "productive". It covers how we work,
not what we are building — that is the fifteen volumes. If something here contradicts a
volume, the volume wins and the handbook is wrong; tell us.

## Our engineering values

1. **Honesty in the product.** If the system does not know something, it says so. We never show a green tick we cannot justify.
2. **Prove it in a test.** A claim without a test is an opinion. Our own test suite has found three real defects in the core; that is why we trust it.
3. **Fail closed on security, fail open on availability.** A permission service outage denies. A licence service outage allows. Never the reverse.
4. **Make the right thing easy.** If forgetting to audit is possible, the design is wrong. Wrap it so forgetting is impossible.
5. **Delete more than you add.** The best resolution to a bug report is often removing the feature that caused it.
6. **Boring technology.** We are a security product. Novel infrastructure is a liability, not a feature.

## First week

| Day | Goal |
| --- | --- |
| 1 | Environment running; `npm test` passes locally with all 248 tests green |
| 2 | Read Volume 3 (architecture) and ADRs 1–6; ask about anything unclear |
| 3 | Read the FRS for one module end to end; trace it into the code |
| 4 | Ship a documentation fix or a test — something small, through the full pipeline |
| 5 | Pair with someone on a real change |

You should have merged something by Friday. If not, the onboarding is broken — say so.

## How we make decisions

| Decision type | Who decides | Record |
| --- | --- | --- |
| Implementation detail | The engineer doing the work | Code and its tests |
| Module design | Team, with the tech lead deciding ties | FRS update |
| Cross-cutting architecture | Architecture group | ADR |
| Anything expensive to reverse | Architecture group with written proposal | ADR |
| Product scope | Product, informed by engineering | Roadmap update |

Disagreement is expected. **Disagree and commit** — argue fully before the decision, then
support it afterwards. If you believe a decision is genuinely wrong, write the counter-ADR
rather than relitigating in review comments.

## Code review

| Expectation | Detail |
| --- | --- |
| Turnaround | Within 4 working hours; block on nothing longer than a day |
| Size | Under 400 changed lines; larger needs a reason stated in the description |
| Reviewers | One for routine, two for core, agent or CI changes |
| Tone | Comment on the code, never the person; ask rather than assert |
| Blocking | Reserve "request changes" for correctness, security or a broken standard |
| Nits | Prefix with `nit:` so the author knows it is optional |

The reviewer's job is not to find fault. It is to make sure that in six months someone
else can understand and safely change this code.

## Testing expectations

Every change ships with tests. Not most changes — every one. The specific expectations:

| Change type | Required tests |
| --- | --- |
| New endpoint | Integration test per acceptance criterion, plus a permission-denied case |
| New database function | Direct test of the function including edge cases |
| New constraint | A test proving the constraint rejects the invalid case |
| Agent capability | Test on all three platforms, including dry-run safety |
| Bug fix | A regression test that fails before the fix and passes after |
| UI change | Accessibility check plus interaction test |

## On-call

- Rotation is weekly, one primary and one secondary
- You are not expected to fix everything — you are expected to stabilise and escalate
- Escalating early is always correct and never counted against you
- Every page produces either a fix, a runbook update, or a deleted alert
- Time on call is compensated with time off; burnout is an operational risk

## Incident behaviour

1. **Stabilise first, diagnose second.** Restore service, then understand why.
2. **Communicate early.** An update saying "investigating, no cause yet" is valuable.
3. **Preserve evidence** before remediating anything security-related.
4. **No blame.** The system allowed the failure; that is the defect.
5. **Write the review within five days** for critical and high severity.

## Security expectations of every engineer

- Never log secrets, tokens, passwords or customer file contents
- Never bypass the tenant transaction wrapper
- Never write an audit event except through `emit()`
- Never interpolate into SQL
- Report anything that looks like a vulnerability immediately, including in our own code
- Production access is just-in-time and audited — including yours

## Working with the documentation

The fifteen volumes are generated from a module registry. If you add a permission, an
event or an API operation, **update the registry** — the FRS, catalogues and OpenAPI
specification regenerate from it. Editing generated files directly means your change is
lost on the next build.

```bash
# after editing _generators/modules.mjs
cd Citadel-Docs && node _generators/build.mjs
```

## Things we do not do

| Practice | Why not |
| --- | --- |
| Manual deployment | The pipeline is the only path to production, including hotfixes |
| Long-lived branches | Trunk-based with feature flags; branches over 3 days are a smell |
| Skipping tests to ship faster | The 248 tests exist because they caught real defects |
| Adding a dependency for a small utility | Supply-chain surface; write the twenty lines |
| Silent degradation | If we cannot do something, we say so |
| Blaming individuals for incidents | Systems allow failures; fix the system |

## Glossary

| Term | Meaning |
| --- | --- |
| Provenance chain | The ordered list of every scope that could set a value, with the winner marked |
| Four-eyes | A critical action requiring a second, different approver |
| Durable event | An audit event committed on a separate transaction so it survives a rollback |
| Fused score | Combined threat verdict from signature, reputation and behavioural engines |
| Herd immunity | Blocking an indicator once and propagating it to every managed tenant |
| Ring | A staged deployment population — canary, early, broad, fleet |
| Blast radius | The number of users and sessions a policy change would affect |
| Scoped delegation | Administrative permission limited to a subset of the estate |
| DEX score | Digital employee experience index derived from latency, freezes and logon time |

