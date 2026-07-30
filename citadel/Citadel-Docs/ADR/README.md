---
title: "ADR Index"
volume: "Architecture Decision Records"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# ADR Index

| | |
|---|---|
| **Volume** | Architecture Decision Records |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Purpose

An ADR records a decision that was hard to make, expensive to reverse, or likely to be
questioned later. It captures the context and consequences honestly, including the
downsides we accepted.

We do not write ADRs for obvious choices. We write them for the ones where a reasonable
engineer might have chosen differently.

## Index

| # | Decision | Status |
| --- | --- | --- |
| [ADR-0001](./ADR-0001.md) | Unified core rather than integrated products | Accepted |
| [ADR-0002](./ADR-0002.md) | Row-level security as the tenant isolation boundary | Accepted |
| [ADR-0003](./ADR-0003.md) | Hash-chained append-only audit | Accepted |
| [ADR-0004](./ADR-0004.md) | Two-axis RBAC | Accepted |
| [ADR-0005](./ADR-0005.md) | Deny always wins in permission evaluation | Accepted |
| [ADR-0006](./ADR-0006.md) | Self-approval blocked by database constraint | Accepted |
| [ADR-0007](./ADR-0007.md) | Licence state never disables security controls | Accepted |
| [ADR-0008](./ADR-0008.md) | Cross-platform parity as a release gate | Accepted |
| [ADR-0009](./ADR-0009.md) | Provenance stored on the session record | Accepted |
| [ADR-0010](./ADR-0010.md) | Durable audit for security denials | Accepted |
| [ADR-0011](./ADR-0011.md) | IP reputation as a decisive floor in threat fusion | Accepted |
| [ADR-0012](./ADR-0012.md) | No web framework in the API | Accepted |
| [ADR-0013](./ADR-0013.md) | PostgreSQL and ClickHouse rather than one store | Accepted |
| [ADR-0014](./ADR-0014.md) | AI never acts autonomously on state | Accepted |
| [ADR-0015](./ADR-0015.md) | Server-side rendering of provisioning commands | Accepted |

## Status meanings

| Status | Meaning |
| --- | --- |
| Proposed | Under discussion |
| Accepted | Decided and in effect |
| Deprecated | No longer applies but retained for history |
| Superseded | Replaced by a later ADR, which is linked |

