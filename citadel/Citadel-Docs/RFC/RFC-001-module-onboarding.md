---
title: "RFC-001: Module Onboarding Process"
volume: "Request for Comments"
status: Accepted
version: 1.0
owner: Engineering
updated: 2026-07-29
classification: Internal
---

# RFC-001: Module Onboarding Process

| | |
|---|---|
| **Volume** | Request for Comments |
| **Status** | Accepted |
| **Version** | 1.0 |
| **Owner** | Engineering |
| **Last updated** | 2026-07-29 |

---


## Summary

Defines the process by which a new module enters the platform, so that every module
arrives with the same guarantees rather than each one negotiating its own standards.

## Motivation

With 21 modules planned, inconsistency compounds. A module that logs differently, checks
permissions differently or handles errors differently makes the whole platform harder to
operate and undermines the unification claim.

## Process

1. **Registry entry.** Add the module to `_generators/modules.mjs` with all thirteen sections populated. This generates the FRS, catalogues and OpenAPI entries.
2. **Design review.** Architecture group reviews the FRS section, particularly business rules and permission risk classification.
3. **Schema.** Migration adding tables, with RLS, indexes and constraints. Database tests first.
4. **API.** Route handlers following the canonical shape. Integration tests per acceptance criterion.
5. **Agent.** Any host-resident capability implemented for all three platforms, with tests on each.
6. **UI.** Screens following the design system, with all six states specified.
7. **Documentation.** Runbook for any operational failure mode; user guide section.
8. **Release gate.** All MUST requirements implemented, all acceptance criteria automated, performance budgets met.

## Required guarantees

A module cannot ship without all of these:

- Every mutation emits an audit event
- Every permission is enforced and denials are audited
- Critical permissions route to four-eyes approval
- Tenant isolation verified by the boundary test
- Cross-platform parity where host-resident
- API covers every console capability
- Every acceptance criterion has an automated test

## Rejected alternatives

| Alternative | Why rejected |
| --- | --- |
| Per-module autonomy on standards | Produces the fragmentation we exist to solve |
| Documentation after implementation | The FRS is the design; writing it afterwards means designing in code |
| Optional cross-platform | Creates a permanent backlog and undermines the parity claim |

