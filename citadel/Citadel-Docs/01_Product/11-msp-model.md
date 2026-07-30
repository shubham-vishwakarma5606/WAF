---
title: "MSP Model"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Channel
updated: 2026-07-29
classification: Internal
---

# MSP Model

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Channel |
| **Last updated** | 2026-07-29 |

---


## Why MSPs matter disproportionately

The mid-market largely does not buy security directly. It buys IT services, and security
arrives inside them. A platform that cannot be operated profitably by an MSP across
dozens of clients is structurally excluded from most of the segment.

MSP economics also favour us: partner CAC is roughly a quarter of direct CAC, and support
cost per tenant is a third, because the partner absorbs tier-1. We accept lower gross
margin per tenant in exchange for far better acquisition efficiency.

## Partner tiers

| Tier | Requirement | Discount | Benefits |
| --- | --- | --- | --- |
| Registered | Signed agreement | 15% | Portal access, deal registration, standard support |
| Silver | 10 active tenants or $25K annual | 25% | Co-branding, marketing development funds, priority support |
| Gold | 40 active tenants or $100K annual | 32% | White label, named partner manager, roadmap access, 24×5 support |
| Platinum | 150 active tenants or $400K annual | 40% | All of the above plus custom domain, quarterly business reviews, joint marketing, 24×7 |

## Platform capabilities for MSPs

| Capability | Description |
| --- | --- |
| Hierarchical tenancy | Partner tenant with unlimited child tenants, isolated at the database layer by row-level security |
| Scoped delegation | An engineer can be granted access to a subset of clients; they cannot see the others at query level, not merely in the interface |
| Cross-tenant threat correlation | An indicator seen at one client is evaluated across all clients under the partner |
| Herd immunity | Blocking an indicator once propagates it to every managed tenant in a single action |
| Consolidated billing | One invoice to the partner; per-client consumption breakdown for their own billing |
| Baseline policy templates | A partner-defined standard applied automatically at client onboarding |
| Bulk operations | Policy change, patch approval or report generation across selected clients |
| White-label branding | Per-partner branding inherited by all child tenants |
| Client portal | Optional read-only portal for the partner's clients, partner-branded |

## Onboarding a new client

Target: **under 30 minutes** from contract to first protected endpoint.

1. Partner creates the tenant in the MSP portal (2 minutes)
2. Baseline policy template applies automatically (instant)
3. Licence is issued from the partner pool (instant)
4. Partner downloads the branded agent installer (2 minutes)
5. Agent deploys via the partner RMM (10–20 minutes for a typical estate)
6. Verification: first heartbeat, first policy application, first audit event (5 minutes)

## Commercial mechanics

| Aspect | Treatment |
| --- | --- |
| Billing basis | Monthly in arrears on peak concurrent usage per client |
| Minimum commitment | None at Registered; tier thresholds are performance-based, not prepaid |
| Payment terms | Net 30 from invoice |
| Client churn | Billing stops at the end of the month in which the tenant is deactivated |
| Price protection | Locked for 12 months from tier attainment |
| Deal registration | Protects a named opportunity for 90 days, renewable once |
| Direct conflict | A registered and active partner opportunity takes precedence over direct sales |

## Partner enablement

| Programme | Content | Duration |
| --- | --- | --- |
| Technical certification | Platform architecture, deployment, policy design, troubleshooting | 2 days |
| Sales certification | Positioning, objection handling, TCO modelling, demo delivery | 1 day |
| SOC operations | Detection triage, incident response, playbook authoring | 3 days |
| Quarterly product update | New modules, roadmap, competitive changes | Half day |
| Annual partner summit | Strategy, deep dives, peer networking | 2 days |

Certification is free. Recertification is required annually and after any major version.

## What we ask of partners

- Maintain at least one certified engineer per 25 managed tenants
- Provide tier-1 and tier-2 support to their clients
- Register opportunities before engaging
- Keep tenants within two minor versions of current
- Pass security advisories to clients within 72 hours
- Participate in an annual business review at Gold and above

## Failure modes we design against

| Risk | Mitigation |
| --- | --- |
| Partner sees another partner's clients | Row-level security enforced at the database, not the application; tested in CI on every build |
| Partner engineer accesses an out-of-scope client | Scoped delegation; every access attempt audited; denials are first-class events |
| A single client's incident consumes partner-wide resources | Per-tenant resource quotas and query budgets |
| Partner churns and clients are stranded | Clients may be migrated to direct or to another partner with data intact; we commit to this contractually |
| Partner under-invests in support and clients suffer | Support quality metrics reviewed at each tier renewal; demotion is possible |

