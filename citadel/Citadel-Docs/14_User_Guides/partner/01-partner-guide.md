---
title: "Partner Guide"
volume: "Volume 13 — Partner Documentation"
status: Approved
version: 1.0
owner: Channel
updated: 2026-07-29
classification: Internal
---

# Partner Guide

| | |
|---|---|
| **Volume** | Volume 13 — Partner Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Channel |
| **Last updated** | 2026-07-29 |

---


## Partner types

| Type | Relationship | Branding | Support responsibility |
| --- | --- | --- | --- |
| Reseller | Sells CITADEL licences; customer contracts with CITADEL | CITADEL | CITADEL provides all tiers |
| MSP | Manages the platform on behalf of clients | Optional white label | Partner tier 1–2, CITADEL tier 3 |
| MSSP | Provides security operations using the platform | Optional white label | Partner tier 1–2, CITADEL tier 3 |
| Distributor | Sells to resellers and MSPs in a territory | CITADEL | Distributor tier 1, CITADEL tier 2–3 |
| OEM | Embeds CITADEL in their own product | Full white label | Partner tier 1–2, CITADEL tier 3 |

## Getting started

1. Sign the partner agreement and receive portal credentials
2. Complete technical certification (2 days, free)
3. Complete sales certification (1 day, free)
4. Receive your partner sandbox — Ultimate edition, 50 seats, unlimited duration
5. Register your first opportunity
6. Onboard your first client tenant

## The MSP portal

| Capability | What it does |
| --- | --- |
| Tenant estate | Every managed client with seats, sessions, risk and commercial state |
| One-click onboarding | Create a tenant with baseline policy and licence in under 2 minutes |
| Cross-tenant threats | Correlate indicators across all your clients |
| Herd immunity | Block once, propagate to every managed tenant |
| Scoped delegation | Grant engineers access to specific clients only |
| Consolidated billing | One invoice with per-client breakdown |
| Bulk operations | Apply a policy change or generate reports across selected clients |
| Branding | Your logo, colours and domain inherited by all client tenants |

## Client onboarding checklist

1. Create the tenant with the correct edition and seat count
2. Confirm the baseline policy template applied
3. Review and adjust the policy for the client context
4. Verify all threat engines are enabled
5. Deploy agents via your RMM
6. Confirm first heartbeat and first audit event
7. Configure notification routing to your service desk
8. Set up the client-facing portal if offered
9. Schedule the first monthly report
10. Document the client in your own CMDB

Target: **under 30 minutes** end to end.

## Deal registration

| Aspect | Detail |
| --- | --- |
| Protection period | 90 days from approval, renewable once |
| What it protects | The named account against direct sale and other partners |
| Approval time | 1 business day |
| Requirements | Named contact, opportunity size, expected close date |
| Conflict resolution | First registered with demonstrated activity takes precedence |

## Support model

| Tier | Handled by | Scope |
| --- | --- | --- |
| Tier 1 | Partner | How-to questions, configuration, basic troubleshooting |
| Tier 2 | Partner | Complex configuration, policy design, integration |
| Tier 3 | CITADEL | Platform defects, architecture, escalations |

When escalating to tier 3, include: tenant identifier, correlation id, exact reproduction
steps, expected versus actual behaviour, and what tier 1–2 already attempted.

## White labelling

Available at Gold tier and above. See Volume 1 for the full specification. Practical
steps:

1. Upload your logo in SVG and PNG
2. Set your primary and accent colours
3. Configure your custom domain and verify DNS
4. We provision the TLS certificate automatically
5. Set your support contact details
6. Preview and publish

Semantic colours (critical, warning, success) cannot be overridden — a partner cannot
make "critical" appear green.

## Licence management

| Task | How |
| --- | --- |
| Issue a licence to a client | MSP portal → Tenant → Issue licence, or `POST /v1/licenses` |
| Add seats mid-term | Prorated automatically to the existing term end |
| Transfer between clients | Releases all activations; requires confirmation |
| Revoke | Immediate; disconnects sessions but does not disable endpoint protection |
| Monitor utilisation | Seat optimiser reports right-size and upsell opportunities |

## Commercial terms summary

| Tier | Requirement | Discount | Payment |
| --- | --- | --- | --- |
| Registered | Signed agreement | 15% | Net 30 |
| Silver | 10 tenants or $25K | 25% | Net 30 |
| Gold | 40 tenants or $100K | 32% | Net 30 |
| Platinum | 150 tenants or $400K | 40% | Net 45 |

No minimum commitment at Registered tier. Tiers are performance-based and reviewed
quarterly; we notify before any demotion and allow a quarter to recover.

