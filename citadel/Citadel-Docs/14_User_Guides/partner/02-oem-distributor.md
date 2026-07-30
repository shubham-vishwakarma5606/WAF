---
title: "OEM & Distributor Guide"
volume: "Volume 13 — Partner Documentation"
status: Approved
version: 1.0
owner: Business Development
updated: 2026-07-29
classification: Internal
---

# OEM & Distributor Guide

| | |
|---|---|
| **Volume** | Volume 13 — Partner Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Business Development |
| **Last updated** | 2026-07-29 |

---


## OEM integration

### Technical onboarding

1. Receive a partner tenant with child-tenant provisioning rights
2. Configure your JWKS endpoint so we can validate your tokens
3. Register your branding: name, colours, logo, domain
4. Request rebranded agent binaries with your code-signing certificate
5. Integrate against the headless API — no console dependency
6. Complete the certification review: security, load, support runbook
7. Phased launch with joint monitoring

### Headless operation

Every capability is available without the CITADEL console. Your product calls the API and
renders its own interface.

| Concern | How |
| --- | --- |
| Authentication | You issue tokens; we validate against your JWKS |
| Tenant creation | POST /v1/tenants with your partner tenant as parent |
| Branding | Set at tenant creation; inherited by all descendants |
| Agent identity | Rebuilt binaries carry your metadata and signature |
| Notifications | Route to your webhook; we send nothing directly to end users |
| Support escalation | Dedicated channel with 4-hour response for production |

### White-label completeness

| Surface | Rebrandable |
| --- | --- |
| API response headers | Yes — no platform identifiers |
| Error messages | Yes — no product name |
| Agent service name | Yes |
| Agent process name | Yes |
| Certificate subject | Yours |
| Report PDF metadata | Yes |
| Email sender and templates | Yes |
| Documentation portal | Yes |
| Security advisories | Yours, with our content |

### Royalty reporting

- Monthly usage report generated automatically on the first business day
- Peak concurrent units per calendar month is the billable measure
- Self-service reconciliation in the partner portal
- Disputes raised within 30 days; we default to your figure while investigating

## Distributor model

### Role

Distributors sell to resellers and MSPs within a territory, providing tier-1 support and
local commercial presence. They do not typically serve end customers directly.

### Territory

| Aspect | Terms |
| --- | --- |
| Exclusivity | Available for defined territories, performance-conditioned, reviewed annually |
| Performance requirement | Minimum annual volume, agreed at contract |
| Sub-partner recruitment | Distributor recruits and manages resellers and MSPs |
| Pricing authority | Distributor sets sub-partner pricing within a floor we define |
| Marketing development funds | Percentage of prior-year revenue, claimable against approved activity |

### Distributor portal

| Capability | Purpose |
| --- | --- |
| Sub-partner management | Onboard, tier and monitor resellers and MSPs |
| Consolidated ordering | Single purchase order covering multiple sub-partners |
| Stock and licence pool | Pre-purchase licences for rapid fulfilment |
| Territory reporting | Revenue, pipeline and utilisation across the territory |
| Enablement tracking | Certification status across all sub-partners |
| Deal registration oversight | Visibility and conflict resolution |

### Support obligations

| Tier | Provider | Response target |
| --- | --- | --- |
| Tier 1 | Reseller or MSP | Per their SLA to the end customer |
| Tier 2 | Distributor | 4 business hours |
| Tier 3 | CITADEL | 2 business hours for high severity |

A distributor must maintain at least two certified engineers and demonstrate tier-2
capability at annual review.

## Common partner questions

### Can we resell to a customer CITADEL is already talking to?

Check deal registration first. If the opportunity is registered by another party and
actively worked, it is protected. If it is a direct CITADEL opportunity and you register
with demonstrated engagement, we will discuss — partner-first is our default.

### What happens to our customers if CITADEL is acquired?

Contracts assign to the acquirer, and you hold a 90-day termination right. Source escrow
is available at Platform OEM tier and releases on insolvency or sustained support failure.

### Can we run CITADEL in our own data centre?

Yes, at Ultimate tier or under an OEM contract. Air-gapped operation is supported with
documented trade-offs around content freshness and cross-tenant intelligence.

### How do we migrate a customer away if the relationship ends?

Full data export in open formats at any time. We commit contractually to supporting
migration to direct or to another partner with data intact. We do not hold customer data
hostage — including from partners we are parting ways with.

