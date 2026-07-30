---
title: "OEM Model"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Business Development
updated: 2026-07-29
classification: Internal
---

# OEM Model

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Business Development |
| **Last updated** | 2026-07-29 |

---


## Purpose

OEM partnerships embed CITADEL capability inside another vendor's product. The partner's
customer may never know CITADEL exists. This is a distinct motion from reselling and
requires different contracts, engineering commitments and support paths.

## OEM tiers

| Tier | Scope | Branding | Minimum annual commitment |
| --- | --- | --- | --- |
| Component OEM | One or two modules embedded (typically endpoint or access) | Fully white-labelled | $75,000 |
| Platform OEM | Substantial platform embedded | Fully white-labelled | $250,000 |
| Technology licence | Specific engine licensed (for example the policy resolver) | Attribution required | $150,000 |

## What the OEM partner receives

- Headless API access to the contracted modules with no CITADEL console requirement
- Rebrandable agent binaries with partner code-signing certificates
- Removal of all CITADEL branding from API responses, notifications and reports
- A dedicated technical account manager and quarterly engineering reviews
- Access to the module roadmap 6 months ahead of general availability
- Joint escalation path with a 4-hour response target for production issues

## What the OEM partner commits to

- Minimum annual royalty commitment, paid quarterly in advance
- Tier-1 and tier-2 support for their own customers; CITADEL provides tier-3 only
- No resale of the raw platform under CITADEL branding
- Security incident notification within 24 hours
- Annual security review of their integration
- Version currency: no more than two minor versions behind

## Technical model

| Concern | Approach |
| --- | --- |
| Isolation | Each OEM partner is a top-level tenant with child tenants for their customers |
| Authentication | Partner issues its own tokens; CITADEL validates via a partner-specific JWKS endpoint |
| Branding | Branding is a tenant property; API responses carry no platform identifiers |
| Agent identity | Agent binaries are rebuilt with partner metadata and signed with partner certificates |
| Telemetry | Partner may opt out of aggregate telemetry entirely |
| Updates | Partner controls the update cadence within the supported version window |
| Data residency | Partner may require a dedicated region or on-premises deployment |

## Royalty structure

| Volume band (units/year) | Royalty per unit | Notes |
| --- | --- | --- |
| 1 – 5,000 | $14.00 | Entry band |
| 5,001 – 25,000 | $10.50 |  |
| 25,001 – 100,000 | $7.80 |  |
| 100,001 – 500,000 | $5.60 |  |
| 500,001+ | Negotiated | Typically $3.50–4.50 |

Bands are cumulative within a contract year and reset annually. Unused commitment does
not carry forward.

## Engagement process

1. **Qualification** — technical fit, volume projection, competitive conflict check (2 weeks)
2. **Technical evaluation** — sandbox tenant, integration proof of concept (4–6 weeks)
3. **Commercial negotiation** — royalty bands, commitment, term (3–4 weeks)
4. **Integration build** — partner engineering with CITADEL support (8–16 weeks)
5. **Certification** — security review, load validation, support runbook sign-off (2 weeks)
6. **Launch** — phased rollout with joint monitoring
7. **Quarterly business review** — volume, roadmap, escalations

## Conflict management

OEM partners frequently compete with our direct business or with each other. Rules:

- **Territory and segment exclusivity is available** but priced at a premium and time-limited.
- **Named-account protection** is granted for accounts the partner registers and is actively working.
- **Where a direct opportunity conflicts with an OEM partner**, the partner takes precedence if the account is registered and active.
- **We disclose competing OEM relationships at a category level**, not by name.

## Exit provisions

| Scenario | Provision |
| --- | --- |
| Partner terminates | 12-month wind-down; existing deployments continue; no new units |
| CITADEL terminates for cause | 6-month wind-down; support continues throughout |
| CITADEL acquired | Contract assigns to the acquirer; partner has a 90-day termination right |
| Source escrow | Available at Platform OEM tier; releases on insolvency or sustained support failure |
| Data | Partner data exported in open formats within 30 days of termination |

