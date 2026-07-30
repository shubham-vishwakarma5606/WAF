---
title: "Pricing Strategy"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Finance & Product
updated: 2026-07-29
classification: Internal
---

# Pricing Strategy

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Finance & Product |
| **Last updated** | 2026-07-29 |

---


## Pricing philosophy

1. **Published pricing.** Mid-market buyers will not enter a sales process to learn a price. Hiding pricing signals that we intend to charge what we think each buyer can bear.
2. **Price against the consolidated stack, not per module.** Our value is replacing six line items; the comparison must be total.
3. **No renewal uplift above inflation.** The single most common cause of mid-market churn is a surprise increase.
4. **The floor is real.** We will lose deals on price. Discounting below the floor destroys the reference value of published pricing.

## List pricing

### Per-seat, per-month, billed annually

| Edition | List | 100 seats | 500 seats | 1,000 seats |
| --- | --- | --- | --- | --- |
| Essentials | $4.50 | $4.50 | $4.05 | $3.83 |
| Professional | $8.90 | $8.90 | $8.01 | $7.57 |
| Enterprise | $16.50 | $16.50 | $14.85 | $14.03 |
| Ultimate | $24.90 | $24.90 | $22.41 | $21.17 |

Volume discount applies automatically: 10% from 250 seats, 15% from 500, 20% from 1,000,
negotiated above 2,500.

### Add-ons

| Add-on | Price | Unit |
| --- | --- | --- |
| EDR (on Professional) | $5.20 | per endpoint per month |
| AI Copilot (on Enterprise) | $3.80 | per seat per month |
| Extended retention | $0.90 | per 90 days per seat per month |
| Dedicated infrastructure | $2,400 | per month flat |
| Managed SOC | $11.00 | per endpoint per month |
| SIEM ingestion overage | $2.10 | per GB per day beyond allowance |
| Additional cloud account | $85 | per account per month |
| Protected application (WAF) | $120 | per application per month |

## Total cost comparison

A 500-seat organisation requiring endpoint protection, EDR, patch management,
vulnerability management, remote access and SIEM:

| Vendor stack | Annual cost | Consoles | Notes |
| --- | --- | --- | --- |
| CITADEL Enterprise | $89,100 | 1 | Everything included |
| CrowdStrike + Ivanti + Splunk + Citrix | $294,000 | 4 | Falcon Enterprise, Ivanti patch, Splunk 50GB/day, Citrix DaaS |
| SentinelOne + Automox + Rapid7 + Parallels | $221,000 | 4 | Complete tier, Automox, InsightIDR, RAS |
| Sophos Central full + separate SIEM | $168,000 | 2 | Intercept X Advanced with XDR plus a SIEM |
| Microsoft E5 + Citrix | $312,000 | 3 | E5 at list plus Citrix DaaS; assumes E5 not already owned |

CITADEL is 46–70% below the comparable stack. This is the central commercial argument and
it must be defensible line by line — the TCO worksheet is a sales asset, not a marketing claim.

## Discount governance

| Discount | Approval | Typical justification |
| --- | --- | --- |
| 0–10% | Sales representative | Multi-year commitment |
| 11–20% | Sales manager | Competitive displacement, reference commitment |
| 21–30% | VP Sales | Strategic logo, large volume |
| 31–40% | CEO | Market entry, flagship reference |
| Above 40% | Prohibited | Erodes published pricing credibility |

Partner discounts are separate from end-customer discounts and are governed by tier.
Stacking partner tier discount with end-customer discount above 15% requires VP approval.

## Regional pricing

| Region | Index | Rationale |
| --- | --- | --- |
| North America, UK, Western Europe, Australia | 100% | Reference pricing |
| Middle East (UAE, Saudi, Qatar) | 95% | Competitive but budget-rich |
| India, Southeast Asia | 62% | Purchasing power; also our largest early market |
| Eastern Europe | 72% | Purchasing power |
| Latin America | 68% | Purchasing power |
| Africa | 58% | Market development |

Regional pricing is enforced by billing entity, not by user location, to prevent arbitrage.

## Perpetual licensing

Offered because public sector and some Indian enterprises have capex budgets and no opex
authority. Structure:

- Perpetual licence at 2.8× the annual subscription price
- Mandatory maintenance at 22% of licence value annually, including all updates and support
- Maintenance lapse means no updates; the software continues to run
- Maintenance reinstatement requires back-payment of lapsed periods plus 15%

Perpetual is deliberately priced so that subscription is better value below four years.
We offer it to remove a procurement objection, not to encourage it.

## Price change policy

| Situation | Policy |
| --- | --- |
| Annual renewal | No increase above the prior year CPI in the billing region |
| Mid-term | Never |
| Edition upgrade | Prorated to the existing term end date |
| New module in an existing edition | No charge; included |
| List price increase | Existing customers protected for 24 months from their next renewal |
| Currency movement | Absorbed within a 7% band; beyond that renegotiated at renewal |

## Free tier and trial

| Offer | Scope | Duration | Conversion mechanism |
| --- | --- | --- | --- |
| Free trial | Ultimate, all modules, 25 seats | 21 days | No credit card; converts by adding payment |
| Free forever | Essentials, 5 seats, 7-day retention | Unlimited | Upgrade prompts at seat and retention limits |
| Partner sandbox | Ultimate, 50 seats, non-production | Unlimited while partner is active | Enablement, not conversion |
| Non-profit | Professional at 60% discount | Annual, renewable | Verification required |

The free-forever tier exists to seed the MSP channel: small MSPs trial on their own
infrastructure before selling to clients.

