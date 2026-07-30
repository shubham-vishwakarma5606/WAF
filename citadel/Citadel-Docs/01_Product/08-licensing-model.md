---
title: "Licensing Model"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Finance & Product
updated: 2026-07-29
classification: Internal
---

# Licensing Model

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Finance & Product |
| **Last updated** | 2026-07-29 |

---


## Licensing principles

1. **Count what the customer understands.** Seats and endpoints, never obscure units like "protected workloads" or "compute hours".
2. **Never disable protection for a licence dispute.** Overage warns and escalates commercially; it does not turn off security.
3. **Enforcement is transparent.** The tenant always sees current consumption against entitlement.
4. **Offline operation is a right, not a concession.** 30 days without contacting the licence service is normal, not degraded.

## Units of measurement

| Unit | Definition | Applies to |
| --- | --- | --- |
| Seat | A named human who authenticates to the platform in a 30-day window | Remote access, identity, Copilot |
| Endpoint | A device running the agent | Endpoint security, EDR, patch, vulnerability, device control |
| Managed device | A device enrolled in MDM | MDM only |
| Ingestion GB/day | Compressed volume ingested into SIEM | SIEM overage beyond the included allowance |
| Cloud account | A connected AWS, Azure or GCP account | Cloud security |
| Protected application | A web application behind the WAF | WAF |

## Commercial models

| Model | Terms | Best suited to |
| --- | --- | --- |
| Subscription (annual) | Paid annually in advance; 12, 24 or 36 months | Most customers; the default |
| Subscription (monthly) | Monthly, 15% premium, 30-day cancellation | Trials converting; uncertain scale |
| Perpetual + maintenance | One-off licence, 22% annual maintenance | Public sector and organisations with capex budgets |
| MSP consumption | Monthly in arrears on peak concurrent usage | Managed service providers |
| OEM royalty | Per-unit royalty against a minimum commitment | Embedded and white-label partners |

## Enforcement behaviour

Three enforcement modes, configurable per licence:

| Mode | At 100% of entitlement | At 110% | Default for |
| --- | --- | --- | --- |
| Monitor | Record only | Record only | Trials and pilots |
| Soft | Warn administrators daily | Block new sessions; existing continue | All standard commercial licences |
| Hard | Block new sessions immediately | Block new sessions | Only on explicit customer request |

**Security controls are never disabled by licence state.** An expired endpoint licence
stops reporting to the console; it does not stop protecting the endpoint. This is a
deliberate commercial cost we accept, because the alternative — a customer being breached
because of an invoice dispute — is unacceptable and would be reputationally fatal.

## Concurrency and reclamation

- Seats are counted as **concurrent**, not named, unless the contract specifies otherwise.
- An idle session is reclaimed after 15 minutes and returns its seat to the pool.
- Peak concurrency is sampled every 5 minutes and retained for 13 months for true-up.
- A tenant reaching 50 assigned users on an unlimited-eligible SKU is treated as unlimited.

## Activation and offline behaviour

| Aspect | Behaviour |
| --- | --- |
| Activation | Licence key binds to a tenant GUID and up to N host fingerprints |
| Rehosting | Two self-service rehosts per year; further rehosts require support |
| Offline grace | 30 days without contacting the licence service |
| Grace expiry | Console becomes read-only; agents continue enforcing policy indefinitely |
| Reconnection | Full function restores immediately; spooled telemetry replays |

## True-up and compliance

- Consumption is reported monthly to the tenant administrator.
- Annual true-up reconciles peak concurrency against entitlement.
- Overage is billed at list price without penalty multipliers.
- A tenant consistently below 60% of entitlement is proactively offered a reduction at renewal — retention is worth more than the short-term revenue.

## Anti-patterns we reject

| Common industry practice | Why we reject it |
| --- | --- |
| Disabling protection on licence lapse | Creates a security incident from a billing event |
| Auditing customers punitively | Adversarial; destroys the partner relationship |
| Hidden per-feature metering | Makes cost unpredictable and erodes trust |
| Charging for data egress on cancellation | Holding data hostage; we publish export tooling instead |
| Automatic uplift above inflation at renewal | The single most common cause of mid-market churn |

