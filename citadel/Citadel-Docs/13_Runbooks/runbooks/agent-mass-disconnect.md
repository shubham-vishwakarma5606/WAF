---
title: "Runbook: Agent mass disconnect"
volume: "Volume 12 — Operations Guide"
status: Approved
version: 1.0
owner: SRE
updated: 2026-07-29
classification: Internal
---

# Runbook: Agent mass disconnect

> Severity: critical

| | |
|---|---|
| **Volume** | Volume 12 — Operations Guide |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | SRE |
| **Last updated** | 2026-07-29 |

---


## Trigger

A large proportion of agents stop checking in simultaneously.

## Severity

**critical** — see the escalation path in the operations guide index.

## Before you start

- Acknowledge the alert so others know it is being handled
- Open an incident channel if severity is high or critical
- Note the start time — you will need it for the post-incident review

## Procedure

1. Confirm scope: one tenant, one region, or global
2. Check control plane health and recent deploys
3. Check certificate expiry on the agent endpoint
4. Verify DNS resolution for the agent endpoint
5. If a deploy correlates, roll back immediately
6. If certificate-related, rotate and force renewal
7. Confirm agents continue enforcing policy locally (they should)
8. Communicate: agents are still protecting; only reporting is affected

## Verification

Confirm resolution before closing:

- The triggering condition has cleared and remained clear for 15 minutes
- No new alerts were caused by the remediation
- Affected customers are notified if the impact was customer-visible
- The audit chain still verifies if any data operation was involved

## Post-incident

- Record the timeline in the incident record
- Identify the root cause, not just the trigger
- Create a regression test if this was preventable in code
- Update this runbook if any step was wrong or missing
- Schedule the post-incident review within 5 business days for critical and high

## Escalate if

- The procedure above does not resolve the condition
- The scope is wider than initially assessed
- Customer data integrity may be affected
- You are unsure — escalating early is always correct

