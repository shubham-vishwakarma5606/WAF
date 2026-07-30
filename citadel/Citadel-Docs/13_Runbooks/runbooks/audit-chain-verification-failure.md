---
title: "Runbook: Audit chain verification failure"
volume: "Volume 12 — Operations Guide"
status: Approved
version: 1.0
owner: SRE
updated: 2026-07-29
classification: Internal
---

# Runbook: Audit chain verification failure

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

audit_verify() reports a broken sequence.

## Severity

**critical** — see the escalation path in the operations guide index.

## Before you start

- Acknowledge the alert so others know it is being handled
- Open an incident channel if severity is high or critical
- Note the start time — you will need it for the post-incident review

## Procedure

1. Do not modify anything — preserve the current state
2. Record the broken sequence number and surrounding events
3. Compare against the most recent signed anchor
4. Determine whether the break is before or after the last good anchor
5. Check database audit logs for direct connection attempts
6. Escalate to the security lead immediately — this is a potential compromise
7. Preserve a forensic copy before any remediation
8. Notify affected tenants within the contractual window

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

