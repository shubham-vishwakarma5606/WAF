---
title: "Runbook: Tenant isolation concern"
volume: "Volume 12 — Operations Guide"
status: Approved
version: 1.0
owner: SRE
updated: 2026-07-29
classification: Internal
---

# Runbook: Tenant isolation concern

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

A report or observation suggests cross-tenant data visibility.

## Severity

**critical** — see the escalation path in the operations guide index.

## Before you start

- Acknowledge the alert so others know it is being handled
- Open an incident channel if severity is high or critical
- Note the start time — you will need it for the post-incident review

## Procedure

1. Treat as a confirmed breach until proven otherwise
2. Capture the exact request, principal and tenant context
3. Run the automated RLS boundary test suite immediately
4. Review recent changes to policies, roles or the query layer
5. If confirmed, disable the affected endpoint and notify
6. Determine the scope of exposure from audit logs
7. Notify affected tenants per regulatory obligation
8. Post-incident: add a regression test before any fix ships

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

