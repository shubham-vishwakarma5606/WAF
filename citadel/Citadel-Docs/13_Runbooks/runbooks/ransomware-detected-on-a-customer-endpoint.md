---
title: "Runbook: Ransomware detected on a customer endpoint"
volume: "Volume 12 — Operations Guide"
status: Approved
version: 1.0
owner: SRE
updated: 2026-07-29
classification: Internal
---

# Runbook: Ransomware detected on a customer endpoint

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

The ransomware engine reports active encryption.

## Severity

**critical** — see the escalation path in the operations guide index.

## Before you start

- Acknowledge the alert so others know it is being handled
- Open an incident channel if severity is high or critical
- Note the start time — you will need it for the post-incident review

## Procedure

1. Confirm the detection is not a false positive from a backup tool
2. Verify the host was isolated automatically
3. Identify the initial access vector from EDR telemetry
4. Determine blast radius: which other hosts show the same indicators
5. Trigger snapshot rollback if configured
6. Preserve forensic evidence before remediation
7. Guide the customer through their incident response
8. Add observed indicators to the tenant blocklist and consider herd propagation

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

