---
title: "Runbook: SIEM ingestion backpressure"
volume: "Volume 12 — Operations Guide"
status: Approved
version: 1.0
owner: SRE
updated: 2026-07-29
classification: Internal
---

# Runbook: SIEM ingestion backpressure

> Severity: high

| | |
|---|---|
| **Volume** | Volume 12 — Operations Guide |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | SRE |
| **Last updated** | 2026-07-29 |

---


## Trigger

Ingestion lag exceeds the SLA and continues rising.

## Severity

**high** — see the escalation path in the operations guide index.

## Before you start

- Acknowledge the alert so others know it is being handled
- Open an incident channel if severity is high or critical
- Note the start time — you will need it for the post-incident review

## Procedure

1. Identify the highest-volume sources
2. Confirm whether volume increased or capacity decreased
3. Check ClickHouse disk, CPU and merge queue
4. Scale ingestion workers horizontally
5. If disk-bound, accelerate tiering to cold storage
6. Shed lowest-priority sources only as a last resort, and log it
7. Never drop events silently — buffer or reject explicitly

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

