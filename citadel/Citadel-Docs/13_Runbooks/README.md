---
title: "Operations Guide & Runbook Index"
volume: "Volume 12 — Operations Guide"
status: Approved
version: 1.0
owner: SRE
updated: 2026-07-29
classification: Internal
---

# Operations Guide & Runbook Index

| | |
|---|---|
| **Volume** | Volume 12 — Operations Guide |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | SRE |
| **Last updated** | 2026-07-29 |

---


## Purpose

Runbooks exist so that the person on call at 3am does not have to reason from first
principles. Every alert links to a runbook; **an alert without a runbook is deleted
rather than tolerated.**

## Runbook standards

- Written for someone who did not build the system
- Numbered steps in the order they should be executed
- Explicit about what NOT to do, where relevant
- State the escalation point and when to use it
- Reviewed after every incident that used them

## Index

| # | Runbook | Severity | Trigger |
| --- | --- | --- | --- |
| 1 | [Agent mass disconnect](./runbooks/agent-mass-disconnect.md) | critical | A large proportion of agents stop checking in simultaneously. |
| 2 | [Audit chain verification failure](./runbooks/audit-chain-verification-failure.md) | critical | audit_verify() reports a broken sequence. |
| 3 | [Tenant isolation concern](./runbooks/tenant-isolation-concern.md) | critical | A report or observation suggests cross-tenant data visibility. |
| 4 | [SIEM ingestion backpressure](./runbooks/siem-ingestion-backpressure.md) | high | Ingestion lag exceeds the SLA and continues rising. |
| 5 | [Policy resolution incorrect](./runbooks/policy-resolution-incorrect.md) | high | A user reports the wrong configuration applying. |
| 6 | [Licence service outage](./runbooks/licence-service-outage.md) | high | The licence service is unreachable. |
| 7 | [Model rollout regression](./runbooks/model-rollout-regression.md) | high | A newly promoted detection model shows an elevated false-positive rate. |
| 8 | [Ransomware detected on a customer endpoint](./runbooks/ransomware-detected-on-a-customer-endpoint.md) | critical | The ransomware engine reports active encryption. |
| 9 | [Database failover](./runbooks/database-failover.md) | high | The primary database becomes unavailable. |
| 10 | [Certificate expiry](./runbooks/certificate-expiry.md) | high | A TLS or code-signing certificate is approaching or past expiry. |
| 11 | [Cost anomaly](./runbooks/cost-anomaly.md) | medium | Infrastructure cost rises sharply without a corresponding revenue change. |
| 12 | [Onboard a new tenant](./runbooks/onboard-a-new-tenant.md) | routine | Standard tenant provisioning. |
| 13 | [Restore from backup](./runbooks/restore-from-backup.md) | critical | Data recovery is required. |
| 14 | [Platform upgrade](./runbooks/platform-upgrade.md) | routine | Deploying a new platform version. |

## Severity definitions

| Severity | Meaning | Response |
| --- | --- | --- |
| critical | Data loss, security compromise or complete outage | Immediate page, all hands |
| high | Significant degradation or a control not functioning | Page during hours, ticket after |
| medium | Impaired but functioning | Next business day |
| routine | Planned operational procedure | Scheduled |

## Escalation path

1. On-call engineer — first response, 15-minute acknowledgement
2. Service owner — if unresolved after 30 minutes
3. Engineering lead — if unresolved after 1 hour, or immediately for critical
4. CTO — security compromise, data loss, or outage beyond 2 hours
5. CEO — customer-notifiable incident or regulatory obligation triggered

## Health checks

| Check | Endpoint or command | Healthy |
| --- | --- | --- |
| API liveness | `GET /health/live` | 200 |
| API readiness | `GET /health/ready` | 200 with all dependencies up |
| Audit chain | `GET /v1/audit/verify` | `ok: true` |
| Agent connectivity | Agents reporting in the last 15 min | > 98% |
| Ingestion lag | Prometheus `siem_ingest_lag_seconds` | < 30 |
| Policy resolution | Prometheus `policy_resolve_p95_ms` | < 120 |
| Database replication lag | `pg_stat_replication` | < 5 s |

