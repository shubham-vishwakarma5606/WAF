---
title: "Non-Functional Requirements"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Non-Functional Requirements

> Performance, scalability, availability, disaster recovery, backup.

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Performance budgets

Budgets are enforced by regression gates in CI. A change that exceeds a budget fails the
build rather than degrading production quietly.

| Operation | p50 | p95 | p99 | Hard limit |
| --- | --- | --- | --- | --- |
| Permission check | 3 ms | 12 ms | 40 ms | 200 ms |
| Policy resolution (cached) | 5 ms | 18 ms | 55 ms | 250 ms |
| Policy resolution (cold) | 25 ms | 90 ms | 180 ms | 500 ms |
| Audit append | 8 ms | 35 ms | 90 ms | 400 ms |
| Session admission (full chain) | 600 ms | 2 s | 3 s | 8 s |
| Console page load | 400 ms | 1.2 s | 2 s | 5 s |
| Dashboard initial render | 600 ms | 1.8 s | 3 s | 6 s |
| Telemetry search (30 days) | 900 ms | 4 s | 8 s | 30 s |
| SIEM ingest end-to-end | 4 s | 18 s | 30 s | 120 s |
| Report generation | 3 s | 20 s | 45 s | 300 s |
| Agent heartbeat | 20 ms | 80 ms | 200 ms | 2 s |

## Agent resource budgets

| Resource | Idle | Active scan | Hard cap |
| --- | --- | --- | --- |
| CPU (single core %) | < 1% | < 25% | 40% |
| Memory (RSS) | < 120 MB | < 350 MB | 512 MB |
| Disk I/O | < 1 MB/s | < 40 MB/s | Throttled to budget |
| Network (steady) | < 2 KB/s | < 200 KB/s | Configurable |
| Local spool | — | — | 2 GB, oldest evicted after upload |

The agent must yield under user load. A scan that makes a laptop unusable will be
uninstalled, and an uninstalled agent protects nothing.

## Scalability targets

| Dimension | Phase 1 | Phase 3 | Phase 6 |
| --- | --- | --- | --- |
| Tenants per cluster | 500 | 5,000 | 25,000 |
| Endpoints per tenant | 5,000 | 25,000 | 100,000 |
| Endpoints per cluster | 100,000 | 1,000,000 | 5,000,000 |
| Concurrent sessions per tenant | 2,000 | 10,000 | 50,000 |
| SIEM ingestion per tenant | 10K EPS | 100K EPS | 500K EPS |
| Audit events per second per cluster | 5,000 | 50,000 | 250,000 |
| API requests per second | 2,000 | 20,000 | 100,000 |

## Scaling strategy

| Component | Strategy | Trigger |
| --- | --- | --- |
| Stateless services | Horizontal pod autoscaling | CPU > 65% or p95 latency > budget |
| PostgreSQL | Read replicas, then tenant sharding | Write IOPS > 70% sustained |
| ClickHouse | Add shards; rebalance by tenant | Disk > 70% or query p95 > budget |
| Kafka | Add partitions and brokers | Consumer lag > 60 s |
| Redis | Cluster mode with hash slots | Memory > 75% |
| Agents | No server-side scaling needed; long-poll with jitter | — |

## Availability

| Tier | Target | Downtime/month | Applies to |
| --- | --- | --- | --- |
| Control plane (API, console) | 99.9% | 43 min | All editions |
| Audit write path | 99.99% | 4 min | All editions |
| Session brokering | 99.95% | 21 min | All editions |
| Agent protection | 100% | 0 | Agents enforce policy independently of the control plane |
| Reporting and analytics | 99.5% | 3.6 h | All editions |
| AI Copilot | 99.5% | 3.6 h | Ultimate |

**Agent protection is 100% by design.** Agents cache policy and content locally and
continue enforcing indefinitely without the control plane. A platform outage must never
become a customer security incident.

## Disaster recovery

| Scenario | RPO | RTO | Mechanism |
| --- | --- | --- | --- |
| Single node failure | 0 | < 30 s | Multi-AZ, automatic failover |
| Availability zone loss | 0 | < 5 min | Multi-AZ replication |
| Region loss | < 5 min | < 4 h | Cross-region replica, manual promotion |
| Data corruption | < 5 min | < 2 h | Point-in-time recovery |
| Ransomware on our own infrastructure | < 15 min | < 8 h | Immutable backups, S3 Object Lock, separate credentials |
| Complete provider failure | < 1 h | < 24 h | Documented rebuild from infrastructure-as-code plus backups |

## Backup

| Data | Frequency | Retention | Verification |
| --- | --- | --- | --- |
| PostgreSQL | Continuous WAL + daily full | 35 days PITR, 12 monthly | Weekly automated restore test |
| ClickHouse | Daily incremental | 30 days | Monthly restore test |
| Object storage | Versioning + cross-region replication | Per retention policy | Quarterly |
| Configuration (IaC) | Every commit | Indefinite (Git) | Every deployment |
| Secrets | Daily encrypted export | 90 days | Quarterly restore drill |

Backup restoration is tested on a schedule and the test result is published internally.
An untested backup is a hypothesis, not a recovery plan.

## Compliance obligations

| Framework | Status | Scope |
| --- | --- | --- |
| SOC 2 Type II | Target: month 18 | Full platform |
| ISO 27001 | Target: month 24 | Full platform |
| GDPR | Compliant by design | EU tenants |
| DPDP Act 2023 (India) | Compliant by design | Indian tenants |
| PCI-DSS | Supporting controls | Customer scope, not ours |
| HIPAA | BAA available | Ultimate edition |
| NIS2 | Supporting controls | EU tenants |

