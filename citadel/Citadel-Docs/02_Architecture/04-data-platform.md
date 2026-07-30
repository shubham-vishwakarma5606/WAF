---
title: "Data Platform — Storage, Caching, Queues, Search, Analytics"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Data Platform — Storage, Caching, Queues, Search, Analytics

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Storage selection

| Store | Technology | Holds | Why this choice |
| --- | --- | --- | --- |
| Transactional | PostgreSQL 15+ | Identity, policy, config, state, audit chain | ACID, row-level security, rich constraints, mature |
| Telemetry | ClickHouse | Endpoint events, session metrics, SIEM data | Columnar compression, sub-second aggregation at scale |
| Cache | Redis | Sessions, permission results, resolved policy | Sub-millisecond, TTL-native |
| Event bus | Kafka | Inter-service events, audit distribution | Ordered per partition, durable, replayable |
| Object | S3-compatible | Recordings, evidence, exports, archives | Cheap, object-lock for WORM |
| Search | OpenSearch | Full-text over logs and documentation | Mature text search; ClickHouse is weak here |
| Vector | pgvector | Copilot retrieval embeddings | Avoids a separate store; adequate at our scale |

## The critical separation

**Audit and telemetry must never share a table.** They have opposite characteristics:

| Property | Audit | Telemetry |
| --- | --- | --- |
| Volume | Thousands per day per tenant | Millions per day per tenant |
| Retention | Years, contractual | Days to months, operational |
| Mutability | Absolutely immutable | Downsampled and aggregated |
| Cardinality | Low | Very high |
| Query pattern | Point lookup, sequence scan | Aggregation over ranges |
| Loss tolerance | Zero | Small loss acceptable |

Mixing them means either paying audit-grade durability for telemetry volume, or accepting
telemetry-grade loss for audit data. Both are unacceptable.

## Caching strategy

| Cached item | TTL | Invalidation | Consistency |
| --- | --- | --- | --- |
| Resolved policy | 60 s | Event-driven on policy change | Eventually consistent; stale reads are safe because policy tightens more often than it loosens |
| Permission result | 30 s | Event-driven on role change | Eventually consistent; deny is never cached longer than allow |
| Tenant metadata | 300 s | Event-driven | Eventually consistent |
| Licence entitlement | 120 s | Event-driven | Eventually consistent |
| Session state | Session lifetime | Explicit on logout | Strongly consistent |
| Threat indicators | 300 s | Push on distribution | Eventually consistent |

**Never cached:** audit writes, approval state, anything in an authorization *denial* path.

## Queue topology

| Topic | Partitions | Retention | Consumers |
| --- | --- | --- | --- |
| audit.events | By tenant | 7 days | Audit ledger, SIEM forwarder, webhook dispatcher |
| telemetry.endpoint | By host | 24 hours | ClickHouse writer, detection engine |
| telemetry.session | By tenant | 24 hours | ClickHouse writer, dashboard stream |
| detection.signals | By tenant | 7 days | XDR correlator, SOAR trigger |
| provisioning.jobs | By host | 7 days | Agent dispatcher |
| notification.outbound | By tenant | 3 days | Email, webhook, push dispatchers |

## Data lake and analytics

Cold data lands in S3 as Parquet, partitioned by tenant and month, catalogued for
query-in-place. This serves three purposes:

- **Compliance retention** at a fraction of hot-storage cost
- **Analytics** — product usage, detection efficacy, benchmark data
- **Customer export** — the same Parquet files are what a customer receives on request

Aggregate analytics across tenants is permitted only on **anonymised, k-anonymous**
aggregates with k ≥ 20, and never includes customer content — only counts, distributions
and timings.

## Retention matrix

| Data class | Hot | Warm | Cold | Total |
| --- | --- | --- | --- | --- |
| Audit events | 90 days (PostgreSQL) | 1 year (ClickHouse) | 7 years (S3 Object Lock) | 7 years |
| Endpoint telemetry | 7 days raw | 30 days 1-min rollup | 90 days hourly rollup | 90 days |
| Session metrics | 24 hours 1-second | 7 days 10-second | 90 days 1-minute | 90 days |
| SIEM data | 90 days | 1 year | Contractual (to 7 years) | Contractual |
| Session recordings | 30 days | — | 335 days (S3) | 365 days |
| Detections | 1 year | — | 7 years | 7 years |
| Provisioning jobs | 90 days | — | 1 year | 1 year |

Legal hold overrides every row of this table.

