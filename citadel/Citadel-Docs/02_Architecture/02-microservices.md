---
title: "Microservices & Service Communication"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Microservices & Service Communication

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Service decomposition

Services are derived from module boundaries but consolidated where data coupling is high.
21 modules do not mean 21 services — that would create distributed-monolith coupling.

| Service | Modules served | Datastore | Team |
| --- | --- | --- | --- |
| core-identity | Identity Security | PostgreSQL | Platform |
| core-policy | All (policy resolution) | PostgreSQL | Platform |
| core-audit | All (event ledger) | PostgreSQL + ClickHouse | Platform |
| core-licence | All (entitlement) | PostgreSQL | Platform |
| svc-access | Remote Access | PostgreSQL + Redis | Access |
| svc-endpoint | Endpoint Security, AI Antivirus, Device Control | PostgreSQL + ClickHouse | Endpoint |
| svc-detect | EDR, XDR, Threat Intelligence | ClickHouse + PostgreSQL | Detection |
| svc-siem | SIEM | ClickHouse + OpenSearch | Detection |
| svc-respond | SOAR, SOC Operations | PostgreSQL | Detection |
| svc-posture | Patch, Vulnerability, Cloud Security | PostgreSQL | Posture |
| svc-device | MDM | PostgreSQL | Endpoint |
| svc-network | Browser Security, Web Control, WAF | PostgreSQL + ClickHouse | Network |
| svc-ai | AI Copilot, LLM gateway | PostgreSQL + vector store | AI |
| svc-report | Reports, Dashboard | Read replicas | Platform |
| svc-agent | Agent enrolment, jobs, telemetry intake | PostgreSQL + Kafka | Endpoint |

## Communication patterns

| Pattern | Transport | Used for | Guarantees |
| --- | --- | --- | --- |
| Synchronous request | gRPC over mTLS | Permission checks, policy resolution | Low latency, circuit-broken |
| Asynchronous event | Kafka | Audit, telemetry, cross-module notification | At-least-once, ordered per tenant |
| Query | GraphQL federation | Console composite reads | Single round trip |
| Bulk transfer | S3 presigned URL | Evidence, recordings, exports | Out-of-band |
| Agent channel | HTTPS long-poll + mTLS | Jobs, telemetry, heartbeat | At-least-once with local spool |

## Communication rules

1. **No service reads another service's tables.** Enforced by database grants and a CI check.
2. **No synchronous call chain deeper than three services.** Beyond that, use events.
3. **Every synchronous call has a timeout and a circuit breaker.** Default 2 seconds, half-open after 30.
4. **Every event carries the tenant and a correlation id.** Untraceable events are rejected at the bus.
5. **Retries are idempotent.** Every mutation accepts an idempotency key.
6. **Degradation is explicit.** A service that cannot reach a dependency reports reduced capability rather than failing silently.

## Circuit breaker policy

| Dependency | Timeout | Failure threshold | Fallback |
| --- | --- | --- | --- |
| core-permission | 500 ms | 5 in 10 s | Deny — fail closed |
| core-policy | 1 s | 5 in 10 s | Last known-good cached policy |
| core-licence | 2 s | 10 in 30 s | Allow — fail open, log for reconciliation |
| core-audit | 2 s | Never breaks | Local spool, replay on recovery |
| svc-ai | 30 s | 3 in 60 s | Refuse the request; do not fall back to another model |
| Threat intel feed | 10 s | 3 in 60 s | Continue with cached indicators, mark coverage degraded |

Note the asymmetry: permission checks **fail closed**, licence checks **fail open**. This
is deliberate — a licence service outage must never lock a customer out of their own
security platform, but a permission service outage must never grant access.

## Service level objectives

| Service | Availability | Latency p99 | Error budget/month |
| --- | --- | --- | --- |
| core-identity | 99.95% | 80 ms | 21 min |
| core-policy | 99.95% | 120 ms | 21 min |
| core-audit (write) | 99.99% | 200 ms | 4 min |
| svc-access (broker) | 99.9% | 3 s | 43 min |
| svc-detect | 99.9% | 5 s | 43 min |
| svc-siem (ingest) | 99.95% | 30 s end-to-end | 21 min |
| svc-ai | 99.5% | 10 s | 3.6 h |

