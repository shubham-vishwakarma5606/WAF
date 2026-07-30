---
title: "System Architecture"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# System Architecture

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Architectural thesis

CITADEL is built around a single conviction: **the things that make a security platform
trustworthy — policy resolution, permission checking and audit — are cross-cutting
concerns that cannot be retrofitted.** They must live in the core, and every module must
be a consumer of them rather than an owner of its own.

This is why the platform is not a collection of integrated products. It has one identity
graph, one policy resolver and one event ledger. Modules add capability; they never add
a second source of truth.

## Layered view

```
┌──────────────────────────────────────────────────────────────────────┐
│  PRESENTATION                                                        │
│  Web console (React) · Mobile apps · CLI · Terraform provider        │
└──────────────────────────────────────────────────────────────────────┘
                                  │  HTTPS / TLS 1.3
┌──────────────────────────────────────────────────────────────────────┐
│  EDGE                                                                │
│  API gateway · WAF · Rate limiting · Auth · Tenant resolution        │
└──────────────────────────────────────────────────────────────────────┘
                                  │  mTLS
┌──────────────────────────────────────────────────────────────────────┐
│  PLATFORM CORE                     ← every module depends on this    │
│  Identity graph │ Policy resolver │ Permission engine │ Event bus    │
│  Audit ledger   │ Licence service │ Tenant registry   │ Config store │
└──────────────────────────────────────────────────────────────────────┘
       │            │             │            │            │
┌──────────┐ ┌───────────┐ ┌───────────┐ ┌──────────┐ ┌───────────┐
│ Endpoint │ │ Detection │ │ Identity  │ │ Posture  │ │ Network   │
│ services │ │ services  │ │ services  │ │ services │ │ services  │
└──────────┘ └───────────┘ └───────────┘ └──────────┘ └───────────┘
       │            │             │            │            │
┌──────────────────────────────────────────────────────────────────────┐
│  DATA                                                                │
│  PostgreSQL (config, identity, state) · ClickHouse (telemetry)       │
│  Redis (cache, sessions) · Kafka (event bus) · S3 (objects, archive) │
│  OpenSearch (full-text)                                              │
└──────────────────────────────────────────────────────────────────────┘
                                  │
┌──────────────────────────────────────────────────────────────────────┐
│  AGENTS — one binary, three platforms                                │
│  Windows service · systemd unit · macOS LaunchDaemon                 │
└──────────────────────────────────────────────────────────────────────┘
```

## Core services

| Service | Responsibility | State | Scaling |
| --- | --- | --- | --- |
| Identity graph | Principals, groups, roles, memberships, entity resolution | PostgreSQL | Read replicas |
| Policy resolver | Computes effective config with provenance | Stateless; reads config store | Horizontal |
| Permission engine | Scope-aware permission checks with deny-wins | Stateless; cached | Horizontal |
| Event bus | Ordered, at-least-once event distribution | Kafka | Partition by tenant |
| Audit ledger | Hash-chained append-only event store | PostgreSQL + ClickHouse | Vertical then shard by tenant |
| Licence service | Entitlement checks, seat counting, activation | PostgreSQL | Horizontal, cached |
| Tenant registry | Tenant hierarchy, branding, residency | PostgreSQL | Read replicas |

## Why these boundaries

Service boundaries follow **data ownership**, not organisational convenience. A service
owns its tables exclusively; no other service reads them directly. Cross-service reads go
through APIs or the event bus. This is enforced in CI by a schema-ownership test.

The single most important boundary decision: **the audit ledger is write-only to every
other service.** No service can update or delete an audit event, because the database
triggers refuse it regardless of which credential is used.

## Implementation reference

The following exist in the working codebase and are the normative reference for this
specification:

| Artefact | Location | Count |
| --- | --- | --- |
| Migrations | `supabase/migrations/` | 26 |
| Tables | Applied schema | 177 |
| Functions | Applied schema | 109 |
| Views | Applied schema | 17 |
| Indexes | Applied schema | 149 |
| Triggers | Applied schema | 11 |
| API route modules | `packages/api/src/routes/` | 9 |
| Test assertions | `tests/` | 248 |

## Deployment topologies

| Topology | Description | Available in |
| --- | --- | --- |
| Multi-tenant SaaS | Shared infrastructure, RLS isolation | All editions |
| Dedicated tenant | Isolated database and compute, shared control plane | Enterprise and above |
| Private cloud | Customer cloud account, CITADEL-managed | Ultimate |
| On-premises | Fully customer-operated, air-gap capable | Ultimate |

