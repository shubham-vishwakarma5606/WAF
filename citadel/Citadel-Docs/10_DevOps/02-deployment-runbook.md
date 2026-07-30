---
title: "Deployment Reference"
volume: "Volume 10 — DevOps Architecture"
status: Approved
version: 1.0
owner: Platform Engineering
updated: 2026-07-29
classification: Internal
---

# Deployment Reference

| | |
|---|---|
| **Volume** | Volume 10 — DevOps Architecture |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Engineering |
| **Last updated** | 2026-07-29 |

---


## Helm chart structure

```
citadel/
├── Chart.yaml
├── values.yaml                 # defaults
├── values-production.yaml
├── values-dedicated.yaml       # single-tenant
├── values-onprem.yaml          # air-gap capable
└── templates/
    ├── core/                   # identity, policy, audit, licence
    ├── services/               # module services
    ├── gateway/
    ├── ingress/
    ├── networkpolicy/          # default deny, explicit allow
    ├── rbac/
    ├── hpa/
    ├── pdb/
    └── monitoring/
```

## Key values

| Value | Default | Notes |
| --- | --- | --- |
| `global.region` | `ap-south-1` | Determines data residency |
| `global.tier` | `shared` | `shared`, `dedicated` or `onprem` |
| `core.replicas` | 3 | Minimum for quorum |
| `postgres.mode` | `managed` | `managed` or `operator` |
| `clickhouse.shards` | 2 | Scale with telemetry volume |
| `kafka.partitions` | 24 | Partition by tenant hash |
| `ai.provider` | `cloud` | `cloud`, `private` or `onprem` |
| `agent.updateRing` | `broad` | Controls which ring this cluster serves |

## Terraform module layout

```
infra/
├── modules/
│   ├── network/         # VPC, subnets, security groups
│   ├── kubernetes/      # cluster, node groups
│   ├── database/        # PostgreSQL with PITR
│   ├── clickhouse/      # telemetry cluster
│   ├── kafka/           # event bus
│   ├── storage/         # S3 with Object Lock
│   ├── kms/             # key management
│   └── observability/   # Prometheus, Grafana, OpenSearch
└── environments/
    ├── dev/  staging/  production/  dr/
```

## Pre-deployment checklist

1. Staging validation passed the full test suite
2. Database migrations reviewed and confirmed backward-compatible
3. Rollback path documented and tested in staging
4. Feature flags configured for any behavioural change
5. Runbook updated if operational behaviour changed
6. On-call notified of the deployment window
7. Error budget has headroom for the risk

## Canary observation

During the 30-minute canary window, watch:

| Signal | Abort threshold |
| --- | --- |
| Error rate | > 0.5% or 2× baseline |
| p95 latency | > 1.2× baseline |
| Audit write failures | Any |
| Permission check failures | Any increase |
| Agent disconnect rate | > 0.1% |
| Memory growth | > 10% over baseline in 30 min |

Any abort threshold triggers automatic rollback without human intervention.

## Database migration safety

- **Forward-only.** No down migrations; a bad migration is fixed by a new migration.
- **Backward-compatible for one version.** The previous application version must still run against the new schema.
- **Additive first.** Add a column, backfill, switch reads, then drop the old column — across three releases.
- **Never lock a large table.** Use `CREATE INDEX CONCURRENTLY`; batch backfills.
- **Test against a production-sized dataset** in staging before shipping.

## Air-gapped deployment

For Ultimate tenants requiring no external connectivity:

1. Bundle images, Helm charts and Terraform into a signed archive
2. Transfer via approved physical media
3. Verify signatures before load
4. Load into the customer registry
5. Deploy with `values-onprem.yaml`
6. Configure the on-premises AI model
7. Content updates (signatures, intelligence) delivered as signed bundles on the customer schedule

Air-gapped deployments accept: no cloud reputation lookup, no cross-tenant herd immunity,
and content freshness limited by the transfer cadence. We document these trade-offs
explicitly rather than implying parity.

