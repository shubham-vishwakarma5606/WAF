---
title: "DevOps Architecture"
volume: "Volume 10 — DevOps Architecture"
status: Approved
version: 1.0
owner: Platform Engineering
updated: 2026-07-29
classification: Internal
---

# DevOps Architecture

| | |
|---|---|
| **Volume** | Volume 10 — DevOps Architecture |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Engineering |
| **Last updated** | 2026-07-29 |

---


## Principles

1. **Everything is code.** Infrastructure, configuration, policy and pipelines are version-controlled and reviewed.
2. **The pipeline is the only path to production.** No manual deployment, no exceptions, including hotfixes.
3. **Roll forward by default, roll back when necessary.** Both must be one command and under five minutes.
4. **Observability precedes features.** A service without instrumentation is not production-ready.
5. **Cost is a first-class metric.** Per-tenant cost telemetry from day one.

## Container and orchestration

| Layer | Technology | Rationale |
| --- | --- | --- |
| Container runtime | containerd | Standard, lightweight |
| Base images | Distroless | Minimal attack surface; no shell in production images |
| Orchestration | Kubernetes 1.29+ | Standard, portable across clouds |
| Packaging | Helm 3 | Templating with sensible release management |
| Service mesh | Linkerd | mTLS and observability without Istio complexity |
| Ingress | Envoy Gateway | Gateway API, performant |
| Secrets | External Secrets Operator + Vault | No secrets in cluster manifests |
| Policy | Kyverno | Admission control as code |

## Repository strategy

| Repository | Contents | Release cadence |
| --- | --- | --- |
| `citadel-platform` | Core services, API, shared libraries | Continuous |
| `citadel-agent` | Cross-platform agent | Fortnightly |
| `citadel-console` | Web console | Continuous |
| `citadel-infra` | Terraform, Helm charts, Kyverno policies | On change |
| `citadel-docs` | This documentation portal | Continuous |
| `citadel-sdk-*` | Language SDKs | On API change |
| `terraform-provider-citadel` | Terraform provider | On API change |

A modular monolith for the platform rather than a repository per service. At our team
size, cross-repository coordination costs more than it saves.

## CI/CD pipeline

```
commit → lint → unit → build → SAST → dependency scan → container scan
       → integration → contract → e2e → sign → publish
       → deploy dev → smoke → deploy staging → full suite + load
       → manual gate → canary 5% → observe 30m → 25% → observe 30m → 100%
```

| Stage | Duration budget | Failure action |
| --- | --- | --- |
| Lint and format | 30 s | Block |
| Unit tests | 3 min | Block |
| Build | 4 min | Block |
| SAST | 2 min | Block on high or critical |
| Dependency scan | 1 min | Block on critical |
| Container scan | 2 min | Block on high or critical |
| Integration tests | 8 min | Block |
| Contract tests | 2 min | Block |
| End-to-end | 12 min | Block |
| Sign and publish | 2 min | Block |
| Deploy dev + smoke | 4 min | Auto-rollback |
| Deploy staging + full | 25 min | Block promotion |
| Canary | 60 min observation | Auto-rollback on SLO breach |

Total commit-to-production: approximately **2 hours 15 minutes** with no manual intervention
beyond the single production gate.

## Deployment strategies

| Strategy | Used for | Rollback time |
| --- | --- | --- |
| Rolling | Stateless services, routine changes | < 2 min |
| Canary | All production changes | < 1 min (traffic shift) |
| Blue-green | Database migrations, breaking changes | < 30 s (DNS or router flip) |
| Feature flag | Behaviour changes, gradual exposure | Instant |
| Agent staged rings | Agent updates | Halt ring progression |

### Agent rollout rings

| Ring | Population | Soak | Halt trigger |
| --- | --- | --- | --- |
| Internal | CITADEL infrastructure | 48 h | Any crash |
| Canary | 1% of fleet, opted-in tenants | 72 h | Crash rate > 0.1% |
| Early | 10% | 72 h | Crash rate > 0.05% |
| Broad | 50% | 48 h | Crash rate > 0.02% |
| Fleet | 100% | — | Manual halt available |

## Observability

| Signal | Stack | Retention |
| --- | --- | --- |
| Metrics | Prometheus + Thanos | 15 months |
| Logs | OpenSearch | 30 days hot, 1 year cold |
| Traces | OpenTelemetry + Tempo | 7 days |
| Profiles | Pyroscope | 7 days |
| Dashboards | Grafana | Version-controlled |
| Alerts | Alertmanager → PagerDuty | Indefinite |

### Required instrumentation

Every service must expose, before it is considered production-ready:

- RED metrics: rate, errors, duration — per endpoint
- Saturation: connection pools, queue depth, memory
- Business metrics: per-tenant request volume and cost
- Health endpoints: `/health/live` and `/health/ready` with distinct semantics
- Structured logs with correlation and tenant identifiers on every line
- Distributed traces with propagated context

## Alerting philosophy

| Principle | Application |
| --- | --- |
| Alert on symptoms, not causes | Alert on "session admission failing", not "database CPU high" |
| Every alert is actionable | An alert with no runbook is deleted |
| Page only for user impact | Everything else is a ticket |
| Error budgets govern paging | Burning budget fast pages; slow burn is a ticket |
| No flapping | Minimum 5-minute sustained condition |

## Infrastructure as code

| Layer | Tool | State |
| --- | --- | --- |
| Cloud infrastructure | Terraform | Remote state with locking |
| Kubernetes resources | Helm + Argo CD | Git as source of truth |
| Cluster policy | Kyverno | Git |
| Database schema | Versioned SQL migrations | Tracked in a migrations table |
| Platform policy | CITADEL Terraform provider | Git — policy as code, dogfooded |

We manage our own platform configuration through our own Terraform provider. If it is not
good enough for us, it is not good enough to ship.

## Environments

| Environment | Purpose | Data | Access |
| --- | --- | --- | --- |
| Local | Development | Synthetic (PGlite) | Developer |
| Dev | Integration | Synthetic | Engineering |
| Staging | Pre-production validation | Anonymised production-shaped | Engineering + QA |
| Sandbox | Customer and partner evaluation | Synthetic | Public |
| Production | Live | Customer | On-call only, JIT elevation, fully audited |
| DR | Disaster recovery | Replicated | Break-glass only |

Production access uses our own JIT elevation with four-eyes approval for anything
destructive. Engineers do not hold standing production credentials.

## Cost management

| Control | Implementation |
| --- | --- |
| Per-tenant cost attribution | Resource tagging plus request-level accounting |
| Right-sizing | Weekly automated recommendation from utilisation data |
| Spot instances | Stateless workloads only, with graceful drain |
| Storage tiering | Automatic hot → warm → cold by age |
| Idle cleanup | Non-production environments suspend outside working hours |
| Budget alerts | Per-service and per-tenant thresholds |

