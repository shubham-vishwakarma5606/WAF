import fs from 'node:fs';
import { MODULES, PILLARS, permissionCatalogue, eventCatalogue, apiCatalogue, counts } from './modules.mjs';
import { write, doc, table, bullets, numbered } from './lib.mjs';

const CODE = '/home/user/citadel';
const read = (p) => { try { return fs.readFileSync(`${CODE}/${p}`, 'utf8'); } catch { return ''; } };

/* Extract real schema facts from the migrations we actually built. */
function schemaFacts() {
  const files = fs.existsSync(`${CODE}/supabase/migrations`)
    ? fs.readdirSync(`${CODE}/supabase/migrations`).filter(f => f.endsWith('.sql')).sort() : [];
  const sql = files.map(f => read(`supabase/migrations/${f}`)).join('\n');
  const tables = [...sql.matchAll(/create table (\w+) \(/g)].map(m => m[1]);
  const funcs  = [...sql.matchAll(/create or replace function (\w+)\(/g)].map(m => m[1]);
  const views  = [...sql.matchAll(/create or replace view (\w+)/g)].map(m => m[1]);
  const idx    = [...sql.matchAll(/create (?:unique )?index (\w+)/g)].map(m => m[1]);
  const enums  = [...sql.matchAll(/create type (\w+)\s+as enum \(([^)]+)\)/g)]
                   .map(m => [m[1], m[2].replace(/'/g, '').split(',').map(s=>s.trim()).join(', ')]);
  const trigs  = [...sql.matchAll(/create trigger (\w+)/g)].map(m => m[1]);
  return { files, tables: [...new Set(tables)], funcs: [...new Set(funcs)],
           views: [...new Set(views)], idx: [...new Set(idx)], enums, trigs: [...new Set(trigs)], sql };
}

const SF = schemaFacts();

/* ════════════════════════════ VOLUME 3 — SRS ═══════════════════════════ */
export function volume3() {

  write('02_Architecture/01-system-architecture.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'System Architecture',
    owner: 'Platform Architecture',
    body: `
## Architectural thesis

CITADEL is built around a single conviction: **the things that make a security platform
trustworthy — policy resolution, permission checking and audit — are cross-cutting
concerns that cannot be retrofitted.** They must live in the core, and every module must
be a consumer of them rather than an owner of its own.

This is why the platform is not a collection of integrated products. It has one identity
graph, one policy resolver and one event ledger. Modules add capability; they never add
a second source of truth.

## Layered view

\`\`\`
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
\`\`\`

## Core services

${table(['Service', 'Responsibility', 'State', 'Scaling'], [
['Identity graph', 'Principals, groups, roles, memberships, entity resolution', 'PostgreSQL', 'Read replicas'],
['Policy resolver', 'Computes effective config with provenance', 'Stateless; reads config store', 'Horizontal'],
['Permission engine', 'Scope-aware permission checks with deny-wins', 'Stateless; cached', 'Horizontal'],
['Event bus', 'Ordered, at-least-once event distribution', 'Kafka', 'Partition by tenant'],
['Audit ledger', 'Hash-chained append-only event store', 'PostgreSQL + ClickHouse', 'Vertical then shard by tenant'],
['Licence service', 'Entitlement checks, seat counting, activation', 'PostgreSQL', 'Horizontal, cached'],
['Tenant registry', 'Tenant hierarchy, branding, residency', 'PostgreSQL', 'Read replicas']
])}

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

${table(['Artefact', 'Location', 'Count'], [
['Migrations', '`supabase/migrations/`', SF.files.length],
['Tables', 'Applied schema', SF.tables.length],
['Functions', 'Applied schema', SF.funcs.length],
['Views', 'Applied schema', SF.views.length],
['Indexes', 'Applied schema', SF.idx.length],
['Triggers', 'Applied schema', SF.trigs.length],
['API route modules', '`packages/api/src/routes/`', 9],
['Test assertions', '`tests/`', 248]
])}

## Deployment topologies

${table(['Topology', 'Description', 'Available in'], [
['Multi-tenant SaaS', 'Shared infrastructure, RLS isolation', 'All editions'],
['Dedicated tenant', 'Isolated database and compute, shared control plane', 'Enterprise and above'],
['Private cloud', 'Customer cloud account, CITADEL-managed', 'Ultimate'],
['On-premises', 'Fully customer-operated, air-gap capable', 'Ultimate']
])}
`}));

  write('02_Architecture/02-microservices.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'Microservices & Service Communication',
    owner: 'Platform Architecture',
    body: `
## Service decomposition

Services are derived from module boundaries but consolidated where data coupling is high.
21 modules do not mean 21 services — that would create distributed-monolith coupling.

${table(['Service', 'Modules served', 'Datastore', 'Team'], [
['core-identity', 'Identity Security', 'PostgreSQL', 'Platform'],
['core-policy', 'All (policy resolution)', 'PostgreSQL', 'Platform'],
['core-audit', 'All (event ledger)', 'PostgreSQL + ClickHouse', 'Platform'],
['core-licence', 'All (entitlement)', 'PostgreSQL', 'Platform'],
['svc-access', 'Remote Access', 'PostgreSQL + Redis', 'Access'],
['svc-endpoint', 'Endpoint Security, AI Antivirus, Device Control', 'PostgreSQL + ClickHouse', 'Endpoint'],
['svc-detect', 'EDR, XDR, Threat Intelligence', 'ClickHouse + PostgreSQL', 'Detection'],
['svc-siem', 'SIEM', 'ClickHouse + OpenSearch', 'Detection'],
['svc-respond', 'SOAR, SOC Operations', 'PostgreSQL', 'Detection'],
['svc-posture', 'Patch, Vulnerability, Cloud Security', 'PostgreSQL', 'Posture'],
['svc-device', 'MDM', 'PostgreSQL', 'Endpoint'],
['svc-network', 'Browser Security, Web Control, WAF', 'PostgreSQL + ClickHouse', 'Network'],
['svc-ai', 'AI Copilot, LLM gateway', 'PostgreSQL + vector store', 'AI'],
['svc-report', 'Reports, Dashboard', 'Read replicas', 'Platform'],
['svc-agent', 'Agent enrolment, jobs, telemetry intake', 'PostgreSQL + Kafka', 'Endpoint']
])}

## Communication patterns

${table(['Pattern', 'Transport', 'Used for', 'Guarantees'], [
['Synchronous request', 'gRPC over mTLS', 'Permission checks, policy resolution', 'Low latency, circuit-broken'],
['Asynchronous event', 'Kafka', 'Audit, telemetry, cross-module notification', 'At-least-once, ordered per tenant'],
['Query', 'GraphQL federation', 'Console composite reads', 'Single round trip'],
['Bulk transfer', 'S3 presigned URL', 'Evidence, recordings, exports', 'Out-of-band'],
['Agent channel', 'HTTPS long-poll + mTLS', 'Jobs, telemetry, heartbeat', 'At-least-once with local spool']
])}

## Communication rules

${numbered([
'**No service reads another service\'s tables.** Enforced by database grants and a CI check.',
'**No synchronous call chain deeper than three services.** Beyond that, use events.',
'**Every synchronous call has a timeout and a circuit breaker.** Default 2 seconds, half-open after 30.',
'**Every event carries the tenant and a correlation id.** Untraceable events are rejected at the bus.',
'**Retries are idempotent.** Every mutation accepts an idempotency key.',
'**Degradation is explicit.** A service that cannot reach a dependency reports reduced capability rather than failing silently.'
])}

## Circuit breaker policy

${table(['Dependency', 'Timeout', 'Failure threshold', 'Fallback'], [
['core-permission', '500 ms', '5 in 10 s', 'Deny — fail closed'],
['core-policy', '1 s', '5 in 10 s', 'Last known-good cached policy'],
['core-licence', '2 s', '10 in 30 s', 'Allow — fail open, log for reconciliation'],
['core-audit', '2 s', 'Never breaks', 'Local spool, replay on recovery'],
['svc-ai', '30 s', '3 in 60 s', 'Refuse the request; do not fall back to another model'],
['Threat intel feed', '10 s', '3 in 60 s', 'Continue with cached indicators, mark coverage degraded']
])}

Note the asymmetry: permission checks **fail closed**, licence checks **fail open**. This
is deliberate — a licence service outage must never lock a customer out of their own
security platform, but a permission service outage must never grant access.

## Service level objectives

${table(['Service', 'Availability', 'Latency p99', 'Error budget/month'], [
['core-identity', '99.95%', '80 ms', '21 min'],
['core-policy', '99.95%', '120 ms', '21 min'],
['core-audit (write)', '99.99%', '200 ms', '4 min'],
['svc-access (broker)', '99.9%', '3 s', '43 min'],
['svc-detect', '99.9%', '5 s', '43 min'],
['svc-siem (ingest)', '99.95%', '30 s end-to-end', '21 min'],
['svc-ai', '99.5%', '10 s', '3.6 h']
])}
`}));

  write('02_Architecture/03-api-gateway-auth.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'API Gateway, Authentication & Authorization',
    owner: 'Platform Architecture',
    body: `
## Gateway responsibilities

${numbered([
'TLS termination (1.3 preferred, 1.2 minimum)',
'Request authentication and principal resolution',
'Tenant context establishment',
'Rate limiting by tenant, principal and token',
'Request and response logging to the audit stream',
'Circuit breaking and retry to upstream services',
'Request size limits and body validation',
'CORS policy enforcement'
])}

The gateway does **not** perform authorization. Permission checks happen inside services
where the resource context is known, because a gateway cannot know whether a specific
principal may act on a specific object.

## Authentication methods

${table(['Method', 'Used by', 'Credential', 'Lifetime'], [
['OIDC / JWT', 'Console users', 'Bearer token from the identity provider', '1 hour, refresh 8 hours'],
['Personal access token', 'Automation, CLI', 'Opaque token, hashed at rest', 'Configurable, max 1 year'],
['Service token + mTLS', 'Host agents', 'Token plus client certificate', 'Token 90 days, cert 1 year'],
['Partner JWT', 'OEM partners', 'Partner-signed JWT validated against their JWKS', 'Partner-defined, max 1 hour'],
['Session cookie', 'Console (browser)', 'HttpOnly, Secure, SameSite=Strict', '8 hours idle, 24 hours absolute']
])}

## Token validation sequence

${numbered([
'Extract the bearer token or client certificate',
'Verify signature against the configured JWKS, or hash-compare the opaque token',
'Check expiry, not-before and issuer',
'Resolve the principal from the subject claim',
'Confirm the principal is enabled and the tenant is active',
'Establish tenant context by setting the `citadel.tenant_id` session variable',
'Establish principal context by setting `citadel.principal_id`',
'Attach a correlation id and pass upstream'
])}

Steps 6 and 7 are the critical ones: they are what make row-level security work. Every
subsequent query in that transaction is automatically constrained to the tenant.

## Authorization model

Two independent axes, deliberately never merged:

${table(['Axis', 'Question it answers', 'Primitive', 'Example'], [
['Entitlement', 'What does this **user get**?', '`access_role`', 'Finance role grants a 15-minute idle timeout and blocks clipboard egress'],
['Administrative', 'What may this **admin do**?', '`admin_role`', 'Security Officer may write policy but may not delegate roles']
])}

Conflating these is the most common RBAC design error. It produces systems where granting
someone the ability to *manage* firewall rules accidentally grants them a firewall
*exemption*.

## Permission evaluation

\`\`\`
has_permission(principal, permission, scope_kind, scope_id) →
    for each active admin_role_assignment of the principal:
        if the assignment scope covers the requested scope:
            collect the effect (allow | deny) for that permission
    result = any(allow) AND NOT any(deny)
\`\`\`

**Deny always wins.** An explicit deny on any held role overrides every allow. This is
what makes separation of duties expressible: the Security Officer role carries
\`policy.write: allow\` alongside \`rbac.delegate: deny\`.

## Scoped delegation

An administrative assignment carries a scope, so an MSP engineer can be granted
\`session.view\` limited to a specific set of tenants or host pools. Crucially, the scope
is applied in the **query**, not in the interface — an out-of-scope object is not merely
hidden, it is unreachable.

## Four-eyes approval

Any permission classified \`critical\` cannot execute inline. The API returns **202
Accepted** with an approval identifier, and the action queues. The requester cannot
approve their own request, enforced by:

\`\`\`sql
constraint no_self_approval check (decided_by is null or decided_by <> requested_by)
\`\`\`

This is a database constraint deliberately, not application logic. Application logic can
be bypassed by a bug or a direct database write; a constraint cannot.

## Rate limiting

${table(['Scope', 'Essentials', 'Professional', 'Enterprise', 'Ultimate'], [
['Requests per minute', '600', '1,200', '6,000', 'Unlimited'],
['Concurrent requests', '20', '50', '200', '1,000'],
['Search queries per minute', '10', '30', '120', '600'],
['Bulk operations per hour', '5', '20', '100', 'Unlimited'],
['Agent check-ins per minute', 'Unmetered', 'Unmetered', 'Unmetered', 'Unmetered']
])}

Agent traffic is never rate-limited. Throttling an agent would create a security gap to
solve a commercial problem.
`}));

  write('02_Architecture/04-data-platform.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'Data Platform — Storage, Caching, Queues, Search, Analytics',
    owner: 'Platform Architecture',
    body: `
## Storage selection

${table(['Store', 'Technology', 'Holds', 'Why this choice'], [
['Transactional', 'PostgreSQL 15+', 'Identity, policy, config, state, audit chain', 'ACID, row-level security, rich constraints, mature'],
['Telemetry', 'ClickHouse', 'Endpoint events, session metrics, SIEM data', 'Columnar compression, sub-second aggregation at scale'],
['Cache', 'Redis', 'Sessions, permission results, resolved policy', 'Sub-millisecond, TTL-native'],
['Event bus', 'Kafka', 'Inter-service events, audit distribution', 'Ordered per partition, durable, replayable'],
['Object', 'S3-compatible', 'Recordings, evidence, exports, archives', 'Cheap, object-lock for WORM'],
['Search', 'OpenSearch', 'Full-text over logs and documentation', 'Mature text search; ClickHouse is weak here'],
['Vector', 'pgvector', 'Copilot retrieval embeddings', 'Avoids a separate store; adequate at our scale']
])}

## The critical separation

**Audit and telemetry must never share a table.** They have opposite characteristics:

${table(['Property', 'Audit', 'Telemetry'], [
['Volume', 'Thousands per day per tenant', 'Millions per day per tenant'],
['Retention', 'Years, contractual', 'Days to months, operational'],
['Mutability', 'Absolutely immutable', 'Downsampled and aggregated'],
['Cardinality', 'Low', 'Very high'],
['Query pattern', 'Point lookup, sequence scan', 'Aggregation over ranges'],
['Loss tolerance', 'Zero', 'Small loss acceptable']
])}

Mixing them means either paying audit-grade durability for telemetry volume, or accepting
telemetry-grade loss for audit data. Both are unacceptable.

## Caching strategy

${table(['Cached item', 'TTL', 'Invalidation', 'Consistency'], [
['Resolved policy', '60 s', 'Event-driven on policy change', 'Eventually consistent; stale reads are safe because policy tightens more often than it loosens'],
['Permission result', '30 s', 'Event-driven on role change', 'Eventually consistent; deny is never cached longer than allow'],
['Tenant metadata', '300 s', 'Event-driven', 'Eventually consistent'],
['Licence entitlement', '120 s', 'Event-driven', 'Eventually consistent'],
['Session state', 'Session lifetime', 'Explicit on logout', 'Strongly consistent'],
['Threat indicators', '300 s', 'Push on distribution', 'Eventually consistent']
])}

**Never cached:** audit writes, approval state, anything in an authorization *denial* path.

## Queue topology

${table(['Topic', 'Partitions', 'Retention', 'Consumers'], [
['audit.events', 'By tenant', '7 days', 'Audit ledger, SIEM forwarder, webhook dispatcher'],
['telemetry.endpoint', 'By host', '24 hours', 'ClickHouse writer, detection engine'],
['telemetry.session', 'By tenant', '24 hours', 'ClickHouse writer, dashboard stream'],
['detection.signals', 'By tenant', '7 days', 'XDR correlator, SOAR trigger'],
['provisioning.jobs', 'By host', '7 days', 'Agent dispatcher'],
['notification.outbound', 'By tenant', '3 days', 'Email, webhook, push dispatchers']
])}

## Data lake and analytics

Cold data lands in S3 as Parquet, partitioned by tenant and month, catalogued for
query-in-place. This serves three purposes:

${bullets([
'**Compliance retention** at a fraction of hot-storage cost',
'**Analytics** — product usage, detection efficacy, benchmark data',
'**Customer export** — the same Parquet files are what a customer receives on request'
])}

Aggregate analytics across tenants is permitted only on **anonymised, k-anonymous**
aggregates with k ≥ 20, and never includes customer content — only counts, distributions
and timings.

## Retention matrix

${table(['Data class', 'Hot', 'Warm', 'Cold', 'Total'], [
['Audit events', '90 days (PostgreSQL)', '1 year (ClickHouse)', '7 years (S3 Object Lock)', '7 years'],
['Endpoint telemetry', '7 days raw', '30 days 1-min rollup', '90 days hourly rollup', '90 days'],
['Session metrics', '24 hours 1-second', '7 days 10-second', '90 days 1-minute', '90 days'],
['SIEM data', '90 days', '1 year', 'Contractual (to 7 years)', 'Contractual'],
['Session recordings', '30 days', '—', '335 days (S3)', '365 days'],
['Detections', '1 year', '—', '7 years', '7 years'],
['Provisioning jobs', '90 days', '—', '1 year', '1 year']
])}

Legal hold overrides every row of this table.
`}));

  write('02_Architecture/05-nfr.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'Non-Functional Requirements',
    subtitle: 'Performance, scalability, availability, disaster recovery, backup.',
    owner: 'Platform Architecture',
    body: `
## Performance budgets

Budgets are enforced by regression gates in CI. A change that exceeds a budget fails the
build rather than degrading production quietly.

${table(['Operation', 'p50', 'p95', 'p99', 'Hard limit'], [
['Permission check', '3 ms', '12 ms', '40 ms', '200 ms'],
['Policy resolution (cached)', '5 ms', '18 ms', '55 ms', '250 ms'],
['Policy resolution (cold)', '25 ms', '90 ms', '180 ms', '500 ms'],
['Audit append', '8 ms', '35 ms', '90 ms', '400 ms'],
['Session admission (full chain)', '600 ms', '2 s', '3 s', '8 s'],
['Console page load', '400 ms', '1.2 s', '2 s', '5 s'],
['Dashboard initial render', '600 ms', '1.8 s', '3 s', '6 s'],
['Telemetry search (30 days)', '900 ms', '4 s', '8 s', '30 s'],
['SIEM ingest end-to-end', '4 s', '18 s', '30 s', '120 s'],
['Report generation', '3 s', '20 s', '45 s', '300 s'],
['Agent heartbeat', '20 ms', '80 ms', '200 ms', '2 s']
])}

## Agent resource budgets

${table(['Resource', 'Idle', 'Active scan', 'Hard cap'], [
['CPU (single core %)', '< 1%', '< 25%', '40%'],
['Memory (RSS)', '< 120 MB', '< 350 MB', '512 MB'],
['Disk I/O', '< 1 MB/s', '< 40 MB/s', 'Throttled to budget'],
['Network (steady)', '< 2 KB/s', '< 200 KB/s', 'Configurable'],
['Local spool', '—', '—', '2 GB, oldest evicted after upload']
])}

The agent must yield under user load. A scan that makes a laptop unusable will be
uninstalled, and an uninstalled agent protects nothing.

## Scalability targets

${table(['Dimension', 'Phase 1', 'Phase 3', 'Phase 6'], [
['Tenants per cluster', '500', '5,000', '25,000'],
['Endpoints per tenant', '5,000', '25,000', '100,000'],
['Endpoints per cluster', '100,000', '1,000,000', '5,000,000'],
['Concurrent sessions per tenant', '2,000', '10,000', '50,000'],
['SIEM ingestion per tenant', '10K EPS', '100K EPS', '500K EPS'],
['Audit events per second per cluster', '5,000', '50,000', '250,000'],
['API requests per second', '2,000', '20,000', '100,000']
])}

## Scaling strategy

${table(['Component', 'Strategy', 'Trigger'], [
['Stateless services', 'Horizontal pod autoscaling', 'CPU > 65% or p95 latency > budget'],
['PostgreSQL', 'Read replicas, then tenant sharding', 'Write IOPS > 70% sustained'],
['ClickHouse', 'Add shards; rebalance by tenant', 'Disk > 70% or query p95 > budget'],
['Kafka', 'Add partitions and brokers', 'Consumer lag > 60 s'],
['Redis', 'Cluster mode with hash slots', 'Memory > 75%'],
['Agents', 'No server-side scaling needed; long-poll with jitter', '—']
])}

## Availability

${table(['Tier', 'Target', 'Downtime/month', 'Applies to'], [
['Control plane (API, console)', '99.9%', '43 min', 'All editions'],
['Audit write path', '99.99%', '4 min', 'All editions'],
['Session brokering', '99.95%', '21 min', 'All editions'],
['Agent protection', '100%', '0', 'Agents enforce policy independently of the control plane'],
['Reporting and analytics', '99.5%', '3.6 h', 'All editions'],
['AI Copilot', '99.5%', '3.6 h', 'Ultimate']
])}

**Agent protection is 100% by design.** Agents cache policy and content locally and
continue enforcing indefinitely without the control plane. A platform outage must never
become a customer security incident.

## Disaster recovery

${table(['Scenario', 'RPO', 'RTO', 'Mechanism'], [
['Single node failure', '0', '< 30 s', 'Multi-AZ, automatic failover'],
['Availability zone loss', '0', '< 5 min', 'Multi-AZ replication'],
['Region loss', '< 5 min', '< 4 h', 'Cross-region replica, manual promotion'],
['Data corruption', '< 5 min', '< 2 h', 'Point-in-time recovery'],
['Ransomware on our own infrastructure', '< 15 min', '< 8 h', 'Immutable backups, S3 Object Lock, separate credentials'],
['Complete provider failure', '< 1 h', '< 24 h', 'Documented rebuild from infrastructure-as-code plus backups']
])}

## Backup

${table(['Data', 'Frequency', 'Retention', 'Verification'], [
['PostgreSQL', 'Continuous WAL + daily full', '35 days PITR, 12 monthly', 'Weekly automated restore test'],
['ClickHouse', 'Daily incremental', '30 days', 'Monthly restore test'],
['Object storage', 'Versioning + cross-region replication', 'Per retention policy', 'Quarterly'],
['Configuration (IaC)', 'Every commit', 'Indefinite (Git)', 'Every deployment'],
['Secrets', 'Daily encrypted export', '90 days', 'Quarterly restore drill']
])}

Backup restoration is tested on a schedule and the test result is published internally.
An untested backup is a hypothesis, not a recovery plan.

## Compliance obligations

${table(['Framework', 'Status', 'Scope'], [
['SOC 2 Type II', 'Target: month 18', 'Full platform'],
['ISO 27001', 'Target: month 24', 'Full platform'],
['GDPR', 'Compliant by design', 'EU tenants'],
['DPDP Act 2023 (India)', 'Compliant by design', 'Indian tenants'],
['PCI-DSS', 'Supporting controls', 'Customer scope, not ours'],
['HIPAA', 'BAA available', 'Ultimate edition'],
['NIS2', 'Supporting controls', 'EU tenants']
])}
`}));

  console.log('  Volume 3 written');
}

/* ═════════════════════════ VOLUME 6 — DATABASE ═════════════════════════ */
export function volume6() {

  write('06_Database/01-database-design.md', doc({
    vol: 'Volume 6 — Database Design',
    title: 'Database Design',
    subtitle: 'Derived from the applied schema in the working codebase.',
    owner: 'Platform Architecture',
    body: `
## Design principles

${numbered([
'**Constraints over conventions.** If a rule matters, express it as a constraint. Separation of duties is a `CHECK`, not a code review comment.',
'**Row-level security is the isolation boundary.** Application code cannot be the only thing standing between tenants.',
'**Audit is append-only at the engine level.** Triggers refuse UPDATE and DELETE regardless of credential.',
'**History is automatic.** Configuration changes are captured by trigger, not by remembering to log them.',
'**Enums for closed sets.** If the set of valid values is known, the database should know it too.'
])}

## Schema organisation

All objects live in the \`citadel\` schema. The \`public\` schema is left empty
deliberately, so that a missing search path fails loudly rather than silently resolving
to the wrong table.

## Entity relationship overview

\`\`\`
tenant ──┬── principal ──┬── principal_membership
         │               ├── mfa_enrollment
         │               ├── access_role_assignment ── access_role ── access_role_rule
         │               └── admin_role_assignment ── admin_role ── admin_role_permission
         │                                                              └── permission
         ├── directory_source
         ├── setting_binding ── setting_definition
         │      └── setting_binding_history   (trigger-maintained)
         ├── policy_snapshot
         ├── site ── host_pool ── host ──┬── local_user ── provisioning_job
         │                               └── license_activation
         ├── application ── application_grant
         ├── device ── device_binding
         ├── session ──┬── session_summary
         │             ├── session_metric
         │             └── session_application
         ├── license ──┬── license_activation
         │             └── license_usage
         ├── subscription_plan ── invoice
         ├── threat_engine
         ├── threat_detection ── threat_response
         ├── behavior_baseline
         ├── ip_blocklist
         ├── audit_event ── audit_anchor       (hash-chained, append-only)
         ├── retention_policy
         ├── change_approval                   (four-eyes, self-approval blocked)
         └── support_computer ── support_session

Global reference (not tenant-scoped):
   permission · setting_definition · license_edition
   threat_signature · ip_reputation
\`\`\`

## Tables

${table(['#', 'Table'], SF.tables.map((t, i) => [i + 1, `\`${t}\``]))}

## Enumerated types

${table(['Type', 'Values'], SF.enums.map(e => [`\`${e[0]}\``, e[1]]))}

## Functions

${table(['Function', 'Purpose'], SF.funcs.map(f => {
  const purposes = {
    current_tenant: 'Reads the tenant GUC set per request; the basis of all RLS',
    current_principal: 'Reads the acting principal GUC',
    is_service_role: 'Identifies service-role callers that bypass RLS',
    fn_binding_history: 'Trigger function capturing every config change with before and after',
    eval_rule: 'Recursive JSON rule evaluator for dynamic role membership',
    effective_roles: 'Resolves static, group, rule-based and inherited roles for a principal',
    resolve_config: 'THE policy resolver — returns effective value plus full provenance chain',
    has_permission: 'Scope-aware admin permission check with deny-wins semantics',
    audit_append: 'Atomic hash-chained audit write, serialised per tenant by advisory lock',
    audit_verify: 'Walks the chain and reports the first broken sequence, if any',
    plan_local_user: 'Renders platform-correct commands for Windows, Linux or macOS',
    enqueue_provisioning: 'Queues a provisioning job with its rendered plan',
    ip_reputation_score: 'CIDR-containment lookup returning score, categories and sources',
    fuse_threat_score: 'Combines signature, reputation and behavioural scores with decisive floors',
    evaluate_threat: 'End-to-end threat evaluation returning verdict, severity and action',
    license_seat_usage: 'Current concurrent seat consumption against entitlement',
    license_check: 'Entitlement gate consulted before every session admission',
    local_user_password_age_days: 'Computed password age for rotation compliance'
  };
  return [`\`${f}()\``, purposes[f] ?? 'Supporting function'];
}))}

## Views

${table(['View', 'Purpose'], SF.views.map(v => [`\`${v}\``,
  v.includes('session') ? 'Live session grid with joined user, host and role names'
  : v.includes('local_user') ? 'Local account status with computed password age and rotation flags'
  : 'Reporting projection']))}

## Triggers

${table(['Trigger', 'Table', 'Purpose'], SF.trigs.map(t => [
  `\`${t}\``,
  t.includes('binding') ? 'setting_binding' : 'audit_event',
  t.includes('binding') ? 'Captures create, update and delete into history'
  : 'Refuses UPDATE and DELETE — append-only enforcement'
]))}

## The policy resolver

The single most important function in the schema. It answers "what value applies to this
person, on this device, in this country, on this operating system — and why?"

Precedence, lowest to highest:

${table(['Rank', 'Scope', 'Example'], [
['10', 'system', 'Estate-wide default'],
['20', 'access_role', 'Finance role tightens idle timeout'],
['30', 'group', 'Directory group override'],
['40', 'user', 'Individual exception'],
['50', 'device', 'Device-specific restriction'],
['60', 'network', 'Location-based rule']
])}

Two mechanisms modify plain precedence:

${bullets([
'**Locked bindings** — a binding marked `locked` cannot be overridden by any higher scope. This is how an estate-wide prohibition survives a role that tries to relax it.',
'**Merge strategies** — `override` takes the winner; `most_restrictive` takes the tightest value; `intersection` narrows list values down the chain; `union` widens them.'
])}

The function returns not just the winning value but the complete candidate chain with an
Applied flag, which is what powers the "why is this value set?" interface and the
point-in-time reconstruction.

## The audit chain

\`\`\`
hash(n) = sha256( hash(n-1) || canonical_payload(n) )
hash(0) = sha256( "0"×64 || canonical_payload(1) )
\`\`\`

${bullets([
'Sequence numbers are gapless per tenant, serialised by `pg_advisory_xact_lock`',
'`prev_hash` of event n equals `hash` of event n−1, verifiable independently',
'UPDATE and DELETE are refused by trigger with `insufficient_privilege`',
'Periodic anchors record a range hash, optionally KMS-signed and stored separately',
'`audit_verify()` walks the chain and returns the first broken sequence number'
])}

Deleting a single event breaks verification at that point. Editing one breaks it too.
This is the difference between logs and evidence.

## Row-level security

Every tenant-scoped table carries:

\`\`\`sql
create policy tenant_isolation on <table>
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());
\`\`\`

Child tables without their own \`tenant_id\` inherit isolation through an \`EXISTS\`
subquery against their parent. Global reference tables are readable by all and writable
only by the service role.

The tenant is established per request by \`set_config('citadel.tenant_id', …)\`. Because
this is a session variable read by the policy, **there is no application code path that
can bypass it** — including a bug in a route handler.

## Indexing strategy

${table(['Pattern', 'Index type', 'Example'], [
['Tenant + state filters', 'Partial B-tree', '`session_live_idx` on active sessions only'],
['Time-ordered reads', 'B-tree descending', '`audit_time_idx (tenant_id, ts desc)`'],
['JSON attribute search', 'GIN with jsonb_path_ops', '`principal_attr_gin` for dynamic role rules'],
['CIDR containment', 'GiST with inet_ops', '`ip_rep_cidr_idx` for reputation lookup'],
['Uniqueness with nullable columns', 'Unique on COALESCE expression', '`setting_binding_uq`'],
['Foreign key joins', 'B-tree on the FK column', '`session_user_time`']
])}

Total indexes in the applied schema: **${SF.idx.length}**.

## Partitioning and retention

${table(['Table', 'Strategy', 'Retention'], [
['audit_event', 'Range by month, per tenant in ClickHouse mirror', '7 years'],
['session_metric', 'Range by day', '90 days, downsampled'],
['setting_binding_history', 'Range by month', 'Indefinite — small and audit-relevant'],
['provisioning_job', 'Range by month', '1 year'],
['threat_detection', 'Range by month', '7 years'],
['license_usage', 'Range by month', '13 months']
])}
`}));

  write('06_Database/02-schema-reference.sql.md', doc({
    vol: 'Volume 6 — Database Design',
    title: 'Schema Reference — Applied DDL',
    subtitle: 'The normative schema, extracted from the working migrations.',
    owner: 'Platform Architecture',
    body: `
This is the applied schema. It is not illustrative — these migrations run against
PostgreSQL and are verified by 88 database tests.

${SF.files.map(f => `
## \`${f}\`

\`\`\`sql
${read(`supabase/migrations/${f}`).slice(0, 24000)}
\`\`\`
`).join('\n')}
`}));

  console.log('  Volume 6 written');
}

/* ═════════════════════════ VOLUME 7 — API DOCS ═════════════════════════ */
export function volume7() {
  const api = apiCatalogue();
  const byModule = {};
  for (const a of api) (byModule[a.module] ??= []).push(a);

  write('05_APIs/01-api-documentation.md', doc({
    vol: 'Volume 7 — API Documentation',
    title: 'API Documentation',
    subtitle: `${api.length} operations across ${Object.keys(byModule).length} modules.`,
    owner: 'Platform Architecture',
    body: `
## Design rules

${numbered([
'**Nothing is click-only.** Every console action has an API equivalent, verified in CI.',
'**The console is a client.** It uses the same public API any customer can use.',
'**Errors follow RFC 9457.** `application/problem+json`, always.',
'**Mutations are idempotent.** Every POST, PUT and PATCH accepts `Idempotency-Key`.',
'**Lists are cursor-paginated.** Offset pagination is prohibited; it breaks under concurrent writes.',
'**Every operation is audited.** No silent state changes.'
])}

## Base URLs

${table(['Environment', 'REST', 'GraphQL', 'Streaming'], [
['Production', '`https://api.citadel.io/v1`', '`https://api.citadel.io/graphql`', '`https://api.citadel.io/v1/stream`'],
['EU region', '`https://eu.api.citadel.io/v1`', '`https://eu.api.citadel.io/graphql`', '`https://eu.api.citadel.io/v1/stream`'],
['India region', '`https://in.api.citadel.io/v1`', '`https://in.api.citadel.io/graphql`', '`https://in.api.citadel.io/v1/stream`'],
['Sandbox', '`https://sandbox.api.citadel.io/v1`', '`https://sandbox.api.citadel.io/graphql`', '—']
])}

## Authentication

\`\`\`http
Authorization: Bearer <token>
X-Tenant-Id: <tenant-uuid>
Idempotency-Key: <uuid>          # required on mutations
\`\`\`

${table(['Token type', 'Prefix', 'Obtained from', 'Scope'], [
['User JWT', 'eyJ…', 'OIDC provider', 'Caller permissions'],
['Personal access token', '`ctdl_pat_`', 'Console → Settings → API', 'Explicit scope list'],
['Service token', '`ctdl_svc_`', 'Console → Agents', 'Agent operations only'],
['Partner JWT', 'eyJ…', 'Partner JWKS', 'Partner tenants only']
])}

## Versioning

${bullets([
'Major version in the path (`/v1`). Breaking changes require a new major version.',
'Additive changes ship within a major version without notice.',
'A deprecated major version is supported for **24 months** after its successor ships.',
'Deprecation is signalled by the `Sunset` header and in the changelog.'
])}

## Rate limits

Returned on every response:

\`\`\`http
RateLimit-Limit: 6000
RateLimit-Remaining: 5847
RateLimit-Reset: 1753776000
\`\`\`

Exceeding the limit returns **429** with \`Retry-After\`.

## Error format

\`\`\`json
{
  "type": "https://citadel.io/errors/forbidden",
  "title": "forbidden",
  "status": 403,
  "detail": "missing permission policy.write",
  "instance": "/v1/settings/bindings",
  "correlation_id": "req-7781"
}
\`\`\`

## Error codes

${table(['Status', 'Title', 'Meaning', 'Retry?'], [
['400', 'validation_error', 'Request body or parameters invalid', 'No — fix the request'],
['401', 'unauthorized', 'Missing or invalid credential', 'No — reauthenticate'],
['402', 'license_denied', 'No entitlement for this module or seats exhausted', 'No — commercial action needed'],
['403', 'forbidden', 'Authenticated but lacking permission', 'No — the denial is audited'],
['403', 'separation_of_duties', 'Cannot approve your own request', 'No — a different approver is required'],
['404', 'not_found', 'Resource does not exist or is out of tenant scope', 'No'],
['409', 'conflict', 'State conflict, for example an already-decided approval', 'No — re-read state'],
['422', 'policy_conflict', 'Two bindings at equal precedence disagree', 'No — resolve explicitly'],
['429', 'rate_limited', 'Rate limit exceeded', 'Yes — honour Retry-After'],
['500', 'internal_error', 'Unexpected failure', 'Yes with backoff'],
['503', 'service_degraded', 'A dependency is unavailable', 'Yes with backoff']
])}

## Operations by module

${Object.entries(byModule).map(([mod, ops]) => `
### ${mod}

${table(['Method', 'Path', 'Summary'], ops.map(o => [o.method, `\`${o.path}\``, o.summary]))}
`).join('\n')}

## The differentiating endpoints

Three operations have no equivalent in competing products. They are the API expression of
the platform's core thesis.

### Effective configuration with provenance

\`\`\`http
GET /v1/settings/effective?principal={id}&os=linux&country=IN
\`\`\`

Returns every setting's winning value **and the full candidate chain** showing which
scopes were considered, which was applied, and why.

\`\`\`json
{
  "applied_roles": [
    { "role_name": "Finance", "priority": 200, "via": "rule" },
    { "role_name": "Base-User", "priority": 100, "via": "inherited" }
  ],
  "settings": {
    "session.idle_timeout_min": {
      "value": 15,
      "from": { "scope": "access_role" },
      "locked": false,
      "merge_strategy": "most_restrictive",
      "chain": [
        { "scope": "system",      "value": 30, "applied": false },
        { "scope": "access_role", "value": 30, "applied": false },
        { "scope": "access_role", "value": 15, "applied": true  }
      ]
    }
  }
}
\`\`\`

### Policy simulation with blast radius

\`\`\`http
POST /v1/settings/simulate
\`\`\`

Applies proposed changes inside a savepoint, measures the effect, then rolls back.
Returns the verdict, the diff and the impact — **before** anything is committed.

\`\`\`json
{
  "outcome": "denied",
  "denied_by": "security.allowed_countries",
  "diff": [{ "key": "security.allowed_countries", "before": ["IN","AE"], "after": ["IN"] }],
  "impact": { "users_affected": 34, "active_sessions_that_would_break": 3 }
}
\`\`\`

### Point-in-time configuration reconstruction

\`\`\`http
GET /v1/policy/as-of?at=2026-03-14T10:00:00Z
\`\`\`

Reconstructs the exact effective configuration at a past instant from the automatically
maintained history table. This is what answers "prove this contractor could not download
files on 14 March."

## Webhooks

${table(['Property', 'Value'], [
['Signature', 'HMAC-SHA256 in `X-Citadel-Signature`'],
['Delivery', 'At-least-once with exponential backoff'],
['Retry schedule', '0s, 30s, 2m, 10m, 1h, 6h — then dead-letter'],
['Replay', '`POST /v1/webhooks/{id}/replay`'],
['Timeout', '10 seconds'],
['Subscribable', 'Any event category or specific action']
])}

## SDKs

${table(['Language', 'Package', 'Status'], [
['TypeScript / JavaScript', '`@citadel/sdk`', 'GA'],
['Python', '`citadel-sdk`', 'GA'],
['Go', '`github.com/citadel-io/go-sdk`', 'GA'],
['PowerShell', '`Citadel`', 'GA'],
['Terraform', '`citadel-io/citadel`', 'GA'],
['Java', '`io.citadel:sdk`', 'Planned'],
['C#', '`Citadel.Sdk`', 'Planned']
])}
`}));

  console.log('  Volume 7 written');
}

/* ════════════════════════ VOLUME 8 — SECURITY ══════════════════════════ */
export function volume8() {
  const perms = permissionCatalogue();
  const crit = perms.filter(p => p.risk === 'critical');
  const sens = perms.filter(p => p.risk === 'sensitive');

  write('09_Security/01-security-architecture.md', doc({
    vol: 'Volume 8 — Security Architecture',
    title: 'Security Architecture',
    owner: 'Security Engineering',
    body: `
## Security posture

We hold ourselves to the standard we sell. Every control CITADEL provides to customers is
applied to CITADEL's own infrastructure, and our own audit chain is subject to the same
verification we offer them.

## Zero trust implementation

${table(['Principle', 'Implementation'], [
['Never trust, always verify', 'Every request authenticates; no network position grants access'],
['Least privilege', 'Two-axis RBAC with scoped delegation; JIT elevation with automatic expiry'],
['Assume breach', 'Tenant isolation at the database layer; blast radius limited by scope'],
['Verify explicitly', 'Device trust, geography, risk score and time all evaluated at admission'],
['Continuous evaluation', 'Risk is re-scored mid-session, not only at logon'],
['Micro-segmentation', 'Service-to-service mTLS with explicit allow-lists']
])}

## Encryption

${table(['State', 'Algorithm', 'Key management', 'Rotation'], [
['In transit (external)', 'TLS 1.3, TLS 1.2 minimum', 'ACME-managed certificates', '90 days'],
['In transit (internal)', 'mTLS 1.3', 'Internal CA with SPIFFE identities', '24 hours'],
['At rest (database)', 'AES-256-GCM', 'Cloud KMS, per-tenant DEK', 'Annual'],
['At rest (objects)', 'AES-256-GCM (SSE-KMS)', 'Cloud KMS', 'Annual'],
['Backups', 'AES-256-GCM', 'Separate KMS key, separate credential', 'Annual'],
['Secrets', 'AES-256-GCM', 'Vault with transit engine', '90 days'],
['Agent-to-cloud', 'TLS 1.3 with certificate pinning', 'Per-agent certificate', '1 year'],
['Vaulted credentials', 'AES-256-GCM, envelope encrypted', 'Per-tenant KEK in HSM', 'On access policy']
])}

Post-quantum readiness: hybrid X25519+Kyber768 key agreement is planned for the agent
channel in Phase 5, ahead of any regulatory requirement.

## Authentication and identity

${table(['Control', 'Implementation'], [
['Multi-factor', 'TOTP, WebAuthn/FIDO2, push, SMS, email — WebAuthn preferred'],
['Passwordless', 'FIDO2 passkeys and Windows Hello supported'],
['Single sign-on', 'SAML 2.0 and OIDC against any compliant provider'],
['Session management', '8-hour idle, 24-hour absolute, revocable centrally'],
['Privileged access', 'JIT elevation only; standing admin rights prohibited by default'],
['Service accounts', 'Human owner mandatory, documented rotation, vault-held credentials'],
['Brute force', 'Exponential backoff, account lockout, source blocking']
])}

## Permission catalogue

${perms.length} permissions across ${MODULES.length} modules.

${table(['Risk class', 'Count', 'Enforcement'], [
['normal', perms.filter(p => p.risk === 'normal').length, 'Permission check'],
['sensitive', sens.length, 'Permission check plus prominent audit'],
['critical', crit.length, 'Permission check, four-eyes approval, durable audit']
])}

### Critical permissions

These cannot execute inline under any circumstance. Requesting one returns HTTP 202 and
queues for a second approver.

${table(['Permission', 'Module', 'Description'], crit.map(p => [`\`${p.key}\``, p.module, p.description]))}

## Secrets management

${table(['Secret type', 'Storage', 'Access pattern'], [
['Database credentials', 'Vault dynamic secrets', 'Short-lived, per-service'],
['API signing keys', 'Cloud KMS', 'Sign-only; key material never exported'],
['Customer vaulted credentials', 'Envelope-encrypted, per-tenant KEK', 'Zero-knowledge — retrieved by the host, never shown in the UI'],
['Agent certificates', 'Internal CA', 'Issued at enrolment, auto-renewed'],
['Third-party API keys', 'Vault static secrets', 'Rotated on schedule'],
['Code signing keys', 'HSM', 'Never leaves the HSM; CI signs via API']
])}

Local account passwords generated by the platform are **never returned by the API and
never stored in the database**. The database holds a vault reference; the plaintext is
substituted on the host at execution time and exists nowhere else.

## Audit and tamper protection

${bullets([
'Every event is hash-chained to its predecessor',
'UPDATE and DELETE on the audit table are refused by trigger, regardless of credential',
'Periodic range anchors are KMS-signed and stored on separate infrastructure',
'`audit_verify()` independently walks the chain and reports the first break',
'Security denials are written **durably** — they survive the transaction rollback that a 403 causes',
'Reading the audit log is itself an audited event',
'Legal hold overrides all retention'
])}

### The durable audit problem

A 403 aborts the request transaction. Any audit row written during that request rolls
back with it — meaning the events that matter most (permission denials, geo blocks, risk
terminations) silently vanish. This was a real defect found by our own test suite.

The fix: events marked \`durable\` are buffered and committed on a **separate
transaction** after the request unwinds. This is not an optimisation; it is a correctness
requirement for an audit system.

## Agent security

${table(['Control', 'Windows', 'Linux', 'macOS'], [
['Code signing', 'Authenticode EV', 'GPG-signed packages', 'Apple Developer ID + notarisation'],
['Self-protection', 'PPL, driver protection, registry ACL', 'Immutable attributes, systemd hardening', 'SIP-aware, TCC-compliant'],
['Tamper detection', 'Service, file and registry monitoring', 'File integrity and unit monitoring', 'File integrity and LaunchDaemon monitoring'],
['Update verification', 'Signature check before load', 'Package signature verification', 'Notarisation check'],
['Least privilege', 'LocalSystem with restricted token', 'systemd NoNewPrivileges, ProtectSystem=strict', 'Minimal TCC grants'],
['Secure channel', 'mTLS with pinning', 'mTLS with pinning', 'mTLS with pinning']
])}

## Supply chain security

${numbered([
'**SBOM generated for every build** and published with each release',
'**Dependency scanning** on every commit; critical vulnerabilities block the merge',
'**Reproducible builds** — the same commit produces a byte-identical artefact',
'**Signed commits required** on protected branches',
'**Two-person review** on all changes to the core, agents and CI configuration',
'**Isolated build environment** with no network access during compilation',
'**Artefact signing** with HSM-held keys; verification is mandatory at deployment',
'**Base image pinning** by digest, never by tag'
])}

## Threat model summary

${table(['Threat', 'STRIDE', 'Mitigation', 'Residual'], [
['Tenant data leakage', 'Information disclosure', 'RLS at the database; tested in CI on every build', 'Low'],
['Privilege escalation via role grant', 'Elevation', 'Deny-wins RBAC; self-delegation blocked by constraint', 'Low'],
['Audit tampering', 'Repudiation', 'Hash chain, append-only triggers, external anchors', 'Very low'],
['Agent compromise', 'Tampering', 'Self-protection, signed updates, mTLS', 'Medium'],
['Malicious insider (our staff)', 'All', 'Scoped access, four-eyes on critical, all access audited', 'Medium'],
['Supply chain compromise', 'Tampering', 'SBOM, signing, reproducible builds, isolated CI', 'Medium'],
['Credential theft', 'Spoofing', 'MFA, passwordless, JIT, continuous risk evaluation', 'Low'],
['Prompt injection into the Copilot', 'Tampering', 'Input sanitisation, guardrails, permission inheritance, no autonomous action', 'Medium'],
['Denial of service', 'DoS', 'Rate limiting, per-tenant quotas, autoscaling', 'Low'],
['Ransomware on our infrastructure', 'Tampering', 'Immutable backups, Object Lock, separate credentials', 'Low']
])}

Residual risk is stated honestly. "Medium" means we have controls but would not claim the
threat is eliminated.

## Security testing

${table(['Activity', 'Frequency', 'Scope'], [
['SAST', 'Every commit', 'All code'],
['Dependency scan', 'Every commit plus daily', 'All dependencies'],
['DAST', 'Every release candidate', 'API and console'],
['Container scan', 'Every build', 'All images'],
['IaC scan', 'Every commit', 'Terraform and Helm'],
['Penetration test', 'Annual plus major releases', 'Full platform'],
['Red team exercise', 'Annual', 'Full platform plus corporate'],
['Bug bounty', 'Continuous', 'Production platform'],
['Tenant isolation test', 'Every build', 'RLS boundary — automated']
])}
`}));

  console.log('  Volume 8 written');
}

export { SF };
