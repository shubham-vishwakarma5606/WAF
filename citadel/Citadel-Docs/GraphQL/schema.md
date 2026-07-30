---
title: "GraphQL Schema"
volume: "Volume 7 — API Documentation"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# GraphQL Schema

| | |
|---|---|
| **Volume** | Volume 7 — API Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Purpose

GraphQL serves the console's composite reads — views that would otherwise require six REST
round trips. REST remains the primary API for automation and integration.

## Schema

```graphql
scalar DateTime
scalar JSON
scalar UUID

type Query {
  sessions(tenant: UUID!, state: SessionState, first: Int, after: String): SessionConnection!
  session(id: UUID!): Session
  principal(id: UUID!): Principal
  effectiveConfig(principal: UUID!, os: OsFamily, country: String): EffectiveConfig!
  detections(severity: Severity, engine: Engine, first: Int): DetectionConnection!
  incidents(state: IncidentState, first: Int): IncidentConnection!
  hosts(os: OsFamily): [Host!]!
  localUsers(host: String, os: OsFamily): [LocalUser!]!
  tenants: [Tenant!]!
  auditEvents(category: String, from: DateTime, first: Int): AuditConnection!
}

type Subscription {
  sessionMetrics(tenant: UUID!): SessionMetric!
  detectionRaised(tenant: UUID!, minSeverity: Severity): Detection!
  approvalRequested(tenant: UUID!): Approval!
}

type Session {
  id: UUID!
  user: Principal!
  host: Host
  pool: String
  state: SessionState!
  clientKind: String!
  source: Source!
  startedAt: DateTime!
  durationSeconds: Int!
  riskScore: Int
  appliedRoles: [AccessRole!]!
  effectiveConfig: JSON!        # captured at admission — historical proof
  metrics: SessionMetric
  foregroundApp: String
}

type EffectiveConfig {
  principal: UUID!
  appliedRoles: [AppliedRole!]!
  settings: JSON!               # key → { value, from, locked, chain }
}

type AppliedRole {
  roleId: UUID!
  roleName: String!
  priority: Int!
  via: RoleDerivation!          # assignment | group | rule | inherited
}

type Detection {
  id: UUID!
  engine: Engine!
  severity: Severity!
  name: String!
  confidence: Int!
  fusedScore: Int!
  signals: JSON!
  mitre: [String!]!
  autoAction: String
  state: DetectionState!
  detectedAt: DateTime!
}

type LocalUser {
  id: UUID!
  username: String!
  hostname: String!
  osFamily: OsFamily!
  primaryGroup: String!
  accessRole: AccessRole
  mfaRequired: Boolean!
  passwordAgeDays: Int
  rotationOverdue: Boolean!
  expiresOn: String
  state: LocalUserState!
}

enum OsFamily { WINDOWS LINUX MACOS }
enum SessionState { CONNECTING ACTIVE DISCONNECTED ENDED }
enum Severity { LOW MEDIUM HIGH CRITICAL }
enum Engine { SIGNATURE IPREP BEHAVIORAL FUSION }
enum RoleDerivation { ASSIGNMENT GROUP RULE INHERITED }
enum DetectionState { OPEN MONITORING CONTAINED BLOCKED RESOLVED FALSE_POSITIVE }
enum LocalUserState { PENDING ENABLED DISABLED LOCKED DELETED }
enum IncidentState { NEW TRIAGING CONTAINED RESOLVED CLOSED }
```

## Example: the live console query

```graphql
query LiveConsole($tenant: UUID!) {
  sessions(tenant: $tenant, state: ACTIVE, first: 100) {
    edges { node {
      id startedAt durationSeconds riskScore
      user { displayName upn }
      source { ip country city deviceTrust }
      host { hostname osFamily }
      appliedRoles { roleName via }
      metrics { rttMs fps cpuPct dexScore }
    } }
    aggregate { total byCountry { country count } byRisk { bucket count } }
  }
}
```

## Constraints

- Query depth limited to 8
- Query complexity budget enforced per edition
- Introspection disabled in production
- Every resolver applies the same permission checks as its REST equivalent
- Subscriptions require an active session; they do not extend it

