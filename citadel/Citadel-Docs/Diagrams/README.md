---
title: "Architecture Diagrams"
volume: "Diagrams"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Architecture Diagrams

| | |
|---|---|
| **Volume** | Diagrams |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Convention

Diagrams are Mermaid source in Markdown so they version-control and diff properly.
Exported images are generated, never hand-edited.

## Context diagram

```mermaid
graph TB
  U[Administrators & Analysts] --> C[Console]
  A[Automation / Terraform] --> API[API Gateway]
  C --> API
  AG[Host Agents<br/>Windows · Linux · macOS] --> API
  API --> CORE[Platform Core<br/>Identity · Policy · Audit · Licence]
  CORE --> PG[(PostgreSQL)]
  CORE --> CH[(ClickHouse)]
  CORE --> K[Kafka]
  CORE --> MOD[Module Services]
  MOD --> PG
  MOD --> CH
  CORE --> S3[(Object Storage)]
  API --> SIEM[Customer SIEM]
```

## Session admission sequence

```mermaid
sequenceDiagram
  participant U as User
  participant API
  participant L as Licence
  participant P as Policy
  participant T as Threat
  participant A as Audit
  U->>API: POST /v1/sessions
  API->>L: license_check(tenant, 'access')
  L-->>API: allowed
  API->>P: resolve_config(tenant, principal, os, country)
  P-->>API: effective config + provenance
  API->>API: geo gate from resolved policy
  API->>T: evaluate_threat(signals, source_ip)
  T-->>API: fused score + action
  alt terminate
    API->>A: emit(security.session_terminated_by_risk, durable)
    API-->>U: 403 risk_blocked
  else allow
    API->>API: create session, store effective config
    API->>A: emit(session.started)
    API-->>U: 201 session
  end
```

## Policy resolution

```mermaid
graph LR
  S[system<br/>rank 10] --> R[access_role<br/>rank 20]
  R --> G[group<br/>rank 30]
  G --> U[user<br/>rank 40]
  U --> D[device<br/>rank 50]
  D --> N[network<br/>rank 60]
  N --> W{winner}
  L[locked binding] -.blocks.-> W
  M[merge strategy<br/>most_restrictive<br/>intersection] -.modifies.-> W
  W --> O[value + full chain]
```

## Cross-platform provisioning

```mermaid
graph TB
  API[POST /v1/local-users] --> PL[plan_local_user]
  PL --> W["Windows<br/>New-LocalUser<br/>Add-LocalGroupMember"]
  PL --> L["Linux<br/>useradd · chpasswd · chage"]
  PL --> M["macOS<br/>dscl ×6 · createhomedir<br/>dseditgroup"]
  W --> Q[provisioning_job]
  L --> Q
  M --> Q
  Q --> AG[Agent polls]
  AG --> EX[Execute with vault secret]
  EX --> RP[Report result]
  RP --> AU[audit event]
```

## Audit chain

```mermaid
graph LR
  G["genesis<br/>prev=0×64"] --> E1[seq 1]
  E1 --> E2[seq 2]
  E2 --> E3[seq 3]
  E3 --> AN["anchor<br/>KMS signed"]
  AN --> E4[seq 4]
  X[UPDATE / DELETE] -.refused by trigger.-> E2
```

