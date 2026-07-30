---
title: "API Documentation"
volume: "Volume 7 — API Documentation"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# API Documentation

> 138 operations across 21 modules.

| | |
|---|---|
| **Volume** | Volume 7 — API Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Design rules

1. **Nothing is click-only.** Every console action has an API equivalent, verified in CI.
2. **The console is a client.** It uses the same public API any customer can use.
3. **Errors follow RFC 9457.** `application/problem+json`, always.
4. **Mutations are idempotent.** Every POST, PUT and PATCH accepts `Idempotency-Key`.
5. **Lists are cursor-paginated.** Offset pagination is prohibited; it breaks under concurrent writes.
6. **Every operation is audited.** No silent state changes.

## Base URLs

| Environment | REST | GraphQL | Streaming |
| --- | --- | --- | --- |
| Production | `https://api.citadel.io/v1` | `https://api.citadel.io/graphql` | `https://api.citadel.io/v1/stream` |
| EU region | `https://eu.api.citadel.io/v1` | `https://eu.api.citadel.io/graphql` | `https://eu.api.citadel.io/v1/stream` |
| India region | `https://in.api.citadel.io/v1` | `https://in.api.citadel.io/graphql` | `https://in.api.citadel.io/v1/stream` |
| Sandbox | `https://sandbox.api.citadel.io/v1` | `https://sandbox.api.citadel.io/graphql` | — |

## Authentication

```http
Authorization: Bearer <token>
X-Tenant-Id: <tenant-uuid>
Idempotency-Key: <uuid>          # required on mutations
```

| Token type | Prefix | Obtained from | Scope |
| --- | --- | --- | --- |
| User JWT | eyJ… | OIDC provider | Caller permissions |
| Personal access token | `ctdl_pat_` | Console → Settings → API | Explicit scope list |
| Service token | `ctdl_svc_` | Console → Agents | Agent operations only |
| Partner JWT | eyJ… | Partner JWKS | Partner tenants only |

## Versioning

- Major version in the path (`/v1`). Breaking changes require a new major version.
- Additive changes ship within a major version without notice.
- A deprecated major version is supported for **24 months** after its successor ships.
- Deprecation is signalled by the `Sunset` header and in the changelog.

## Rate limits

Returned on every response:

```http
RateLimit-Limit: 6000
RateLimit-Remaining: 5847
RateLimit-Reset: 1753776000
```

Exceeding the limit returns **429** with `Retry-After`.

## Error format

```json
{
  "type": "https://citadel.io/errors/forbidden",
  "title": "forbidden",
  "status": 403,
  "detail": "missing permission policy.write",
  "instance": "/v1/settings/bindings",
  "correlation_id": "req-7781"
}
```

## Error codes

| Status | Title | Meaning | Retry? |
| --- | --- | --- | --- |
| 400 | validation_error | Request body or parameters invalid | No — fix the request |
| 401 | unauthorized | Missing or invalid credential | No — reauthenticate |
| 402 | license_denied | No entitlement for this module or seats exhausted | No — commercial action needed |
| 403 | forbidden | Authenticated but lacking permission | No — the denial is audited |
| 403 | separation_of_duties | Cannot approve your own request | No — a different approver is required |
| 404 | not_found | Resource does not exist or is out of tenant scope | No |
| 409 | conflict | State conflict, for example an already-decided approval | No — re-read state |
| 422 | policy_conflict | Two bindings at equal precedence disagree | No — resolve explicitly |
| 429 | rate_limited | Rate limit exceeded | Yes — honour Retry-After |
| 500 | internal_error | Unexpected failure | Yes with backoff |
| 503 | service_degraded | A dependency is unavailable | Yes with backoff |

## Operations by module


### Endpoint Security

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/endpoints` | List endpoints with posture and filters |
| GET | `/v1/endpoints/{id}` | Endpoint detail including engine states |
| POST | `/v1/endpoints/{id}/scan` | Trigger an on-demand scan |
| POST | `/v1/endpoints/{id}/isolate` | Isolate the host |
| POST | `/v1/endpoints/{id}/release` | Release from isolation |
| GET | `/v1/endpoints/policies` | List protection policies |
| PUT | `/v1/endpoints/policies/{id}` | Update a protection policy |
| GET | `/v1/quarantine` | List quarantined items |
| POST | `/v1/quarantine/{id}/restore` | Restore a quarantined item |
| POST | `/v1/endpoints/exclusions` | Create a time-bounded exclusion |
| GET | `/v1/fleet` | Agent fleet inventory — every host with the agent installed |
| GET | `/v1/fleet/summary` | Fleet rollup: deployed, online, silent, version spread |
| GET | `/v1/fleet/versions` | Agent version spread, to surface an upgrade backlog |
| GET | `/v1/fleet/{id}` | One machine: platform, agent, jobs, scans, audit trail |
| POST | `/v1/fleet/{id}/retire` | Retire a host and revoke its agent (four-eyes) |


### AI Antivirus

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/ai/models` | List model versions and ring assignment |
| POST | `/v1/ai/models/{id}/promote` | Promote a model to the next ring |
| POST | `/v1/ai/models/{id}/rollback` | Roll back to a prior version |
| GET | `/v1/ai/verdicts/{id}` | Verdict detail with feature attribution |
| POST | `/v1/ai/feedback` | Submit false-positive feedback |
| GET | `/v1/ai/metrics` | Precision, recall and FP rate by version |


### Endpoint Detection & Response

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/edr/detections` | List detections with filters |
| GET | `/v1/edr/detections/{id}` | Detection detail with ATT&CK mapping |
| POST | `/v1/edr/hunt` | Execute a telemetry search |
| GET | `/v1/edr/process-tree/{pid}` | Process ancestry for a detection |
| POST | `/v1/edr/respond/kill` | Kill a process |
| POST | `/v1/edr/respond/isolate` | Isolate a host |
| POST | `/v1/edr/shell` | Open a remote shell session |
| GET | `/v1/edr/rules` | List detection rules |
| POST | `/v1/edr/rules/backtest` | Backtest a rule against history |


### Extended Detection & Response

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/xdr/incidents` | List incidents |
| GET | `/v1/xdr/incidents/{id}` | Incident with attack chain and members |
| POST | `/v1/xdr/incidents/{id}/close` | Close with disposition |
| POST | `/v1/xdr/incidents/{id}/respond` | Cross-domain containment |
| GET | `/v1/xdr/entities/{id}` | Resolved entity and its appearances |
| GET | `/v1/xdr/connectors` | Connector inventory and health |


### SIEM

| Method | Path | Summary |
| --- | --- | --- |
| POST | `/v1/siem/search` | Execute a query |
| GET | `/v1/siem/sources` | List sources with health |
| POST | `/v1/siem/sources` | Onboard a source |
| POST | `/v1/siem/parsers/test` | Test a parser against samples |
| GET | `/v1/siem/rules` | List correlation rules |
| POST | `/v1/siem/legalhold` | Apply a legal hold |
| GET | `/v1/siem/retention` | Retention configuration and usage |


### SOAR

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/soar/playbooks` | List playbooks |
| POST | `/v1/soar/playbooks` | Create a playbook |
| POST | `/v1/soar/playbooks/{id}/execute` | Execute (live or dry-run) |
| GET | `/v1/soar/executions/{id}` | Execution detail with step timeline |
| POST | `/v1/soar/approvals/{id}/approve` | Approve a paused step |
| GET | `/v1/soar/actions` | Action library |


### SOC Operations

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/soc/cases` | List cases |
| POST | `/v1/soc/cases/{id}/assign` | Assign ownership |
| POST | `/v1/soc/cases/{id}/notes` | Append a note |
| POST | `/v1/soc/cases/{id}/escalate` | Escalate a case |
| POST | `/v1/soc/handover` | Initiate a shift handover |
| GET | `/v1/soc/sla` | SLA configuration and attainment |


### Cloud Security (CSPM/CWPP)

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/cloud/findings` | List posture findings |
| GET | `/v1/cloud/accounts` | Connected accounts and coverage |
| POST | `/v1/cloud/accounts` | Connect an account |
| POST | `/v1/cloud/findings/{id}/remediate` | Execute remediation |
| POST | `/v1/cloud/findings/{id}/suppress` | Suppress with justification |
| GET | `/v1/cloud/benchmarks/{framework}` | Compliance status |
| POST | `/v1/cloud/iac/scan` | Scan an IaC template |


### Identity Security

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/principals` | List principals |
| GET | `/v1/principals/{id}/roles` | Effective roles with derivation reason |
| POST | `/v1/access-roles` | Create an entitlement role |
| POST | `/v1/access-roles/{id}/members` | Assign, optionally time-bounded |
| GET | `/v1/me/permissions` | Caller effective permissions |
| POST | `/v1/identity/elevate` | Request JIT elevation |
| GET | `/v1/identity/reviews` | Access review campaigns |
| POST | `/v1/identity/vault/retrieve` | Retrieve a vaulted credential |


### Patch Management

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/patches` | Patch catalogue |
| POST | `/v1/patches/{id}/approve` | Approve for deployment |
| POST | `/v1/patches/{id}/deploy` | Deploy to a ring |
| POST | `/v1/patches/{id}/rollback` | Roll back |
| GET | `/v1/patches/compliance` | Compliance posture |
| GET | `/v1/patches/rings` | Ring configuration |


### Vulnerability Management

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/vulnerabilities` | Risk-ranked findings |
| GET | `/v1/vulnerabilities/{id}` | Finding detail with remediation path |
| POST | `/v1/vulnerabilities/{id}/accept` | Record accepted risk |
| POST | `/v1/vulnerabilities/scan` | Trigger assessment |
| GET | `/v1/vulnerabilities/sbom/{hostId}` | Host SBOM |
| GET | `/v1/vulnerabilities/sla` | SLA attainment |


### Mobile Device Management

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/mdm/devices` | Device inventory |
| POST | `/v1/mdm/devices/{id}/wipe` | Selective or full wipe |
| GET | `/v1/mdm/profiles` | Configuration profiles |
| POST | `/v1/mdm/profiles/{id}/assign` | Assign a profile |
| GET | `/v1/mdm/compliance` | Compliance state summary |
| POST | `/v1/mdm/apps/{id}/deploy` | Deploy a managed application |


### Remote Access

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/sessions` | List sessions |
| POST | `/v1/sessions` | Broker a new session |
| POST | `/v1/sessions/{id}/disconnect` | Disconnect |
| POST | `/v1/sessions/{id}/shadow` | Shadow a session |
| GET | `/v1/settings/effective` | Effective configuration with provenance |
| POST | `/v1/settings/simulate` | Simulate a policy change |
| GET | `/v1/policy/as-of` | Historical configuration reconstruction |
| POST | `/v1/local-users` | Provision a local account on any platform |
| POST | `/v1/local-users/plan` | Preview platform-specific commands |
| GET | `/v1/hosts` | Host inventory |


### Device Control

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/device-control/policies` | List policies |
| PUT | `/v1/device-control/policies/{id}` | Update a policy |
| GET | `/v1/device-control/allowlist` | Allow-listed devices |
| POST | `/v1/device-control/exceptions` | Grant a temporary exception |
| GET | `/v1/device-control/activity` | Insertion and transfer log |


### Browser Security

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/browser/policy` | Browser policy |
| PUT | `/v1/browser/policy` | Update policy |
| GET | `/v1/browser/extensions` | Extension inventory |
| POST | `/v1/browser/extensions/{id}/approve` | Approve an extension |
| GET | `/v1/browser/activity` | Browser security activity |


### Web Control

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/web/policy` | Web policy |
| PUT | `/v1/web/policy` | Update policy |
| GET | `/v1/web/categories` | Category taxonomy |
| POST | `/v1/web/appeals` | Submit a category appeal |
| GET | `/v1/web/shadow-it` | Discovered cloud applications |


### Web Application Firewall

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/waf/applications` | Protected applications |
| GET | `/v1/waf/rules` | Rule sets |
| POST | `/v1/waf/rules` | Create a custom rule |
| POST | `/v1/waf/virtual-patches` | Create a virtual patch |
| GET | `/v1/waf/events` | WAF event log |


### Reporting

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/reports/templates` | Template library |
| POST | `/v1/reports/generate` | Generate a report |
| GET | `/v1/reports/history` | Generated report history |
| POST | `/v1/reports/schedule` | Create a schedule |
| GET | `/v1/reports/metrics` | Metric definition catalogue |


### Dashboard

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/dashboards` | List accessible dashboards |
| POST | `/v1/dashboards` | Create a dashboard |
| GET | `/v1/dashboards/{id}/data` | Widget data payload |
| GET | `/v1/stream/dashboard` | Live update stream |


### Threat Intelligence

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/intel/indicators` | Search indicators |
| POST | `/v1/intel/indicators` | Submit an indicator |
| GET | `/v1/intel/sources` | Source inventory and health |
| POST | `/v1/intel/retrohunt` | Execute a retro-hunt |
| GET | `/v1/intel/adversaries` | Adversary profiles |
| POST | `/v1/intel/allowlist` | Add an organisational asset |


### AI Copilot

| Method | Path | Summary |
| --- | --- | --- |
| POST | `/v1/copilot/query` | Submit a natural-language query |
| POST | `/v1/copilot/summarise` | Summarise an incident or case |
| POST | `/v1/copilot/generate/playbook` | Draft a playbook |
| GET | `/v1/copilot/history` | Prompt and response history |
| PUT | `/v1/copilot/settings` | Model and guardrail configuration |


## The differentiating endpoints

Three operations have no equivalent in competing products. They are the API expression of
the platform's core thesis.

### Effective configuration with provenance

```http
GET /v1/settings/effective?principal={id}&os=linux&country=IN
```

Returns every setting's winning value **and the full candidate chain** showing which
scopes were considered, which was applied, and why.

```json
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
```

### Policy simulation with blast radius

```http
POST /v1/settings/simulate
```

Applies proposed changes inside a savepoint, measures the effect, then rolls back.
Returns the verdict, the diff and the impact — **before** anything is committed.

```json
{
  "outcome": "denied",
  "denied_by": "security.allowed_countries",
  "diff": [{ "key": "security.allowed_countries", "before": ["IN","AE"], "after": ["IN"] }],
  "impact": { "users_affected": 34, "active_sessions_that_would_break": 3 }
}
```

### Point-in-time configuration reconstruction

```http
GET /v1/policy/as-of?at=2026-03-14T10:00:00Z
```

Reconstructs the exact effective configuration at a past instant from the automatically
maintained history table. This is what answers "prove this contractor could not download
files on 14 March."

## Webhooks

| Property | Value |
| --- | --- |
| Signature | HMAC-SHA256 in `X-Citadel-Signature` |
| Delivery | At-least-once with exponential backoff |
| Retry schedule | 0s, 30s, 2m, 10m, 1h, 6h — then dead-letter |
| Replay | `POST /v1/webhooks/{id}/replay` |
| Timeout | 10 seconds |
| Subscribable | Any event category or specific action |

## SDKs

| Language | Package | Status |
| --- | --- | --- |
| TypeScript / JavaScript | `@citadel/sdk` | GA |
| Python | `citadel-sdk` | GA |
| Go | `github.com/citadel-io/go-sdk` | GA |
| PowerShell | `Citadel` | GA |
| Terraform | `citadel-io/citadel` | GA |
| Java | `io.citadel:sdk` | Planned |
| C# | `Citadel.Sdk` | Planned |

