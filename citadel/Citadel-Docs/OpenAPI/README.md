---
title: "OpenAPI Specification"
volume: "Volume 7 — API Documentation"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# OpenAPI Specification

| | |
|---|---|
| **Volume** | Volume 7 — API Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Files

| File | Format | Contents |
| --- | --- | --- |
| `citadel-v1.json` | OpenAPI 3.1 | 317 paths, 351 operations, 8 schemas |

## Validation

```bash
npx @redocly/cli lint OpenAPI/citadel-v1.json
npx @redocly/cli build-docs OpenAPI/citadel-v1.json -o api-reference.html
```

## Client generation

```bash
# TypeScript
npx openapi-typescript OpenAPI/citadel-v1.json -o src/api-types.ts

# Python
openapi-generator-cli generate -i OpenAPI/citadel-v1.json -g python -o sdk/python

# Go
oapi-codegen -package citadel OpenAPI/citadel-v1.json > citadel/client.go
```

## Notable schemas

| Schema | Why it matters |
| --- | --- |
| `EffectiveConfig` | The provenance chain — no competitor exposes this |
| `ResolvedSetting` | Every candidate scope with the winner marked |
| `SimulationResult` | Blast radius before commit |
| `ApprovalQueued` | The 202 response for critical permissions |
| `AuditEvent` | Hash-chained event with prev_hash and hash |
| `ThreatVerdict` | Fused score with per-engine breakdown |
| `ProvisioningPlan` | Platform-correct commands for Windows, Linux or macOS |

