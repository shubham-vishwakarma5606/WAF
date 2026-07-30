# Phase 2 — Complete

Detection and hygiene phase per the roadmap in Volume 1. The telemetry pipeline
was built first because EDR cannot exist without it.

## Delivered

| Module | Code | Schema | API | Tests |
|---|---|---|---|---|
| Telemetry pipeline | — | 0800 | `lib/telemetry.mjs` | `phase2.test.mjs`, `agent.test.mjs` |
| Endpoint Detection & Response | EDR | 0800 | `edr.mjs` | `phase2.test.mjs` |
| Patch Management | PTM | 0900, 1000 | `posture.mjs` | `phase2.test.mjs` |
| Vulnerability Management | VLM | 0900, 1000 | `posture.mjs` | `phase2.test.mjs` |
| Reporting | RPT | 0900, 1000 | `posture.mjs` | `phase2.test.mjs` |

## Verification

```
 88  db.test.mjs        schema, functions, constraints, RLS
128  api.test.mjs       HTTP behaviour end to end
 45  agent.test.mjs     cross-platform execution + telemetry collector
128  phase1.test.mjs    Endpoint, AV, Dashboard
135  phase2.test.mjs    Telemetry, EDR, Patch, Vuln, Reporting
 38  console.test.mjs   console-to-API integration
───
562  total, 0 failures
```

## Platform totals

- **98 tables**, 43 PL/pgSQL functions, 11 migrations
- **14 API route modules**
- 9 of 21 modules implemented
- Cross-platform agent with a real telemetry collector

## The telemetry decision

Audit and telemetry have opposite characteristics, so they do not share storage:

| | Audit | Telemetry |
|---|---|---|
| Volume | thousands/day/tenant | millions/day/tenant |
| Retention | years, contractual | days, operational |
| Mutability | absolutely immutable | downsampled, aggregated |
| Loss tolerance | zero | small loss acceptable |

Mixing them means either paying audit-grade durability for telemetry volume, or
accepting telemetry-grade loss for audit. Both are wrong.

Two drivers sit behind one interface, selected by `TELEMETRY_DRIVER`:

- **`postgres`** — daily-partitioned tables. Retention expiry is a partition
  DROP, not a DELETE; a DELETE across a billion rows would never finish. This is
  the default and the test target.
- **`clickhouse`** — columnar MergeTree with TTL, for production volume.

Both are tested against the same interface contract, so swapping them fails at
boot rather than at runtime. Sequence-gap detection stays in PostgreSQL on both
drivers: it is a small strongly-consistent counter, and ClickHouse is the wrong
tool for read-modify-write.

## Business rules proven by test

| Rule | What it means | Test |
|---|---|---|
| — | A sequence hole is reported as genuine loss, not silently accepted. Agents spool and replay in order, so a gap means events were lost. | telemetry block |
| EDR-BR-02 | Remote shell is critical, four-eyes gated, and every command is captured with its own audit event. | shell block |
| EDR-BR-03 | A rule without a MITRE mapping or an explicit unmapped reason is rejected at creation. | rules block |
| EDR-BR-04 | Containment preserves the management channel, and the response says so. | response block |
| EDR-BR-05 | Evidence under legal hold cannot be deleted; the attempt is refused and durably audited. | evidence block |
| EDR-BR-06 | A rule cannot be enabled fleet-wide until it has been backtested. The analyst sees the noise level before the fleet does. | rules block |
| PTM-BR-02 | Deployment outside a maintenance window is refused; emergency override is a separate critical permission with four-eyes. | patch block |
| PTM-BR-03 | A ring exceeding its failure threshold halts automatically and audits itself as a system action. | halt block |
| PTM-BR-05 | Approval and deployment are separable duties. | patch block |
| PTM-E-004 | Unsupported rollback is stated before deployment, not discovered after. | rollback block |
| VLM-BR-01 | Risk combines CVSS, exploitability, asset tier and exposure. **CVE-2026-21385 at CVSS 8.8 outranks CVE-2026-21391 at CVSS 9.8** because the first is exploited in the wild and CISA-listed. | risk block |
| VLM-BR-02 | Closure requires evidence: a rescan, patch confirmation or accepted-risk record. | closure block |
| VLM-BR-03 | Risk acceptance requires an owner, justification and expiry; when it lapses the finding reopens. | acceptance block |
| RPT-BR-03 | The same template over the same period yields an identical content hash. Reproducible, therefore evidence. | reporting block |
| RPT-E-001 | Sections without a data source are enumerated as gaps rather than silently omitted. | gaps block |

## Defects found and fixed

Three, all caught by tests:

1. **Agent spool path could not be reconfigured.** `SPOOL_DIR` resolved at module
   load, so `CITADEL_SPOOL` set afterwards was ignored — telemetry would spool to
   a hard-coded path regardless of deployment layout. Now resolved per instance.

2. **`vuln_rescore` referenced the UPDATE target alias inside a joined subquery**,
   which PostgreSQL rejects. Rewritten as correlated subselects.

3. **Recursive CTE used `ORDER BY ... LIMIT` in its anchor term**, which is not
   permitted. The process-tree seed row is now a separate CTE.

## What Phase 2 deliberately did not build

- **Live kernel telemetry.** ETW, eBPF and EndpointSecurity need native
  extensions. The collector implements the portable subset — process-table
  polling — which is real and proves the pipeline end to end. `sample()` is the
  only method that changes when native sources land; the interface does not.
- **Network scanning** for vulnerability assessment. Agent-based is continuous
  and sufficient; network scanning is supplementary and rate-limited by spec.
- **PDF rendering.** Reports return structured sections with a content hash;
  rendering is a formatting concern, not a correctness one.

## Next: Phase 3

SIEM, Threat Intelligence, XDR, Device Control. SIEM is the critical path — XDR
correlation and Copilot grounding both depend on it. The telemetry pipeline
built here is the foundation SIEM extends, so the ClickHouse driver should be
exercised against real volume before Phase 3 module work begins.
