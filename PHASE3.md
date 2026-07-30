# Phase 3 — Complete

Detection stack phase per the roadmap in Volume 1. SIEM was built first because
XDR correlation and Copilot grounding both depend on it.

## Delivered

| Module | Code | Schema | API | Tests |
|---|---|---|---|---|
| SIEM | SIM | 1100, 1300 | `siem.mjs` | `phase3.test.mjs` |
| XDR | XDR | 1200, 1300 | `xdr.mjs` | `phase3.test.mjs` |
| Threat Intelligence | TIP | 0200, 1300 | `threat.mjs` | `api.test.mjs`, `phase3.test.mjs` |
| Device Control | DVC | 1200, 1300 | `xdr.mjs` | `phase3.test.mjs` |

## Verification

```
 88  db.test.mjs        schema, functions, constraints, RLS
128  api.test.mjs       HTTP behaviour end to end
 45  agent.test.mjs     cross-platform execution + telemetry collector
128  phase1.test.mjs    Endpoint, AV, Dashboard
135  phase2.test.mjs    Telemetry, EDR, Patch, Vuln, Reporting
135  phase3.test.mjs    SIEM, XDR, Device Control
 38  console.test.mjs   console-to-API integration
───
697  total, 0 failures
```

## Platform totals

- **122 tables**, 60 PL/pgSQL functions, 14 migrations
- **16 API route modules**
- **13 of 21 modules** implemented

## XDR is not decorative

The correlator would be worthless if it only saw signals posted from outside, so
EDR detections, AI verdicts and SIEM alerts emit signals **by database trigger**.
The originals stay exactly where they are — XDR-BR-02 — and every signal carries
a `source_table` and `source_id` pointing back at the live record.

The seeded scenario is a real cross-domain chain:

```
1. [identity] Brute force succeeded against administrator
2. [endpoint] LSASS credential dump via comsvcs
3. [network] 412 MB egress to known C2 infrastructure
4. [cloud]    Storage bucket policy changed to public
5. [siem]     Windows brute force (auto-emitted from correlation)
```

Five signals across five domains, linked by shared entities
(`administrator`, `SRV-APP-03`, `89.64.12.7`), collapsed into **one critical
incident — 80% alert reduction**. The unrelated PUP detection on a build machine
shares no entity and is correctly left out.

## Business rules proven by test

| Rule | What it means | Test |
|---|---|---|
| SIM-BR-01 | The raw payload is preserved verbatim; normalisation adds fields beside it, never edits it. | immutability block |
| SIM-BR-03 | An unparseable event lands in the dead-letter store with its reason. There is no third outcome — no silent drops. | dead-letter block |
| SIM-BR-04 | Tier is metadata, not a predicate. Hot and cold searches return identical rows. | search block |
| SIM-BR-05 | A source without a credential reference is refused at creation. | authentication block |
| SIM-BR-06 | Retention expiry **refuses to run** while a legal hold is in force, and says so durably. | hold block |
| XDR-BR-01 | Every incident names its members and each points back at its source record. | traceability block |
| XDR-BR-02 | Correlation never consumes the originals; every signal still resolves. | traceability block |
| XDR-BR-04 | Severity is uplifted across domains and never falls below the highest member. | correlation block |
| XDR-BR-05 | Closing requires a valid disposition; closing twice is a conflict. | close block |
| XDR-E-001 | Ambiguous entity resolution is **flagged with a candidate count**, never guessed. | entity block |
| XDR-E-005 | Cross-domain containment reports per-domain outcomes; partial is never dressed up as success. | containment block |
| DVC-BR-01 | Mass storage defaults to block. | precedence block |
| DVC-BR-02 | Exceptions require owner, justification and expiry; a lapsed one stops applying. | exception block |
| DVC-BR-03 | HID is structurally exempt. A blocked keyboard makes the machine unusable and the control gets removed entirely. | HID block |
| DVC-BR-05 | Every file written to removable media is logged with name, size and hash; large transfers raise a warning. | activity block |

## The defect worth naming

`device_resolve_access` used a `record` variable and tested `IF rec IS NOT NULL`.
In PL/pgSQL a record is NULL only when **every** field is null — so a matched
row containing any null column was treated as no match at all. The CAD host's
exception silently failed and the device was blocked.

This is a nasty class of bug: it fails *closed*, so it looks like correct
security behaviour rather than a fault. Fixed by binding specific columns and
testing `FOUND` instead.

Two other fixes: `RETURNS TABLE` OUT parameters named `incident_id` and
`action` collided with same-named table columns inside the function body, making
references ambiguous.

## What Phase 3 deliberately did not build

- **A dedicated query language.** Search accepts structured filters, full-text,
  or the same JSON expression grammar the EDR rules use. A bespoke SPL-like
  parser is a large surface for modest gain at this stage.
- **Cross-tenant correlation.** The config flag exists and defaults to off
  (XDR-BR-03). Enabling it needs an MSP consent model that belongs with the
  channel work, not here.
- **UEBA-driven entity risk scoring.** `xdr_entity.risk_score` is populated but
  not yet computed from behaviour; that depends on the Copilot's grounding work
  in Phase 5.

## Next: Phase 4

SOAR, SOC Operations, Browser Security, Web Control. SOAR is the critical path —
it consumes XDR incidents and drives the response actions that EDR, identity and
network modules already expose. The playbook engine should be built against the
containment surface proved out here.
