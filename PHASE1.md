# Phase 1 — Complete

Foundation phase per the roadmap in Volume 1. All five Phase 1 modules now have
a working implementation verified by tests.

## Delivered

| Module | Code | Schema | API | Tests |
|---|---|---|---|---|
| Identity Security | IDS | 0100–0500 | `identity.mjs` | db + api |
| Remote Access | RMA | 0100–0500 | `sessions.mjs`, `localusers.mjs`, `policy.mjs` | db + api + agent |
| Endpoint Security | EPS | 0600, 0700 | `endpoint.mjs` | `phase1.test.mjs` |
| AI Antivirus | AAV | 0600, 0700 | `antivirus.mjs` | `phase1.test.mjs` |
| Dashboard | DSH | 0600, 0700 | `dashboard.mjs` | `phase1.test.mjs` |

## Verification

```
 88  db.test.mjs        schema, functions, constraints, RLS
128  api.test.mjs       HTTP behaviour end to end
 32  agent.test.mjs     real cross-platform execution
128  phase1.test.mjs    Endpoint, AV, Dashboard acceptance criteria
 38  console.test.mjs   console-to-API integration
───
414  total, 0 failures
```

Run with `npm test`. All suites execute against a real PostgreSQL engine.

## Platform totals

- **67 tables**, 26 PL/pgSQL functions, 7 migrations
- **12 API route modules**
- Cross-platform agent: Windows, Linux, macOS
- Console wired to the live API with graceful degradation to prototype mode

## Business rules proven by test

| Rule | What it means | Test |
|---|---|---|
| EPS-BR-01 | "Protected" requires realtime + behavioural + self-protection **and** fresh content. A host with 190-hour-old signatures reports `at_risk`, never green. | posture block |
| EPS-BR-02 | Quarantine is reversible; deleting evidence returns 202 and queues four-eyes. | quarantine block |
| EPS-BR-03 | Exclusions without a justification or an expiry are rejected at the API. | exclusions block |
| EPS-BR-06 | Disabling self-protection requires a second approver; it stays on while pending. | selfprotect block |
| EPS-FR-07 | Isolation preserves the management channel, and the response says so. | isolation block |
| AAV-BR-01 | Every block records ranked contributing features. Coverage is measured, not asserted. | explainability block |
| AAV-BR-03 | A canary exceeding its FP threshold rolls back automatically and audits itself as a system action. | rollout block |
| AAV-BR-04 | Analyst feedback re-scores similar detections and corrects local reputation. | feedback block |
| AAV-BR-05 | An unsigned model artefact is refused with a durable audit event. | signature block |
| DSH-BR-01 | Every widget carries `generated_at` and `max_age_seconds`. | freshness block |
| DSH-BR-02 | A shared dashboard shows **less** to a viewer with fewer permissions. Verified with two personas. | permission block |
| DSH-BR-04 | Empty, zero and error are three distinguishable states. | drill-through block |

## Defects found and fixed during this phase

Four real bugs, all caught by the tests rather than in review:

1. **Router matched by registration order.** `GET /v1/endpoints/scans` was
   swallowed by `GET /v1/endpoints/:id` purely because of which file registered
   first. Fixed properly: the router now sorts by segment specificity, so a
   literal segment always beats a parameter regardless of order.

2. **DELETE bodies were never parsed.** Only POST/PUT/PATCH read a body, so the
   `justification` on a four-eyes DELETE was silently dropped and every such
   request failed validation. This would have made quarantine deletion
   impossible in production.

3. **Postgres array binding.** JS arrays passed to `os_family` columns produced
   `malformed array literal`. Now serialised to a PG array literal explicitly.

4. **`v_live_session` returned roles unordered.** A console showing "the" role
   displayed whichever the aggregate emitted first. Now ordered by role priority
   so the most specific role leads.

## Console

```bash
npm run api        # API on :8787 with a seeded in-process database
npm run console    # static server on :3000
```

The console detects the API automatically. The badge at bottom-left shows
`◉ LIVE` when connected and `◌ PROTOTYPE` when not — click it to reconfigure the
endpoint, token or tenant. Offline, it falls back to seeded state so the
prototype still demonstrates.

## Phase 1 gate

Per Volume 1, the gate is *10 design-partner tenants in production, SOC 2 Type I*.
That is a commercial and compliance milestone, not an engineering one. The
engineering precondition — all Phase 1 MUST requirements implemented and every
acceptance criterion automated — is met.

## Next: Phase 2

Patch Management, Vulnerability Management, EDR, Reports. EDR is the critical
path item: it needs the telemetry pipeline (ClickHouse) that Phase 1 deliberately
deferred, so that infrastructure work should start before the module work.
