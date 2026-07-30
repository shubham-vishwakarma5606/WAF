# Documentation Integrity

Closes two of the three gaps carried since Phase 4. The third — console screens
for Phases 2–5 — is untouched and still open.

## The actual problem

The OpenAPI spec was generated from `_generators/modules.mjs`: the *planned* API
from the original specification. Every phase added routes; the catalogue was
never updated to match; `build.mjs` exited zero regardless. By Phase 5:

| | |
|---|---|
| Operations the server served | 297 |
| Operations the spec described | 133 |
| Built but undocumented | 166 |
| Documented but never built | 48 |

The spec was not merely incomplete. It **asserted 48 endpoints that did not
exist**, which is worse than saying nothing — an integrator would have written
against them.

The root cause was not the wrong data source. It was that **nothing failed**.
A generator that runs cleanly on every build while producing a false artefact
gives false assurance, and five phases of drift accumulated behind it.

## What changed

### 1. The spec is derived from the live router

`server.mjs` now exports `listRoutes()`. `_generators/introspect.mjs` reads it,
then mines the route sources for the permission each operation checks, the
business rules it cites, the audit events it emits and its summary comment.

```
live ops : 297
spec ops : 297
missing from spec    : 0
in spec but not built: 0
```

Each operation now carries an `x-citadel` block:

```json
"x-citadel": {
  "permissions": ["cloud.remediate"],
  "critical": true,
  "businessRules": ["CSP-E-003", "CSP-BR-01", "CSP-BR-02"],
  "auditEvents": ["cloud.remediation_denied", "cloud.remediation_executed"],
  "generatedFrom": "live-router"
}
```

Responses reflect what each route can actually return — a 202 only where the
handler routes through four-eyes, a 403 only where a permission is checked. A
spec that lists every status on every operation teaches nothing.

### 2. Delivery status is derived from evidence

`_generators/status.mjs` computes each module's state from three independent
signals: does it serve routes, are its declared permissions actually seeded by a
migration, do its rule identifiers appear in the test suite. **Shipped** requires
all three. Schema without routes is not a feature; routes without tests are not
evidence.

| State | Count |
|---|---|
| ✅ Shipped | 17 |
| 🟡 Partial | 3 |
| ⬜ Planned | 1 |

This immediately caught an error of mine. **PHASE5.md claimed "21 of 21
implemented". That was false** — WAF is a Phase 6 module with no schema, no
routes and no tests. Three further modules are partial:

- **Identity Security** — the identity *graph* is core platform and shipped in
  Phase 0, which is why routes exist. The Identity **Security** module proper —
  access certification, privileged elevation, credential vaulting — is not built,
  and none of its eight permissions were ever seeded.
- **Threat Intelligence** — fusion, IP reputation and the signature engine work
  and are tested, but the module's own five permissions do not exist.
- **Remote Access** — shipped in Phase 0 with its permissions; its acceptance
  criteria predate the specification identifiers and no test cites them.

Both README.md and PHASE5.md are corrected, with the overclaim noted rather than
quietly edited away.

### 3. The build now fails on drift

`_generators/driftcheck.mjs` asserts three invariants and exits non-zero:

1. spec and router agree in **both** directions;
2. every permission a route checks exists in a migration — otherwise the check
   can only ever deny;
3. every operation calling `requireApprovalIfCritical` names a permission that
   is actually registered `critical` — otherwise the gate is inert and the
   action executes inline.

`tests/docs.test.mjs` adds 33 assertions to the main suite. Verified by
deliberately adding an undocumented route:

```
✗ every served operation is documented → 1 missing: GET /v1/dashboards/sneaky-undocumented
✗ the counts agree exactly             → spec 297 vs live 298
✗ the platform currently has no drift
```

### 4. Module pages state their real status

Every Volume 2 page opens with a derived banner, and unbuilt modules warn the
reader before presenting requirements:

```
> ✅ Shipped · 25 API operations · 6/6 permissions seeded · 7/12 rules referenced by tests
> ⬜ Planned · 0 API operations · 0/4 permissions seeded · 0/8 rules referenced by tests

  **This module is planned.** The requirements below describe the intended
  system. See Delivery Status for what is actually built.
```

## Two false alarms the tooling produced, and what they taught

Worth recording, because a security report that cries wolf gets ignored.

**Twenty "ungated" operations.** The miner looked for a literal string in
`requirePerm(q, ctx, '...')`. Four routes compute the permission at runtime — an
EDR response picks kill-vs-isolate from the action, a wipe picks full-vs-selective
from the kind — and were reported as having no permission check at all. The
opposite of the truth.

**Four "inert" four-eyes gates.** The checker compared against the route's own
`requirePerm` key. But several routes deliberately gate on a *different*
permission: creating a local user needs `localuser.create`, while putting that
user in an admin group is gated on `localuser.admin_group`. The gates were
correct; the checker was reading the wrong key.

Both are fixed, and the remaining ten ungated operations are individually
assessed in the delivery-status page — seven safe, three flagged **review**
(`/v1/threat/blocklist`, `/v1/threat/evaluate`, `POST /v1/sessions`).

## Honest limits

- The source miner is **regex, not an AST walk**. It handles the conventions
  these route files follow and reports `documented: false` where it cannot tell,
  rather than guessing. Two operations are currently unmatched.
- Request and response **schemas are still `type: object`**. The spec now
  describes every operation that exists, with its governance semantics, but not
  the shape of its payloads. Deriving those needs either JSON Schema annotations
  on the handlers or runtime capture from the tests. Real work, not yet done.
- **Rule coverage is 69 of 220 (31%)** and the delivery-status page says so
  plainly. The 1,398 behavioural tests assert far more than that figure implies,
  but where a test does not cite the rule it proves, nobody can show an auditor
  which test covers it. Raising this means naming rules in test descriptions.

## Commands

```bash
npm run docs:build     # regenerate; fails on drift
npm run docs:check     # drift check alone, for CI
npm run test:docs      # the 33 integrity assertions
npm test               # full suite, 1,431 tests
```

## Still open

**The console has no screens for Phases 2–5.** Sixteen original screens; ten
endpoint families wired out of 297 operations. EDR, patch, vulnerability, SIEM,
XDR, device control, SOAR, SOC, browser, web, cloud, MDM and Copilot have no user
interface at all. `console.test.mjs` passes because it only tests the ten that
are wired. That is a phase of work in its own right, and a conversation about
shape before it is a conversation about code.
