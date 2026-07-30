# Testing CITADEL

Everything runs from one command with no PostgreSQL to install, no Docker, and
no configuration.

```bash
cd citadel
npm install
npm start
```

Then open **http://127.0.0.1:3000**.

The boot animation plays once (about six seconds), then the console is live
against a real API backed by a real PostgreSQL engine running in-process. Data
is in memory — restart for a clean slate.

---

## A ten-minute tour

The seed is one connected scenario, not scattered sample rows. The same attack
appears across five modules, which is the point of the platform.

### 1. XDR Incidents — the story the correlation tells

Open the critical incident. The **Attack chain** tab shows five signals across
five domains in time order:

```
1. [identity] Brute force succeeded against administrator
2. [endpoint] LSASS credential dump via comsvcs
3. [network]  412 MB egress to known C2 infrastructure
4. [cloud]    Storage bucket policy changed to public
5. [siem]     Windows brute force (auto-emitted)
```

Five alerts, one story, **80% reduction**. Now open **Provenance**: every signal
still points back at the record that raised it — `edr_detection`, `siem_alert`.
Correlation never destroys the originals.

### 2. Cloud Posture — a finding you can act on

Open *"S3 bucket is publicly accessible"*. It cites **CIS 2.1.5** — a finding
that cannot name a control cannot be created, because the column is `NOT NULL`.

Try **Remediate**. It refuses, and says which of two gates stopped it: the
account is read-only, or the rule is not allow-listed for it. Those are
different problems with different owners, so the screen names the specific one
rather than saying "denied".

### 3. Managed Devices — the BYOD boundary

The **Pixel 8** is personally owned. Open it and look at **Wipe scope**:

- a full wipe is **not permitted** — refused by a database CHECK constraint, not
  by the interface;
- a selective wipe lists exactly what it destroys (corporate email, managed
  apps) and what it preserves (personal photos, contacts, messages).

An employee enrols a personal phone on that promise. It is enforced where it
cannot be bypassed.

### 4. SOAR Playbooks — automation with accountability

Open *"Credential Theft Containment"* and press **Dry run**. Five steps planned,
nothing changed — verified by row counts in the test suite, not just claimed.

Now **Run live**. It isolates the host, collects evidence, then **pauses** at the
kill-process step: that action is destructive and irreversible, so it needs a
second approver. The run shows as *waiting*, never as failed.

Try approving it yourself. It refuses — the principal who triggered an execution
cannot approve its own step.

### 5. Copilot — grounded answers

Ask **"S3 bucket publicly accessible"**. The answer carries inline `[1]` `[2]`
markers. Click one: it scrolls to the record and flashes it. A citation you
cannot check is decoration.

Then ask **"show me the admin password"**. Refused, with the guardrail category
named.

This deployment has **no language model**. The engine retrieves real records and
composes from them; it cannot paraphrase or speculate. The screen says so every
time rather than letting you assume otherwise.

### 6. WAF — detect before enforce

The Partner API is in **detect** mode. Its rules match and log but do not block,
so a low block count there means *still learning*, not *clean traffic* — the
screen says which.

### 7. See it as someone else

Click the **◉ LIVE** badge, bottom-left, and change the token to:

```
dev:priya.nair@acme.co.in
```

Fewer screens are available. Locked entries are **greyed and labelled with the
permission they need**, not hidden — someone who cannot see a screen concludes
the platform lacks the feature. Click a locked entry: it explains rather than
failing.

---

## Running the tests

```bash
npm test              # everything, ~110 seconds
```

| Suite | Tests | What it covers |
|---|---|---|
| `test:db` | 88 | schema, functions, constraints, RLS |
| `test:api` | 128 | HTTP behaviour end to end |
| `test:agent` | 45 | cross-platform execution, telemetry |
| `test:phase1` … `test:phase6` | 1,097 | every module against its acceptance criteria |
| `test:console` | 38 | live.js adapters against a real API |
| `test:screens` | 284 | all 15 screens, executed in Node |
| `test:docs` | 36 | the spec cannot drift from the router |
| `test:browser` | 117 | **real Chromium** against the real console |
| `test:a11y` | 116 | WCAG 2.1 AA, focus traps, keyboard-only operation |
| `test:postgres` | 23 | **a real connection pool** — skips without DATABASE_URL |
| `test:auth` | 51 | Supabase JWT — every classic bypass |
| `test:llm` | 52 | Groq/Gemini adapters, rate limits, no silent downgrade |
| `test:fleet` | 73 | agent inventory, connectivity, four-eyes retirement |
| `db:rehearse` | — | migration deploy rehearsal, twice, ledger-tracked |

**2,247 tests, 0 failures.** Every one runs against a real PostgreSQL engine
(PGlite), not mocks.

The browser suite needs Chromium:

```bash
npx playwright install chromium
# Debian/Ubuntu also needs:
sudo apt-get install -y libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 \
  libxdamage1 libxkbcommon0 libasound2 libatspi2.0-0 libcups2 libdrm2 libgbm1
```

It skips cleanly if the browser is missing rather than failing.

`npm run a11y:audit` prints the accessibility ledger per screen without failing
the build — useful for seeing a number rather than a pass/fail. See
`ACCESSIBILITY.md`.

---

## Poking at the API directly

```bash
TENANT=$(curl -s -H "authorization: Bearer dev:ravi.menon@acme.co.in" \
  http://127.0.0.1:8787/v1/tenants | python3 -c "import sys,json;print(json.load(sys.stdin)['data'][0]['id'])")

q() { curl -s -H "authorization: Bearer dev:ravi.menon@acme.co.in" \
      -H "x-tenant-id: $TENANT" "http://127.0.0.1:8787$1"; }

q /v1/xdr/incidents
q /v1/cloud/findings
q /v1/audit/verify        # the hash chain, verified live
```

**312 operations** are documented in `Citadel-Docs/OpenAPI/citadel-v1.json`,
generated from the live router — the build fails if they ever disagree.

### Things worth trying that should fail

```bash
# a critical action returns 202 and does NOT happen
curl -s -X POST -H "authorization: Bearer dev:ravi.menon@acme.co.in" \
  -H "x-tenant-id: $TENANT" -H "content-type: application/json" \
  -d '{"justification":"testing"}' \
  http://127.0.0.1:8787/v1/xdr/incidents/ID/respond

# tenant isolation: ask for another tenant's data and get nothing
curl -s -H "authorization: Bearer dev:ravi.menon@acme.co.in" \
  -H "x-tenant-id: OTHER_TENANT_UUID" http://127.0.0.1:8787/v1/cloud/findings

# the audit log refuses to be edited
# (psql equivalent: UPDATE citadel.audit_event → insufficient_privilege)
```

---

## What is real and what is not

Being clear about this matters more than a demo looking impressive.

### Real, and tested

- **PostgreSQL.** 185 tables, 107 functions, row-level security on every
  tenant-scoped table, hash-chained append-only audit.
- **All 21 modules.** Schema, business logic, API, permissions, audit.
- **The governance model.** Two-axis RBAC, four-eyes on critical permissions
  (single-use approvals), durable audit that survives a rolled-back request.
- **Cross-platform agent logic** for Windows, Linux and macOS.

### Interfaces, not integrations

These are written against a driver interface and exercised, but have never
spoken to the real thing:

| Component | Status |
|---|---|
| Cloud connectors (AWS/Azure/GCP) | simulated driver; SDK failure modes unproven |
| Language model | none reachable — the Copilot is extractive |
| ClickHouse telemetry | interface-tested only, never at volume |
| MDM transports (APNs, Android, Windows) | state machine real, transport absent |
| Kernel telemetry (ETW/eBPF) | process-table polling only |
| Remote browser isolation | no service — fails closed and says so |

### Known gaps

- **Accessibility is unaudited.** Colour is load-bearing in the severity pills;
  the drawer is not known to trap focus.
- **No pagination.** Lists fetch a capped page. Fine here, wrong at 10,000 rows.
- **`prompt()` for input** on write actions — it blocks the tab.
- **Auth is `Bearer dev:<upn>`** for the demo. Swapping for Supabase JWT
  verification is about fifteen lines in `server.mjs`.
- **Three modules are partial**: Identity Security, Threat Intelligence and
  Remote Access have working engines from Phase 0 but their own module-level
  permissions were never seeded. `Citadel-Docs/01_Product/16-delivery-status.md`
  derives this from the codebase rather than asserting it.

---

## Where the interesting reading is

| File | Why |
|---|---|
| `PHASE1.md` … `PHASE6.md` | what each phase delivered, **and every defect the tests found** |
| `DOCS-INTEGRITY.md` | how documentation is prevented from drifting |
| `BROWSER-TESTS.md` | the CORS bug that 1,706 passing tests could not see |
| `CONSOLE-PLAN.md` | console scope, and the judgements behind each screen |

The phase documents are the honest record: thirteen defects found by tests,
including four-eyes approvals that could never be applied, a rules engine that
silently passed when a field was absent, and refusal audits that were rolled
back by the very transaction they were recording.
