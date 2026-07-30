# Go-live readiness

An honest inventory of what is finished, what is simulated, and what you have
to supply before this faces real users. Nothing in this file is asserted
without having been run.

**Status: the front end is complete. The backend runs against Supabase. Six
items block a real production deployment, and four of them are things only you
can provide.**

---

## What was just built

| | |
|---|---|
| **Agent Fleet screen** | Every machine with the agent installed, sorted by what needs attention |
| **5 API routes** | `/v1/fleet`, `/summary`, `/versions`, `/{id}`, `/{id}/retire` |
| **Migration 2600** | Enrolment trigger, backfill, `v_agent_fleet`, 2 permissions |
| **73 tests** | `npm run test:fleet` |

### The defect it uncovered

You asked whether there was a section showing every device with the agent
installed. There was not — and finding out why exposed a real bug.

`POST /v1/agent/enroll` inserted a host and returned `201 Created`. Nothing
created the matching `endpoint_state` row. Every inventory read in the product
went through `v_endpoint_posture`, which **INNER JOINs** `endpoint_state` — so
a freshly installed agent was invisible in the console, absent from
`GET /v1/endpoints`, and uncounted by the dashboard.

Measured before the fix:

```
enroll NEW-LAPTOP-07  → 201 Created
host table            → 6 rows
v_endpoint_posture    → 5 rows
GET /v1/endpoints     → 5   ← the new machine is gone
```

It never errored. An operator saw a clean list of five healthy machines with no
way to know a sixth existed. In an inventory system that is the worst shape a
bug can take, and it hid precisely the machine most worth looking at: the one
whose agent had just been installed and had not reported yet.

Fixed with an `after insert` trigger on `host`, a backfill for anything already
orphaned, and a `v_agent_fleet` view that LEFT JOINs so it cannot lose a row
again. Guarded by a regression test that compares the fleet count against the
raw `host` table.

### Two design decisions worth knowing

**Connectivity is derived, never read from a column.** A host recorded as
`state='healthy'` whose last heartbeat was two days ago is *unreachable*, not
healthy. The seed data had `state='healthy'` with `last_heartbeat` **null** on
every host — machines simultaneously described as healthy and as having never
spoken. The view is right; the seed was wrong, and is now fixed.

**A machine that has not reported claims nothing.** New agents show
`protection_state = unknown` with every engine off, not `protected`. Claiming
protection you cannot evidence is worse than admitting ignorance.

---

## Test suite

```
   26  db:rehearse            migrations, twice, ledger-tracked
   88  db.test.mjs            schema, functions, constraints, RLS
  128  api.test.mjs           HTTP behaviour end to end
   45  agent.test.mjs         cross-platform execution + telemetry
  128  phase1   135  phase2   135  phase3
  287  phase4   136  phase4b  278  phase5   86  phase6
   73  fleet.test.mjs         ← new
   38  console  284  screens   36  docs
  117  browser.test.mjs       real Chromium
  116  a11y.test.mjs          WCAG 2.1 AA
──────
2,108 passing · 0 failing
```

---

## Blocking go-live

### 1. Authentication — **you must decide this**

Auth is `Bearer dev:<upn>`. It trusts the header. **Anyone who can reach the
API can be anyone.** This is correct for a demo and unacceptable in production.

Swapping to Supabase JWT is ~15 lines in `resolveContext()` in
`packages/api/src/server.mjs`: verify the JWT against your project's JWKS, read
`sub`, look up the principal by `upn`. Everything downstream — RLS, RBAC,
audit, four-eyes — already keys off `ctx.principalId` and needs no change.

**What I need from you:** confirm Supabase Auth is the identity provider, or
name the one that is (Entra ID, Okta, Google Workspace).

### 2. TLS and the service token

`CITADEL_SERVICE_TOKEN` is a bearer string agents send in plaintext. Over TLS
that is acceptable for a pilot; production wants mTLS with per-agent
certificates so a stolen token cannot enrol a fake host.

**What I need from you:** whether a pilot over TLS is enough for now.

### 3. Secrets

`.env.example` documents every variable. Nothing is committed. You supply:

```
DATABASE_URL              Supabase → Settings → Database → Connection string
                          port 5432 for migrations, 6543 (pooled) for the API
CITADEL_SERVICE_TOKEN     openssl rand -hex 32
CITADEL_CORS_ORIGINS      the console's real origin — currently permissive
```

### 4. Hosting

The API is stateless Node 20 and scales horizontally. The console is static
files. Anything works: Fly.io, Railway, Render, ECS, a VM behind nginx.

**What I need from you:** where it should run, and the console's domain, so
CORS is not left permissive.

---

## Free vs paid — the honest answer

You asked for all integrations to be free. Here is where that holds and where
it does not.

### Free, and genuinely working

| | |
|---|---|
| **Supabase** | Free tier: 500 MB database, 2 projects. Enough for a pilot of a few hundred hosts. Everything runs on it today. |
| **PGlite** | Real in-process Postgres for dev and CI. No server, no licence. This is what all 2,108 tests run against. |
| **The whole platform** | No paid dependency anywhere. `npm install` pulls `postgres`, `@supabase/supabase-js`, `pglite`, `playwright`, `axe-core`. All open source. |
| **Agents** | Node, no runtime licence, Windows + Linux + macOS. |

### Not free, and not currently integrated

These are documented as interfaces with no implementation behind them. Nothing
pretends otherwise in the UI, and each says so on its own screen:

| Interface | Reality | Cost to make real |
|---|---|---|
| **Cloud connectors** (AWS/Azure/GCP) | Simulated driver. Findings are seeded, not fetched. | Free tier APIs exist; the work is credentials + SDK, not money |
| **AI Copilot** | Extractive. Retrieves and quotes records; there is no language model. | An LLM key is a real cost. It works usefully without one |
| **Threat intel feeds** (AbuseIPDB, Spamhaus) | Seeded data. | AbuseIPDB has a free tier (1,000/day); Spamhaus is free for low volume |
| **ClickHouse** | Driver interface written, never run at volume. | Only needed above ~10k events/sec. Postgres partitioning covers a pilot |
| **MDM transports** (APNs, Android, Windows) | No transport. | **Apple Push requires a paid Apple Developer account — $99/year. There is no free path.** |
| **Kernel telemetry** (ETW, eBPF) | Process-table polling. | Free, but real engineering |
| **Remote browser isolation** | Fails closed and says so. | A hosted RBI service is expensive |

**Everything except Apple Push can be free.** MDM for iOS cannot, because Apple
charges for the certificate — that is Apple's constraint, not a design choice.

---

## Not blocking, but worth knowing

- **No pagination.** Lists cap at 200–500 rows. Fine for a pilot; a 5,000-host
  fleet needs cursor pagination.
- **3 partial modules.** Identity Security, Threat Intelligence and Remote
  Access work — their engines have run since Phase 0 — but module-level
  permissions were never seeded, so they cannot be granted independently.
- **Rule coverage 69/220.** Tests assert far more than that, but where a test
  does not cite the rule it proves, nobody can show an auditor which one covers
  it.
- **No screen reader testing.** The a11y work is axe plus explicit ARIA
  assertions. NVDA/JAWS/VoiceOver would find things automation cannot.
- **Chromium only.** No Firefox, WebKit or mobile viewport.
- **Backups and DR are unconfigured.** Supabase does daily backups on paid
  tiers; the free tier does not.

---

## Deploying to Supabase

Rehearse first — this catches a migration that would fail against a real
project, in five seconds instead of against your database:

```bash
npm run db:rehearse
# pass 1: applied 26 migration(s)
# pass 2: applied 0 migration(s)  ✓ second deploy is a clean no-op
# ✓ no duplicate rows, no orphaned hosts
```

Then:

```bash
export DATABASE_URL='postgresql://postgres.<ref>:<pw>@...pooler.supabase.com:5432/postgres'
npm run db:check      # what would run
npm run db:deploy     # apply, tracked in citadel_migrations

export DATABASE_URL='...6543/postgres'          # pooled, for the API
export CITADEL_SERVICE_TOKEN="$(openssl rand -hex 32)"
export CITADEL_CORS_ORIGINS='https://console.yourdomain.com'
npm run api
```

Migrations are ledger-tracked, so re-running is safe. Every seed insert uses
`on conflict do nothing`, and the demo heartbeat updates are guarded with
`last_heartbeat is null` so they can never rewrite a live machine's state.

**Skip the `*_seed.sql` files in production** if you do not want the demo
tenant — but keep the reference data in them (permissions, editions, setting
catalogue, WAF rules, URL categories). Full detail in `DEPLOY.md`.

---

## What I need from you

1. **Identity provider** — Supabase Auth, or something else?
2. **Hosting target and console domain** — so CORS stops being permissive.
3. **Pilot scale** — number of hosts, so I can say whether pagination is needed
   before or after launch.
4. **LLM budget, or no** — the Copilot works extractively without one; with a
   key it answers in prose.

Give me the first two and the JWT swap plus a locked-down CORS config is about
an hour's work.
