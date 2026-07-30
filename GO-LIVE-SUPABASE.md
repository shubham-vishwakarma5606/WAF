# Going live: Supabase + Render

Copy-paste commands. Everything here was run against a real PostgreSQL 17
server — the same major version Supabase runs — not simulated.

**Read the first section before you deploy. It found a bug that would have
taken your API down on day one.**

---

## What testing against real Postgres found

Every test until now ran against PGlite: real Postgres, compiled to WASM, but
**one long-lived session**. Standing up an actual server and pointing the API
at it exposed this:

```
✗ JWT auth works on the postgres driver  → 500
✗ summary works                          → 500
✗ endpoints work                         → 500
✗ an agent enrols                        → 500
   PostgresError: relation "admin_role_assignment" does not exist
```

**The entire API returned 500 on the deployment target, while 2,208 tests
passed.**

The migrations open with `set search_path = citadel, public`, and 83 of the 109
PL/pgSQL functions reference tables unqualified on the strength of it —
`admin_role_assignment`, not `citadel.admin_role_assignment`.

Under PGlite that works by accident: the search_path set by the last migration
is still in force when the first query runs. A real connection pool hands out a
fresh session with the default `"$user", public`, and every one of those
functions fails. `has_permission()` runs on every authenticated request, so
nothing worked at all.

Fixed in two places — `connection.search_path` on the pool so it is right for
every session including `raw()` and health checks, and `set_config(...)` inside
each transaction because pgbouncer in transaction mode does not always replay
startup parameters. This failure is too total to guard against only once.

`tests/postgres.test.mjs` (18 tests) now runs the whole request path against a
real pool and skips cleanly when there is no `DATABASE_URL`.

This is the same shape as the CORS defect: 1,706 passing tests, a working API,
a working console, and they could not speak because every test called the API
from Node instead of a browser. **A test suite only covers the environment it
runs in.**

### The second thing

`DEPLOY.md` said *"skip the `*_seed.sql` files in production if you do not want
the demo tenant"*. Measured:

| | permissions | roles | tenants |
|---|---|---|---|
| migrations only, no seeds | **2** | 0 | 0 |
| migrations + seeds | 129 | 4 | **5 fake companies** |

Neither is what you want. Every seed file mixes essential reference data with
demo data, separated by a `-- DEMO TENANT` marker. `npm run go-live` splits at
that marker: all 129 permissions, 18 WAF rules, the setting catalogue and
threat feeds — and none of Acme India.

---

## Step 1 — Supabase project

1. [supabase.com](https://supabase.com) → **New project**
2. Region: **South Asia (Mumbai)** — 30 ms instead of 300 ms from where you are
3. Save the database password; it cannot be retrieved later, only reset

**Settings → Database → Connection string → URI.** You need both:

| Port | Use |
|---|---|
| **5432** direct | migrations — `go-live` **refuses** the pooled port |
| **6543** pooled | the running API, always |

---

## Step 2 — take the database live

```bash
cd citadel
npm install

export DATABASE_URL='postgresql://postgres.<ref>:<PASSWORD>@aws-0-ap-south-1.pooler.supabase.com:5432/postgres'
export CITADEL_TENANT_SLUG='acme'
export CITADEL_TENANT_NAME='Acme Corporation'
export CITADEL_ADMIN_EMAIL='you@company.com'
export CITADEL_ADMIN_NAME='Your Name'

npm run go-live -- --check    # shows the plan, changes nothing
npm run go-live               # does it
```

Expected — this is the real output from a live run:

```
  migrations 0 applied, 26 pending
      → 20260729000500_seed.sql  (reference data only)
      ...
  26 migration(s) applied.

  Bootstrapping your tenant
  ✓ tenant 0db42187-40cf-426f-8c48-8c71e48e7338
  ✓ 4 built-in admin roles
  ✓ permissions granted (Super Admin: 129)
  ✓ you@company.com → Super Admin

  Verifying
  ✓ permissions   129
  ✓ tenants       1
  ✓ admin roles   4
  ✓ principals    1
  ✓ WAF rules     18
  ✓ RLS enabled   177
  ✓ no demo tenants

  Database is live.
```

**Copy the tenant UUID.** Netlify needs it.

Safety rails, all tested:

- Refuses the pooled port 6543
- Refuses to run over an existing install without `--force`
- Ledger-tracked, so re-running is safe
- Verifies afterwards and **exits 1** if anything is wrong
- `--with-demo` if you want Acme India for evaluation

### Add a second administrator — not optional

```bash
npm run add-admin -- colleague@company.com "Their Name"
npm run add-admin -- auditor@company.com "External Auditor" --role "Auditor"
npm run add-admin -- --list
```

**One Super Admin is a broken install.** `CHECK (decided_by <> requested_by)`
means a lone administrator can request a critical action — deleting quarantined
evidence, enforcing a WAF rule, retiring a host — and has nobody to approve it.
It can be requested and never performed, and nobody discovers this until the
first emergency. `--list` warns until there are two.

### Then create the Supabase logins

**Authentication → Users → Add user** for each email.

The principal is the *authorisation*; the Supabase user is the *identity*.
Both are required and CITADEL will not create the second for you — because
if it auto-created principals on first sight, signing up to your Supabase
project would be a privilege escalation into a security console.

---

## Step 3 — JWT verification material

**Settings → API → JWT Settings.** One of:

- **Legacy HS256** → copy the JWT Secret → `SUPABASE_JWT_SECRET`
- **Current RS256** → `https://<ref>.supabase.co/auth/v1/.well-known/jwks.json`
  → `SUPABASE_JWKS_URL`

And the issuer, which is **not optional**:

```
SUPABASE_JWT_ISSUER=https://<ref>.supabase.co/auth/v1
```

Without it a validly signed token from *any other Supabase project on the
internet* authenticates against your API. There is a test for exactly this.

---

## Step 4 — Render

**New → Blueprint** → your repo. `render.yaml` is already there.

Set in the dashboard (never in git):

```
DATABASE_URL           the POOLED string, port 6543
SUPABASE_JWKS_URL      https://<ref>.supabase.co/auth/v1/.well-known/jwks.json
   (or SUPABASE_JWT_SECRET for legacy projects)
SUPABASE_JWT_ISSUER    https://<ref>.supabase.co/auth/v1
CITADEL_CORS_ORIGINS   https://<your-site>.netlify.app
CITADEL_SERVICE_TOKEN  Render generates it — copy it, agents need it
```

`NODE_ENV=production` is already in the blueprint, which closes the
`dev:<upn>` back door even if the JWT variables were missing.

**Free-tier caveat:** the service **sleeps after 15 minutes idle**, 30–60 s to
wake. For agents that matters — a timed-out heartbeat is indistinguishable from
a dead agent, so your fleet view will show healthy machines as unreachable.
Free fixes: [cron-job.org](https://cron-job.org) hitting `/health` every 10
minutes, or use Koyeb, which does not sleep.

---

## Step 5 — Netlify

**Add new site → Import from Git.** Settings come from `netlify.toml`.

**Site configuration → Environment variables:**

```
CITADEL_API_URL    https://<your-api>.onrender.com
CITADEL_TENANT_ID  the UUID go-live printed
```

The build **fails** without `CITADEL_API_URL`, deliberately: a console built
without it points at `http://127.0.0.1:8787` — the visitor's own machine — and
produces a site that looks broken in a way that takes an hour to diagnose. It
also rejects plaintext `http://`, because browsers block mixed content from an
https page.

Then go back to Render and set `CITADEL_CORS_ORIGINS` to your real Netlify URL.

---

## Step 6 — verify

```bash
curl https://<your-api>.onrender.com/health

# dev auth MUST be dead
curl -H 'authorization: Bearer dev:you@company.com' \
     https://<your-api>.onrender.com/v1/fleet
# → 401.  If this returns 200, stop and fix it.
```

And against the live database, the test that would have caught the search_path
bug:

```bash
DATABASE_URL='...6543...' npm run test:postgres
# 18 passed   0 failed
```

---

## Command reference

| | |
|---|---|
| `npm run go-live -- --check` | show the plan, change nothing |
| `npm run go-live` | migrate + bootstrap your tenant |
| `npm run go-live -- --with-demo` | include Acme India for evaluation |
| `npm run go-live -- --force` | bootstrap over an existing install |
| `npm run add-admin -- e@x.com "Name"` | add a Super Admin |
| `npm run add-admin -- --list` | who has access, four-eyes status |
| `npm run db:rehearse` | migrations twice, offline, 5 seconds |
| `npm run test:postgres` | full request path on a real pool |
| `npm test` | 2,208 tests |

---

## Enrolling your first agent

```bash
export CITADEL_API=https://<your-api>.onrender.com
export CITADEL_TOKEN=<CITADEL_SERVICE_TOKEN from Render>
export CITADEL_TENANT=<tenant uuid>
node packages/agent/src/agent.mjs
```

It appears in **Agent Fleet** immediately — before it reports protection state,
shown as *awaiting report* rather than pretending to be protected. That path is
guarded by a regression test, because it used to enrol successfully and then be
invisible everywhere in the product.

---

## Still outstanding

- **mTLS for agents.** The service token is a bearer string; fine over TLS for
  a pilot, but a stolen token can enrol a fake host.
- **CSP `connect-src`** — one line in `netlify.toml` once your API URL is fixed.
- **Pagination** — lists cap at 200–500. Add cursor pagination before ~400
  hosts.
- **Supabase free tier pauses after 7 days idle.** A request wakes it.
- **3 partial modules** — Identity Security, Threat Intelligence, Remote Access.
- **Rule coverage 69/220**, no screen-reader testing, Chromium only.
