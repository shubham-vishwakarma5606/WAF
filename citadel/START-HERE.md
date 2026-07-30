# CITADEL — Unified Security Fabric

Governance-first endpoint and access security for the mid-market. Windows,
Linux and macOS. 21 modules, one identity graph, one policy resolver, one
hash-chained audit trail.

**2,247 tests, 0 failing.** Every one runs against a real PostgreSQL engine.

---

## Run it in one command

```bash
cd citadel
npm install
npm start
```

Opens on `http://127.0.0.1:3000` with a seeded database, an API on `:8787`, and
a console signed in as a Security Officer. Nothing to configure, nothing to
install beyond Node 20. Data is in memory — restart for a clean slate.

Then read `citadel/TESTING.md` for a ten-minute guided tour of what is worth
clicking.

---

## Which document you want

| If you want to | Read |
|---|---|
| **Try it** | `citadel/TESTING.md` |
| **Deploy to Supabase + Render** | `citadel/YOUR-DEPLOYMENT.md` ← your project |
| Deploy generically, free tiers | `citadel/DEPLOY-FREE.md` |
| Know what is real vs simulated | `citadel/GO-LIVE.md` |
| Understand the architecture | `citadel/README.md` |
| Accessibility work | `citadel/ACCESSIBILITY.md` |
| Full specification | `Citadel-Docs/_portal/index.html` |

---

## What is in this archive

```
citadel/            the implementation
  packages/api      25 route modules, 318 operations, node:http only
  packages/console  32-screen portal, no framework
  packages/agent    cross-platform host agent
  supabase/         26 migrations — 185 tables, 109 functions
  scripts/          go-live, add-admin, demo, migration rehearsal
  tests/            19 suites

Citadel-Docs/       generated documentation portal
  _generators/      the module registry the docs are built from
  OpenAPI/          318 operations, generated FROM the live router
```

`node_modules` is excluded. Run `npm install`.

---

## Going live

```bash
cd citadel
npm run db:rehearse                # migrations twice, offline, 5 seconds
npm run go-live -- --check         # show the plan
npm run go-live                    # migrate + create your tenant and admin
npm run add-admin -- second@you.com "Name"
```

`go-live` refuses the transaction pooler, refuses an IPv6-only host it cannot
reach, catches an unencoded password, catches the wrong pooler region, and
verifies afterwards. `YOUR-DEPLOYMENT.md` has your exact values.

**Rotate your Supabase database password before you do anything else** — the
one you shared over chat should be considered public. No credential is stored
anywhere in this archive.

---

## What this is honest about

Read `GO-LIVE.md` for the full list. The short version:

- **Auth** ships as Supabase JWT (ES256/JWKS or HS256), tested against every
  classic bypass. The `dev:<upn>` back door closes itself when JWT auth is
  configured *and* when `NODE_ENV=production`.
- **Interfaces with no integration**, each stating so on its own screen: cloud
  connectors (simulated), Copilot (extractive unless you add a free Groq or
  Gemini key), ClickHouse (never run at volume), MDM transports, kernel
  telemetry (process-table polling, not ETW/eBPF).
- **iOS MDM cannot be free** — Apple Push needs a $99/year developer account.
  Everything else in the stack runs on free tiers.
- **No pagination.** Lists cap at 200–500. Add cursor pagination before ~400
  hosts.
- **3 partial modules**: Identity Security, Threat Intelligence, Remote Access
  — the engines work, module-level permissions were never seeded.
- **Rule coverage 69/220.** Tests assert far more, but where a test does not
  cite the rule it proves, nobody can show an auditor which one covers it.
- **Chromium only**, no screen-reader testing.

---

## Defects the tests found, and why they mattered

Each of these passed every test that existed at the time.

**The API was dead on real PostgreSQL.** 83 of 109 PL/pgSQL functions reference
tables unqualified, relying on a `search_path` the migrations set. PGlite is one
long-lived session so it persisted; a real connection pool hands out a fresh
session and every permission check returned 500. 2,208 tests were green.

**`/health` returned `200 ok` without touching the database.** Render would have
routed live traffic to an API where every request failed.

**An enrolled agent was invisible.** `POST /v1/agent/enroll` returned 201, then
the machine appeared nowhere — the inventory view inner-joined a table nothing
populated. An inventory system that silently drops rows.

**Four-eyes had no exit.** Critical actions queued an approval and nothing ever
consumed one. Every test asserted the 202 and stopped.

**The API had no CORS headers at all.** 1,706 passing tests, a working API, a
working console, unable to speak — because every test called the API from Node
rather than a browser.

A test suite only covers the environment it runs in.
