# Deploying CITADEL on free tiers

Your four answers, implemented. Everything below has been built and tested —
**2,208 tests, 0 failing.**

One thing changed in the plan, and you need to read it before you start.

---

## The problem with Netlify

**Netlify hosts the console. It cannot host the API.** Not a configuration
problem — three structural ones:

| | |
|---|---|
| **The API is a long-running server** | `node:http`, always listening. Netlify Functions are request-scoped Lambdas: start, answer one request, stop. |
| **It holds a Postgres pool** (`max: 10`) | Every invocation is a fresh process, so the pool never warms. Worse, N concurrent invocations open N pools — Supabase's free connection limit is gone in minutes. |
| **Durable audit commits *after* the response** | Events marked `durable` are buffered and written on a separate transaction once the request unwinds, so a 403 denial survives the rollback. A function frozen the instant it returns loses exactly the audit events that matter most: the denials. |

Netlify's free tier is also now **300 credits/month** (~15 GB bandwidth), not
the old 100 GB — and when credits run out the site stops serving. Fine for a
console. Not something to put an agent fleet behind.

**So: console on Netlify, API on something that stays running.** Both free.

```
   Agents ─────────────────┐
                           ▼
   Browser ──► Netlify ──► Render ──► Supabase
               (console)   (API)      (Postgres + Auth)
                free       free        free
```

---

## 1. Supabase, step by step

### 1.1 Create the project

1. [supabase.com](https://supabase.com) → **New project**
2. Region: **South Asia (Mumbai) `ap-south-1`** — you are in Mumbai; this is
   the difference between 30 ms and 300 ms per query
3. Save the database password. You cannot retrieve it later, only reset it.

### 1.2 Get the two connection strings

**Settings → Database → Connection string → URI.** You need both, and using
the wrong one is the most common deployment mistake:

| Port | Name | Use for |
|---|---|---|
| **5432** | Direct **or Session pooler** | Migrations |
| **6543** | Transaction pooler | The API, always |

> **The direct host is IPv6-only** (`db.<ref>.supabase.co`) unless you pay for
> the IPv4 add-on — and **Render, Railway and GitHub Actions are all
> IPv4-only**. Use the **Session pooler** on 5432 instead: same purpose, works
> over IPv4. Its username is `postgres.<project-ref>`, not `postgres`.
>
> Also check which cluster you are on. `aws-0` and `aws-1` are different, and
> the wrong one gives "Tenant or user not found" — which reads like a username
> problem. `npm run go-live` probes for all of this and names the fix.

Pointing the API at 5432 exhausts Supabase's connection limit under any real
concurrency.

### 1.3 Apply the migrations

Rehearse first. This runs the real deploy algorithm twice against a throwaway
Postgres and catches a migration that would fail against your project — in five
seconds, rather than against your live database:

```bash
npm run db:rehearse
# pass 1: applied 26 migration(s)
# pass 2: applied 0 migration(s)  ✓ second deploy is a clean no-op
# ✓ no duplicate rows, no orphaned hosts
```

Then deploy:

```bash
export DATABASE_URL='postgresql://postgres.<ref>:<pw>@aws-0-ap-south-1.pooler.supabase.com:5432/postgres'
npm run db:check     # list what will run
npm run db:deploy    # apply, tracked in citadel_migrations
```

Re-running is safe — every migration is ledger-tracked, every seed insert uses
`on conflict do nothing`, and the demo heartbeat updates are guarded with
`last_heartbeat is null` so they can never rewrite a live machine's state.

> Skip the `*_seed.sql` files if you do not want the demo tenant, but keep the
> reference data inside them: permissions, editions, the setting catalogue, WAF
> rules, URL categories. Without those the console has no permissions to grant.

### 1.4 Get the JWT verification material

**Settings → API → JWT Settings.** Supabase issues one of two kinds:

- **Legacy (HS256)** — copy the **JWT Secret** → `SUPABASE_JWT_SECRET`
- **Current (RS256/JWKS)** — use
  `https://<ref>.supabase.co/auth/v1/.well-known/jwks.json` → `SUPABASE_JWKS_URL`

Either works. If both are set, JWKS wins.

You also need the issuer, which is **not optional**:

```
SUPABASE_JWT_ISSUER=https://<ref>.supabase.co/auth/v1
```

Without it, a validly signed token from *any other Supabase project on the
internet* authenticates against your API. There is a test for this.

### 1.5 Invite your users — CITADEL does not auto-create them

**Authentication → Users → Add user** creates the Supabase identity. That is
only half of it.

CITADEL deliberately **does not auto-provision principals**. Supabase Auth
answers *"who is this?"*; CITADEL answers *"may they do anything here?"*. If a
principal were created on first sight, anyone who could sign up to your
Supabase project would gain a foothold in a security console.

So for each person, create the principal too:

```sql
insert into citadel.principal (tenant_id, kind, upn, display_name, email, enabled)
values (
  (select id from citadel.tenant where slug = 'your-tenant'),
  'user', 'ravi.menon@acme.co.in', 'Ravi Menon', 'ravi.menon@acme.co.in', true
);

-- then grant a role
insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
values (
  (select id from citadel.admin_role
    where tenant_id = (select id from citadel.tenant where slug = 'your-tenant')
      and name = 'Security Officer'),
  (select id from citadel.principal where upn = 'ravi.menon@acme.co.in'),
  'tenant'
);
```

On their first successful login the Supabase `sub` is bound to the principal
automatically, so later logins match on subject even if the email changes.

**Free tier:** 500 MB database, 50,000 monthly active users, 2 projects. Pauses
after 7 days of inactivity — a wake-up request restores it.

---

## 2. Netlify (console) + Render (API)

### 2.1 API on Render — do this first

The console needs the API's URL at build time.

1. [render.com](https://render.com) → **New → Blueprint** → point at your repo.
   `render.yaml` is already in the repository.
2. Set these in the dashboard (they are `sync: false`, so Render prompts and
   never stores them in git):

```
DATABASE_URL           the POOLED 6543 string
SUPABASE_JWT_SECRET    or SUPABASE_JWKS_URL
SUPABASE_JWT_ISSUER    https://<ref>.supabase.co/auth/v1
CITADEL_CORS_ORIGINS   https://your-site.netlify.app
CITADEL_SERVICE_TOKEN  Render generates this — copy it, agents need it
```

`NODE_ENV=production` is already set in the blueprint, which closes the
`dev:<upn>` back door on its own even if the JWT variables were somehow missing.

3. Note your URL: `https://citadel-api.onrender.com`

**The free-tier caveat that actually matters:** a free Render service **sleeps
after 15 minutes idle** and takes 30–60 s to wake. For the console that is
annoying. For agents it is worse — a heartbeat that times out against a
sleeping API is indistinguishable from an agent that has stopped, and your
fleet view will show healthy machines as unreachable.

Two free fixes:
- **Keep it warm** — [cron-job.org](https://cron-job.org) hitting `/health`
  every 10 minutes. ~4,300 requests/month, free.
- **Use Koyeb instead** — free tier does not sleep.

### 2.2 Console on Netlify

1. [netlify.com](https://netlify.com) → **Add new site → Import from Git**
2. Build settings are read from `netlify.toml` — leave them alone
3. **Site configuration → Environment variables:**

```
CITADEL_API_URL = https://citadel-api.onrender.com
```

The build **fails** without it, deliberately. A console built with no API URL
points at `http://127.0.0.1:8787` — the *visitor's own machine* — and produces
a site that looks broken in a way that takes an hour to diagnose. It also
rejects a plaintext `http://` URL, because browsers block mixed content from an
https page and every call would fail silently.

4. Deploy, then go back to Render and set `CITADEL_CORS_ORIGINS` to your real
   Netlify URL.

> That last step is not optional. The API had **no CORS headers at all** from
> Phase 0 through Phase 6 — 1,706 passing tests, a working API, a working
> console, and they could not speak, because every test called the API from
> Node instead of a browser.

---

## 3. Pagination at 200–500 hosts

**No change needed now.** Current caps:

| Endpoint | Cap |
|---|---|
| `/v1/fleet` | 200 default, 500 max |
| `/v1/endpoints` | 200 default |
| Most lists | 100–200 |

At 500 hosts you are exactly at the ceiling — the list works, but there is no
page 2, so anything beyond 500 is invisible. **Add cursor pagination before you
pass ~400 hosts**, not after.

Server-side filters already carry the load in the meantime:

```
/v1/fleet?os=windows
/v1/fleet?connectivity=offline
/v1/fleet?status=never_reported
/v1/fleet?unreported=true       ← the broken installs
/v1/fleet?q=SRV
```

And the default sort is by triage priority, so the machines that need attention
are on the first screen regardless of fleet size.

---

## 4. LLM: free tiers, implemented

The Copilot was extractive-only. It now supports real providers, with **Groq
and Gemini implemented and tested** (52 tests).

### Which to choose

| Provider | Free tier | Trains on your data? | Model |
|---|---|---|---|
| **Groq** ← recommended | 1,000 req/day, 30 RPM | **No** | Llama 3.3 70B |
| **Google AI Studio** | 1,500 req/day Flash, 15 RPM | **Yes, on free tier** | Gemini 2.5 Flash |
| **Cerebras** | ~1M tokens/day, 30 RPM | No | Llama 3.3 70B |
| **OpenRouter** | 50 req/day | No | 20+ models |
| **Cloudflare Workers AI** | 10k neurons/day | No | Llama, Mistral |

**Use Groq.** Gemini's free allowance is larger, but Google's free-tier terms
permit using your prompts to improve their models — and this Copilot's prompts
contain your security findings, hostnames and incident detail. That is a
knowing trade, not a default. The code records `trainsOnFreeTier` per provider
so the UI can say so.

### Configure it

```bash
# Groq — console.groq.com/keys, no credit card
CITADEL_LLM_PROVIDER=groq
CITADEL_LLM_API_KEY=gsk_...
CITADEL_LLM_MODEL=llama-3.3-70b-versatile

# or Gemini — aistudio.google.com/apikey
CITADEL_LLM_PROVIDER=gemini
CITADEL_LLM_API_KEY=AIza...
CITADEL_LLM_MODEL=gemini-2.5-flash

# or anything OpenAI-compatible (OpenRouter, Cerebras, local Ollama)
CITADEL_LLM_PROVIDER=openai_compatible
CITADEL_LLM_BASE_URL=https://openrouter.ai/api/v1
CITADEL_LLM_API_KEY=sk-or-...
```

Set nothing and it stays extractive, which works and says so on screen.

### What it will not do

**A configured provider that fails is an error, never a silent downgrade to
extractive.** Free tiers rate-limit constantly, so this path runs for real. If
a rate-limited call quietly returned retrieved text instead, you could not tell
a generated answer from a cited one — and those carry very different
warranties. A 429 gets its own error code so the UI can say *"the free quota is
spent"* rather than *"something broke"*.

---

## Everything free, in one table

| Layer | Service | Free tier | Catch |
|---|---|---|---|
| Database + Auth | **Supabase** | 500 MB, 50k MAU | Pauses after 7 days idle |
| API | **Render** | 750 h/month | **Sleeps after 15 min** |
| API (no sleep) | **Koyeb** | 1 nano instance | Smaller instance |
| API (alt) | **Google Cloud Run** | 2M req/month | Cold starts, needs card |
| Console | **Netlify** | 300 credits (~15 GB) | Stops when credits run out |
| Console (alt) | **Cloudflare Pages** | Unlimited bandwidth | Static only — fine, that is all it needs |
| LLM | **Groq** | 1,000 req/day | Rate limited |
| Threat intel | **AbuseIPDB** | 1,000 checks/day | Not yet wired up |
| Cron / keep-warm | **cron-job.org** | Free | — |
| Agents | self-hosted | — | No licence |

**Total: ₹0/month.** The only thing that cannot be free is **iOS MDM** — Apple
Push requires a paid Developer account at $99/year. That is Apple's constraint.

If Netlify's 300 credits look tight, **Cloudflare Pages** has unlimited
bandwidth on its free tier and the console is pure static files. Same
`build-console.mjs`, same output directory.

---

## Verify before you trust it

```bash
npm run db:rehearse    # migrations apply twice cleanly
npm test               # 2,208 tests
npm run test:auth      # 46 JWT tests, every classic bypass
npm run test:llm       # 52 provider tests
```

Then, against the deployed API:

```bash
curl https://citadel-api.onrender.com/health

# dev auth must be DEAD in production
curl -H 'authorization: Bearer dev:ravi.menon@acme.co.in' \
     https://citadel-api.onrender.com/v1/fleet
# → 401. If this returns 200, stop and fix it before going further.
```

---

## Security notes on what was built

The JWT verifier is hand-rolled against `node:crypto` rather than pulling in
`jose` — 80 lines against a dependency that is mostly algorithm negotiation we
deliberately do not want. Every classic bypass is tested:

- **`alg=none`** rejected in every spelling
- **Algorithm confusion** — the attack where an RS256 *public* key is used as
  an HS256 shared secret, letting anyone who can read your public key mint any
  identity. The algorithm family is pinned by configuration and never read from
  the token to decide what to do.
- **Cross-project tokens** rejected via `iss`/`aud`
- **Missing `exp`** rejected — a token that never expires is a password
- **Unknown `kid`** triggers one rate-limited JWKS refetch, so rotation works
  but random kids cannot be used to hammer the endpoint
- **Identical 401s** — every failure returns the same body. An error that
  distinguishes "bad signature" from "no such principal" is a debugger for
  forging tokens.
- **Service token compared in constant time** — `===` on a secret leaks its
  prefix to anyone patient enough to measure

And `dev:<upn>` closes itself two ways: when JWT auth is configured, **and**
when `NODE_ENV=production`. Either alone fails open — someone deploys without
`NODE_ENV`, or configures Supabase and leaves the back door standing beside it.

---

## Still outstanding

- **mTLS for agents.** The service token is a bearer string; over TLS that is
  fine for a pilot, but a stolen token can enrol a fake host.
- **CSP `connect-src`** — cannot be set until your API URL is fixed. One line
  in `netlify.toml` once you have it.
- **Inline script/style** in the portal forces `'unsafe-inline'`. A refactor,
  not a config change.
- **3 partial modules** — Identity Security, Threat Intelligence, Remote Access
  work, but module-level permissions were never seeded.
- **Rule coverage 69/220.**
- **No screen-reader testing**, Chromium only.
