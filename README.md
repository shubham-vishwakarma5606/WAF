# CITADEL — Unified Access Fabric

Governance-first remote access for **Windows, Linux and macOS**.
One policy engine, one audit chain, one API — with licensing, an MSP portal,
cross-platform local-user provisioning and a three-engine AI threat detector.

```
2,247 tests · 0 failing
88 database · 128 API · 45 agent · 128 phase1 · 135 phase2 · 135 phase3
287 phase4 · 136 phase4b · 278 phase5 · 86 phase6 · 38 console
284 screens · 36 docs · 115 browser
```

**18 of 21 modules shipped, 3 partial, 0 planned** — every module is built.
185 tables, 107 functions, 25 migrations, 24 route modules, 127 permissions,
312 API operations, 15 console screens.
Status is derived from the codebase, not asserted — the build fails if the
documentation and the router disagree. See
`Citadel-Docs/01_Product/16-delivery-status.md` and `DOCS-INTEGRITY.md`. `PHASE1.md` … `PHASE6.md`
record what each phase delivered and what it deliberately did not.

**New here? Read `TESTING.md` — a ten-minute guided tour.**

**Going live on Supabase + Render? `GO-LIVE-SUPABASE.md`** — one command
(`npm run go-live`) takes an empty project to a working install.

**Deploying free? Read `DEPLOY-FREE.md`** — Supabase + Netlify + Render, all
on free tiers, step by step.

**Going live? Read `GO-LIVE.md`** — what is real, what is simulated, what is
free, and the four things only you can supply.

The console meets WCAG 2.1 AA: 780 axe violations down to 0 across all 31
screens, held by 115 regression tests. `ACCESSIBILITY.md` records what was
measured, what changed, and what is still untested.

---

## Quick start

```bash
npm install
npm start          # API + console, seeded, on http://127.0.0.1:3000

# Everything runs against an in-process PostgreSQL (PGlite) — no server needed
npm test          # full suite
npm run api       # API on :8787, ephemeral DB, seeded demo tenant
npm run agent     # host agent, enrols this machine
```

Against a real Supabase project:

```bash
cp .env.example .env      # fill in DATABASE_URL etc.
npm run db:check          # list pending migrations
npm run db:deploy         # apply them
DATABASE_URL=... npm run api
```

---

## Layout

```
supabase/migrations/    23 migrations — schema, functions, RLS, seed
packages/api/            HTTP API (node:http only, zero framework deps)
  src/server.mjs           router, auth, permission gate, approval interception
  src/lib/db.mjs           Supabase / PGlite dual driver, tenant-scoped txns
  src/lib/audit.mjs        the only way anything writes an event
  src/routes/              identity · policy · sessions · localusers
                           threat · license · msp · audit · agent
packages/agent/          cross-platform host agent
  src/platform/index.mjs   Windows / Linux / macOS abstraction
  src/agent.mjs            enrol → heartbeat → poll → execute → report
tests/                   db · api · agent suites
scripts/                 db-harness (PGlite) · supabase-deploy
```

---

## Design rules the code actually enforces

**1. Config follows the identity, not the server.**
`resolve_config()` merges `system → role → group → user → device` and returns the
winning value *plus the full candidate chain*. That chain is stored on the session
row, so months later you can prove what applied.

```sql
select value, scope_kind, provenance
  from citadel.resolve_config(:tenant, :principal, :device, :country, :os);
```

**2. Two RBAC axes, never merged.**
`access_role` = what a user **gets** (a config bundle, with inheritance and
attribute-driven dynamic membership). `admin_role` = what an admin may **do**
(scoped permissions, deny-wins).

**3. Critical permissions never execute inline.**
Anything marked `risk = 'critical'` — disabling an AI engine, adding a local user to
Administrators/sudo/wheel, opening a geo allow-list, MFA exemption, tenant management
— returns **HTTP 202** and queues four-eyes approval. `CHECK (decided_by <> requested_by)`
makes self-approval impossible at the database level.

**4. Failures are logged as richly as successes.**
`admin.permission_denied`, `security.geo_blocked` and risk terminations are emitted
with `durable: true`: they are buffered and committed on a **separate transaction**
after the request rolls back. Without this, the events that matter most would vanish
with the 403. *(This was a real bug the test suite caught.)*

**5. The audit log audits its reader.**
`audit.viewed` and recording playback are themselves events.

**6. Tenant isolation is enforced by the database.**
Every tenant-scoped table has RLS keyed on `current_setting('citadel.tenant_id')`,
set per request. Swapping the `X-Tenant-Id` header cannot leak data — there is no
application code path that bypasses it.

---

## Cross-platform support

The same API call provisions a local account on any OS. The server renders the
platform-correct command sequence; the agent just runs it.

| | Windows | Linux | macOS |
|---|---|---|---|
| create | `New-LocalUser` + `Add-LocalGroupMember` | `useradd` + `chpasswd` + `chage` | `dscl -create` ×6 + `createhomedir` + `dseditgroup` |
| delete | `Remove-LocalUser` | `userdel --remove` | `sysadminctl -deleteUser` |
| disable | `Disable-LocalUser` | `usermod --lock --expiredate 1` | `dscl AuthenticationAuthority ";DisabledUser;"` |
| expiry | `net user /expires` | `chage --expiredate` | `pwpolicy -setpolicy` |
| service | Windows Service | systemd unit | LaunchDaemon + TCC/PPPC profile |
| default group | Remote Desktop Users | citadel-users | staff |
| default shell | — | `/bin/bash` | `/bin/zsh` |

Policy settings carry an `os_scope`, so `linux.allow_sudo` is invisible to Windows
hosts and `macos.fda_required` only resolves on macOS.

```bash
# preview any platform's commands without executing
curl -X POST :8787/v1/local-users/plan -d '{"os":"macos","operation":"create_user","username":"u"}'
```

Passwords are generated server-side (20 chars), stored as a **vault reference**, and
substituted on the host at execution time — never returned by the API, never written
to the database.

---

## AI threat engine

Three detectors, one fused verdict:

| Engine | Catches | Signal |
|---|---|---|
| **Signature** | the known | 8 seeded IOCs across all 3 OSes — Mimikatz LSASS, ransomware canary, certutil LOLBin, Linux reverse shell, cron injection, macOS TCC tampering, unsigned LaunchDaemon |
| **IP reputation** | the obviously hostile | CIDR-indexed scores from AbuseIPDB / Spamhaus / TOR exits / C2 trackers / Shodan |
| **Behavioural (UEBA)** | the novel | per-user baselines: logon hour, geo distribution, app mix, session length, egress p95, device fingerprints |

```
fused = max( signature,                              -- a definite IOC stands alone
             iprep if iprep >= 95,                   -- confirmed C2 needs no corroboration
             0.62·behavioural + 0.22·iprep + 0.16·signature )
```

That second floor was added after testing: a max-reputation botnet C2 address was
scoring only 59 under pure weighting and slipping past the 70 threshold.

Autonomous response (`alert` → `stepup_mfa` → `terminate` → `isolate_host`) is
threshold-driven, per tenant, fully audited and reversible.

---

## Licensing & MSP

- Editions (`desktop` → `web_mobile` → `enterprise` → `ultimate`) gate modules;
  `license_check()` is called before every session is brokered.
- Perpetual, subscription and trial models; host-fingerprint activations; soft/hard/
  monitor enforcement with a 10% grace band; offline grace days.
- **Seat optimiser** reads real concurrency and reports right-size vs upsell.
- MSP: parent/child tenants, consolidated MRR/ARR, suspend & resume, scoped
  delegation, and **herd immunity** — block an IP once, propagate to every managed
  tenant in one call.

---

## API surface

`GET /v1` returns the live route table. Highlights:

```
GET    /v1/settings/effective?principal=&os=&country=   effective config + provenance
POST   /v1/settings/simulate                            blast radius before you save
GET    /v1/policy/as-of?at=<ts>                         reconstruct historical config
POST   /v1/local-users                                  Windows | Linux | macOS
POST   /v1/local-users/plan                             preview commands, no execution
POST   /v1/threat/evaluate                              three-engine fusion
POST   /v1/threat/blocklist                             + propagate_all_tenants
GET    /v1/licenses/optimise                            seat right-sizing
GET    /v1/msp/cross-tenant-threats                     campaign correlation
GET    /v1/audit/verify                                 hash-chain integrity proof
POST   /v1/agent/enroll | /heartbeat | /jobs | /telemetry
```

Auth: `Bearer dev:<upn>` in development, Supabase JWT in production, and a service
token for agents. `X-Tenant-Id` selects the tenant; RLS does the rest.

---

## Supabase notes

- Migrations create a dedicated `citadel` schema; add it to *Settings → API →
  Exposed schemas* if you want PostgREST access alongside this API.
- Use the **pooled** connection (port 6543) for the API and the **direct**
  connection (5432) for migrations.
- `SUPABASE_SERVICE_ROLE_KEY` maps to `citadel.is_service_role()`, which bypasses
  RLS. Give it to the API and agents only — never to a browser.
- Extensions required: `pgcrypto`, `citext`, `btree_gist` (all standard on Supabase).

---

## Test coverage

| Suite | Tests | Proves |
|---|---:|---|
| `db.test.mjs` | 88 | role resolution, precedence & locking, OS scoping, deny-wins, self-approval constraint, hash chain + append-only triggers, 24 planner combos, IP CIDR matching, fusion maths, licence gating, RLS isolation, config history |
| `api.test.mjs` | 128 | auth, permission gate + denial auditing, four-eyes interception, provisioning on all 3 OSes, agent contract, threat endpoints, licensing, MSP, session brokering (licence → geo → risk), audit self-auditing, tenant isolation over HTTP |
| `agent.test.mjs` | 32 | real platform detection, all 3 platform modules, real shell execution, dry-run safety, full enrol → poll → execute → report cycle against a live API |

Run `npm test`.
