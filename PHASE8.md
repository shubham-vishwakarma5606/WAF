# Phase 8 — The operator path and the deployment plane

Three gaps found by walking the product the way an operator actually walks it,
and the Bitdefender-BEST-style deployment surface the agent story was missing.

**Why this phase exists.** Phase 7 made the console safe to hand over; this
phase makes it *complete* to work in. A verification pass found three dead
ends an administrator hits in the first hour — "connect to my own server",
"a fresh tenant cannot broker its first session", and "a new user cannot be
activated without psql" — and the agent had enrolment but no answer to the
question every Bitdefender customer asks on day one: *which modules do I
install on this OS, and how do I change my mind later, from either side?*

## Delivered

| Area | Code | Tests |
|---|---|---|
| Module catalogue, packages, per-host state, trial-licence promise | migration `20260729002800` | `deploy.test.mjs` (71) |
| Package build/download/revoke, module state, scan gate | `routes/agent.mjs`, `server.mjs` (`sendRaw`) | `deploy.test.mjs` |
| Directory write paths: activate / deactivate / invite / assign / revoke | `routes/identity.mjs`, `routes/auth.mjs` | `deploy.test.mjs` |
| Broker-my-own-session (the Connect button) | `routes/sessions.mjs`, console `hosts` row | `deploy.test.mjs`, `live.js` |
| Installer builder + per-host module drawer | `packages/console/screens/deploy.js` | `screens.test.mjs`, `docs.test.mjs` |
| Endpoint truth: module store, CLI, loopback panel | `packages/agent/src/module-state.mjs`, `cli.mjs`, `panel.mjs` | `deploy.test.mjs` |

## The three gaps, closed

**Connect to my own server.** `POST /v1/sessions` no longer requires
`principal_id` — omitted, it brokers for the *caller*. The whole admission
chain (licence → policy → threat) is identical; the console's hosts table
grew a **⤍ Connect** button per row, and the live binder toasts the brokered
session id and fused risk score — or the real 402/403 reason when the chain
refuses.

**A fresh tenant can broker its first session.** Migration 2800 backfills a
30-day enterprise *trial* licence (soft enforcement, `access` included) for
every licence-less tenant — and, because backfill is a one-off, an
`AFTER INSERT` trigger on `tenant` extends the same promise to every tenant
born later: go-live anchor, MSP-added client, test fixture. It is idempotent
and never overwrites a real licence. Previously the answer was 402
`license_denied` on the very first click, for reasons that had nothing to do
with access.

**Directory administration without psql.** New `rbac.write` routes:
`POST /v1/principals/:id/activate`, `…/deactivate` (also revokes auth
sessions and ends live sessions — a cosmetic flip would be worse than none;
self-deactivation is refused), `POST /v1/principals/invite` (creates a
*disabled* principal with an unknown must-rotate credential — the user sets
their own password via the forgot flow, matching registration semantics),
and `POST/DELETE /v1/admin-roles/:name/assign[/:principal]` — accepting the
UPN an administrator actually knows. The Users screen grew a Directory card
with Activate / Deactivate / Assign role / + Invite, fed by batched
`/v1/admin-roles/assignments`. Everything is audited with names, not just ids.

## The deployment plane

**Console side (Defend → Agent Installer).** The administrator composes the
protection stack per OS from the 8-module catalogue (`core`, `av-engine`,
`edr-telemetry`, `local-users`, `device-control`, `patch`, `vuln-scan`,
`remote-uninstall`), names the package, and builds it. The API stamps the
manifest in, issues a **one-time-shown download token** (sha256 at rest,
30-day expiry, revocable), and `Agent Core` is mandatory and un-uncheckable.
A package row lists downloads and state honestly: active / expired / revoked.

**Download, two ways.** `GET /v1/agent/packages/:id/download` is *public and
self-authenticating*, because an installer bootstrap cannot present a console
session: the `?token=` path (curl) is verified against the stored hash and
streams the script as an attachment; the bearer path (console) is resolved
with the same `resolveContext` as any route plus an `agent.deploy` check and
receives JSON the browser turns into a file (`?raw=1` streams there too).
Revoked ⇒ 403 where it stands — for both paths. Expired ⇒ 410. Packaging is
honest: what ships is the configured bootstrapper; the MSI/PKG/DEB container
is called out as a packaging-pipeline step, on both script variants.

**The BEST module contract, on both sides of the wire.**
Resolution order — a server-side **lock wins outright**, then the recorded
state, then the catalogue default — is implemented identically by the API
(`host_module_state`), the on-host store (`ModuleState`, a JSON file so CLI,
panel and service read the same truth), the CLI
(`citadel-agent status|modules enable|disable [--all]|apply-manifest`), and
the loopback-only panel on `http://127.0.0.1:8890` (off unless
`CITADEL_PANEL=1`; greys out locked modules *with the reason*, and its
offline banner says "syncs on next contact" rather than pretending). Agents
Core cannot be disabled, ever — an unmanaged host is worse than an
unprotected one — and "disable all" skips core rather than failing the
request. The console drawer (`agent.deploy`) toggles, locks and unlocks per
host; a service-token client gets 403 `module_locked` against a lock, so the
lock outranks any local administrator. Scans are gated end-to-end: the API
refuses to queue one against a disabled `av-engine` (409, with the remedy),
and the agent idles its own collector when `edr-telemetry` is off — the
local check exists so "off" stays honest when the API is unreachable.

## Decisions that cost something, on purpose

**The download route is public — and that is written down.** A route that
authenticates *inside its handler* is the kind of thing that gets
"refactored" back into the standard pipeline six months later, silently
breaking enrolment. The handler comment says why; the test suite pins both
paths (bearer JSON, unauthenticated-token attachment, wrong-token 404,
revoked 403 on both).

**Deployment is administration, so it is denied to Security Officers.**
`agent.deploy` is seeded `sensitive`, granted to Super Admin, explicitly
denied to Security Officer — they read the catalogue (`can_build: false` in
the response, so the console can say so instead of hiding) but building an
installer is an administration act, and deny-wins.

**No silent states.** Double activation ⇒ 409. Empty toggle ⇒ 400. Unknown
module keys ⇒ 400 naming them, from the CLI too. The trial trigger fires
`on conflict do nothing` rather than failing a tenant insert over a licence
key collision.

**One migration nearly sank the suites — and the fix is structural, not
local.** 2800 originally narrowed `search_path` to `citadel` alone. PGlite is
one long-lived session, so that setting stayed in force for every runtime
query — `digest()` and `crypt()` live in `public`, and every audit insert
died as `42883 undefined_function` while 100% of table references kept
working. The migration now keeps `citadel, public` like its siblings and says
why in a banner comment; `withTenant()` sets `search_path` per transaction on
the **PGlite driver too** (the file's own comment had documented exactly this
failure mode for the pooled driver and left the other unprotected); the
harness restores the path after applying migrations; and `@electric-sql/pglite`
is pinned to `0.4.6` in devDependencies + lockfile so the toolchain that 2,251
tests were verified against is the toolchain that ships.

## What this phase deliberately did not do

- **No real MSI/PKG/DEB packaging.** The bootstrapper payload is final; the
  container is a packaging-pipeline step and says so on the line that ships.
- **No remote toggle of locked modules from the endpoint.** The panel and CLI
  show locks, explain them, and refuse. That asymmetry is the product.
- **No auto-activation of invited users.** Invitation, registration and
  activation stay three distinct audited facts.
- **No browser-driven test of the new screens in CI.** The jsdom/browser
  suites enumerate screens dynamically (the deploy screen is included when a
  browser binary exists); the API and client logic that back it are pinned by
  `deploy.test.mjs` in every environment.

## Verification

```
  71  deploy.test.mjs     catalogue · build · one-time token · revoke · locks >
                          client · scan gate · trial trigger · directory writes ·
                          broker-for-self · CLI · panel
────
  2,251 tests total · 0 failing   (+ 115 browser where a browser binary exists)
```

The OpenAPI spec is regenerated from the live router (337 → 351 operations)
and `docs.test.mjs` re-checks it — the new routes are documented because the
spec cannot disagree with the server and stay green.
