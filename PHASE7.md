# Phase 7 — Production gate

Console authentication, tenant-teardown-to-one production tenant, Bitdefender-style
remote agent operations, and the removal of every piece of demonstration data.

**Why this phase exists.** Phases 1–6 built capability; the console that showed it
off was a demo instrument: it booted straight into six seconds of animation,
rendered fabricated sessions, hosts, threats and approvals, and accepted a
`dev:` bearer token as "authentication". None of that is survivable in front of a
real deployment. This phase turns the same codebase into something you can hand
to an administrator.

## Delivered

| Area | Code | Tests |
|---|---|---|
| Local auth (sign-in, lockout, TOTP, reset) | `routes/auth.mjs`, `lib/localauth.mjs` | `auth-local.test.mjs` (51) |
| Agent scan / reports / uninstall | `routes/agent.mjs`, `packages/agent/src/agent.mjs` | `agent-jobs.test.mjs` (39) |
| Sign-in gate, restricted nav, agent console | `packages/console/auth.js`, `index.html`, `navigation.js`, `screens/agent.js` | `console-gate.test.mjs` (102) |
| Production teardown | `scripts/production-reset.mjs` migration `20260729002700` | exercised end-to-end in the suites above |

## Verification

```
  51  auth-local.test.mjs    generic 401s, lockout, TOTP, rotation, register-is-a-request
  39  agent-jobs.test.mjs    job lifecycle, four-eyes uninstall, self-approval blocked
 102  console-gate.test.mjs  gate fails closed, restricted nav, clean seeded state
────
```

Plus the two suites that pin the invariants this phase was not allowed to break:
`browser.test.mjs` now drives the login gate against a real API (fresh no-token
session shows the gate; a bad password yields the generic error; the production
anchor `shubam`/`Citadel#2026` signs in and is forced to rotate), and
`docs.test.mjs` regenerates and re-checks the OpenAPI spec — the auth and agent
routes are mined from the live router like everything else.

## Decisions that cost something, on purpose

**The console fails closed.** If `auth.js` does not load, the console never
boots — there is no anonymous console path to fall back to. Sign-in errors are
deliberately unhelpful: "Invalid username or password" whether the account is
missing, the password wrong, or the credential locked (the audit log, which is
the right place, gets the specific reason).

**Create New User creates a request, not an account.** The principal is stored
disabled; an existing administrator activates and roles it. Self-service access
to a security console is a contradiction.

**Remote uninstall never runs inline.** `POST /v1/agent/uninstall` carries the
`critical`-rated `agent.uninstall` permission, so the first call returns 202 and
queues an approval; a *different* principal must approve it and the requester
re-issues the call with the `approval_id`. Self-approval is impossible at the
database level (`CHECK (decided_by <> requested_by)`), and the agent-side
executor dry-runs unless the operator sets `CITADEL_AGENT_ALLOW_UNINSTALL=1` —
a scan and an uninstall must fail differently, at three separate layers.

**Demo data was destroyed, not hidden.** The renderer starts from empty state —
no sessions, no hosts, no threats, no approvals — and `npm run production-reset`
leaves exactly one tenant ("Default Company") and one principal (`shubam`,
Super Admin, `must_rotate = true`, one-time credential `Citadel#2026` whose
hash, not the password, lives in the migration).

**The boot animation answers to the clock.** ~6.2 seconds became ~2 seconds.
Nothing visual was removed that communicates readiness; the slack was removed.
Reloads skip it entirely, as before.

## What this phase deliberately did not do

- **No mail system.** Forgot-password returns the reset token in the response in
  non-production only; production answers identically whether the account exists
  and the token must travel over whatever channel the operator already has.
- **No second-factor push.** TOTP only; WebAuthn is the right next step and was
  out of scope.
- **No RBAC re-scoping.** Non-admins see a restricted *navigation*; the
  permission system underneath is unchanged (132 permissions, deny-wins,
  four-eyes interception) and still enforced by the API — the console hiding a
  screen is convenience, the server denying the call is the control.
