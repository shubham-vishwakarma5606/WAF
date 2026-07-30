# Phase 4 — Complete

Response and web phase per the roadmap in Volume 1. SOAR was built first because
it consumes XDR incidents and drives the containment surface Phase 3 proved out —
the playbook engine calls the same tables the interactive API does, so automation
has no private back door.

## Delivered

| Module | Code | Schema | API | Tests |
|---|---|---|---|---|
| SOAR | SOR | 1400, 1700 | `soar.mjs`, `lib/soar.mjs` | `phase4.test.mjs` |
| SOC Operations | SOC | 1500, 1700 | `soc.mjs` | `phase4.test.mjs` |
| Browser Security | BRW | 1600, 1700 | `web.mjs` | `phase4.test.mjs` |
| Web Control | WEB | 1600, 1700 | `web.mjs` | `phase4.test.mjs` |

## Verification

```
 88  db.test.mjs        schema, functions, constraints, RLS
128  api.test.mjs       HTTP behaviour end to end
 45  agent.test.mjs     cross-platform execution + telemetry collector
128  phase1.test.mjs    Endpoint, AV, Dashboard
135  phase2.test.mjs    Telemetry, EDR, Patch, Vuln, Reporting
135  phase3.test.mjs    SIEM, XDR, Device Control
287  phase4.test.mjs    SOAR, SOC, Browser Security, Web Control
 38  console.test.mjs   console-to-API integration
───
984  total, 0 failures
```

## Platform totals

- **138 tables**, 77 PL/pgSQL functions, 12 views, 17 migrations
- **19 API route modules**, 102 permissions
- **17 of 21 modules** implemented

## SOAR: automation that carries the same accountability as a person

The engine is deliberately boring — walk the step list, resolve templates, call a
handler, record the result. Everything interesting is in the constraints.

**Validation happens at save time, not run time.** A destructive, irreversible
action without an approval gate is refused when the playbook is written:

```
POST /v1/soar/playbooks   {"name":"Unsafe Kill","definition":[
  {"id":"kill","action":"endpoint.kill_process", ...}]}
→ 400 VALIDATION_FAILED
  "action endpoint.kill_process is destructive and irreversible;
   approval.required must be true"
```

Rejecting this at execution time would be too late: the playbook is already
enabled and the operator already believes it is safe. The action library declares
`destructive` and `reversible` statically so the check can be static too.

**Dry-run is proved, not asserted.** The test counts rows before and after:

```
dry run   → 5 steps planned, every step recorded 'skipped'
            web_rule count unchanged, soc_case count unchanged
live run  → the same 5 steps, and evil-phish.test is genuinely blocked
            in web policy, and CASE-202607-0003 genuinely exists
```

**Version pinning is proved against a live edit.** An execution parks at an
approval gate on v1; v2 is published, replacing the definition entirely; the
execution resumes and runs *v1's* remaining steps. Published versions are
immutable at the database level — `update` on `soar_playbook_version` raises
`insufficient_privilege`.

**Approval expiry escalates and halts.** It never grants:

```
POST /v1/soar/approvals/expire
→ {"expired":1,"escalated":0,"auto_approved":0}
   execution state: halted
   halt_reason:     "approval expired"
   remediation:     "Re-run the playbook after obtaining approval,
                     or complete the remaining steps manually."
```

The principal who triggered the execution cannot approve its own step (403).

Live output of the containment playbook:

```
SOAR execution: waiting_approval
  tree       succeeded  8ms
  isolate    succeeded  4ms
  collect    succeeded  3ms
  kill       PAUSED     awaiting approval
  host isolated before the gate: true
```

The audit actor for every automated step is the playbook, not the operator — but
the human who set it running stays attached:

```json
{"kind":"playbook","display_name":"Phishing Triage",
 "playbook_version":1,"execution_id":"…","triggered_by":"…ravi…","trigger":"manual"}
```

## SOC: the clock starts when the alert does

`SOC-BR-02` is the rule most products get wrong. Starting the SLA at first human
touch flatters the numbers — a case nobody looked at for six hours shows as
instant. Here the deadlines are computed in `soc_open_case()` from `created_at`,
and the test asserts the arithmetic exactly (high severity → 480 minutes).

Risk is reported as *consumed fraction of budget*, so the warning precedes the
breach:

```
CASE-202607-9001   medium    at_risk   93.6% consumed
CASE-202607-0001   critical  on_track   0.0% consumed
```

Notes are append-only at the database level; a correction is a new row with
`corrects_id` pointing at the original, and both remain visible. Handover moves
accountability only on acceptance — until then the outgoing owner still owns the
cases, and an expired handover leaves them exactly where they were. A tier of the
escalation matrix with fewer than two members is refused by a CHECK constraint.

## Browser and Web: one policy, one taxonomy

Browser Security and Web Control share the category taxonomy on purpose. If the
gateway and the extension disagree, users learn which path is laxer.

Credential-reuse detection has no code path that accepts a password. The endpoint
sends a salted sha256 digest; the API rejects any request carrying a `password`
field, and rejects any `hash` that is not 64 hex characters:

```
POST /v1/browser/credential-check {"password":"…"}
→ 400 "plaintext passwords are never accepted; send a salted sha256 digest"
```

TLS inspection scope is a critical permission behind four-eyes, and even an
approved change cannot remove the privacy floor — finance, health, government and
legal are never decrypted:

```
login-microsoft-verify.com   block   phishing       tls_inspect=true
hdfcbank.com                 allow   finance        tls_inspect=false
chat.openai.com              warn    genai          tls_inspect=true
never-seen.test              warn    -              tls_inspect=true
```

`WEB-BR-02` is enforced structurally rather than by policy discipline: the
`web_rule.applies_off_network` column carries `CHECK (applies_off_network)`, so an
on-network-only rule cannot be stored, and the API refuses to accept one.

## Defects found by the tests

**1. A SQL-level handler failure destroyed the failure record itself.**
When a SOAR action failed inside PostgreSQL — a bad CIDR, a violated CHECK — the
surrounding transaction aborted, and every subsequent statement was refused with
`25P02 current transaction is aborted`. That included the `UPDATE` recording the
step as failed and the `UPDATE` recording the execution's documented state.
**SOR-BR-05 was therefore unenforceable in exactly the case it exists for**: a
JavaScript-level failure documented itself perfectly, while a database-level
failure left the execution stuck in `running` with no explanation. Each handler
now runs inside its own savepoint, so a failure unwinds only that handler's work.
The test that catches it deliberately uses a malformed CIDR rather than a thrown
`Error`.

**2. Time-of-day rules were evaluated in UTC.** "Block social media 09:30–18:30"
is a statement about the office, not about Greenwich. In Asia/Kolkata the
five-and-a-half-hour offset inverted the rule completely — social media was
blocked all evening and permitted all morning. `web_policy` now carries a
`timezone` column and `web_resolve()` converts before comparing, the same way
`in_maintenance_window()` already did for patching. This class of bug is quiet:
the feature appears to work, and only a user in the wrong timezone notices.

**3. Domain rules lost to category rules on sequence alone.** An administrator
adding `block anon-relay.to` after a broad `warn filesharing` rule found the
specific rule ignored, and would have had to renumber the whole policy to be
heard. Resolution now orders by specificity first — a named domain beats a
category — mirroring the serial-over-vendor precedence device control already
uses.

**4. Four-eyes was queued for a change that could never be applied.** The TLS
route asked for a second approver *before* validating the privacy floor, so a
request to decrypt health traffic would sit in the approval queue, consume a
colleague's attention, and then fail on application. Validation now runs first.
Approvals that cannot possibly succeed teach people that approvals are theatre.

**5.** `edr_response.state` was written as `'completed'` by the isolate handler;
the CHECK constraint permits `'succeeded'`. Caught immediately, listed for
completeness.

## Business rules proven by test

| Rule | What it means | Evidence |
|---|---|---|
| SOR-BR-01 | destructive + irreversible needs approval | rejected at save; the same step with a gate is accepted |
| SOR-BR-02 | execution pinned to launch version | v2 published mid-run; resume executes v1 |
| SOR-BR-03 | dry-run has no side effects | row counts unchanged before and after |
| SOR-BR-04 | playbook is the actor | audit actor `kind:playbook` with `triggered_by` preserved |
| SOR-BR-05 | failure leaves documented state | remediation names the steps already applied |
| SOR-BR-06 | caps prevent runaway | iteration cap halts with `LOOP_CAP_EXCEEDED` |
| SOC-BR-01 | exactly one owner, always | auto-assign from the matrix at creation |
| SOC-BR-02 | clock starts at creation | 480-minute budget asserted exactly |
| SOC-BR-03 | handover needs acceptance | ownership unchanged until accepted; expiry changes nothing |
| SOC-BR-04 | never a single individual | CHECK refuses a one-member tier |
| SOC-BR-05 | notes append-only | trigger refuses UPDATE; correction and original both visible |
| BRW-BR-01 | hashes only | plaintext refused; only a digest is stored |
| BRW-BR-03 | allow-list extensions | pending and unknown both blocked |
| BRW-E-003 | isolation fails closed | 503 for high risk, warn for low, honest either way |
| WEB-BR-01 | privacy floor holds | health cannot be removed from exclusions |
| WEB-BR-02 | identical on and off network | same decision both ways; on-network-only rule refused |
| WEB-BR-03 | blocks are explainable | category, reason and appeal link on every block |
| WEB-BR-04 | appeals inside a business day | turnaround measured; approved appeal changes the answer |

## Deliberately not built

- **Remote browser isolation.** There is no isolation service. `/v1/browser/isolate`
  returns 503 for high-risk categories and says why, rather than pretending. The
  fail-closed behaviour is real and tested; the isolation is not there to fail.
- **A cloud connector.** `cloud.revoke_key` throws "not implemented (Phase 5)"
  rather than returning success. A playbook using it fails honestly.
- **A sandbox runtime for custom actions.** Registration works and is four-eyes
  gated; execution refuses, because running tenant-supplied code inside the API
  process without isolation would be worse than not offering the feature.
- **A URL categorisation feed at scale.** The taxonomy is real and the resolution
  logic is complete, but the seeded feed is fifteen domains. Volume 1 already
  flags build-versus-partner here as an open question.
- **Visual playbook designer (SOR-FR-01).** The engine, validation and versioning
  are complete and the definition format is plain JSON; the canvas is front-end
  work that adds no backend guarantee.
- **Scheduled and webhook triggers.** The `trigger_kind` enum carries them and
  executions record which fired, but nothing yet drives them — that needs a
  scheduler, which is a deployment decision, not a code one.
- **On-call rotation integration (SOC-FR-04).** The escalation matrix names tiers
  and members; it does not know who is awake. PagerDuty is a channel string.

## What Phase 5 needs from this

Cloud Security supplies the connector `cloud.revoke_key` is waiting for. AI Copilot
grounds on the case and execution history now being accumulated, and is the
natural home for SOR-FR-11 playbook generation. MDM completes the estate coverage
that Web Control's off-network enforcement assumes.

---

# Phase 4 Completion

Four of the seven deferrals above are now closed. Three remain, and the reasons
they remain are unchanged.

## Closed

| Deferral | Delivered | Migration / module |
|---|---|---|
| Sandbox runtime for custom actions (SOR-FR-10) | `node:vm` execution with hard caps, immutable pinned source, author≠activator | 1800, `lib/sandbox.mjs` |
| Schedule and webhook triggers (SOR-FR-08) | interval schedules with windows and a concurrency guard; HMAC-signed webhooks | 1800, `lib/dispatch.mjs`, `routes/triggers.mjs` |
| On-call rotation (SOC-FR-04) | ring rotation with overrides; escalation resolves to the person actually on shift | 1800 |
| URL classification at scale (WEB-FR-01, WEB-E-001) | 94 curated domains, 33 transparent classifier rules, parent-domain inheritance, ranked queue, bulk import | 1800, 1900 |

```
1,120 tests · 0 failures        (287 phase4 + 136 phase4b)
147 tables · 86 functions · 19 migrations · 20 route modules · 106 permissions
```

## The sandbox is honest about what it is

`node:vm` is **not** a security boundary — the Node documentation says so, and
so does the API response. It reliably stops mistakes: an infinite loop is
interrupted mid-tick, a 200 KB return is refused, `require` and `process` are
neither bound nor lintable-past, and the constructor walk fails because the
context has no prototype path home.

What stops malice is organisational, and it is enforced in the database:

- registering a custom action is a `critical` permission, so four-eyes;
- **the author of a source revision may not activate it** — `soar_sandbox_activate`
  raises `insufficient_privilege`, so writing code and putting it live are always
  two people;
- source is immutable once written; a change is a new revision;
- the sha256 of the source is recorded on the activation audit event, so *the
  code that was approved is provably the code that ran*;
- exactly one revision is active, enforced by a partial unique index.

Anyone running this against genuinely untrusted tenants should move execution to
a separate process with a seccomp profile or a WASM runtime. That is written in
the module header rather than glossed over.

## Triggers

Dispatch is a function called by cron or a scheduled function, not a
`setInterval` in the API process — so it behaves identically on one node or
twenty, and a restart cannot lose a tick. A schedule whose playbook is still
running is **skipped and counted, never queued**: a playbook that isolates hosts
must not run twice concurrently because the scheduler fell behind, and a queue
that grows during an outage delivers a thundering herd on recovery.

```
Hourly phishing sweep      fired=true  succeeded
Working-hours sweep        fired=true  succeeded
```

Webhooks are unauthenticated by design — a mail gateway cannot hold a bearer
token — so everything rests on an HMAC over the **raw** body. `readBody()` now
retains `req.rawBody`, because re-serialising parsed JSON reorders keys and would
break every signature. A leaked URL alone fires nothing; a modified body
invalidates the signature; the secret is generated server-side, shown once, and
stored only as a digest. Rate limiting is checked *before* signature work so an
unsigned flood stays cheap.

## On-call

The Phase 4 matrix named tiers but did not know who was awake, so a critical
escalation paged everyone. Now:

```
rotation "Primary on-call"  now: Priya Nair (rotation)  next: Ravi Menon
critical tier 1 pages: Priya Nair              via rotation
medium   tier 1 pages: Ravi Menon, Priya Nair  via tier_list
```

Ring position is arithmetic on an anchor timestamp, so it needs no scheduler and
cannot drift. Overrides win, because rotations never survive contact with illness
and leave. A tier without a rotation keeps the Phase 4 behaviour of notifying
everyone — SOC-BR-04 still holds either way.

## Classification

Not a commercial feed, and not pretending to be. What it is: 94 curated domains,
parent-domain inheritance, and 33 heuristics that each name themselves in the
verdict.

```
hdfcbank.com                       finance       100%  curated
mail.acme.co.in                    corporate      90%  parent_domain
xmrpool.example                    cryptomining   90%  heuristic:keyword:xmrpool
login-microsoft-verify-secure.tk   phishing       55%  heuristic:suffix:.tk
zzz-unknown.test                   —               0%  unknown
```

Every heuristic sits below 100% confidence so curation always wins, and every
guess is flagged `is_guess`. A heuristic that cannot be audited is worse than no
heuristic — the weak signals (`vpn`, `proxy` at 45%) are labelled as weak in the
seed itself. Unknown domains become a queue ranked by how often they are actually
hit, each carrying the classifier's suggestion so it is actionable rather than a
list of regrets.

## Defects found by these tests

**6. The sandbox failure record was rolled back by its own savepoint.** The
`soar_sandbox_run` insert sat inside the per-step savepoint added for defect 1.
When a custom action timed out or returned oversize output, the step correctly
failed — and the rollback erased the only record that the sandbox had ever run.
**The forensic trail for a misbehaving custom action was deleted by the
mechanism handling its misbehaviour.** Exactly the shape of defect 1, one layer
down, and it survived that fix because the earlier test only exercised a
*builtin* handler failing. The insert is now deferred and written after the
savepoint resolves, on both the success and failure paths.

**7.** `soar_schedule` insert bound `$4` as both an integer column and inside a
string interval, so PostgreSQL deduced inconsistent types and refused the whole
statement. Fixed with an explicit `$4::int`.

**8.** `web_resolve` calling `web_classify` hit the ambiguous OUT-parameter
collision — both declare `out_category`. Same class as Phase 3's defect 9;
resolved by aliasing the function call. Worth noting it recurred: the pattern
`RETURNS TABLE` plus a same-named column is a standing trap in this codebase.

## Still deferred, and why

- **Remote browser isolation.** There is no isolation service to integrate with.
  Building a fake one would make the fail-closed path untestable, which is the
  part that actually protects anyone.
- **Cloud connector.** Phase 5 owns it. `cloud.revoke_key` still throws rather
  than returning a comfortable success.
- **Visual playbook designer canvas.** The engine, validation, versioning and
  JSON definition format are complete and tested; the canvas adds no backend
  guarantee and is front-end work.

Phase 5 — Cloud Security, MDM, AI Copilot — is unchanged and unblocked.
