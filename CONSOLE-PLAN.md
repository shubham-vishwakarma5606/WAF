# Console — scope and plan

The third Phase 4 gap. Thirteen modules have a working backend and no user
interface. This document scopes the work, and includes **two screens actually
built** so the estimate rests on measurement rather than guesswork.

## The gap, measured

| | |
|---|---|
| API operations served | 297 |
| In areas the console already surfaces | 103 |
| **With no console surface at all** | **194** |
| — readable (GET) | 82 |
| — writes | 109 |
| — four-eyes writes | 15 |

The sidebar has sixteen screens, all from the original Phase 0 prototype.
`console.test.mjs` passes because it only tests the ten endpoint families that
are wired.

### Per module

| Module | Ops | GET | Writes | Four-eyes |
|---|---|---|---|---|
| SOAR | 24 | 10 | 14 | 1 |
| SOC Operations | 21 | 8 | 13 | 0 |
| EDR | 18 | 7 | 11 | 2 |
| SIEM | 17 | 7 | 10 | 2 |
| Cloud Security | 16 | 8 | 8 | 2 |
| MDM | 16 | 6 | 10 | 1 |
| Web Control | 16 | 9 | 7 | 1 |
| Copilot | 12 | 4 | 8 | 2 |
| Browser Security | 11 | 4 | 7 | 0 |
| XDR | 11 | 5 | 6 | 1 |
| Device Control | 10 | 5 | 5 | 0 |
| Patch Management | 8 | 4 | 4 | 2 |
| Vulnerability Mgmt | 7 | 3 | 4 | 1 |
| Reporting | 4 | 2 | 2 | 0 |

## The shape problem, and the decision taken

`index.html` is one 1,780-line file with all sixteen screens inline. Adding
thirteen more the same way takes it past 6,000 lines and makes every screen a
merge conflict. Three options were considered:

1. **Keep going inline.** No new tooling; unmaintainable at this size.
2. **Rewrite in a framework.** Correct at 30 screens, but throws away sixteen
   working screens and the boot animation, and introduces a build step this
   project has deliberately avoided everywhere else.
3. **A registry the existing portal extends.** New screens live in their own
   files and register themselves. The original sixteen are untouched.

**Option 3 was taken**, on the same reasoning as the rest of the platform: no
framework, no build step, and a change that cannot break what already works.

```
index.html          (unchanged, 16 screens)
  screens.js        registry + shared render helpers   139 lines
  screens/xdr.js    ← built                            158 lines
  screens/cloud.js  ← built                            188 lines
  mount.js          wires screens into nav/P/A/TITLES  171 lines
```

`mount.js` extends the portal's `P` (page renderers), `A` (actions), `TITLES`
and the sidebar DOM at runtime. A screen that throws renders an error panel
instead of taking the console down.

## Two screens built, to test the estimate

Not mock-ups. Both fetch from the live API, both are exercised by 53 tests that
run in CI.

**XDR Incidents** (158 lines) — chosen for the awkward shape: a list, a
drill-down with attack chain and provenance, and a four-eyes action.

**Cloud Posture** (188 lines) — chosen because it differs: a benchmark rollup,
per-finding detail, and a remediation path gated twice.

Between them they exercise nearly everything the remaining eleven need: list,
detail drawer, KPI strip, filters, four-eyes writes, ordinary writes, permission
denial, and partial-coverage reporting.

### What the build proved

**A screen averages ~170 lines** including comments. Thirteen screens is roughly
2,200 lines, plus the 310 lines of shared infrastructure already written.

**The tests caught a real bug on first run.** PostgreSQL `text[]` arrives over
JSON as the literal string `'{a,b}'` on the postgres driver and as a real array
on PGlite. `i.domains.map(...)` threw. This is the same trap recorded in Phase 2,
and it would have failed silently in a browser where nobody sees the console.
There is now a shared `arr()` helper and a test that asserts both shapes.

**`npm run console` had never worked.** It was a `node -e` one-liner in
package.json whose nested quoting never parsed: it printed its startup banner
and served nothing. Nobody noticed because every console test executes the
modules directly in Node rather than over HTTP. It is now
`scripts/serve-console.mjs`, and a test starts the server and fetches each
asset — including the `screens/` subdirectory, which the old one-liner could
not have served even if it had run.

**Four-eyes needs deliberate UI handling.** A 202 means the action was *not*
performed. The obvious implementation treats non-2xx as failure (hides it) or
2xx as success (states a falsehood — an operator reads "contained" and believes
the host is isolated). Both screens surface it explicitly:

> *Queued for approval — nothing has been contained yet.*
> *A second approver must authorise this before it runs.*

**Blocked actions must say which gate blocked them.** A cloud finding can be
un-remediable because the account is read-only (CSP-BR-01) or because the rule
is not allow-listed (CSP-BR-02). These are different problems with different
owners. An operator told only "denied" raises a ticket against the wrong team,
so the drawer names the specific gate and the remediate button is absent rather
than present-and-failing.

## The deliberate decision: no fallback data

The original sixteen screens ship with seeded arrays so the prototype
demonstrates standalone. **The new screens have none.** When the API is
unreachable or the caller lacks permission, they say so:

> *This screen could not load — your role does not grant the permission this
> screen needs. Another user may see it.*

> *The API is unreachable. These screens have no prototype data: a security
> console that invents findings is worse than one that admits it is offline.*

A fabricated incident list in a security console is not a harmless placeholder.
Someone will screenshot it, or worse, believe it. Tests assert that a
permission-denied screen renders no data-looking text at all.

## Phase A — delivered

EDR, SIEM, SOAR and SOC. The analyst's daily workflow, now covered.

| Screen | Lines | What it leads with |
|---|---|---|
| EDR Detections | 201 | reporting coverage — a silent host is not a clean host |
| SIEM | 146 | ingestion health before search |
| SOAR Playbooks | 256 | approvals blocking real work, then playbooks, then runs |
| SOC Cases | 298 | cases breaching SLA, then the queue |

**901 lines for four screens** against the ~700 estimated. SOAR and SOC ran over
because both needed a second drill-down — SOAR has playbook *and* execution
detail, SOC has case detail *and* the handover board. The ~170/screen figure
holds for single-entity screens and understates ones with two.

Six screens now exist in total (with XDR and Cloud from the reference build),
covering **107 of the 194 uncovered operations**, leaving 84. 140 screen tests pass.

### Judgements made in Phase A

**EDR leads with coverage, not detections.** A detection count means nothing
without knowing how many hosts could have produced one. The screen shows
`reporting/total` and warns explicitly when hosts are silent: *"Absence of
findings here is not evidence of safety on those machines."*

**SIEM leads with ingestion health.** A feed that stopped looks exactly like a
quiet estate. Searching a dataset you believe is complete and is not is the
second-worst outcome in security operations, so source health sits above the
alert list and a silent source raises a critical banner.

**SOAR puts approvals first.** They are the only thing on that screen blocking
someone else's work. A paused execution is also styled as `waiting`, never as a
failure — `statePill('waiting_approval')` returns amber, and a test asserts it
never returns the failure colour.

**SOC shows consumed budget, not elapsed time.** SOC-BR-02 starts the clock at
creation, so "93% of budget used" is the actionable number and "22 hours old"
is not. Breached and at-risk cases get their own table above the main queue.

### Remaining work

## Phase B — delivered

MDM, Patch, Vulnerability, Device Control and Browser Security.

| Screen | Lines | Judgement made |
|---|---|---|
| Managed Devices | 226 | wipe scope shown *before* the button |
| Patch + Vulnerabilities | 197 | risk score leads, CVSS demoted to a column |
| Device Control | 172 | a what-if resolver, not a rule table |
| Browser Security | 133 | the hash-only privacy property made legible |

**728 lines against ~850 estimated** — under, because Patch and Vulnerability
share a file and neither needed a drill-down.

**Eleven screens now cover 159 of the 194 previously uncovered operations.**
Phase C leaves 32: Web Control (16), Copilot (12), Reports (4).

### Judgements in Phase B

**The MDM wipe dialog fetches the scope before offering the button.** The
database already refuses a full wipe of a personal device, so the UI cannot
cause the wrong outcome — but it can cause the wrong *attempt*, and an
administrator who clicks "wipe" on an employee's own phone expecting everything
to go has already made a decision they would regret. The drawer lists what will
be destroyed and what will be preserved, as separate coloured sets.

**Vulnerabilities sort by fused risk, and the screen argues the case.** When the
top finding by risk differs from the top by CVSS, a note names both CVEs and
explains why. A test asserts the divergence is real in the data rather than just
claimed in prose — if the seed ever changes so they agree, the note disappears
rather than lying.

**Device Control leads with a resolver.** The useful question is "what happens
when *this* device meets *that* host", and the answer runs through a five-level
precedence chain nobody evaluates from a rule list. The result names the rule
that decided, so `hid_exempt` explains itself.

**Patch surfaces reboot-pending separately.** A host that is patched but not
restarted counts as compliant and is still exploitable. Both facts are true and
the screen shows both.

### Remaining work

## Phase C — delivered

Web Control, Reports and Copilot. **The console is now complete.**

| Screen | Lines | Judgement made |
|---|---|---|
| Web Control | 261 | the two commitments stated, not implied |
| Reports | 108 | evidence tied to an audit-chain range |
| Copilot | 259 | citations inline, never a footnote |

**628 lines against ~450 estimated.** Copilot ran over because the conversation
surface needed its own CSS and an inline-citation renderer; Web Control because
it carries two separate policy commitments that both need explaining.

### Fourteen screens, 191 operations

Every module area now has a screen. The areas still without a *new* screen —
endpoints, sessions, licensing, MSP, audit, threat and the rest — are the
original sixteen screens' territory and were already covered.

```
Infrastructure    310 lines   registry, mount, shared helpers
Navigation        185 lines   permissions, search, boot
14 screens      2,499 lines
─────────────────────────────
Total           2,994 lines   275 screen tests
```

### Judgements in Phase C

**Copilot renders citations inline.** The engine emits `[1]`, `[2]` markers in
the answer text and returns a parallel citations array. The screen turns those
markers into clickable chips that scroll to the source and flash it. This is the
single highest-value decision on the screen: it converts a claim into a claim
you can *check*, in one gesture, without leaving the sentence. A footnote list
underneath is a list nobody reads, and an uncheckable citation is decoration.

**A restricted caller sees the gap, not a clean answer.** When scopes are
skipped for lack of permission, the answer carries an explicit "Incomplete"
banner naming them. An answer that looks complete but silently skipped three
data sources is worse than no answer — the user acts on it.

**The extractive limitation is stated in the composer, every time.** There is no
language model here. Rather than let someone assume they are talking to
something cleverer than they are, the screen says the engine retrieves and
composes and will not paraphrase or speculate.

**A guardrail refusal looks different from an answer.** Different border, a
`refused` pill naming the category. A refusal styled like an answer reads as
"the Copilot didn't find anything", which is a different and misleading claim.

**Web Control states both its commitments.** That one policy applies on and off
network (asserting `identical`, not merely showing rules), and that finance,
health, government and legal are never decrypted and the exclusion cannot be
removed. Both are invisible in a rule table and both are why the module is
trustworthy.

**Reports show the audit-chain range each run covers.** A compliance report that
cannot be tied back to immutable evidence is a document someone typed.

### Remaining work

#### Cross-cutting — delivered (`navigation.js`, 185 lines)

- **Permission-aware navigation.** Screens the caller cannot use are greyed and
  labelled with the permission they need. **Disabled, not hidden** — deliberately.
  Hiding is tempting and wrong: an operator who cannot see a screen concludes the
  platform lacks the feature, or that the control does not exist. A locked entry
  saying *"requires cloud.view"* tells them exactly what to ask for. Clicks are
  intercepted in the capture phase, so a locked entry explains rather than 403s.

  Verified against a deliberately narrow role holding three permissions: 8
  screens locked, 3 enabled, and the nav's prediction matched the API's real
  answer on all 11. That agreement is now a test — if they ever diverge, the
  console would either grey out a working screen or offer one that fails.

  When the permission lookup itself fails, everything stays enabled. Guessing
  "denied" would hide working screens; the API refuses anyway and the screen's
  error panel explains it properly.

- **Nav search.** The header box now filters, group headings hide when empty,
  `/` focuses, Enter opens the first unlocked match.

- **Boot animation once per session.** `sessionStorage`, with the replay button
  intact because the animation is good and people demo with it.

## Estimate

| | |
|---|---|
| Infrastructure | **done** (310 lines) |
| Reference screens — XDR, Cloud | **done** (346 lines) |
| Phase A — EDR, SIEM, SOAR, SOC | **done** (901 lines) |
| Screen tests | **done** (140 assertions) |
| Phase B — MDM, Patch, Vuln, Device Control, Browser | **done** (728 lines) |
| Cross-cutting — permissions, search, boot | **done** (185 lines) |
| Phase C — Web Control, Reports, Copilot | **done** (628 lines) |

**All three phases and the cross-cutting work are complete.** Fourteen screens,
2,994 lines, 275 screen tests, 191 previously-unsurfaced operations now covered.

What remains is not more screens. It is the things that only matter once people
use it in anger:

- ~~No real browser test.~~ **Done** — 110 Playwright tests against real
  Chromium. It immediately found that **the API had no CORS headers at all**, so
  the console could never have reached it from a browser; and it measured the
  nav overflowing by 336px with eight entries below the fold, which is now fixed
  with collapsible groups. See `BROWSER-TESTS.md`.
- **Accessibility is unaudited.** The portal predates any review: colour is
  load-bearing in the severity pills, and the drawer is not known to trap focus.
- **No pagination.** Every list fetches a capped page and shows it. Fine at
  demo volume, wrong at ten thousand detections.
- **`prompt()` for input.** Fast to build, poor to use, and it blocks the tab.
  The portal has a modal system the new screens should adopt.

## What is not proposed

- **No framework migration.** At 29 screens this stays reasonable. At 60 it
  would not, and that would be the moment to revisit — not now.
- **No design system.** The screens reuse the portal's existing CSS vocabulary
  (`.card .kpi .pill .btn .chip .flt`). New screens are indistinguishable from
  the originals, which is the point.
- **No charting library.** The existing `.spark` and `.gauge` classes cover what
  these screens need. A dependency for four sparklines is not worth it.

## Commands

```bash
npm run console          # serve on :3000
npm run api              # backend on :8787
npm run test:screens     # the 275 screen tests
```
