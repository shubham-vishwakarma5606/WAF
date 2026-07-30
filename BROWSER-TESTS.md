# Real-browser tests

The last gap in the test strategy, and the one that mattered most.

## Why the other 1,706 tests could not catch this

Every previous test executed the console's modules **in Node**: `load()` against
a live API, `render()` as a pure function returning a string. That found real
bugs — a PostgreSQL array arriving as a string, a missing browser global, an
inverted permission check.

What it could not find is anything that only exists in a browser. Script load
order. Whether the inline script's globals are actually present when `mount.js`
looks for them. Event delegation. The boot animation. Layout at a real viewport.
**And the same-origin policy.**

That last one turned out to matter more than all the rest combined.

## The defect this found immediately

**The API had no CORS headers at all.** Not misconfigured — entirely absent, and
absent since Phase 0.

The console is served from `:3000` and the API listens on `:8787`. A browser
refuses that request before it leaves the tab. Every screen would have shown
*"the API is unreachable"* to any real user, and the live-binding banner would
have read `◌ PROTOTYPE` forever.

Nothing caught it because **every test called the API from Node**, where the
same-origin policy does not apply. 1,706 passing tests, a working API, a
working console, and the two could not speak to each other.

The first browser run reported:

```
✗ the console reports itself LIVE against the API → ◌ PROTOTYPE — Failed to fetch
✗ xdr shows expected data  → This screen could not load. Failed to fetch
✗ edr shows expected data  → This screen could not load. Failed to fetch
   … all fourteen screens, identically
```

Fixed in `server.mjs`: an allow-listed origin check, a preflight responder, and
the headers the console actually needs. `CITADEL_CORS_ORIGINS` defaults to
localhost only, so a deployment must make a deliberate decision. An unlisted
origin gets no `access-control-allow-origin` header and the browser blocks it —
verified.

**A second defect inside the fix.** I first wrote `CORS_ORIGINS` as a
module-level `const`, evaluated once at import. The browser test sets the
variable *after* importing `server.mjs`, so the setting was silently ignored —
precisely the "resolved at module load" bug that made the agent spool path
unconfigurable in Phase 2. Now resolved per request.

## The usability regression it measured

I predicted in `CONSOLE-PLAN.md` that the nav would outgrow the sidebar. I had
not measured it. At 1440×900:

```
30 entries · sidebar overflow 336px · 8 entries below the fold
```

The sidebar scrolls, so nothing was unreachable — but an item you must scroll to
find, in a list whose end you cannot see, is an item nobody uses.

Tightening row and group spacing got it to 171px and five below the fold. Not
enough. So group headings now **collapse**, with the count shown (`Deliver (2)`),
state persisted per browser, and two rules that keep it honest:

- the group holding the current screen never collapses away;
- **search looks past a collapsed group** — hiding a match the user explicitly
  searched for would be perverse.

Collapsing two groups removes the overflow entirely. Measured, not asserted.

## What the 110 tests cover

| Section | What it proves |
|---|---|
| Console loads | 14 screens register, every portal global exists, no page errors |
| Live binding | the banner really reads `◉ LIVE` against a real API |
| Navigation | 30 entries present, nothing wrongly locked |
| Every screen | all 14 render real data in a real DOM, no error panel, no exception |
| Drill-down | the XDR drawer opens, tabs switch, provenance names real source tables |
| Copilot | answers end to end, **citations render inline**, clicking one highlights its source |
| Boot | skipped on same-session reload, replays in a fresh session |
| Nav | search narrows, groups collapse, overflow resolves, search reaches inside |
| Permissions | a 3-permission role sees locked entries, clicking one explains rather than navigating |
| Errors | no console errors or uncaught exceptions across the whole run |

## Test-harness lessons worth recording

Three failures were the test's fault, not the code's, and each is a trap worth
naming:

**`:visible` is wrong for a scrolling container.** Playwright counts an element
below the fold as hidden. The sidebar scrolls, so `:visible` reported 16 of 30
entries and looked like a rendering bug. Measuring `style.display` is the honest
check.

**A reload resets everything mount.js did.** The boot section reloads the page;
`mount.js` then re-runs on its 6.4-second timer. The next section measured the
sixteen original entries and reported a regression that did not exist. Fixed by
waiting for the screens to return rather than racing them.

**Playwright's default viewport is 1280×720, which nobody uses.** Sidebar
measurements against it were meaningless. Pinned to 1440×900.

Also: a hung locator originally aborted the run before printing anything, which
makes a browser test almost impossible to debug. There is now an
`uncaughtException` handler that prints partial results before exiting.

## Running

```bash
npm run test:browser     # the 110 browser tests
npm test                 # full suite, 1,816 tests
```

The test **skips cleanly** when Playwright or a browser binary is absent, rather
than failing — a CI sandbox without one should say so, not go red.

Setup on a fresh machine:

```bash
npm i -D playwright
npx playwright install chromium
# Debian/Ubuntu also needs:
sudo apt-get install -y libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 \
  libxdamage1 libxkbcommon0 libasound2 libatspi2.0-0 libcups2 libdrm2 libgbm1
```

## Still not covered

- **Accessibility is unaudited.** Colour is load-bearing in the severity pills;
  the drawer is not known to trap focus; keyboard-only navigation is untested.
  This run proves the console *works*, not that everyone can use it.
- **One browser.** Chromium only. No Firefox, no WebKit, no mobile viewport.
- **No visual regression.** Layout is measured only where a number was in
  question, such as the sidebar overflow.
- **`prompt()` still blocks the tab** on every write action in the new screens.
  The portal has a modal system they should adopt.
