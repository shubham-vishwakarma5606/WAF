# Accessibility

This was the largest known gap in CITADEL and the one flagged as most worth
doing next. It has now been measured, fixed and locked with tests.

Nothing here was asserted without being run. Every number below comes from
axe-core (WCAG 2.1 A + AA) driving real Chromium against the real console with
the real API behind it.

---

## Where it started

`npm run a11y:audit` on the pre-remediation console:

| screen | rules broken | failing nodes | serious/critical |
|---|---|---|---|
| live | 2 | 73 | 73 |
| ai | 2 | 69 | 69 |
| license | 2 | 52 | 52 |
| msp | 2 | 52 | 52 |
| … 27 more | 2 | 11–47 | all |
| **31 screens** | **2 distinct** | **780** | **780** |

Plus, from the structural probe:

```
navUnreachable      31        every sidebar entry keyboard-inaccessible
landmarks            2
liveRegions          0
skipLink         false
```

Two rules accounted for all 780 nodes:

- **`color-contrast` — 749 nodes on 31 screens.** Not a handful of unlucky
  labels: three design tokens were below 4.5:1 on the backgrounds they were
  actually used on.
- **`scrollable-region-focusable` — 31 nodes, one per screen.** The sidebar
  scrolls and could not be scrolled from a keyboard.

## Where it is now

```
31 screens · 0 distinct rules broken · 0 failing nodes
unreachable 0 · navUnreachable 0 · landmarks 4 · liveRegions 1 · skipLink true
```

`tests/a11y.test.mjs` — **115 tests, 0 failures** — holds it there.

---

## The contrast problem was in the tokens, not the markup

Measuring every foreground token against every background it is used on:

| token | worst ratio (before) | verdict |
|---|---|---|
| `--tx3` `#5b6878` | **2.52:1** | fails on all four backgrounds |
| `--crit` `#f85149` | **4.27:1** | fails as text on `--panel3` |
| `--pur` `#a371f7` | **4.27:1** | fails as text on `--panel3` |
| `.ng` `#465565` | **2.33:1** | hard-coded, worst in the file |
| `.strike` `opacity:.42` | **3.62:1** | superseded policy values |
| white on accent fills | **2.52–3.35:1** | avatars, badges |

Changes made:

```css
--tx2:#8d9bad → #a7b4c4     /* worst case 5.06 → 6.79 */
--tx3:#5b6878 → #8d9bad     /* worst case 2.52 → 5.06 */
--crit-tx:#ff7b72           /* new: text-safe critical, 5.68 on panel3 */
--pur-tx:#c8a2ff            /* new: text-safe purple,   6.86 on panel3 */
--on-fill:#08111c           /* new: dark text ON saturated fills */
```

Two things worth naming:

**`--crit` and `--pur` are still the fill colours.** They are correct as
backgrounds and bar segments. Only *text* moved to the `-tx` variants. A
severity red that has been desaturated into legibility stops reading as
severity red.

**White on a bright fill is the wrong instinct.** Every accent in this palette
is light, so white avatars scored 2.52–3.35:1 while near-black on the *same
fill* scores 5.66–7.51:1. `--on-fill` is dark on purpose.

The tokens are now asserted directly — `tests/a11y.test.mjs` computes the
relative luminance of every token against every background in the browser and
fails below 4.5:1. A future palette tweak cannot quietly reintroduce this.

## Colour is no longer load-bearing

Severity pills carried meaning in hue alone. They now also carry a glyph:

```
▲ critical / high      ◆ medium      ● healthy / low
```

`.pill.noglyph` opts out where a pill is not a severity.

## Keyboard operability

- All 31 sidebar entries were `<div onclick>`. They are now `<button>` — in the
  static markup and in `mount.js`, which generates the 15 newer ones.
- Collapsible group headings are `role="button"` with `aria-expanded`, operable
  with Enter and Space.
- Skip link, `<main>`, `<nav>`, `<header>` landmarks, one `<h1>`.
- `:focus-visible` paints a 2px `--focus` ring. It is loud on purpose: this
  console gets driven at 3am by someone tired.
- `prefers-reduced-motion` suppresses the boot animation and all transitions.

### The DOM normaliser

Roughly 120 call sites wrote `<label class="f">Duration</label><select id=…>`
with **no `for` attribute anywhere in the codebase** — labels that look
associated and are not. A screen reader announced "combo box" with no idea what
it selected.

Patching 110 sites by hand is 110 chances to miss one, and the next screen
someone writes reintroduces it. Instead `a11y(root)` runs after every render
and on every overlay:

1. Associates orphan `label.f` elements with the control that follows.
2. Gives any remaining unnamed control an `aria-label` from its placeholder,
   title, preceding text, or id.
3. Makes `data-act` toggles and chips focusable with `role="switch"` /
   `aria-pressed`, and binds Enter/Space.

It is idempotent, so running it twice is free.

**Clickable table rows were the awkward case.** Making a `<tr>` a button is
wrong twice over: the rows already contain real buttons ("Kill",
"Investigate"), and a button inside a button is invalid ARIA that axe flags as
`nested-interactive` — screen readers cannot express it. The row keeps its
mouse affordance and gains a discreet `›` expander in the first cell that does
the same thing.

## Dialogs

`role="dialog"`, `aria-modal`, accessible name, focus moved in on open,
**focus trapped** in both directions, Escape to close, and focus restored to
the control that opened it. Drawer tabs follow the WAI-ARIA tabs pattern with
Left/Right arrow navigation.

Route changes and toasts are announced through one polite live region.

## `prompt()` and `confirm()` are gone

**30 call sites** across `live.js` and the screen modules used the browser's
own blocking dialogs for every write action — including *Isolate host* and
*FULL WIPE*. Three problems, ascending:

1. They block the tab. Nothing renders, no timer fires, the live refresh stalls.
2. They cannot be styled or labelled. `prompt('Justification (required — this
   is a four-eyes action)')` gives a screen-reader user no context about what
   is being authorised.
3. They cannot be focus-managed, marked required, or tested.

All 30 now route through `Screens.ask`, which uses the portal's modal and
therefore inherits the focus trap and the ARIA:

```js
const why = await ask.text('Justification', { required: true, danger: true });
if (why === null) return;                       // cancelled, as prompt() did

if (!await ask.confirm('Isolate this host?', { danger: true })) return;
```

It returns `null` on cancel to match `prompt()`, so existing `if (!x) return`
guards kept working unchanged. Two things improved on the way past:

- **Free-text enums became `<select>`s.** SOC disposition and XDR disposition
  were typed by hand into a prompt — a typo away from a 400.
- **Dates became `type="date"`.** Report periods and suppression expiry were
  free text with a `(YYYY-MM-DD)` hint.

A test asserts on the **shipped source** that no `prompt(` or `confirm(`
survives, because a call site no test exercises would otherwise regress
silently.

---

## Defects the accessibility work uncovered

Three were real user-facing bugs, not accessibility issues:

**1. The Copilot rendered raw HTML into its own answers.** The citation span
was written across two source lines for readability, and a *later*
newline-to-`<br>` pass split the open tag mid-attribute. Users saw:

```
title="cloud_finding — click to inspect">[1] S3 bucket is publicly accessible
```

in an answer whose entire purpose is to be trustworthy. Nothing caught it: the
DOM still contained a `.cite` element and the click handler still worked, so
every assertion about citations passed while the sentence around them was
visibly broken. Fixed by converting line breaks *before* inserting markup and
building the tag on one line. `browser.test.mjs` now asserts on the visible
text, not just the element.

**2. `#dcClass` on Device Control had no accessible name.** A `<select>` has no
placeholder to borrow, which is exactly how it slipped past. The normaliser now
falls back further.

**3. A flaky browser test.** The citation-flash assertion slept 400ms against a
1400ms highlight and failed intermittently. Now polls.

And one test-methodology defect worth recording, because it nearly produced a
false pass:

**The audit initially authenticated as `dev:root@acme.co.in`, which does not
exist in a fresh database.** Every live-data screen rendered *"unknown
principal (HTTP 401)"* — and axe cheerfully passed all 31, because an error
panel is trivially accessible. The suite now counts error panels and fails if
the console is not actually showing data.

---

## Still not done

- **Screen readers have not been tested with a screen reader.** Everything here
  is axe plus explicit ARIA assertions. NVDA/JAWS/VoiceOver would find things
  automation cannot.
- **Chromium only.** No Firefox, WebKit, or mobile viewport.
- **No zoom or reflow testing** (WCAG 1.4.10, 400% zoom).
- **Colour blindness not simulated** — the glyphs should cover it, unverified.
- **The boot animation** is suppressed under `prefers-reduced-motion` but has no
  in-product control to disable it permanently beyond the once-per-session rule.

## Running it

```bash
npm run a11y:audit    # measurement — prints the ledger, never fails the build
npm run test:a11y     # 115 regression tests
npm test              # everything: 2,036 tests
```

The audit is deliberately non-failing. It is for looking at a number. The test
suite is for holding the line.
