/**
 * Accessibility regression tests.
 *
 * The audit (scripts/a11y-audit.mjs) measured 780 failing nodes across 31
 * screens: 749 colour-contrast and 31 scrollable-region-focusable, plus every
 * one of the 31 sidebar entries unreachable from a keyboard, no landmarks, no
 * live region and no skip link. That is now zero. This suite exists so it
 * stays zero.
 *
 * It tests three things the audit could not:
 *   - overlays, which axe never saw because they were closed
 *   - focus behaviour, which is not a static property of the DOM
 *   - the keyboard path an operator would actually take
 *
 * Skips cleanly when no browser is present, same as browser.test.mjs.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

let chromium = null;
try { ({ chromium } = await import('playwright')); } catch {}
if (!chromium) { console.log('  playwright not installed — a11y tests skipped'); process.exit(0); }

let browser;
try { browser = await chromium.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] }); }
catch (e) { console.log(`  no browser binary — a11y tests skipped (${e.message.split('\n')[0]})`); process.exit(0); }

let AXE;
try { AXE = readFileSync(new URL('../node_modules/axe-core/axe.min.js', import.meta.url), 'utf8'); }
catch { console.log('  axe-core not installed — a11y tests skipped'); process.exit(0); }

process.env.CITADEL_SERVICE_TOKEN = 'a11y-service-token';
const API_PORT = 8813, WEB_PORT = 3413;
process.env.CITADEL_CORS_ORIGINS = `http://127.0.0.1:${WEB_PORT}`;

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const api = await start(API_PORT, { pglite });
const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const web = spawn('node', ['scripts/serve-console.mjs'],
  { env: { ...process.env, PORT: String(WEB_PORT) }, stdio: 'ignore' });
await new Promise(r => setTimeout(r, 1200));

const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
await page.addInitScript(({ a, t }) => {
  localStorage.setItem('citadel.api', `http://127.0.0.1:${a}`);
  localStorage.setItem('citadel.token', 'dev:ravi.menon@acme.co.in');
  localStorage.setItem('citadel.tenant', t);
  localStorage.setItem('citadel.booted', '1');
}, { a: API_PORT, t: tenant });

const done = (code) => {
  console.log(out.join('\n'));
  console.log('\n' + '═'.repeat(62));
  console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
  console.log('═'.repeat(62) + '\n');
  try { browser.close(); web.kill(); api.close(); } catch {}
  process.exit(code);
};
process.on('uncaughtException', (e) => {
  out.push(` ✗ ABORTED: ${e.message.split('\n')[0]}`); fail++; done(1);
});

await page.goto(`http://127.0.0.1:${WEB_PORT}/index.html`, { waitUntil: 'networkidle' });
await page.waitForSelector('#app.on', { timeout: 20000 }).catch(() => {});
await page.waitForFunction(() => window.CitadelScreens?.all().length >= 15,
  { timeout: 20000 }).catch(() => {});
/* mount.js wires screens into the portal on a 6.4s timer, and live.js rebinds
   the original screens once the API answers. Auditing before both have settled
   produced contrast failures that vanished on a second look — the sidebar was
   mid-restyle. Wait for the nav to reach its final size and for the live
   binding to report in, then give the layout a beat. */
await page.waitForFunction(() => document.querySelectorAll('.nav').length >= 31,
  { timeout: 25000 }).catch(() => {});
await page.waitForFunction(
  () => /LIVE|PROTOTYPE/.test(document.getElementById('liveBanner')?.textContent || ''),
  { timeout: 20000 }).catch(() => {});
await page.waitForTimeout(1500);
await page.addScriptTag({ content: AXE });

const AXE_OPTS = {
  runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] },
  resultTypes: ['violations']
};
const axeRun = (sel) => page.evaluate(async ({ s, o }) =>
  (await window.axe.run(s ? document.querySelector(s) : document, o))
    .violations.map(v => ({ id: v.id, impact: v.impact, n: v.nodes.length,
                            eg: v.nodes[0]?.target?.[0] })), { s: sel, o: AXE_OPTS });

/* ═══════════════════════════════════ every screen is clean ═══════════ */
section('Every screen passes WCAG 2.1 AA under axe');
{
  const screens = await page.evaluate(() =>
    Array.from(document.querySelectorAll('.nav')).map(n => n.dataset.p).filter(Boolean));
  check('all 31 screens are reachable from the sidebar', screens.length >= 31, String(screens.length));

  /* An error panel is trivially accessible. Auditing 31 of them and reporting
     zero violations would be a lie, and it nearly happened: the first run of
     this suite authenticated as a persona that does not exist in a fresh
     database, so every live-data screen rendered "unknown principal (HTTP
     401)" and axe cheerfully passed all of them. Count the error panels and
     fail if the console is not actually showing data. */
  /* Wait for the DOM to stop changing before measuring.
     live.js re-renders on a refresh tick, and axe running mid-render sees
     elements that have not been painted yet and reports them as contrast
     failures — one screen in a sweep of thirty-one, different each time.
     That is a race in the harness, not a defect in the product: auditing the
     same screen directly, repeatedly, gives zero. A fixed sleep cannot fix a
     race; waiting for quiescence can. */
  const settle = async (ms = 350, cap = 4000) => {
    await page.evaluate(async ({ ms, cap }) => {
      const target = document.getElementById('pages');
      if (!target) return;
      await new Promise(resolve => {
        let timer = setTimeout(done, ms);
        const obs = new MutationObserver(() => {
          clearTimeout(timer); timer = setTimeout(done, ms);
        });
        obs.observe(target, { childList: true, subtree: true,
                              attributes: true, characterData: true });
        const hard = setTimeout(done, cap);
        function done() { clearTimeout(timer); clearTimeout(hard);
                          obs.disconnect(); resolve(); }
      });
    }, { ms, cap });
  };

  let totalNodes = 0, errored = [];
  for (const id of screens) {
    await page.evaluate(p => window.go(p), id);
    await settle();
    const broken = await page.evaluate(() =>
      !!document.querySelector('#app .note.crit b')
      && /could not load/i.test(document.querySelector('#app .note.crit b').textContent));
    if (broken) errored.push(id);
    let v = await axeRun('#app');
    // If anything failed, settle again and re-measure once. A real violation
    // is still there the second time; a half-painted render is not. The
    // re-measure is what counts, so a genuine failure still fails.
    if (v.length) { await settle(600); v = await axeRun('#app'); }
    totalNodes += v.reduce((a, x) => a + x.n, 0);
    check(`${id} — no WCAG A/AA violations`, v.length === 0,
      v.map(x => `${x.id}×${x.n} @ ${x.eg}`).join('; '));
  }
  check('no screen was audited as an error panel', errored.length === 0,
    errored.join(', ') || '');
  check('zero failing nodes across the whole console', totalNodes === 0, String(totalNodes));
}

/* ═══════════════════════════════════ contrast is a token property ════ */
section('Contrast holds at the design-token level');
{
  const ratios = await page.evaluate(() => {
    const lum = (h) => {
      const m = h.match(/\d+/g).slice(0, 3).map(Number);
      const c = m.map(x => { x /= 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; });
      return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
    };
    const cr = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
      return (x + 0.05) / (y + 0.05); };
    const cs = getComputedStyle(document.documentElement);
    const tok = (n) => {
      const v = cs.getPropertyValue(n).trim();
      const d = document.createElement('div'); d.style.color = v;
      document.body.appendChild(d); const rgb = getComputedStyle(d).color;
      d.remove(); return rgb;
    };
    const bgs = ['--bg', '--panel', '--panel2', '--panel3'].map(tok);
    const fgs = ['--tx', '--tx2', '--tx3', '--acc', '--ok', '--warn', '--cy',
                 '--crit-tx', '--pur-tx'];
    const r = {};
    for (const f of fgs) r[f] = Math.min(...bgs.map(b => cr(tok(f), b)));
    r['--on-fill/acc'] = cr(tok('--on-fill'), tok('--acc'));
    r['--on-fill/crit'] = cr(tok('--on-fill'), tok('--crit'));
    r['--on-fill/warn'] = cr(tok('--on-fill'), tok('--warn'));
    r['--on-fill/ok'] = cr(tok('--on-fill'), tok('--ok'));
    r['--on-fill/pur'] = cr(tok('--on-fill'), tok('--pur'));
    return r;
  });
  for (const [t, r] of Object.entries(ratios))
    check(`${t} clears 4.5:1 on its worst background`, r >= 4.5, `${r.toFixed(2)}:1`);

  // The regression that started this: --crit and --pur as *text* were 4.27:1
  // on panel3. They remain legal as fills; the -tx variants are for text.
  check('the text-safe crit variant is lighter than the fill', ratios['--crit-tx'] >= 4.5);
  check('the text-safe purple variant is lighter than the fill', ratios['--pur-tx'] >= 4.5);
}

/* ═══════════════════════════════════ colour is not the only channel ══ */
section('Severity does not depend on colour alone');
{
  await page.evaluate(() => window.go('ai'));
  await page.waitForTimeout(350);
  const pills = await page.evaluate(() =>
    Array.from(document.querySelectorAll('#app .pill.r, #app .pill.y, #app .pill.g'))
      .slice(0, 12).map(p => ({
        cls: p.className,
        glyph: getComputedStyle(p, ':before').content,
        text: p.textContent.trim()
      })));
  check('severity pills are present to test', pills.length > 0, String(pills.length));
  check('every severity pill carries a non-colour glyph',
    pills.every(p => p.glyph && p.glyph !== 'none' && p.glyph !== 'normal'),
    JSON.stringify(pills.find(p => !p.glyph || p.glyph === 'none') || ''));
  check('critical and healthy use different glyphs',
    new Set(pills.map(p => p.glyph)).size > 1 || pills.length < 2);
  check('the pill still says the severity in words',
    pills.every(p => p.text.length > 0));
}

/* ═══════════════════════════════════ keyboard reachability ═══════════ */
section('The console is operable from the keyboard alone');
{
  const probe = await page.evaluate(() => {
    const nav = [...document.querySelectorAll('.nav')];
    return {
      navs: nav.length,
      notButtons: nav.filter(n => n.tagName !== 'BUTTON' && n.tagName !== 'A'
                                && !n.hasAttribute('tabindex')).length,
      actionable: [...document.querySelectorAll('#app [data-act]')]
        .filter(e => e.tagName !== 'BUTTON' && e.tagName !== 'A'
                  && !e.hasAttribute('tabindex')).length,
      skip: !!document.querySelector('.skip'),
      skipTarget: (() => { const a = document.querySelector('.skip');
        return a && document.querySelector(a.getAttribute('href')) ? true : false; })(),
      main: document.querySelectorAll('main,[role="main"]').length,
      navLandmark: document.querySelectorAll('nav,[role="navigation"]').length,
      live: document.querySelectorAll('[aria-live],[role="status"]').length,
      h1: document.querySelectorAll('h1').length,
      scrollables: [...document.querySelectorAll('*')].filter(e => {
        const s = getComputedStyle(e);
        return (s.overflowY === 'auto' || s.overflowY === 'scroll')
            && e.scrollHeight > e.clientHeight + 4;
      }).filter(e => e.tabIndex < 0 && !e.querySelector('a,button,input,select,textarea')).length
    };
  });
  check('every sidebar entry is keyboard-reachable', probe.notButtons === 0, String(probe.notButtons));
  check('every action control is keyboard-reachable', probe.actionable === 0, String(probe.actionable));
  check('a skip link exists', probe.skip);
  check('the skip link points at something real', probe.skipTarget);
  check('there is a main landmark', probe.main >= 1, String(probe.main));
  check('there is a navigation landmark', probe.navLandmark >= 1, String(probe.navLandmark));
  check('there is exactly one h1', probe.h1 === 1, String(probe.h1));
  check('a polite live region exists for announcements', probe.live >= 1, String(probe.live));
  check('no scrollable region is a keyboard trap-out', probe.scrollables === 0, String(probe.scrollables));

  // Actually walk it: tab from the top and see where focus lands.
  await page.evaluate(() => document.body.focus());
  await page.keyboard.press('Tab');
  const first = await page.evaluate(() => ({
    cls: document.activeElement.className, tag: document.activeElement.tagName }));
  check('the first tab stop is the skip link', String(first.cls).includes('skip'),
    `${first.tag}.${first.cls}`);

  // Follow the skip link and confirm focus moves into main.
  await page.keyboard.press('Enter');
  await page.waitForTimeout(200);
  const afterSkip = await page.evaluate(() => location.hash);
  check('activating the skip link targets the content region',
    afterSkip === '#pages', afterSkip || '(none)');
}

/* ═══════════════════════════════════ focus is visible ════════════════ */
section('Focus is visible, not implied');
{
  await page.evaluate(() => document.querySelector('.nav[data-p="dash"]').focus());
  const ring = await page.evaluate(() => {
    const s = getComputedStyle(document.activeElement);
    return { w: s.outlineWidth, style: s.outlineStyle, colour: s.outlineColor };
  });
  // :focus-visible only paints on keyboard focus, so drive it from the keyboard.
  await page.keyboard.press('Tab');
  const kbRing = await page.evaluate(() => {
    const s = getComputedStyle(document.activeElement);
    return { w: parseFloat(s.outlineWidth), style: s.outlineStyle };
  });
  check('keyboard focus paints a visible outline',
    kbRing.w >= 2 && kbRing.style !== 'none', JSON.stringify(kbRing));
  check('the focus ring is at least 2px', kbRing.w >= 2, String(kbRing.w));
}

/* ═══════════════════════════════════ overlays ════════════════════════ */
section('Dialogs are announced, trapped and restored');
{
  /* Which screen owns which button depends on whether the console is bound to
     live data, so find a modal-opening control rather than assuming one. */
  const MODAL_ACTS = ['blockIP', 'newLocalUser', 'issueLicense', 'newRole',
                      'newTenant', 'genReport', 'breakGlass'];
  let host = null, act = null;
  for (const screen of ['dash', 'localusers', 'license', 'roles']) {
    await page.evaluate(p => window.go(p), screen);
    await page.waitForTimeout(350);
    act = await page.evaluate((acts) => acts.find(a =>
      document.querySelector(`[data-act="${a}"]`)) || null, MODAL_ACTS);
    if (act) { host = screen; break; }
  }
  check('a modal-opening control exists to test', !!act, 'none of: ' + MODAL_ACTS.join(', '));

  // remember where focus was, then open the modal from the keyboard
  await page.evaluate(a => document.querySelector(`[data-act="${a}"]`).focus(), act);
  const before = await page.evaluate(() => document.activeElement.dataset.act);
  await page.keyboard.press('Enter');
  await page.waitForTimeout(400);

  const open = await page.evaluate(() => {
    const m = document.getElementById('mdl');
    return { on: m.classList.contains('on'), role: m.getAttribute('role'),
             modal: m.getAttribute('aria-modal'), label: m.getAttribute('aria-label'),
             focusInside: m.contains(document.activeElement) };
  });
  check('the modal opens', open.on);
  check('the modal declares role=dialog', open.role === 'dialog', String(open.role));
  check('the modal declares aria-modal', open.modal === 'true', String(open.modal));
  check('the modal has an accessible name', !!open.label, String(open.label));
  check('focus moves into the modal', open.focusInside);

  const announced = await page.evaluate(() => document.getElementById('srlive').textContent);
  check('opening is announced to a screen reader',
    /dialog opened/i.test(announced), announced || '(silent)');

  const mv = await axeRun('#mdl');
  check('the open modal has no WCAG violations', mv.length === 0,
    mv.map(x => `${x.id}×${x.n}`).join('; '));

  // Tab all the way round: focus must never leave the dialog.
  let escaped = false;
  for (let i = 0; i < 14; i++) {
    await page.keyboard.press('Tab');
    const inside = await page.evaluate(() =>
      document.getElementById('mdl').contains(document.activeElement));
    if (!inside) { escaped = true; break; }
  }
  check('Tab cannot escape the modal', !escaped);

  // Shift+Tab backwards, same rule.
  let escapedBack = false;
  for (let i = 0; i < 14; i++) {
    await page.keyboard.press('Shift+Tab');
    const inside = await page.evaluate(() =>
      document.getElementById('mdl').contains(document.activeElement));
    if (!inside) { escapedBack = true; break; }
  }
  check('Shift+Tab cannot escape the modal either', !escapedBack);

  await page.keyboard.press('Escape');
  await page.waitForTimeout(250);
  const closed = await page.evaluate(() => ({
    on: document.getElementById('mdl').classList.contains('on'),
    act: document.activeElement.dataset?.act }));
  check('Escape closes the modal', !closed.on);
  check('focus returns to the control that opened it',
    closed.act === before, `${closed.act} ≠ ${before}`);
}

/* ═══════════════════════════════════ drawer ══════════════════════════ */
section('The detail drawer follows the same rules');
{
  await page.evaluate(() => window.go('live'));
  await page.waitForTimeout(400);
  /* Same reasoning: any drawer will do, and which one is available depends on
     the data. The a11y contract is per-drawer, not per-screen. */
  let opened = false;
  for (const [screen, sel] of [['live', '#app .clk[data-act="openSession"]'],
                               ['xdr', '#app [data-act="xdrOpen"]'],
                               ['audit', '#app .clk[data-act="auditDetail"]'],
                               ['soc', '#app [data-act="socOpen"]']]) {
    await page.evaluate(p => window.go(p), screen);
    await page.waitForTimeout(450);
    opened = await page.evaluate((s) => {
      const el = document.querySelector(s);
      if (!el) return false;
      el.click();
      return true;
    }, sel);
    if (opened) {
      await page.waitForTimeout(400);
      const on = await page.evaluate(() =>
        document.getElementById('drawer').classList.contains('on'));
      if (on) break;
      opened = false;
    }
  }
  if (!opened) { check('a row exists that opens a drawer', false); }
  else {
    await page.waitForTimeout(350);
    const d = await page.evaluate(() => {
      const el = document.getElementById('drawer');
      return { on: el.classList.contains('on'), role: el.getAttribute('role'),
               modal: el.getAttribute('aria-modal'), label: el.getAttribute('aria-label'),
               focusInside: el.contains(document.activeElement),
               tablist: el.querySelectorAll('[role="tab"]').length,
               panels: el.querySelectorAll('[role="tabpanel"]').length,
               selected: el.querySelectorAll('[role="tab"][aria-selected="true"]').length };
    });
    check('the drawer opens', d.on);
    check('the drawer declares role=dialog', d.role === 'dialog', String(d.role));
    check('the drawer declares aria-modal', d.modal === 'true', String(d.modal));
    check('the drawer has an accessible name', !!d.label, String(d.label));
    check('focus moves into the drawer', d.focusInside);
    check('drawer tabs use the ARIA tabs pattern', d.tablist > 1, String(d.tablist));
    check('each tab has a panel', d.panels === d.tablist, `${d.panels} vs ${d.tablist}`);
    check('exactly one tab is selected', d.selected === 1, String(d.selected));

    const dv = await axeRun('#drawer');
    check('the open drawer has no WCAG violations', dv.length === 0,
      dv.map(x => `${x.id}×${x.n}`).join('; '));

    // Arrow keys move between tabs, per WAI-ARIA.
    await page.evaluate(() => document.querySelector('#drawer [role="tab"]').focus());
    await page.keyboard.press('ArrowRight');
    const moved = await page.evaluate(() =>
      document.activeElement.dataset.tab);
    check('ArrowRight moves to the next tab', moved === '1', String(moved));
    await page.keyboard.press('Enter');
    await page.waitForTimeout(150);
    const sel = await page.evaluate(() =>
      document.querySelector('#drawer [role="tab"][aria-selected="true"]')?.dataset.tab);
    check('activating a tab updates aria-selected', sel === '1', String(sel));

    let out = false;
    for (let i = 0; i < 16; i++) {
      await page.keyboard.press('Tab');
      const inside = await page.evaluate(() =>
        document.getElementById('drawer').contains(document.activeElement));
      if (!inside) { out = true; break; }
    }
    check('Tab cannot escape the drawer', !out);

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);
    check('Escape closes the drawer', await page.evaluate(() =>
      !document.getElementById('drawer').classList.contains('on')));
  }
}

/* ═══════════════════════════════════ navigation announcements ════════ */
section('Route changes reach assistive technology');
{
  await page.evaluate(() => { document.getElementById('srlive').textContent = ''; });
  await page.evaluate(() => window.go('waf'));
  await page.waitForTimeout(300);
  const said = await page.evaluate(() => document.getElementById('srlive').textContent);
  check('changing screen announces the new title', said.length > 0, said || '(silent)');
  check('the announcement names the destination',
    /waf|firewall/i.test(said), said);

  const cur = await page.evaluate(() =>
    document.querySelectorAll('.nav[aria-current="page"]').length);
  check('exactly one nav entry is marked aria-current', cur === 1, String(cur));

  const right = await page.evaluate(() =>
    document.querySelector('.nav[aria-current="page"]')?.dataset.p);
  check('aria-current tracks the active screen', right === 'waf', String(right));
}

/* ═══════════════════════════════════ no blocking dialogs ════════════ */
section('No action uses a blocking browser dialog');
{
  /* prompt() and confirm() freeze the tab, cannot be labelled, cannot be
     focus-managed and cannot be tested. Thirty call sites across live.js and
     the screen modules used them for every write action — including
     "Isolate host" and "FULL WIPE". They now route through the portal's
     modal, which already has the focus trap and the ARIA.

     This asserts on the shipped source, because a call site that is never
     exercised by a test would otherwise regress silently. */
  const srcs = await page.evaluate(async () => {
    const files = ['live.js', 'screens.js', 'mount.js',
      ...['xdr','cloud','edr','siem','soar','soc','mdm','posture','devicecontrol',
          'browser','web','reports','copilot','waf'].map(n => `screens/${n}.js`)];
    const out = {};
    for (const f of files) out[f] = await (await fetch('./' + f)).text();
    return out;
  });
  // strip comments before matching, so the explanatory notes do not trip it
  const strip = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  let offenders = [];
  for (const [f, body] of Object.entries(srcs)) {
    const c = strip(body);
    // Match only *calls to the globals*: bare `prompt(` / `confirm(` not
    // preceded by a dot and not part of an identifier. `ask.confirm(` and the
    // `confirm(message, opts)` method definition in screens.js are legitimate.
    for (const line of c.split('\n')) {
      const m = /(?:^|[^.\w$])(prompt|confirm)\s*\(/.exec(line);
      if (!m) continue;
      if (/\b(ask|window\.CitadelScreens\.ask)\s*\.\s*(text|confirm)/.test(line)) continue;
      if (/^\s*(async\s+)?(prompt|confirm)\s*\(/.test(line)) continue;   // method def
      offenders.push(`${f}: ${m[1]}() — ${line.trim().slice(0, 60)}`);
    }
  }
  check('no window.prompt or window.confirm survives in the console',
    offenders.length === 0, offenders.join(', '));

  check('the shared ask() helper is exposed to screens',
    await page.evaluate(() => typeof window.CitadelScreens?.ask?.text === 'function'));
  check('ask.confirm is exposed too',
    await page.evaluate(() => typeof window.CitadelScreens?.ask?.confirm === 'function'));

  // ask() must produce the same accessible dialog as everything else
  await page.evaluate(() => {
    window.__askResult = undefined;
    window.CitadelScreens.ask.text('Justification',
      { title: 'Test dialog', required: true }).then(v => { window.__askResult = v; });
  });
  await page.waitForTimeout(350);
  const d = await page.evaluate(() => {
    const m = document.getElementById('mdl');
    const input = m.querySelector('input,select');
    const label = input && m.querySelector(`label[for="${CSS.escape(input.id)}"]`);
    return { on: m.classList.contains('on'), role: m.getAttribute('role'),
             labelled: !!label, labelText: label?.textContent?.trim(),
             required: input?.getAttribute('aria-required'),
             focused: document.activeElement === input };
  });
  check('ask() opens a real dialog', d.on && d.role === 'dialog');
  check('the ask() field has an associated label', d.labelled, String(d.labelText));
  check('the label says what is being asked', /justification/i.test(d.labelText || ''));
  check('a required field is marked aria-required', d.required === 'true', String(d.required));
  check('focus lands in the input', d.focused);

  const av = await axeRun('#mdl');
  check('the ask() dialog has no WCAG violations', av.length === 0,
    av.map(x => `${x.id}×${x.n}`).join('; '));

  // empty + required must refuse, in-dialog, with an announced error
  await page.evaluate(() => document.querySelector('[data-act="modalOk"]').click());
  await page.waitForTimeout(250);
  const refused = await page.evaluate(() => ({
    stillOpen: document.getElementById('mdl').classList.contains('on'),
    alert: document.querySelector('#mdl [role="alert"]')?.offsetParent !== null,
    resolved: window.__askResult
  }));
  check('a required field refuses to submit empty', refused.stillOpen);
  check('and says so in an alert region', refused.alert);
  check('the promise has not resolved yet', refused.resolved === undefined);

  // now fill it in
  await page.evaluate(() => {
    const i = document.querySelector('#mdl input');
    i.value = 'because the host is compromised';
    i.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.evaluate(() => document.querySelector('[data-act="modalOk"]').click());
  await page.waitForTimeout(300);
  const done2 = await page.evaluate(() => ({
    closed: !document.getElementById('mdl').classList.contains('on'),
    value: window.__askResult }));
  check('submitting a valid value closes the dialog', done2.closed);
  check('and resolves with what was typed',
    done2.value === 'because the host is compromised', String(done2.value));

  // cancelling must resolve null, matching prompt()'s contract
  await page.evaluate(() => {
    window.__askResult2 = 'unset';
    window.CitadelScreens.ask.text('Anything', { title: 'Cancel test' })
      .then(v => { window.__askResult2 = v; });
  });
  await page.waitForTimeout(300);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);
  check('cancelling resolves null, as prompt() did',
    await page.evaluate(() => window.__askResult2) === null,
    String(await page.evaluate(() => window.__askResult2)));

  // confirm() equivalent
  await page.evaluate(() => {
    window.__c = 'unset';
    window.CitadelScreens.ask.confirm('Isolate this host?',
      { title: 'Isolate host', danger: true }).then(v => { window.__c = v; });
  });
  await page.waitForTimeout(300);
  const cv = await axeRun('#mdl');
  check('the confirm dialog has no WCAG violations', cv.length === 0,
    cv.map(x => `${x.id}×${x.n}`).join('; '));
  await page.evaluate(() => document.querySelector('[data-act="modalOk"]').click());
  await page.waitForTimeout(250);
  check('confirming resolves true',
    await page.evaluate(() => window.__c) === true);

  await page.evaluate(() => {
    window.__c2 = 'unset';
    window.CitadelScreens.ask.confirm('Again?', { title: 'Cancel test' })
      .then(v => { window.__c2 = v; });
  });
  await page.waitForTimeout(300);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);
  check('dismissing resolves false',
    await page.evaluate(() => window.__c2) === false);
}

/* ═══════════════════════════════════ motion ══════════════════════════ */
section('Reduced motion is respected');
{
  const p2 = await browser.newPage({ viewport: { width: 1440, height: 900 },
                                     reducedMotion: 'reduce' });
  await p2.addInitScript(({ a, t }) => {
    localStorage.setItem('citadel.api', `http://127.0.0.1:${a}`);
    localStorage.setItem('citadel.token', 'dev:ravi.menon@acme.co.in');
    localStorage.setItem('citadel.tenant', t);
  }, { a: API_PORT, t: tenant });
  await p2.goto(`http://127.0.0.1:${WEB_PORT}/index.html`, { waitUntil: 'domcontentloaded' });
  await p2.waitForTimeout(1200);
  const dur = await p2.evaluate(() => {
    const el = document.querySelector('.cring') || document.querySelector('#infra') || document.body;
    return parseFloat(getComputedStyle(el).animationDuration || '0');
  });
  check('animations are suppressed under prefers-reduced-motion',
    dur <= 0.01, `${dur}s`);
  await p2.close();
}

done(fail ? 1 : 0);
