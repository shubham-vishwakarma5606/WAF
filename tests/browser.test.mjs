/**
 * Real-browser tests.
 *
 * Everything until now executed the screen modules in Node: `load()` against a
 * live API, `render()` as a pure function. That catches shape mismatches and
 * logic errors, and it caught several. What it cannot catch is anything that
 * only exists in a browser — script load order, the inline script's globals
 * actually being there when mount.js looks for them, event delegation, the boot
 * animation, focus behaviour, or a screen that renders a string in Node and
 * throws in a DOM.
 *
 * So this drives real Chromium against the real static server and the real API.
 * It is the only test in the suite that would notice if the console were
 * completely broken in the way a user would experience it.
 *
 * Skips cleanly when no browser binary is present, because the sandbox that
 * runs CI may not have one and a test that cannot run should say so rather
 * than fail.
 */
import { spawn } from 'node:child_process';
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

let chromium = null;
try { ({ chromium } = await import('playwright')); } catch { /* not installed */ }

if (!chromium) {
  console.log('  playwright not installed — browser tests skipped');
  console.log('  install with: npm i -D playwright && npx playwright install chromium');
  process.exit(0);
}

let browser;
try {
  browser = await chromium.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] });
} catch (e) {
  console.log('  no usable browser binary — browser tests skipped');
  console.log(`  (${e.message.split('\n')[0]})`);
  process.exit(0);
}

// ── real API + real static server ─────────────────────────────────────────
process.env.CITADEL_SERVICE_TOKEN = 'browser-service-token';
const API_PORT = 8806, WEB_PORT = 3401;
// the console is served from a different origin, so the API must allow it
process.env.CITADEL_CORS_ORIGINS = `http://127.0.0.1:${WEB_PORT}`;

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const api = await start(API_PORT, { pglite });
const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

/* The unrestricted-nav sections now need a genuine Super Admin: the sidebar
   hides admin screens from operators who lack their permission, so "a fully
   permissioned user" can no longer be Ravi (Security Officer — deliberately
   missing tenant.manage). This persona holds the role that sees everything. */
await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
           values ('${tenant}','user','console.admin@acme.co.in','Console Admin','{}')`);
await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
           select (select id from citadel.admin_role
                    where tenant_id='${tenant}' and name='Super Admin'),
                  (select id from citadel.principal
                    where tenant_id='${tenant}' and upn='console.admin@acme.co.in'),
                  'tenant'`);

const web = spawn('node', ['scripts/serve-console.mjs'],
  { env: { ...process.env, PORT: String(WEB_PORT) }, stdio: 'ignore' });
await new Promise(r => setTimeout(r, 1200));

// Playwright defaults to 1280x720. Pin a standard laptop viewport so the
// sidebar measurements below mean something rather than testing a size
// nobody uses.
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const consoleErrors = [];
const pageErrors = [];
page.on('console', m => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('pageerror', e => pageErrors.push(e.message));

// point the console at our API and pre-set the tenant, then skip the boot
await page.addInitScript(({ apiPort, tenantId }) => {
  localStorage.setItem('citadel.api', `http://127.0.0.1:${apiPort}`);
  localStorage.setItem('citadel.token', 'dev:console.admin@acme.co.in');
  localStorage.setItem('citadel.tenant', tenantId);
}, { apiPort: API_PORT, tenantId: tenant });

// A hung locator anywhere must not lose the results collected so far —
// debugging a browser test blind is far worse than a partial report.
process.on('uncaughtException', (e) => {
  out.push(` ✗ ABORTED: ${e.message.split('\n')[0]}`);
  fail++;
  console.log(out.join('\n'));
  console.log(`\n  ${pass} passed   ${fail} failed  (run aborted early)`);
  try { browser.close(); web.kill(); api.close(); } catch {}
  process.exit(1);
});

section('The console loads in a real browser');
{
  const resp = await page.goto(`http://127.0.0.1:${WEB_PORT}/index.html`,
    { waitUntil: 'networkidle' });
  check('index.html serves 200', resp.status() === 200, String(resp.status()));

  // boot animation is ~2s on a cold session
  await page.waitForSelector('#app.on', { timeout: 20000 }).catch(() => {});
  const appVisible = await page.locator('#app.on').count();
  check('the app becomes visible after boot', appVisible === 1);

  check('no uncaught page errors during load', pageErrors.length === 0,
    pageErrors.slice(0, 2).join(' | '));

  // mount.js runs 6.4s in; give it room
  await page.waitForFunction(
    () => window.CitadelScreens && window.CitadelScreens.all().length >= 15,
    { timeout: 20000 }).catch(() => {});

  const n = await page.evaluate(() => window.CitadelScreens?.all().length ?? 0);
  check('all fifteen screens registered in the browser', n >= 15, String(n));

  const globals = await page.evaluate(() => ({
    ST: !!window.ST, A: !!window.A, P: !!window.P,
    TITLES: !!window.TITLES, drawer: !!window.drawer, live: !!window.CitadelLive
  }));
  check('the portal exposes every global mount.js needs',
    Object.values(globals).every(Boolean), JSON.stringify(globals));
}

section('The live API binding connects');
{
  await page.waitForFunction(
    () => document.getElementById('liveBanner')?.textContent?.includes('LIVE'),
    { timeout: 15000 }).catch(() => {});
  const banner = await page.evaluate(() =>
    document.getElementById('liveBanner')?.textContent ?? '');
  check('the console reports itself LIVE against the API',
    banner.includes('◉ LIVE'), banner || '(no banner)');
}

section('Navigation is mounted and gated');
{
  const navCount = await page.locator('.nav').count();
  check('the sidebar has entries for every screen', navCount >= 30, String(navCount));

  for (const id of ['xdr', 'edr', 'siem', 'soar', 'soc', 'cloud', 'mdm',
                    'patches', 'vulns', 'devctl', 'browser', 'web',
                    'reports', 'copilot', 'waf']) {
    const found = await page.locator(`.nav[data-p="${id}"]`).count();
    check(`nav entry for ${id}`, found === 1, String(found));
  }

  // Ravi holds every view permission, so nothing should be locked for him
  const locked = await page.locator('.nav.locked').count();
  check('a fully-permissioned user sees no locked entries', locked === 0,
    String(locked));
}

section('Every screen renders in a real DOM');
{
  for (const [id, expect] of [
    ['xdr', /Brute force|incident/i],
    ['edr', /detection|coverage/i],
    ['siem', /source|ingestion/i],
    ['soar', /playbook/i],
    ['soc', /case/i],
    ['cloud', /finding|CIS/i],
    ['mdm', /device/i],
    ['patches', /patch/i],
    ['vulns', /CVE|risk/i],
    ['devctl', /device|removable/i],
    ['browser', /extension/i],
    ['web', /polic|domain/i],
    ['reports', /report|template/i],
    ['copilot', /Copilot|Ask/i],
    ['waf', /application|rule|detect/i]
  ]) {
    const before = pageErrors.length;
    await page.click(`.nav[data-p="${id}"]`);
    // screens fetch on navigation; wait for the loading note to clear
    await page.waitForFunction(
      () => !document.querySelector('#pages')?.textContent?.includes('Loading'),
      { timeout: 10000 }).catch(() => {});
    await page.waitForTimeout(250);

    const text = await page.locator('#pages').innerText();
    check(`${id} renders content`, text.length > 60, `${text.length} chars`);
    check(`${id} shows expected data`, expect.test(text),
      text.slice(0, 90).replace(/\n/g, ' '));
    check(`${id} renders without a page error`, pageErrors.length === before,
      pageErrors.slice(before).join(' | '));
    check(`${id} did not fall back to an error panel`,
      !text.includes('could not load'),
      text.slice(0, 100).replace(/\n/g, ' '));
  }
}

section('A drill-down opens against real data');
{
  await page.click('.nav[data-p="xdr"]');
  await page.waitForTimeout(600);
  const row = page.locator('tr[data-act="xdrOpen"]').first();
  const hasRow = await row.count();
  check('XDR lists at least one incident', hasRow >= 1, String(hasRow));

  if (hasRow) {
    await row.click();
    await page.waitForSelector('.drawer.on', { timeout: 8000 }).catch(() => {});
    const open = await page.locator('.drawer.on').count();
    check('the drawer opens', open === 1);

    const dtext = await page.locator('.drawer').innerText();
    check('the drawer shows the attack chain', /Attack chain/i.test(dtext));
    check('the drawer offers a provenance tab', /Provenance/i.test(dtext));

    // tabs render lazily: the provenance table only exists once selected
    const tab = page.locator('.drawer .tab', { hasText: 'Provenance' }).first();
    if (await tab.count()) {
      await tab.click();
      await page.waitForTimeout(300);
      const ptext = await page.locator('.drawer').innerText();
      check('provenance names a real source table',
        /edr_detection|siem_alert|siem_event|cloud_finding|xdr_signal/.test(ptext),
        ptext.slice(0, 140).replace(/\n/g, ' '));
    } else {
      check('provenance tab is clickable', false, 'no .tab found in drawer');
    }

    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
  }
}

section('Copilot works end to end in the browser');
{
  await page.click('.nav[data-p="copilot"]');
  await page.waitForTimeout(700);

  const before = pageErrors.length;
  // click a suggested question rather than typing, to exercise delegation
  const chip = page.locator('[data-act="cpAsk"]').first();
  const haveChip = await chip.count();
  check('example questions are offered', haveChip >= 1, String(haveChip));
  if (haveChip) await chip.click({ timeout: 5000 }).catch(() => {});

  await page.waitForFunction(
    () => document.querySelectorAll('.cpa').length > 0, { timeout: 15000 }
  ).catch(() => {});

  const answered = await page.locator('.cpa').count();
  check('the Copilot answers', answered >= 1, String(answered));
  check('answering raised no page error', pageErrors.length === before,
    pageErrors.slice(before).join(' | '));

  const cites = await page.locator('.cite').count();
  const rows = await page.locator('.citerow').count();
  check('citations render INLINE in the answer', cites > 0,
    'no inline markers found in a real DOM');
  check('and each has a source row beneath', rows > 0, String(rows));

  if (cites > 0) {
    // the inline marker must actually do something when clicked.
    // The flash clears after 1400ms, so poll rather than sleeping 400ms and
    // hoping — that raced and failed intermittently.
    await page.locator('.cite').first().click();
    const flashed = await page.waitForFunction(
      () => document.querySelectorAll('.citerow.flash').length >= 1,
      { timeout: 3000 }).then(() => true).catch(() => false);
    check('clicking an inline citation highlights its source', flashed,
      'the marker is decorative if this fails');
  }

  /* Regression: the citation markup used to break the sentence around it.
     The span was written over two source lines and a later newline-to-<br>
     pass split the open tag, so the raw attribute text was rendered to the
     user: `title="cloud_finding — click to inspect">[1] S3 bucket is…`.
     Every structural assertion above still passed while this was happening,
     because the element existed and the handler worked. Only the visible
     text gave it away. */
  const answerText = await page.locator('.cpa').first().innerText();
  check('no raw HTML attributes leak into the answer text',
    !/title=|data-act=|<span|class="/.test(answerText),
    answerText.slice(0, 160));
  check('the answer reads as prose, not markup',
    !/&gt;|&quot;/.test(answerText), answerText.slice(0, 160));

  const convo = await page.locator('#cpConvo').innerText();
  check('the answer states its confidence', /confidence/i.test(convo));
  check('the extractive limitation is visible to the user',
    /Extractive engine/i.test(await page.locator('#pages').innerText()));
}

section('Boot plays on every entry, not just the first');
{
  /* The boot animation is the console's identity — operators asked for it to
     never be skipped. It now plays on every reload AND on every sign-in. The
     only paths that bypass it are the explicit SKIP key on the boot overlay
     itself, the replay button, and the browser back/forward cache on the rare
     pages where bfcache is involved. */

  // a reload in the same session still plays boot
  const t0 = Date.now();
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#app.on', { timeout: 15000 }).catch(() => {});
  const elapsed = Date.now() - t0;
  check('a reload plays the boot animation again', elapsed >= 1500,
    `${elapsed}ms (boot skipped?)`);

  // the legacy once-per-session flag is no longer used to suppress boot
  const flag = await page.evaluate(() => sessionStorage.getItem('citadel.booted'));
  check('the legacy suppression flag is no longer set', flag !== '1', String(flag));

  // the suppression helper is a no-op now
  const helpers = await page.evaluate(() => ({
    played: window.CitadelNav?.bootAlreadyPlayed?.(),
    marks:  window.CitadelNav?.markBooted ? (window.CitadelNav.markBooted(), true) : false
  }));
  check('CitadelNav.bootAlreadyPlayed() always reports false', helpers.played === false,
    String(helpers.played));
  check('CitadelNav.markBooted() is still callable (no-op)', helpers.marks === true,
    String(helpers.marks));

  // a fresh context (a fresh visitor) plays it too — never suppressed
  const ctx2 = await browser.newContext();
  const p2 = await ctx2.newPage();
  await p2.addInitScript(({ apiPort, tenantId }) => {
    localStorage.setItem('citadel.api', `http://127.0.0.1:${apiPort}`);
    localStorage.setItem('citadel.token', 'dev:console.admin@acme.co.in');
    localStorage.setItem('citadel.tenant', tenantId);
  }, { apiPort: API_PORT, tenantId: tenant });
  await p2.goto(`http://127.0.0.1:${WEB_PORT}/index.html`);
  await p2.waitForTimeout(700);
  const bootVisible = await p2.locator('#boot:not(.done)').count();
  check('a fresh browser plays the animation', bootVisible === 1,
    'boot must never be suppressed — the marquee is the console\'s identity');
  await ctx2.close();
}

section('Nav search and grouping cope with thirty entries');
{
  // The boot section reloaded the page, so mount.js is re-running on its
  // 6.4s timer. Wait for the screens to be back before measuring the nav —
  // otherwise this measures the sixteen original entries.
  await page.waitForFunction(
    () => document.querySelectorAll('.nav').length >= 30, { timeout: 20000 }
  ).catch(() => {});
  await page.waitForTimeout(400);

  // `:visible` is unreliable here — the sidebar scrolls, so an entry below the
  // fold is "hidden" to Playwright but perfectly reachable. Count what the
  // filter actually did instead.
  const shown = () => page.evaluate(() =>
    [...document.querySelectorAll('.nav')].filter(n => n.style.display !== 'none').length);

  const all = await shown();
  check('every nav entry is present', all >= 30, String(all));

  await page.fill('#srch', 'cloud');
  await page.waitForTimeout(300);
  const filtered = await shown();
  check('search narrows the sidebar', filtered >= 1 && filtered < all,
    `${filtered} of ${all}`);

  const groupsVisible = await page.locator('.ng:visible').count();
  const allGroups = await page.locator('.ng').count();
  check('empty groups hide while filtering', groupsVisible < allGroups,
    `${groupsVisible}/${allGroups}`);

  await page.fill('#srch', '');
  await page.waitForTimeout(300);
  check('clearing the filter restores every entry', await shown() >= 30);

  // Thirty entries do not fit 900px. Groups collapse; measure that it works.
  const before = await page.evaluate(() => {
    const side = document.querySelector('aside.side');
    return Math.max(0, side.scrollHeight - window.innerHeight);
  });
  check('the sidebar genuinely overflows at this size', before > 0, `${before}px`);

  // headings are wired by applyCollapse(), which runs on a timer after mount;
  // wait for the affordance to exist rather than racing it
  await page.waitForFunction(
    () => [...document.querySelectorAll('.ng')].every(h => h.dataset.wired === '1'),
    { timeout: 15000 }).catch(() => {});

  await page.evaluate(() => {
    [...document.querySelectorAll('.ng')]
      .filter(h => /Deliver|Commercial/.test(h.textContent))
      .forEach(h => h.click());
  });
  await page.waitForTimeout(400);

  const after = await page.evaluate(() => {
    const side = document.querySelector('aside.side');
    return Math.max(0, side.scrollHeight - window.innerHeight);
  });
  check('collapsing groups removes the overflow', after === 0,
    `${before}px -> ${after}px at ${await page.evaluate(() => window.innerHeight)}px tall`);

  const label = await page.locator('.ng.collapsed').first().innerText();
  check('a collapsed group shows how many it holds', /\(\d+\)/.test(label), label);

  // searching must reach inside a collapsed group
  await page.fill('#srch', 'licen');
  await page.waitForTimeout(300);
  const hits = await page.evaluate(() =>
    [...document.querySelectorAll('.nav')]
      .filter(n => n.style.display !== 'none').map(n => n.dataset.p));
  check('search looks past a collapsed group', hits.includes('license'),
    JSON.stringify(hits));

  await page.fill('#srch', '');
  await page.waitForTimeout(250);
}

section('Permission gating shows through to the DOM');
{
  // switch to a role holding three permissions
  await raw(`insert into citadel.admin_role (tenant_id, name, description)
             values ('${tenant}','Desk Only','three permissions')`);
  await raw(`insert into citadel.admin_role_permission (role_id, permission_key, effect)
             select (select id from citadel.admin_role
                      where tenant_id='${tenant}' and name='Desk Only'), k, 'allow'
               from unnest(array['mdm.view','devctl.view','patch.view']) k`);
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
             values ('${tenant}','user','deskonly@acme.co.in','Desk Only','{}')`);
  await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
             values ((select id from citadel.admin_role
                       where tenant_id='${tenant}' and name='Desk Only'),
                     (select id from citadel.principal where upn='deskonly@acme.co.in'),'tenant')`);

  const ctx3 = await browser.newContext();
  const p3 = await ctx3.newPage();
  await p3.addInitScript(({ apiPort, tenantId }) => {
    localStorage.setItem('citadel.api', `http://127.0.0.1:${apiPort}`);
    localStorage.setItem('citadel.token', 'dev:deskonly@acme.co.in');
    localStorage.setItem('citadel.tenant', tenantId);
    // boot always plays now; the legacy flag is a no-op, so we just wait
    // for the animation to finish on its own
  }, { apiPort: API_PORT, tenantId: tenant });

  await p3.goto(`http://127.0.0.1:${WEB_PORT}/index.html`);
  await p3.waitForSelector('#app.on', { timeout: 20000 }).catch(() => {});
  await p3.waitForFunction(
    () => document.querySelectorAll('.nav.locked').length > 0, { timeout: 20000 }
  ).catch(() => {});

  const lockedCount = await p3.locator('.nav.locked').count();
  check('a restricted role sees locked entries', lockedCount >= 6,
    String(lockedCount));

  const mdmLocked = await p3.locator('.nav[data-p="mdm"].locked').count();
  check('a screen the role CAN use is not locked', mdmLocked === 0);

  const xdrLocked = await p3.locator('.nav[data-p="xdr"].locked').count();
  check('a screen the role cannot use IS locked', xdrLocked === 1);

  const title = await p3.locator('.nav[data-p="xdr"]').getAttribute('title');
  check('the locked entry names the permission required',
    /xdr\.view/.test(title || ''), title || '(no title)');

  // clicking a locked entry must explain, not navigate into a 403
  const pageBefore = await p3.locator('#ttl').innerText();
  await p3.click('.nav[data-p="xdr"]', { force: true });
  await p3.waitForTimeout(500);
  const pageAfter = await p3.locator('#ttl').innerText();
  check('clicking a locked entry does not navigate', pageBefore === pageAfter,
    `${pageBefore} -> ${pageAfter}`);

  const toast = await p3.locator('.toast').innerText().catch(() => '');
  check('and explains what is missing instead',
    /permission|access/i.test(toast), toast.slice(0, 80) || '(no toast)');

  /* Restricted navigation: the sixteen inline admin screens carry data-perm,
     and for a non-admin operator the ones they cannot use leave the sidebar
     entirely. "Hidden from the menu" is a stronger claim than "locks when
     clicked" and only the Super Admin escapes it. */
  const hiddenInline = await p3.evaluate(() =>
    [...document.querySelectorAll('.nav[data-perm]')]
      .filter(n => n.style.display === 'none').map(n => n.dataset.p));
  check('admin screens the role cannot use are hidden from the sidebar',
    hiddenInline.length >= 10, JSON.stringify(hiddenInline));
  check('the Command Center stays available to everyone',
    !hiddenInline.includes('dash'));
  check('hidden entries leave the tab order (aria-hidden set)',
    await p3.evaluate(() =>
      [...document.querySelectorAll('.nav[data-perm]')]
        .filter(n => n.style.display === 'none')
        .every(n => n.getAttribute('aria-hidden') === 'true')));

  await ctx3.close();
}

section('The login gate keeps the console closed until sign-in');
{
  /* A fresh context with no token must see the login card, not the console.
     Then sign in with the seeded Super Admin: the default credential is
     must_rotate, so the console demands a new password before routine use —
     the whole flow is exercised, not spotted. */
  const ctx4 = await browser.newContext();
  const p4 = await ctx4.newPage();
  await p4.addInitScript(({ apiPort }) => {
    localStorage.setItem('citadel.api', `http://127.0.0.1:${apiPort}`);
    // deliberately no citadel.token and no citadel.tenant
  }, { apiPort: API_PORT });

  await p4.goto(`http://127.0.0.1:${WEB_PORT}/index.html`,
    { waitUntil: 'networkidle' });
  await p4.waitForTimeout(600);

  check('without a session, the login card is shown',
    await p4.locator('#login.on').count() === 1);
  check('and the console behind it stays closed',
    await p4.locator('#app.on').count() === 0);
  check('the sign-in pane offers forgot-password and create-user',
    await p4.locator('[data-lgo="forgot"]').count() === 1
    && await p4.locator('[data-lgo="register"]').count() === 1);

  // wrong password: the generic refusal, no oracle
  await p4.fill('#liUpn', 'shubam');
  await p4.fill('#liPw', 'not-the-password');
  await p4.click('#liGo');
  await p4.waitForTimeout(1200);
  const err = await p4.locator('#leSignin').innerText();
  check('a bad password is refused generically',
    /invalid username or password/i.test(err), err);
  check('the console is STILL closed', await p4.locator('#app.on').count() === 0);

  // right password: must_rotate opens the password dialog after entry
  await p4.fill('#liPw', 'Citadel#2026');
  await p4.click('#liGo');
  await p4.waitForSelector('#app.on', { timeout: 20000 }).catch(() => {});
  check('sign-in opens the console', await p4.locator('#app.on').count() === 1);
  check('a session bearer was stored', await p4.evaluate(() =>
    (localStorage.getItem('citadel.token') || '').startsWith('ctdl_sess_')));
  check('the header shows the signed-in Super Admin', await p4.evaluate(() =>
    document.getElementById('whoName')?.textContent === 'Shubham'));

  // rotate the password through the forced dialog
  await p4.waitForSelector('#mdl.on [data-act="modalOk"]', { timeout: 8000 })
    .catch(() => {});
  check('must_rotate forces the change-password dialog',
    await p4.locator('#mdl.on').count() === 1);
  await p4.fill('#cpOld', 'Citadel#2026');
  await p4.fill('#cpNew', 'Shubham#Secure9');
  await p4.fill('#cpNew2', 'Shubham#Secure9');
  await p4.click('[data-act="modalOk"]');
  await p4.waitForTimeout(1200);
  check('rotation closes the dialog', await p4.locator('#mdl.on').count() === 0);

  // a brand-new context signs in with the NEW password — proof it stuck
  const ctx5 = await browser.newContext();
  const p5 = await ctx5.newPage();
  await p5.addInitScript(({ apiPort }) => {
    localStorage.setItem('citadel.api', `http://127.0.0.1:${apiPort}`);
  }, { apiPort: API_PORT });
  await p5.goto(`http://127.0.0.1:${WEB_PORT}/index.html`);
  await p5.waitForTimeout(600);
  await p5.fill('#liUpn', 'shubam');
  await p5.fill('#liPw', 'Shubham#Secure9');
  await p5.click('#liGo');
  await p5.waitForSelector('#app.on', { timeout: 20000 }).catch(() => {});
  check('the rotated password signs in from a cold browser',
    await p5.locator('#app.on').count() === 1);

  // sign out returns the gate
  await p5.evaluate(() => window.CitadelAuth.signOut());
  await p5.waitForTimeout(1500);
  check('sign-out restores the login gate',
    await p5.locator('#login.on').count() === 1);

  await ctx4.close();
  await ctx5.close();
}

section('No console errors across the whole run');
{
  // filter the noise a dev build legitimately produces
  const real = consoleErrors.filter(e =>
    !/favicon|ERR_CONNECTION_REFUSED.*favicon/i.test(e));
  check('no unexpected console errors', real.length === 0,
    real.slice(0, 3).join(' | '));
  check('no uncaught exceptions in any screen', pageErrors.length === 0,
    pageErrors.slice(0, 3).join(' | '));
}

await browser.close();
web.kill();
api.close();

console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
