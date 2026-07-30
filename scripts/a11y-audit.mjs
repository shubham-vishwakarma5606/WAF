/**
 * Accessibility audit — measurement, not assertion.
 *
 * Runs axe-core (WCAG 2.1 A + AA) against every screen in the real console,
 * in real Chromium, with the real API behind it. Prints a per-screen table and
 * a rolled-up violation ledger so the gap is a number rather than a feeling.
 *
 * This deliberately does NOT fail the build. It is a baseline. Once the
 * remediation lands, tests/a11y.test.mjs holds the line.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { freshDb } from './db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

let chromium = null;
try { ({ chromium } = await import('playwright')); } catch {}
if (!chromium) { console.log('  playwright not installed — audit skipped'); process.exit(0); }

let browser;
try { browser = await chromium.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] }); }
catch (e) { console.log(`  no browser binary — audit skipped (${e.message.split('\n')[0]})`); process.exit(0); }

const AXE = readFileSync(new URL('../node_modules/axe-core/axe.min.js', import.meta.url), 'utf8');

process.env.CITADEL_SERVICE_TOKEN = 'a11y-service-token';
const API_PORT = 8811, WEB_PORT = 3411;
process.env.CITADEL_CORS_ORIGINS = `http://127.0.0.1:${WEB_PORT}`;

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const api = await start(API_PORT, { pglite });
const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const web = spawn('node', ['scripts/serve-console.mjs'],
  { env: { ...process.env, PORT: String(WEB_PORT) }, stdio: 'ignore' });
await new Promise(r => setTimeout(r, 1200));

const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
await page.addInitScript(({ apiPort, tenantId }) => {
  localStorage.setItem('citadel.api', `http://127.0.0.1:${apiPort}`);
  localStorage.setItem('citadel.token', 'dev:ravi.menon@acme.co.in');
  localStorage.setItem('citadel.tenant', tenantId);
  localStorage.setItem('citadel.booted', '1');       // skip the 6.2s animation
}, { apiPort: API_PORT, tenantId: tenant });

await page.goto(`http://127.0.0.1:${WEB_PORT}/index.html`, { waitUntil: 'networkidle' });
await page.waitForSelector('#app.on', { timeout: 20000 }).catch(() => {});
await page.waitForFunction(
  () => window.CitadelScreens && window.CitadelScreens.all().length >= 15,
  { timeout: 20000 }).catch(() => {});
await page.addScriptTag({ content: AXE });

const screens = await page.evaluate(() =>
  Array.from(document.querySelectorAll('.nav')).map(n => n.dataset.p).filter(Boolean));

const ledger = new Map();   // ruleId -> { impact, help, nodes, screens:Set }
const rows = [];

for (const id of screens) {
  await page.evaluate(async (p) => { window.go?.(p) ?? window.nav?.(p); }, id).catch(() => {});
  await page.waitForTimeout(450);
  const res = await page.evaluate(async () => await window.axe.run(document.getElementById('app') || document, {
    runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] },
    resultTypes: ['violations']
  }));
  let n = 0, crit = 0;
  for (const v of res.violations) {
    n += v.nodes.length;
    if (v.impact === 'critical' || v.impact === 'serious') crit += v.nodes.length;
    const e = ledger.get(v.id) || { impact: v.impact, help: v.help, nodes: 0, screens: new Set() };
    e.nodes += v.nodes.length; e.screens.add(id); ledger.set(v.id, e);
  }
  rows.push({ id, violations: res.violations.length, nodes: n, crit });
}

// keyboard reachability: can a keyboard user get to the primary actions?
const kb = await page.evaluate(() => {
  const focusables = document.querySelectorAll(
    'a[href],button,input,select,textarea,[tabindex]:not([tabindex="-1"])');
  const actionable = document.querySelectorAll('[data-act]');
  let unreachable = 0;
  actionable.forEach(el => {
    const t = el.tagName.toLowerCase();
    if (t !== 'button' && t !== 'a' && !el.hasAttribute('tabindex')) unreachable++;
  });
  const navs = document.querySelectorAll('.nav');
  let navUnreachable = 0;
  navs.forEach(el => {
    const t = el.tagName.toLowerCase();
    if (t !== 'button' && t !== 'a' && !el.hasAttribute('tabindex')) navUnreachable++;
  });
  return { focusables: focusables.length, actionable: actionable.length,
           unreachable, navs: navs.length, navUnreachable,
           landmarks: document.querySelectorAll('main,nav,header,aside,[role="main"],[role="navigation"]').length,
           h1: document.querySelectorAll('h1').length,
           liveRegions: document.querySelectorAll('[aria-live],[role="status"],[role="alert"]').length,
           skipLink: !!document.querySelector('a[href^="#"].skip, .skip-link, [data-skip]') };
});

const pad = (s, n) => String(s).padEnd(n);
console.log('\n══ Accessibility baseline — axe-core WCAG 2.1 A/AA ══════════════════════\n');
console.log(`  ${pad('screen', 16)}${pad('rules', 8)}${pad('nodes', 8)}serious+critical`);
console.log('  ' + '─'.repeat(56));
for (const r of rows.sort((a, b) => b.nodes - a.nodes))
  console.log(`  ${pad(r.id, 16)}${pad(r.violations, 8)}${pad(r.nodes, 8)}${r.crit}`);

console.log('\n  Violation ledger (distinct rules, worst first)\n  ' + '─'.repeat(56));
for (const [id, e] of [...ledger].sort((a, b) => b[1].nodes - a[1].nodes))
  console.log(`  ${pad(e.impact || '?', 10)}${pad(id, 34)}${pad(e.nodes, 7)}on ${e.screens.size} screens\n      ${e.help}`);

console.log('\n  Structural / keyboard probes\n  ' + '─'.repeat(56));
for (const [k, v] of Object.entries(kb)) console.log(`  ${pad(k, 20)}${v}`);

const totalNodes = rows.reduce((a, r) => a + r.nodes, 0);
console.log(`\n  ${screens.length} screens · ${ledger.size} distinct rules broken · ${totalNodes} failing nodes\n`);

await browser.close(); web.kill(); api.close(); process.exit(0);
