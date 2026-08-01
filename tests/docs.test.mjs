/**
 * Documentation-integrity tests.
 *
 * These exist because of a specific failure: for five phases the OpenAPI spec
 * described a *planned* API rather than the built one, and nothing failed when
 * it diverged. By Phase 5 it documented 133 operations while the server served
 * 297, and named 48 that had never existed.
 *
 * A generator alone would not have prevented that — the old one ran on every
 * build and exited zero regardless. What prevents it is an assertion that
 * fails. That is what this file is.
 */
import fs from 'node:fs';
import path from 'node:path';
import { listRoutes } from '../packages/api/src/server.mjs';

// The documentation tree is vendored inside this repository at
// citadel/Citadel-Docs. Resolve relative to this file so the test runs from
// any checkout path; fall back to the historical side-by-side checkout.
const REPO = path.resolve(import.meta.dirname, '..');
const DOCS = fs.existsSync(path.join(REPO, 'citadel/Citadel-Docs'))
  ? path.join(REPO, 'citadel/Citadel-Docs')
  : '/home/user/Citadel-Docs';
const MIGRATIONS = path.join(REPO, 'supabase/migrations');

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

section('The spec is generated from the router, and matches it');
{
  const specFile = `${DOCS}/OpenAPI/citadel-v1.json`;
  check('the OpenAPI spec exists', fs.existsSync(specFile));

  const spec = JSON.parse(fs.readFileSync(specFile, 'utf8'));
  const specOps = new Set();
  for (const [p, ops] of Object.entries(spec.paths))
    for (const m of Object.keys(ops)) specOps.add(`${m.toUpperCase()} ${p}`);

  const live = listRoutes();
  const liveOps = new Set(
    live.map(r => `${r.method} ${r.pattern.replace(/:([A-Za-z_]+)/g, '{$1}')}`));

  const undocumented = [...liveOps].filter(x => !specOps.has(x));
  const phantom = [...specOps].filter(x => !liveOps.has(x));

  check('every served operation is documented', undocumented.length === 0,
    `${undocumented.length} missing: ${undocumented.slice(0, 3).join(', ')}`);
  check('no operation is documented that is not served', phantom.length === 0,
    `${phantom.length} phantom: ${phantom.slice(0, 3).join(', ')}`);
  check('the counts agree exactly', specOps.size === liveOps.size,
    `spec ${specOps.size} vs live ${liveOps.size}`);
  check('the spec declares it was generated from the router',
    Object.values(spec.paths).some(p =>
      Object.values(p).some(o => o['x-citadel']?.generatedFrom === 'live-router')));
}

section('The spec carries the governance facts, not just the shapes');
{
  const spec = JSON.parse(fs.readFileSync(`${DOCS}/OpenAPI/citadel-v1.json`, 'utf8'));
  const ops = Object.values(spec.paths).flatMap(p => Object.values(p));

  const withPerm = ops.filter(o => o['x-citadel']?.permissions?.length);
  check('most operations declare the permission they check',
    withPerm.length >= 250, String(withPerm.length));

  const critical = ops.filter(o => o['x-citadel']?.critical);
  check('four-eyes operations are marked', critical.length >= 20, String(critical.length));
  check('every four-eyes operation documents a 202',
    critical.every(o => o.responses['202']),
    String(critical.filter(o => !o.responses['202']).length));
  check('the 202 explains that nothing has been performed yet',
    critical.every(o => /has NOT been performed/.test(o.responses['202'].description)));
  check('and explains the single-use approval flow',
    critical.every(o => /approval_id/.test(o.responses['202'].description)));

  const withRules = ops.filter(o => o['x-citadel']?.businessRules?.length);
  check('operations cite the business rules they enforce',
    withRules.length >= 60, String(withRules.length));

  const withEvents = ops.filter(o => o['x-citadel']?.auditEvents?.length);
  check('operations name the audit events they emit',
    withEvents.length >= 80, String(withEvents.length));

  // an operation gated on a permission must document a 403
  const permNo403 = ops.filter(o =>
    o['x-citadel']?.permissions?.length && !o.responses['403']);
  check('every permission-gated operation documents a 403',
    permNo403.length === 0, String(permNo403.length));
}

section('Delivery status is derived, and honest about what is missing');
{
  const f = `${DOCS}/01_Product/16-delivery-status.md`;
  check('the delivery-status page exists', fs.existsSync(f));
  const src = fs.readFileSync(f, 'utf8');

  check('it states how it was produced', /Nothing on this page is typed by hand/.test(src));
  check('it reports shipped modules', /Modules shipped/.test(src));
  // WAF was built in Phase 6, so the old "planned" assertion is now wrong.
  // What must stay true is that status is DERIVED — the page reports whatever
  // the codebase actually contains, and nothing is claimed by hand.
  check('WAF is now shown as shipped, derived from real routes',
    /✅ Shipped \| Web Application Firewall/.test(src),
    'WAF has routes, seeded permissions and tests — it must read as shipped');
  check('the shipped count reflects the codebase',
    /Modules shipped \| \*\*18\*\* of 21/.test(src),
    'the summary must match what the status tool derived');
  check('nothing is claimed as planned that has been built',
    !/⬜ Planned \| Web Application Firewall/.test(src));
  check('partial modules are explained individually',
    /What "partial" means, module by module/.test(src));
  check('rule coverage is reported without flattery',
    /Rule coverage is not test coverage/.test(src));
  check('ungated operations are listed for review',
    /Operations with no permission check/.test(src));
  check('service-token gating is distinguished from no gating',
    /gated by service token rather than permission/.test(src));
}

section('Module pages state their real status');
{
  const dir = `${DOCS}/04_Backend/FRS/modules`;
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.md'));
  check('module FRS pages exist', files.length >= 21, String(files.length));

  const banners = files.filter(f =>
    /^> (✅ Shipped|🟡 Partial|⬜ Planned)/m.test(fs.readFileSync(`${dir}/${f}`, 'utf8')));
  check('every module page carries a status banner',
    banners.length === files.length, `${banners.length}/${files.length}`);

  // Every module is now built, so no page should carry the "planned" warning.
  // Partial modules still must.
  const waf = fs.readFileSync(`${dir}/waf.md`, 'utf8');
  check('a built module carries no "planned" warning',
    !/This module is planned/.test(waf));
  check('and reports operations actually built',
    /\*\*API operations built\*\* \| \*\*\d+\*\*/.test(waf));

  const partials = files.filter(f =>
    /This module is partial/.test(fs.readFileSync(`${dir}/${f}`, 'utf8')));
  check('partial modules still warn the reader', partials.length >= 1,
    String(partials.length));
  check('and point at the delivery status',
    partials.every(f =>
      /16-delivery-status/.test(fs.readFileSync(`${dir}/${f}`, 'utf8'))));

  const soar = fs.readFileSync(`${dir}/soar.md`, 'utf8');
  check('a shipped module reports operations actually built',
    /\*\*API operations built\*\* \| \*\*\d+\*\*/.test(soar));
  check('and distinguishes specified from built',
    /API operations specified/.test(soar));
}

section('The drift check itself works');
{
  const { driftCheck } = await import(`${DOCS}/_generators/driftcheck.mjs`);
  const r = await driftCheck();
  check('the platform currently has no drift', r.ok,
    (r.problems ?? []).join('; '));
  check('it inspects every operation', r.operations >= 290, String(r.operations));

  // every permission a route checks must exist, or the check can only deny
  const sql = fs.readdirSync(MIGRATIONS)
    .filter(x => x.endsWith('.sql'))
    .map(x => fs.readFileSync(path.join(MIGRATIONS, x), 'utf8'))
    .join('\n');
  const { routeCatalogue } = await import(`${DOCS}/_generators/introspect.mjs`);
  const rows = await routeCatalogue();
  const referenced = [...new Set(rows.flatMap(r => r.permissions))];
  const orphaned = referenced.filter(k => !sql.includes(`'${k}'`));
  check('no route checks a permission that was never seeded',
    orphaned.length === 0, orphaned.join(', '));
}

section('Internal documentation links resolve');
{
  const path = await import('node:path');
  let total = 0; const broken = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (!['_portal', 'node_modules', '.git'].includes(e.name)) walk(p);
      } else if (e.name.endsWith('.md')) {
        const src = fs.readFileSync(p, 'utf8');
        for (const m of src.matchAll(/\[[^\]]*\]\(([^)#]+\.md)[^)]*\)/g)) {
          total++;
          if (!fs.existsSync(path.resolve(path.dirname(p), m[1])))
            broken.push(`${path.relative(DOCS, p)} -> ${m[1]}`);
        }
      }
    }
  };
  walk(DOCS);
  check('links were found to check', total >= 100, String(total));
  check('no internal link is broken', broken.length === 0,
    broken.slice(0, 3).join('; '));
}

console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
