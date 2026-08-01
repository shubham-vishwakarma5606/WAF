/**
 * Drift check.
 *
 * The root cause of the OpenAPI problem was not that the spec was wrong. It was
 * that nothing failed when it went wrong: `build.mjs` exited zero whether the
 * spec matched the server or not, so five phases of drift accumulated silently.
 *
 * This asserts the invariants and exits non-zero when they break. Run it in CI
 * and the class of bug cannot recur.
 */
import fs from 'node:fs';
import { routeCatalogue } from './introspect.mjs';
import { ROOT, REPO } from './lib.mjs';

const MIGRATIONS = `${REPO}/supabase/migrations`;

export async function driftCheck({ throwOnFail = false } = {}) {
  const problems = [];
  const rows = await routeCatalogue();

  // ── 1. spec and router agree, in both directions
  const specPath = `${ROOT}/OpenAPI/citadel-v1.json`;
  if (!fs.existsSync(specPath)) {
    problems.push('OpenAPI spec has not been generated');
  } else {
    const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
    const specOps = new Set();
    for (const [p, ops] of Object.entries(spec.paths))
      for (const m of Object.keys(ops)) specOps.add(`${m.toUpperCase()} ${p}`);

    const liveOps = new Set(rows.map(r => `${r.method} ${r.openapiPath}`));

    const undocumented = [...liveOps].filter(x => !specOps.has(x));
    const phantom = [...specOps].filter(x => !liveOps.has(x));

    if (undocumented.length)
      problems.push(`${undocumented.length} operations are served but undocumented: `
        + undocumented.slice(0, 5).join(', ') + (undocumented.length > 5 ? ' …' : ''));
    if (phantom.length)
      problems.push(`${phantom.length} operations are documented but not served: `
        + phantom.slice(0, 5).join(', ') + (phantom.length > 5 ? ' …' : ''));
  }

  // ── 2. every permission a route checks actually exists in a migration
  const sql = fs.readdirSync(MIGRATIONS)
    .filter(f => f.endsWith('.sql'))
    .map(f => fs.readFileSync(`${MIGRATIONS}/${f}`, 'utf8'))
    .join('\n');

  const referenced = new Set(rows.flatMap(r => r.permissions));
  const orphaned = [...referenced].filter(k => !sql.includes(`'${k}'`));
  if (orphaned.length)
    problems.push(`${orphaned.length} permissions are checked by a route but never `
      + `seeded — these checks can only ever deny: ${orphaned.join(', ')}`);

  // ── 3. an operation that queues four-eyes must check a critical permission
  for (const r of rows.filter(x => x.critical)) {
    // Check the key actually passed to the gate, which is frequently not the
    // route's own requirePerm key.
    const gateKeys = r.approvalPermissions.length ? r.approvalPermissions : r.permissions;
    if (!gateKeys.length) {
      problems.push(`${r.method} ${r.pattern} routes through four-eyes but names no permission`);
      continue;
    }
    const inert = gateKeys.filter(k =>
      !new RegExp(`'${k.replace(/\./g, '\\.')}'[^)]*'critical'`).test(sql));
    if (inert.length === gateKeys.length)
      problems.push(`${r.method} ${r.pattern} calls requireApprovalIfCritical with `
        + `${inert.join(', ')}, none of which is registered as critical — the gate is inert `
        + `and the action executes inline`);
  }

  return { ok: problems.length === 0, problems, operations: rows.length };
}

// runnable directly, for CI
if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await driftCheck();
  if (r.ok) {
    console.log(`✓ documentation matches the implementation (${r.operations} operations)`);
    process.exit(0);
  }
  console.error('✗ documentation has drifted from the implementation:\n');
  for (const p of r.problems) console.error('  • ' + p);
  console.error('\nRun `node _generators/build.mjs` to regenerate.');
  process.exit(1);
}
