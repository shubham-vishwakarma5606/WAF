/**
 * Delivery status, derived from evidence.
 *
 * A hand-maintained IMPLEMENTED list is a second thing to forget. This derives
 * status from what is actually in the repository: whether the module owns
 * routes on the live server, whether its permissions exist in a migration,
 * whether tests reference its rule identifiers.
 *
 * The rule is deliberately strict. A module counts as SHIPPED only when all
 * three hold. Schema without routes is not a feature; routes without tests are
 * not evidence.
 */
import fs from 'node:fs';
import { MODULES } from './modules.mjs';
import { routeCatalogue } from './introspect.mjs';
import { REPO } from './lib.mjs';

const CITADEL = REPO;

/** Every module code prefix maps onto the path segments its routes live under. */
const AREAS = {
  'endpoint-security':        ['endpoints', 'quarantine', 'hosts', 'fleet'],
  'ai-antivirus':             ['ai', 'threat'],
  'edr':                      ['edr'],
  'xdr':                      ['xdr'],
  'siem':                     ['siem'],
  'soar':                     ['soar', 'hooks'],
  'soc':                      ['soc'],
  'cloud-security':           ['cloud'],
  'identity-security':        ['principals', 'access-roles', 'permissions', 'me'],
  'patch-management':         ['patches'],
  'vulnerability-management': ['vulnerabilities'],
  'mdm':                      ['mdm'],
  'remote-access':            ['sessions', 'provisioning-jobs', 'local-users'],
  'device-control':           ['device-control'],
  'browser-security':         ['browser'],
  'web-control':              ['web'],
  'waf':                      ['waf'],
  'reports':                  ['reports'],
  'dashboard':                ['dashboards'],
  'threat-intelligence':      ['threat'],
  'ai-copilot':               ['copilot']
};

function allMigrationSql() {
  const dir = `${CITADEL}/supabase/migrations`;
  return fs.readdirSync(dir).filter(f => f.endsWith('.sql'))
    .map(f => fs.readFileSync(`${dir}/${f}`, 'utf8')).join('\n');
}

function allTestSource() {
  const dir = `${CITADEL}/tests`;
  return fs.readdirSync(dir).filter(f => f.endsWith('.mjs'))
    .map(f => fs.readFileSync(`${dir}/${f}`, 'utf8')).join('\n');
}

export async function deliveryStatus() {
  const rows = await routeCatalogue();
  const sql = allMigrationSql();
  const tests = allTestSource();

  const byArea = new Map();
  for (const r of rows) {
    const seg = r.pattern.split('/').filter(Boolean);
    const area = seg[0] === 'v1' ? (seg[1] ?? 'platform') : seg[0];
    byArea.set(area, (byArea.get(area) ?? 0) + 1);
  }

  return MODULES.map(m => {
    const areas = AREAS[m.id] ?? [];
    const routes = areas.reduce((a, x) => a + (byArea.get(x) ?? 0), 0);

    // permissions the specification declares, that a migration actually seeds
    const declared = m.permissions.map(p => p[0]);
    const seeded = declared.filter(k => sql.includes(`'${k}'`));

    // acceptance criteria and business rules the tests actually mention
    const ruleIds = [...m.businessRules.map(r => r[0]),
                     ...m.acceptance.map(r => r[0])];
    const tested = ruleIds.filter(id => tests.includes(id));

    const hasRoutes = routes > 0;
    const hasSchema = seeded.length > 0;
    const hasTests = tested.length > 0;

    let state;
    if (hasRoutes && hasSchema && hasTests) state = 'shipped';
    else if (hasRoutes || hasSchema) state = 'partial';
    else state = 'planned';

    return {
      id: m.id, code: m.code, name: m.name, phase: m.phase,
      edition: m.edition, priority: m.priority,
      state,
      routes,
      permissionsDeclared: declared.length,
      permissionsSeeded: seeded.length,
      rulesTotal: ruleIds.length,
      rulesTested: tested.length,
      coveragePct: ruleIds.length
        ? Math.round(100 * tested.length / ruleIds.length) : 0,
      missingPermissions: declared.filter(k => !seeded.includes(k)),
      untestedRules: ruleIds.filter(id => !tested.includes(id))
    };
  });
}

export function statusBadge(state) {
  return ({ shipped: '✅ Shipped', partial: '🟡 Partial', planned: '⬜ Planned' })[state];
}

export async function statusSummary() {
  const s = await deliveryStatus();
  return {
    total: s.length,
    shipped: s.filter(x => x.state === 'shipped').length,
    partial: s.filter(x => x.state === 'partial').length,
    planned: s.filter(x => x.state === 'planned').length,
    routes: s.reduce((a, x) => a + x.routes, 0),
    rulesTested: s.reduce((a, x) => a + x.rulesTested, 0),
    rulesTotal: s.reduce((a, x) => a + x.rulesTotal, 0)
  };
}
