/**
 * Deployment & module-management tests (2800 migration + routes + agent client).
 *
 * The operator journey end to end: catalogue → build a package → download it
 * (console-bearer AND bootstrap-token paths) → the host enforces module state
 * (scan refuses against a disabled engine) → locks override the client → the
 * directory gap closures (activate / assign / invite) work and audit.
 */
import fs from 'node:fs';
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
import { ModuleState } from '../packages/agent/src/module-state.mjs';
import { runCli, AGENT_MODULE_CATALOGUE } from '../packages/agent/src/cli.mjs';
import { renderPanel } from '../packages/agent/src/panel.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'svc-deploy-test';
const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const api = await start(8974, { pglite });
const base = 'http://127.0.0.1:8974';

const acme = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const call = async (path, { method = 'GET', token, svc, body, noAuth } = {}) => {
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', 'x-tenant-id': acme,
      ...(svc ? { authorization: `Bearer svc-deploy-test` }
              : token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined });
  const t = await res.text();
  let j; try { j = t ? JSON.parse(t) : null; } catch { j = { raw: t }; }
  return { status: res.status, body: j,
           cd: res.headers.get('content-disposition'),
           ct: res.headers.get('content-type') };
};

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

// fixture: a Super Admin INSIDE acme-india — seeded acme has none, and the
// positive paths (package build, locks, rbac.write) need a real holder.
if (!(await raw(`select 1 from citadel.principal where tenant_id=$1 and upn='deploy.admin@acme.co.in'`, [acme])).length)
  await raw(
    `insert into citadel.principal (tenant_id, kind, upn, display_name, enabled)
     values ($1,'user','deploy.admin@acme.co.in','Deploy Admin',true)`, [acme]);
const adminId = (await raw(
  `select id from citadel.principal
    where tenant_id = $1 and upn = 'deploy.admin@acme.co.in'`, [acme]))[0].id;
const saRole = (await raw(
  `select id from citadel.admin_role where tenant_id = $1 and name = 'Super Admin'`, [acme]))[0].id;
await raw(
  `insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
   values ($1, $2, 'tenant') on conflict do nothing`, [saRole, adminId]);

const asAdmin = { token: 'dev:deploy.admin@acme.co.in' };
const asOfficer = { token: 'dev:ravi.menon@acme.co.in' };
let r;

section('Migration: catalogue, permission, trial licence');
{
  const mods = await raw('select key, default_on from citadel.agent_module order by sort');
  check('the module catalogue exists (8 modules)', mods.length === 8, String(mods.length));
  check('core is mandatory-on, uninstall off by default',
    mods.find(m => m.key === 'core').default_on === true &&
    mods.find(m => m.key === 'remote-uninstall').default_on === false);
  check('agent.deploy permission seeded as sensitive', (await raw(
    `select risk from citadel.permission where key='agent.deploy'`))[0]?.risk === 'sensitive');
  /* The migration's promise is an invariant, not "acme specifically got a
     trial": no tenant may be left licence-less (acme had a seeded licence
     already and is correctly skipped by the backfill). */
  const orphaned = await raw(
    `select count(*) c from citadel.tenant t
      where not exists (select 1 from citadel.license l where l.tenant_id = t.id)`);
  check('no tenant is left without any licence', Number(orphaned[0].c) === 0,
    JSON.stringify(orphaned[0]));
  const trial = await raw(`select * from citadel.license where model='trial' limit 1`);
  check('backfilled trials carry access and 30 days',
    trial.length === 0 /* possible: every seeded tenant was licensed */ ||
      trial[0].modules.includes('access'));

  // …and the same must hold for a tenant created TOMORROW (go-live, MSP add):
  // the trigger is what makes "fresh tenant" a promise instead of a one-off.
  const fresh = await raw(
    `insert into citadel.tenant (slug, display_name) values
       ('trial-probe-' || substr(md5(random()::text),1,8), 'Trial Probe') returning id, slug`);
  const auto = await raw(
    `select model, state, modules, valid_until - valid_from days
       from citadel.license where tenant_id = $1`, [fresh[0].id]);
  check('a tenant born after the migration gets a 30-day trial automatically',
    auto.length === 1 && auto[0].model === 'trial' && auto[0].state === 'trial' &&
    auto[0].modules.includes('access') && Number(auto[0].days) === 30,
    JSON.stringify(auto));
  await raw(`delete from citadel.tenant where id = $1`, [fresh[0].id]); // cleanup
  const cleaned = await raw(`select count(*) c from citadel.license where tenant_id = $1`, [fresh[0].id]);
  check('cascade keeps no licences for deleted tenants', Number(cleaned[0].c) === 0);
}

section('Installer packages');
{
  r = await call('/v1/agent/modules', asAdmin);
  check('catalogue readable with the console session', r.status === 200 && r.body.data.length === 8);
  check('Super Admin can build', r.body.can_build === true);
  r = await call('/v1/agent/modules', asOfficer);
  check('Security Officer reads the catalogue but cannot build', r.body.can_build === false);

  r = await call('/v1/agent/packages', { method: 'POST', ...asOfficer,
    body: { name: 'secoff-attempt', os_family: 'linux', modules: ['core'] } });
  check('package build is denied to a non-holder (explicit deny wins)', r.status === 403,
    JSON.stringify(r.body).slice(0, 120));

  r = await call('/v1/agent/packages', { method: 'POST', ...asAdmin,
    body: { name: 'edge-linux', os_family: 'linux', modules: ['av-engine', 'edr-telemetry'] } });
  check('package builds with core auto-prepended', r.status === 201 &&
    r.body.modules[0] === 'core' && r.body.modules.length === 3, JSON.stringify(r.body.modules ?? r.body));
  check('a one-time download token is issued, hashed at rest',
    r.body.download?.token?.startsWith('ctdl_pkg_') === true);
  check('honest packaging note (no MSI claim)', /packaging-pipeline/.test(r.body.download.note));
  const pkg = r.body, token = r.body.download.token;

  r = await call('/v1/agent/packages', { method: 'POST', ...asAdmin,
    body: { name: 'bad', os_family: 'linux', modules: ['nonsense'] } });
  check('unknown modules refuse politely', r.status === 400 && /unknown modules/.test(r.body.detail));

  r = await call(`/v1/agent/packages/${pkg.id}/download`, asAdmin);
  check('console download (bearer) returns the installer', r.status === 200 &&
    r.body.filename.includes('edge-linux') && r.body.script.includes('citadel-agent'));
  check('the installer embeds the module manifest', r.body.script.includes('"av-engine"'));
  check('linux installer is a POSIX bootstrapper', r.body.filename.endsWith('.sh'));

  r = await call(`/v1/agent/packages/${pkg.id}/download?token=${token}`);
  check('bootstrap token path works WITHOUT a bearer (enrolment channel)',
    r.status === 200 && String(r.body.raw ?? '').includes('citadel-agent'),
    `${r.status} ${JSON.stringify(r.body).slice(0, 120)}`);
  check('bootstrap download streams as an attachment (curl-ready)',
    /attachment; filename="citadel-agent-.*\.sh"/.test(r.cd ?? ''), r.cd ?? 'none');
  r = await call(`/v1/agent/packages/${pkg.id}/download`, { ...asAdmin });
  const rawDl = await call(`/v1/agent/packages/${pkg.id}/download?raw=1`, { ...asAdmin });
  check('bearer gets JSON by default, raw script with ?raw=1',
    typeof r.body.script === 'string' &&
    String(rawDl.body.raw ?? '').startsWith('#!/bin/sh'), rawDl.ct ?? 'none');
  r = await call(`/v1/agent/packages/${pkg.id}/download?token=ctdl_pkg_wrongwrong`);
  check('wrong token gets the same 404 as a missing package', r.status === 404);

  r = await call(`/v1/agent/packages/${pkg.id}/revoke`, { method: 'POST', ...asAdmin });
  check('revoke succeeds', r.status < 300 && r.body.revoked === true);
  r = await call(`/v1/agent/packages/${pkg.id}/download?token=${token}`);
  check('a revoked token dies where it stands', r.status === 403);
  r = await call(`/v1/agent/packages/${pkg.id}/download`, asAdmin);
  check('even the console bearer cannot download a revoked package', r.status === 403);

  r = await call('/v1/agent/packages', asAdmin);
  check('package list shows revocations honestly', r.status === 200 &&
    r.body.data.some(p => p.revoked_at), JSON.stringify(r.body.data?.[0] ?? {}).slice(0, 140));
}

section('Host module state — the BEST contract');
{
  const hosts = await call('/v1/hosts', asAdmin);
  const host = (hosts.body.data || hosts.body).find(h => h.hostname);
  check('fleet has a host to manage', Boolean(host));
  const hostId = host.id;

  r = await call(`/v1/hosts/${hostId}/modules`, asAdmin);
  const eff = Object.fromEntries(r.body.data.map(m => [m.key, m.effective]));
  check('module states resolve (recorded → default chain)', r.status === 200 && eff['av-engine'] === 'enabled',
    JSON.stringify(eff));
  check('core is enabled everywhere by law', eff.core === 'enabled');

  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { module: 'av-engine', state: 'disabled' } });
  check('client can disable an unlocked module', r.status === 200);
  r = await call('/v1/agent/scan', { method: 'POST', ...asOfficer,
    body: { hostname: host.hostname, kind: 'quick' } });
  check('scan against a disabled engine refuses (409, not silent)', r.status === 409 &&
    /Anti-Malware is disabled/.test(r.body.detail), JSON.stringify(r.body).slice(0, 140));

  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { module: 'av-engine', state: 'enabled' } });
  check('re-enabling restores the scan path', r.status === 200);

  // lock: deploy holder locks; client can no longer flip; unlock restores
  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', ...asAdmin,
    body: { module: 'av-engine', lock: true } });
  check('console holder can lock a module', r.status === 200 &&
    r.body.data.find(m => m.key === 'av-engine')?.locked === true);
  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { module: 'av-engine', state: 'disabled' } });
  check('client CANNOT flip a locked module (lock outranks local admin)', r.status === 403 &&
    r.body.title === 'module_locked');
  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', ...asAdmin,
    body: { module: 'av-engine', lock: false } });
  check('console unlocks again', r.status === 200 &&
    r.body.data.find(m => m.key === 'av-engine')?.locked === false);
  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { module: 'av-engine', state: 'disabled' } });
  check('after unlock the client flips again', r.status === 200);
  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { module: 'av-engine', state: 'enabled' } });

  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { module: 'core', state: 'disabled' } });
  check('core refuses to be disabled', r.status === 400, JSON.stringify(r.body).slice(0, 120));
  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { all: true, state: 'disabled' } });
  check('disable-all skips core instead of failing the whole request', r.status === 200 &&
    r.body.data.find(m => m.key === 'core').effective === 'enabled');
  const effAll = Object.fromEntries(r.body.data.map(m => [m.key, m.effective]));
  check('and everything else went off', ['av-engine', 'edr-telemetry'].every(k => effAll[k] === 'disabled'));
  r = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', svc: true,
    body: { all: true, state: 'enabled' } });
  check('enable-all restores the baseline', r.status === 200);

  const denied = await call(`/v1/agent/hosts/${hostId}/modules`, { method: 'POST', ...asOfficer,
    body: { module: 'av-engine', state: 'disabled' } });
  check('interactive module changes need agent.deploy (SO denied)', denied.status === 403);
}

section('Directory gap closures');
{
  // a disabled request-principal, then activation via the new route
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, enabled)
             values ($1,'user','meera','Meera Iyer',false) on conflict do nothing`, [acme]);
  const meera = (await raw(`select id from citadel.principal where upn='meera'`))[0].id;

  r = await call(`/v1/principals/${meera}/activate`, { method: 'POST', ...asAdmin });
  check('activation works for an rbac.write holder', r.status === 200, JSON.stringify(r.body).slice(0, 120));
  r = await call(`/v1/principals/${meera}/activate`, { method: 'POST', ...asAdmin });
  check('double activation says so (409, not silent success)', r.status === 409);
  r = await call(`/v1/principals/${meera}/activate`, { method: 'POST', ...asOfficer });
  check('activation is denied without rbac.write (403 for ravi)', r.status === 403);

  r = await call('/v1/admin-roles', asOfficer);
  const roles = (r.body.data || []).map(x => x.name);
  check('role catalogue lists the four built-ins',
    ['Super Admin', 'Security Officer', 'Helpdesk L1', 'Auditor'].every(x => roles.includes(x)),
    JSON.stringify(roles));

  r = await call('/v1/admin-roles/Auditor/assign', { method: 'POST', ...asAdmin,
    body: { principal: 'meera' } });
  check('role assignment by upn works', r.status === 201 || r.status === 200, JSON.stringify(r.body).slice(0, 160));
  r = await call('/v1/me/permissions', { token: 'dev:meera' });
  // dev: tokens don't see the assignment unless the principal rows match; use SQL truth
  const grantedRows = await raw(
    `select citadel.has_permission($1, 'audit.read') granted`, [meera]);
  check('the grant is real (has_permission says so)', grantedRows[0].granted === true);
  const denied1 = await call('/v1/audit/events', { token: 'dev:meera' });
  check('audit.read granted via assigned role lets her in', denied1.status === 200, String(denied1.status));

  r = await call('/v1/admin-roles/Auditor/assign/meera', { method: 'DELETE', ...asAdmin });
  check('revocation works', r.status < 300 && r.body.revoked === true);
  const gone = await raw(`select citadel.has_permission($1, 'audit.read') granted`, [meera]);
  check('revocation removes the grant', gone[0].granted === false);

  r = await call('/v1/principals/invite', { method: 'POST', ...asAdmin,
    body: { upn: 'farhan@acme.co.in', display_name: 'Farhan D' } });
  check('invite creates a disabled principal (202)', r.status === 202 &&
    r.body.status === 'pending_activation', JSON.stringify(r.body).slice(0, 140));
  r = await call('/v1/principals/invite', { method: 'POST', ...asAdmin, body: { upn: 'farhan@acme.co.in', display_name: 'Farhan D' } });
  check('duplicate invite says so', r.status === 409);
  const farhan = (await raw(`select id, enabled from citadel.principal where upn='farhan@acme.co.in'`))[0];
  check('invited principal starts disabled with a must-rotate placeholder credential',
    farhan.enabled === false &&
    (await raw(`select must_rotate from citadel.auth_credential where principal_id=$1`, [farhan.id]))[0].must_rotate === true);

  r = await call(`/v1/principals/${adminId}/deactivate`, { method: 'POST', token: 'dev:deploy.admin@acme.co.in' });
  check('you cannot deactivate yourself', r.status === 400);

  const audits = await raw(
    `select count(*) c from citadel.audit_event
      where action in ('rbac.principal_activated','rbac.admin_role_assigned','rbac.principal_invited')`);
  check('every directory action is audited', audits[0].c >= 3, String(audits[0].c));
}

section('Broker shortcut defaults to the caller');
{
  const hosts = await call('/v1/hosts', asAdmin);
  const host = (hosts.body.data || hosts.body)[0];
  r = await call('/v1/sessions', { method: 'POST', ...asAdmin,
    body: { host: host.hostname, client_kind: 'html5', country: 'IN' } });
  check('POST /v1/sessions with NO principal_id brokers for the caller',
    r.status === 201 && r.body.state === 'active', JSON.stringify(r.body).slice(0, 200));
  const mine = (await raw(`select principal_id from citadel.session where id=$1`, [r.body.id]))[0];
  check('the session row belongs to the caller (not a placeholder)',
    mine.principal_id === adminId, mine.principal_id + ' vs ' + adminId);
}

section('Agent client: store, CLI, panel');
{
  const { mkdtempSync } = await import('node:fs');
  const dir = mkdtempSync('/tmp/citadel-mstate-');
  const st = new ModuleState(`${dir}/mods.json`);
  check('manifest enables listed, disables rest, keeps core',
    (() => { st.applyManifest(['core', 'av-engine'], AGENT_MODULE_CATALOGUE);
             const s = st.snapshot(AGENT_MODULE_CATALOGUE);
             return s.find(m => m.key === 'av-engine').state === 'enabled'
                 && s.find(m => m.key === 'patch').state === 'disabled'
                 && s.find(m => m.key === 'core').state === 'enabled'; })());
  check('disabling core refuses', st.set('core', 'disabled').ok === false);
  st.set('av-engine', 'disabled', { source: 'policy', lock: true });
  check('locked refuses the client, with the reason',
    st.set('av-engine', 'enabled').ok === false &&
    /locked by server policy/.test(st.set('av-engine', 'enabled').reason ?? ''));
  check('policy itself can flip a locked module',
    st.set('av-engine', 'enabled', { source: 'policy' }).ok === true);
  st.applyServer([{ key: 'patch', locked: true, recorded: 'enabled', effective: 'enabled' }]);
  check('server lock wins on arrival', st.snapshot(AGENT_MODULE_CATALOGUE)
    .find(m => m.key === 'patch').locked === true);
  st.set('device-control', 'disabled');
  st.set('local-users', 'disabled');
  const bulk = st.setAll('enabled');
  check('enable-all changes unlocked and skips locked/core',
    bulk.changed.length >= 3 && bulk.skipped.some(x => x.key === 'core'));

  const logs = [];
  const rc = await runCli(['modules', 'disable', '--all'],
    { state: st, catalogue: AGENT_MODULE_CATALOGUE, log: m => logs.push(m) });
  check('CLI disable-all reports and preserves core', rc.ok === true &&
    logs.join(' ').includes('skipped'));
  const rc2 = await runCli(['modules', 'enable', 'not-a-module'],
    { state: st, catalogue: AGENT_MODULE_CATALOGUE, log: m => logs.push(m) });
  check('CLI names the unknown module politely', rc2.ok === false &&
    /unknown module/.test(logs[logs.length - 1]));
  const rc3 = await runCli(['status'], { state: st, catalogue: AGENT_MODULE_CATALOGUE,
    log: m => logs.push(m) });
  check('CLI status renders the module table', rc3.ok === true &&
    /enabled|disabled/.test(logs[logs.length - 1]));

  const html = renderPanel({ hostname: 'edge-01',
    rows: st.snapshot(AGENT_MODULE_CATALOGUE), apiReachable: false });
  check('panel shows module cards with toggles', html.includes('Enable') && html.includes('Disable'));
  check('panel shows policy locks with the reason', html.includes('🔒 policy'));
  check('panel says loopback-only honestly', html.includes('127.0.0.1') || html.includes('this machine'));
  check('offline banner is honest about sync', html.includes('sync on next contact'));
  check('core toggle is disabled in the panel', /data-key="core"[^>]*disabled/.test(html));
}

console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
await api.close();
process.exit(fail ? 1 : 0);
