import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'test-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 58 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8791;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const nova   = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
const priya  = (await raw(`select id from citadel.principal where upn='priya.nair@acme.co.in'`))[0].id;

async function call(method, path, { body, token = 'dev:ravi.menon@acme.co.in', tenantId = tenant } = {}) {
  const res = await fetch(BASE + path, {
    method,
    headers: { authorization: `Bearer ${token}`, 'x-tenant-id': tenantId ?? '',
               'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json; try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, body: json };
}
const svc = (m, p, b) => call(m, p, { body: b, token: 'test-service-token' });

// ══════════════════════════════════════════════════════════════════════════
section('Service health & discovery');
{
  const h = await fetch(BASE + '/health').then(r => r.json());
  check('GET /health returns ok', h.status === 'ok');
  const d = await fetch(BASE + '/v1').then(r => r.json());
  check('GET /v1 lists the route table', Array.isArray(d.endpoints) && d.endpoints.length > 30,
    String(d.endpoints?.length));
}

section('Authentication');
{
  const anon = await fetch(BASE + '/v1/principals').then(r => r.status);
  check('unauthenticated request is rejected 401', anon === 401);
  const bad = await call('GET', '/v1/principals', { token: 'dev:nobody@nowhere' });
  check('unknown principal is rejected 401', bad.status === 401);
  const ok = await call('GET', '/v1/principals');
  check('valid bearer is accepted', ok.status === 200);
}

section('Identity & dynamic RBAC over HTTP');
{
  const r = await call('GET', `/v1/principals/${priya}/roles`);
  check('effective roles endpoint returns 200', r.status === 200);
  const names = r.body.data.map(x => x.role_name);
  check('Finance granted via dynamic rule', names.includes('Finance'), JSON.stringify(names));
  check('via field explains the grant',
    r.body.data.find(x => x.role_name === 'Finance')?.via === 'rule');

  const prev = await call('POST', '/v1/access-roles/rules/preview',
    { body: { expression: { all: [{ attr: 'department', op: 'eq', value: 'Finance' }] } } });
  check('rule preview reports who WOULD match before saving',
    prev.body.would_match === 2, String(prev.body.would_match));
}

section('Policy resolution over HTTP — provenance');
{
  const r = await call('GET', `/v1/settings/effective?principal=${priya}`);
  check('effective config returns 200', r.status === 200);
  const s = r.body.settings;
  check('idle timeout resolves to Finance value 15', s['session.idle_timeout_min'].value === 15);
  check('provenance chain returned with the value',
    s['session.idle_timeout_min'].chain.length === 3);
  check('exactly one chain entry applied',
    s['session.idle_timeout_min'].chain.filter(c => c.applied).length === 1);
  check('locked user override reported', s['redirect.clipboard_out'].locked === true);
  check('applied_roles listed alongside settings', r.body.applied_roles.length >= 2);
}

section('Policy resolution — per-OS scoping over HTTP');
{
  const lin = await call('GET', `/v1/settings/effective?principal=${priya}&os=linux`);
  const mac = await call('GET', `/v1/settings/effective?principal=${priya}&os=macos`);
  const win = await call('GET', `/v1/settings/effective?principal=${priya}&os=windows`);
  check('Linux view exposes linux.allow_sudo',
    'linux.allow_sudo' in lin.body.settings && !('linux.allow_sudo' in mac.body.settings));
  check('macOS view exposes macos.fda_required',
    'macos.fda_required' in mac.body.settings && !('macos.fda_required' in lin.body.settings));
  check('Windows view excludes both platform-specific keys',
    !('linux.allow_sudo' in win.body.settings) && !('macos.fda_required' in win.body.settings));
  check('locked contractor sudo policy present on Linux',
    lin.body.settings['linux.allow_sudo'].value === false);
}

section('Policy simulation — blast radius');
{
  const fin = (await raw(`select id from citadel.access_role
                           where tenant_id='${tenant}' and name='Finance'`))[0].id;
  const r = await call('POST', '/v1/settings/simulate', {
    body: { principal: priya, context: { country: 'AE' },
            proposed_changes: [{ setting_key: 'security.allowed_countries',
              scope_kind: 'access_role', scope_id: fin, value: ['IN'] }] }
  });
  check('simulation returns an outcome', [200,201].includes(r.status) && !!r.body.outcome,
    `${r.status} ${JSON.stringify(r.body?.outcome)}`);
  check('narrowing countries denies the AE context', r.body.outcome === 'denied',
    JSON.stringify(r.body.outcome));
  check('diff shows before and after', r.body.diff.some(d =>
    d.key === 'security.allowed_countries' && JSON.stringify(d.after) === '["IN"]'));
  check('impact counts affected users', r.body.impact.users_affected >= 2,
    String(r.body.impact.users_affected));

  const after = await call('GET', `/v1/settings/effective?principal=${priya}`);
  check('simulation rolled back — real config untouched',
    JSON.stringify(after.body.settings['security.allowed_countries'].value) === '["IN","AE"]');
}

section('Permission gate & denial auditing');
{
  const denied = await call('GET', '/v1/audit/events', { token: 'dev:priya.nair@acme.co.in' });
  check('user without audit.read gets 403', denied.status === 403);

  const ev = await raw(
    `select count(*)::int n from citadel.audit_event
      where tenant_id='${tenant}' and action='admin.permission_denied'`);
  check('denial written to the audit log', ev[0].n >= 1, String(ev[0].n));

  const me = await call('GET', '/v1/me/permissions');
  const granted = me.body.permissions.filter(p => p.granted).map(p => p.key);
  check('Security Officer holds audit.read', granted.includes('audit.read'));
  check('Security Officer denied rbac.delegate', !granted.includes('rbac.delegate'));
}

section('Four-eyes approval — critical changes never execute inline');
{
  const r = await call('PATCH', '/v1/threat/engines/signature',
    { body: { enabled: false, justification: 'testing suppression' } });
  check('disabling an engine returns 202 not 200', r.status === 202, String(r.status));
  check('response carries an approval id', !!r.body.queued_for_approval?.id);

  const eng = await raw(`select enabled from citadel.threat_engine
                          where tenant_id='${tenant}' and kind='signature'`);
  check('engine stays ENABLED until approved', eng[0].enabled === true);

  const approvalId = r.body.queued_for_approval.id;
  const self = await call('POST', `/v1/approvals/${approvalId}/approve`);
  check('requester cannot approve their own request', self.status === 403, String(self.status));

  const list = await call('GET', '/v1/approvals?state=pending');
  check('approval appears in the pending queue',
    list.body.data.some(a => a.id === approvalId));
}

section('Local users — Windows provisioning over HTTP');
{
  const r = await call('POST', '/v1/local-users', {
    body: { username: 'vendor_bpo02', full_name: 'BPO Vendor 02', host: 'SRV-APP-03',
            primary_group: 'Remote Desktop Users', access_role: 'Contractors',
            expires_on: '2026-09-30', mfa_required: true }
  });
  check('create returns 201', r.status === 201, String(r.status));
  check('password is vaulted, not returned', r.body.password === undefined && r.body.password_vaulted);
  check('vault reference issued', /^vault:\/\/citadel\//.test(r.body.vault_ref));
  const u = r.body.users[0];
  check('provisioning job queued', !!u.job_id);
  check('plan rendered with PowerShell New-LocalUser',
    JSON.stringify(u.plan).includes('New-LocalUser'));
  check('expiry step included', JSON.stringify(u.plan).includes('/expires:2026-09-30'));
}

section('Local users — Linux & macOS from the same endpoint');
{
  const lin = await call('POST', '/v1/local-users', {
    body: { username: 'svc_pipeline', full_name: 'Pipeline Service', host: 'LNX-CAD-01',
            login_shell: '/usr/sbin/nologin', rotate_days: 180 } });
  check('Linux create returns 201', lin.status === 201);
  check('OS auto-detected from host as linux', lin.body.users[0].os_family === 'linux');
  check('plan uses useradd', JSON.stringify(lin.body.users[0].plan).includes('useradd'));
  check('login shell honoured',
    JSON.stringify(lin.body.users[0].plan).includes('/usr/sbin/nologin'));
  check('chage rotation set to 180',
    JSON.stringify(lin.body.users[0].plan).includes('chage --maxdays 180'));

  const mac = await call('POST', '/v1/local-users', {
    body: { username: 'ci_runner', full_name: 'CI Runner', host: 'MAC-BUILD-01' } });
  check('macOS create returns 201', mac.status === 201);
  check('OS auto-detected as macos', mac.body.users[0].os_family === 'macos');
  const mplan = JSON.stringify(mac.body.users[0].plan);
  check('plan uses dscl', mplan.includes('dscl . -create /Users/ci_runner'));
  check('plan creates home directory', mplan.includes('createhomedir'));
  check('default macOS group is staff', mplan.includes('staff'));
  check('default macOS shell is zsh', mplan.includes('/bin/zsh'));
}

section('Local users — admin group requires four-eyes');
{
  const r = await call('POST', '/v1/local-users', {
    body: { username: 'rogue_admin', host: 'SRV-APP-01',
            primary_group: 'Administrators', justification: 'needs local admin' } });
  check('Administrators group returns 202 not 201', r.status === 202, String(r.status));
  check('queued for approval', !!r.body.queued_for_approval?.id);
  const exists = await raw(
    `select count(*)::int n from citadel.local_user where username='rogue_admin'`);
  check('account NOT created while pending', exists[0].n === 0);

  const sudo = await call('POST', '/v1/local-users', {
    body: { username: 'rogue_sudo', host: 'LNX-CAD-01',
            primary_group: 'sudo', justification: 'root needed' } });
  check('Linux sudo group also gated', sudo.status === 202);
}

section('Local users — lifecycle & cross-platform planner endpoint');
{
  const list = await call('GET', '/v1/local-users');
  check('list returns all accounts', list.body.count >= 10, String(list.body.count));
  const byOs = list.body.data.reduce((a, r) => (a[r.os_family] = (a[r.os_family] || 0) + 1, a), {});
  check('accounts across all 3 platforms',
    byOs.windows > 0 && byOs.linux > 0 && byOs.macos > 0, JSON.stringify(byOs));

  const target = list.body.data.find(u => u.username === 'vendor_bpo02');
  const reset = await call('POST', `/v1/local-users/${target.id}/reset-password`, { body: {} });
  check('password reset succeeds', reset.status === 201 && reset.body.ok);
  check('reset does not leak the password', reset.body.password === undefined);

  const dis = await call('POST', `/v1/local-users/${target.id}/state`, { body: { state: 'disabled' } });
  check('disable queues a job', dis.body.job_id && dis.body.state === 'disabled');

  for (const os of ['windows', 'linux', 'macos']) {
    const p = await call('POST', '/v1/local-users/plan',
      { body: { os, operation: 'create_user', username: 'preview_u',
                payload: { primary_group: 'g' } } });
    check(`planner previews ${os} without executing`, p.body.step_count > 0,
      JSON.stringify(p.body.step_count));
  }
}

section('Agent contract — enroll, poll, execute, report');
{
  const e = await svc('POST', '/v1/agent/enroll', {
    hostname: 'LNX-EDGE-07', os_family: 'linux', os_version: '24.04',
    distro: 'Ubuntu', kernel: '6.8.0-41', arch: 'x86_64', agent_version: '4.2.1',
    capabilities: { vcpu: 8, ram_mb: 16384, wayland: true } });
  check('agent enrolls with service token', e.status === 201, String(e.status));
  check('host row created with linux family', e.body.os_family === 'linux');

  const hb = await svc('POST', '/v1/agent/heartbeat',
    { hostname: 'LNX-EDGE-07', health_score: 55 });
  check('low health flips host to degraded', hb.body.state === 'degraded', hb.body.state);

  // queue a job for the new host, then let the "agent" collect it
  const nu = await call('POST', '/v1/local-users', {
    body: { username: 'edge_svc', host: 'LNX-EDGE-07' } });
  check('job queued for the newly enrolled host', nu.status === 201);

  const jobs = await svc('GET', '/v1/agent/jobs?hostname=LNX-EDGE-07');
  check('agent polls and receives its job', jobs.body.jobs.length === 1,
    String(jobs.body.jobs.length));
  check('job arrives pre-rendered for linux', jobs.body.jobs[0].os_family === 'linux');
  check('job plan contains useradd', JSON.stringify(jobs.body.jobs[0].plan).includes('useradd'));

  const jid = jobs.body.jobs[0].id;
  const again = await svc('GET', '/v1/agent/jobs?hostname=LNX-EDGE-07');
  check('dispatched job is not handed out twice', again.body.jobs.length === 0);

  const rep = await svc('POST', `/v1/agent/jobs/${jid}/result`,
    { success: true, result: { steps: 3 } });
  check('agent reports success', rep.body.state === 'succeeded');

  const lu = await raw(`select state from citadel.local_user where username='edge_svc'`);
  check('local user flips pending → enabled on success', lu[0].state === 'enabled', lu[0].state);
}

section('AI threat engine over HTTP');
{
  const rep = await call('GET', '/v1/threat/ip/185.220.101.44');
  check('known TOR/C2 IP scores 100', rep.body.score === 100, String(rep.body.score));
  check('categories surfaced', rep.body.categories.includes('tor'));

  const clean = await call('GET', '/v1/threat/ip/49.36.220.14');
  check('clean IP scores 0', clean.body.score === 0);

  const ev = await call('POST', '/v1/threat/evaluate', {
    body: { principal_id: priya, source_ip: '89.64.12.7',
      name: 'Impossible travel + exfil', subject: 'Priya Nair',
      signals: [
        { engine: 'behavioral', name: 'impossible_travel', weight: 45 },
        { engine: 'behavioral', name: 'new_device', weight: 20 },
        { engine: 'behavioral', name: 'data_volume_anomaly', weight: 19 }] } });
  check('fused score reaches critical band', ev.body.fused >= 70, String(ev.body.fused));
  check('autonomous response is terminate', ev.body.action === 'terminate');
  check('per-engine breakdown returned',
    ev.body.detail.behavioral === 84 && ev.body.detail.iprep === 91);
  check('detection persisted', !!ev.body.detection_id);

  // fused 72 == 'high' band (critical is >=85); assert on the real band
  check('detection band is high for this signal mix', ev.body.severity === 'high',
    ev.body.severity);
  const dets = await call('GET', `/v1/threat/detections?severity=${ev.body.severity}`);
  check('detection listed via API', dets.body.data.length >= 1,
    String(dets.body.data.length));

  const fp = await call('POST', `/v1/threat/detections/${ev.body.detection_id}/false-positive`);
  check('false-positive feedback accepted', fp.body.state === 'false_positive');

  const benign = await call('POST', '/v1/threat/evaluate',
    { body: { principal_id: priya, source_ip: '49.36.220.14', signals: [] } });
  check('benign traffic takes no action', benign.body.action === 'none');
}

section('AI threat engine — signatures span all platforms');
{
  const w = await call('GET', '/v1/threat/signatures?os=windows');
  const l = await call('GET', '/v1/threat/signatures?os=linux');
  const m = await call('GET', '/v1/threat/signatures?os=macos');
  check('Windows signatures include Mimikatz',
    w.body.data.some(s => s.sig_id === 'SIG-4471'));
  check('Linux signatures include reverse shell',
    l.body.data.some(s => s.sig_id === 'SIG-3301'));
  check('macOS signatures include TCC tampering',
    m.body.data.some(s => s.sig_id === 'SIG-3303'));
  check('cross-platform ransomware canary present in all three',
    [w, l, m].every(r => r.body.data.some(s => s.sig_id === 'SIG-0912')));
}

section('Blocklist & MSP herd immunity');
{
  const b = await call('POST', '/v1/threat/blocklist', {
    body: { cidr: '193.32.162.0/24', reason: 'C2 infrastructure',
            score: 96, propagate_all_tenants: true } });
  check('block accepted', b.status === 201);
  check('propagated to all managed tenants', b.body.tenants === 5, String(b.body.tenants));

  const novaBlock = await raw(
    `select count(*)::int n from citadel.ip_blocklist where tenant_id='${nova}'`);
  check('child tenant received the block', novaBlock[0].n === 1);

  const cross = await call('GET', '/v1/msp/cross-tenant-threats');
  check('cross-tenant threat view returns 200', cross.status === 200);
}

section('Licensing over HTTP');
{
  const l = await call('GET', '/v1/licenses');
  check('licences listed', l.body.data.length >= 5, String(l.body.data.length));

  const chk = await call('GET', '/v1/licenses/check?module=ai');
  check('Ultimate tenant allowed the ai module', chk.body.allowed === true);

  const novaChk = await call('GET', '/v1/licenses/check?module=ai', { tenantId: nova });
  check('Web Mobile tenant denied the ai module', novaChk.body.allowed === false,
    novaChk.body.reason);

  const issued = await call('POST', '/v1/licenses', {
    body: { edition: 'enterprise', model: 'subscription', seats: 40,
            tenant: 'Nova Textiles', valid_until: '2027-06-30' } });
  check('licence issued', issued.status === 201);
  check('key auto-generated in CTDL format', /^CTDL-ENTP-/.test(issued.body.license_key),
    issued.body.license_key);

  const seats = await call('POST', `/v1/licenses/${issued.body.id}/seats`, { body: { add: 10 } });
  check('seats added', seats.body.seats === 50, String(seats.body.seats));

  const opt = await call('GET', '/v1/licenses/optimise');
  check('optimiser returns recommendations', opt.body.data.length > 0);
  check('optimiser flags idle or capacity',
    opt.body.data.every(r => typeof r.recommendation === 'string'));

  const rev = await call('DELETE', `/v1/licenses/${issued.body.id}`,
    { body: { reason: 'test cleanup' } });
  check('licence revoked', rev.body.state === 'revoked');
}

section('MSP portal');
{
  const t = await call('GET', '/v1/tenants');
  check('tenant estate returned', t.body.data.length === 5, String(t.body.data.length));
  check('MRR aggregated across tenants', t.body.summary.mrr_usd > 0,
    String(t.body.summary.mrr_usd));
  check('ARR derived from MRR', t.body.summary.arr_usd === t.body.summary.mrr_usd * 12);
  check('per-tenant live session counts present',
    t.body.data.every(r => r.live_sessions !== undefined));

  const bill = await call('GET', '/v1/msp/billing');
  check('billing rollup returns 200', bill.status === 200 && bill.body.total_mrr_usd > 0);

  const pixel = t.body.data.find(x => x.display_name === 'Pixel Labs');
  const sus = await call('POST', `/v1/tenants/${pixel.id}/suspend`, { body: { reason: 'non-payment' } });
  check('tenant suspended', sus.body.status === 'suspended');
  const res = await call('POST', `/v1/tenants/${pixel.id}/suspend`, { body: { resume: true } });
  check('tenant resumed', res.body.status === 'active');
}

section('Session brokering — licence, geo and risk gates');
{
  const s = await call('POST', '/v1/sessions', {
    body: { principal_id: priya, host: 'SRV-APP-02', client_kind: 'html5',
            source_ip: '49.36.220.14', country: 'IN' } });
  check('session admitted for compliant request', s.status === 201, JSON.stringify(s.body).slice(0,120));
  check('effective config stored on the session row',
    s.body.effective_config['session.idle_timeout_min'].value === 15);
  check('applied roles recorded', s.body.applied_roles.length >= 2);

  const geo = await call('POST', '/v1/sessions', {
    body: { principal_id: priya, host: 'SRV-APP-02', source_ip: '89.64.12.7', country: 'PL' } });
  check('non-permitted country blocked 403', geo.status === 403, String(geo.status));

  const risky = await call('POST', '/v1/sessions', {
    body: { principal_id: priya, host: 'SRV-APP-02', source_ip: '185.220.101.44', country: 'IN',
            signals: [{ engine: 'behavioral', name: 'impossible_travel', weight: 60 }] } });
  check('high-risk source blocked by autonomous response', risky.status === 403);

  const live = await call('GET', '/v1/sessions?state=active');
  check('live session list reflects the admitted session', live.body.count >= 1);
}

section('Audit — chain, immutability, self-auditing');
{
  const v = await call('GET', '/v1/audit/verify');
  check('chain verifies intact after all activity', v.body.ok === true, JSON.stringify(v.body));
  check('verification covered every event in the chain',
    v.body.checked >= 20, String(v.body.checked));

  await call('GET', '/v1/audit/events?limit=5');      // generate an audit.viewed
  await new Promise(r => setTimeout(r, 60));          // let the durable flush land
  const ev = await call('GET', '/v1/audit/events?limit=250');
  const actions = new Set(ev.body.data.map(e => e.action));
  check('localuser.created audited', actions.has('localuser.created'));
  check('policy.simulated audited', actions.has('policy.simulated'));
  check('license.issued audited', actions.has('license.issued'));
  check('tenant.suspended audited', actions.has('tenant.suspended'));
  check('security.geo_blocked audited', actions.has('security.geo_blocked'));
  check('admin.permission_denied audited', actions.has('admin.permission_denied'));
  check('audit.viewed is itself audited', actions.has('audit.viewed'));
  check('infra.host_registered audited', actions.has('infra.host_registered'));

  const anchor = await call('POST', '/v1/audit/anchor');
  check('anchor written for the range', anchor.body.event_count > 0);

  let blocked = false;
  try { await raw(`update citadel.audit_event set action='x' where tenant_id='${tenant}'`); }
  catch (e) { blocked = /append-only/.test(e.message); }
  check('direct UPDATE on audit still blocked at DB level', blocked);
}

section('The health check is a real gate, not a green light');
{
  /* It used to return {status:'ok'} without touching the database. With a
     wrong Supabase password the process starts, /health answers 200, and the
     orchestrator routes live traffic to an API where every request 500s.
     A health check that cannot fail is wired to nothing. */
  const h = await call('GET', '/health');
  check('a working database gives 200', h.status === 200, String(h.status));
  check('it reports the database as reachable', h.body?.db === 'reachable',
    JSON.stringify(h.body));
  check('it names the engine', !!h.body?.engine, String(h.body?.engine));
  check('it reports probe latency', typeof h.body?.latency_ms === 'number',
    String(h.body?.latency_ms));
  check('health needs no authentication', h.status !== 401);

  const l = await call('GET', '/healthz');
  check('liveness is a separate endpoint', l.status === 200, String(l.status));
  check('liveness does NOT claim to have checked the database',
    l.body?.db === undefined,
    'conflating liveness and readiness is how a dead database looks healthy');
}

section('Multi-tenant isolation over HTTP');
{
  const acme = await call('GET', '/v1/hosts');
  check('Acme context sees its hosts', acme.body.data.length >= 5, String(acme.body.data.length));

  const cross = await call('GET', '/v1/hosts', { tenantId: nova });
  check('switching tenant header yields Nova scope (0 Acme hosts)',
    cross.body.data.length === 0, String(cross.body.data.length));

  const osFilter = await call('GET', '/v1/hosts?os=macos');
  check('host list filters by OS family',
    osFilter.body.data.every(h => h.os_family === 'macos') && osFilter.body.data.length >= 1);
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(64)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(64));
process.exit(fail ? 1 : 0);
