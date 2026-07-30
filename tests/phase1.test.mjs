/**
 * Phase 1 acceptance tests — Endpoint Security, AI Antivirus, Dashboard.
 * Each block maps to acceptance criteria in Volume 2 of the specification.
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'phase1-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8796;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const hostId = async n => (await raw(
  `select id from citadel.host where hostname='${n}'`))[0].id;

// Security Officer is deliberately DENIED the critical endpoint permissions.
// Critical actions are exercised as a Super Admin, which is the correct persona.
await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
           values ('${tenant}','user','root@acme.co.in','Root Admin','{}')`);
await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
           values ((select id from citadel.admin_role
                     where tenant_id='${tenant}' and name='Super Admin'),
                   (select id from citadel.principal where upn='root@acme.co.in'),
                   'tenant')`);
const SU = 'dev:root@acme.co.in';

async function call(method, path, { body, token = 'dev:ravi.menon@acme.co.in', tenantId = tenant } = {}) {
  const res = await fetch(BASE + path, {
    method,
    headers: { authorization: `Bearer ${token}`, 'x-tenant-id': tenantId ?? '',
               'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const t = await res.text();
  let json; try { json = t ? JSON.parse(t) : null; } catch { json = { raw: t }; }
  return { status: res.status, body: json };
}

// ══════════════════════════════════════════════ ENDPOINT SECURITY (EPS)
section('EPS — posture and the honest-state rule');
{
  const r = await call('GET', '/v1/endpoints');
  check('endpoint inventory returns 200', r.status === 200);
  check('all 5 seeded hosts present', r.body.count === 5, String(r.body.count));

  const s = await call('GET', '/v1/endpoints/summary');
  check('posture summary computes coverage', Number(s.body.coverage_pct) === 80,
    String(s.body.coverage_pct));

  // EPS-BR-01: protected requires realtime + behavioural + self-protection AND fresh content
  const stale = r.body.data.find(h => h.hostname === 'SRV-APP-03');
  check('EPS-BR-01: host with 190h-old content is NOT reported protected',
    stale.effective_state === 'at_risk', stale.effective_state);
  check('content staleness flagged explicitly', stale.content_failed === true);
  check('content age is computed, not stored',
    Number(stale.content_age_hours) > 180, String(stale.content_age_hours));

  const good = r.body.data.find(h => h.hostname === 'SRV-APP-01');
  check('fully-armed host with fresh content is protected',
    good.effective_state === 'protected', good.effective_state);

  check('at-risk hosts sort first', r.body.data[0].effective_state === 'at_risk');
}

section('EPS — policy resolution precedence');
{
  const h = await hostId('SRV-APP-01');
  const r = await call('GET', `/v1/endpoints/${h}/policy`);
  check('policy resolves for a host', r.status === 200);
  check('host-scoped assignment beats tenant default',
    r.body.policy_name === 'Server Hardened', r.body.policy_name);
  check('resolution reports which scope matched', r.body.matched_scope === 'host');

  const mac = await hostId('MAC-BUILD-01');
  const rm = await call('GET', `/v1/endpoints/${mac}/policy`);
  check('macOS host resolves to the developer policy',
    rm.body.policy_name === 'Developer Workstation', rm.body.policy_name);
  check('policy carries its resource budget', rm.body.policy.cpu_budget_pct === 20);
}

section('EPS — policy creation and assignment');
{
  const r = await call('POST', '/v1/endpoints/policies', {
    body: { name: 'Kiosk Locked', description: 'Single-purpose terminals',
            os_family: ['windows'], cpu_budget_pct: 15, on_malware: 'block' } });
  check('policy created', r.status === 201, String(r.status));
  check('OS scope stored', String(r.body.os_family).includes('windows')
    && !String(r.body.os_family).includes('linux'), String(r.body.os_family));
  check('response action honoured', r.body.on_malware === 'block');

  const a = await call('POST', `/v1/endpoints/policies/${r.body.id}/assign`,
    { body: { scope_kind: 'host', hostname: 'SRV-APP-02', priority: 200 } });
  check('assignment created', a.status === 201);

  const h = await hostId('SRV-APP-02');
  const res = await call('GET', `/v1/endpoints/${h}/policy`);
  check('higher-priority assignment wins',
    res.body.policy_name === 'Kiosk Locked', res.body.policy_name);
}

section('EPS — scanning');
{
  const h = await hostId('LNX-CAD-01');
  const r = await call('POST', `/v1/endpoints/${h}/scan`,
    { body: { kind: 'on_demand', scope: { paths: ['/home'] } } });
  check('scan queued', r.status === 201 && r.body.state === 'queued');
  check('scan records the requester', !!r.body.requested_by);

  const list = await call('GET', '/v1/endpoints/scans');
  check('scan list includes the new job', list.body.data.some(s => s.id === r.body.id));
  check('scan list joins the hostname', list.body.data.every(s => !!s.hostname));
}

section('EPS-BR-02 — quarantine is reversible, deletion is four-eyes');
{
  const r = await call('GET', '/v1/quarantine');
  check('quarantine list returns items', r.body.count === 3, String(r.body.count));
  check('items carry the detecting engine', r.body.data.every(i => !!i.engine));

  const item = r.body.data.find(i => i.file_name === 'installer.pkg');
  const rest = await call('POST', `/v1/quarantine/${item.id}/restore`,
    { body: { reason: 'confirmed benign vendor package' } });
  check('restore succeeds', rest.status === 201 && rest.body.state === 'restored');

  const again = await call('POST', `/v1/quarantine/${item.id}/restore`, { body: {} });
  check('restoring twice is rejected', again.status === 409, String(again.status));

  const cnt = await raw(
    `select quarantine_count from citadel.endpoint_state
      where host_id=(select id from citadel.host where hostname='MAC-BUILD-01')`);
  check('host quarantine counter decremented', cnt[0].quarantine_count === 0,
    String(cnt[0].quarantine_count));

  // deletion is critical -> 202
  const other = r.body.data.find(i => i.file_name === 'invoice_2026.exe');
  const denied = await call('DELETE', `/v1/quarantine/${other.id}`,
    { body: { justification: 'legal instruction to purge' } });
  check('Security Officer is DENIED quarantine deletion (deny beats allow)',
    denied.status === 403, String(denied.status));

  const del = await call('DELETE', `/v1/quarantine/${other.id}`,
    { token: SU, body: { justification: 'legal instruction to purge' } });
  check('EPS-BR-02: deleting evidence returns 202 not 200', del.status === 202,
    String(del.status));
  check('approval queued', !!del.body.queued_for_approval?.id);

  const still = await raw(`select state from citadel.quarantine_item where id='${other.id}'`);
  check('item NOT deleted while pending approval', still[0].state === 'quarantined',
    still[0].state);
}

section('EPS-BR-03 — exclusions are time-bounded and justified');
{
  const noJust = await call('POST', '/v1/endpoints/exclusions',
    { token: SU, body: { pattern: 'C:\\Temp\\*', policy: 'Standard Workstation',
                         expires_on: '2026-12-31' } });
  check('exclusion without justification rejected', noJust.status === 400, String(noJust.status));

  const noExpiry = await call('POST', '/v1/endpoints/exclusions',
    { token: SU, body: { pattern: 'C:\\Temp\\*', policy: 'Standard Workstation',
                         justification: 'testing' } });
  check('exclusion without expiry rejected', noExpiry.status === 400, String(noExpiry.status));
  check('rejection explains the time-bound requirement',
    /time-bounded/.test(noExpiry.body.detail ?? ''), noExpiry.body.detail);

  const ok = await call('POST', '/v1/endpoints/exclusions',
    { token: SU, body: { pattern: 'C:\\Temp\\*', policy: 'Standard Workstation',
              justification: 'build artefacts cause scan storms — CHG-9001',
              expires_on: '2026-10-31' } });
  check('valid exclusion returns 202 (critical permission)', ok.status === 202,
    String(ok.status));

  const list = await call('GET', '/v1/endpoints/exclusions');
  check('exclusion register shows days remaining',
    list.body.data.every(e => e.days_remaining !== undefined));
  const expired = list.body.data.find(e => e.pattern === '.tmp');
  check('lapsed exclusion is flagged expired', expired?.expired === true);

  const sweep = await call('POST', '/v1/endpoints/exclusions/expire', { token: SU });
  check('expiry sweep revokes the lapsed exclusion', sweep.body.expired === 1,
    String(sweep.body.expired));
  const after = await call('GET', '/v1/endpoints/exclusions');
  check('revoked exclusion leaves the active register',
    !after.body.data.some(e => e.pattern === '.tmp'));
}

section('EPS-FR-07 — isolation preserves the management channel');
{
  const h = await hostId('SRV-APP-03');
  const r = await call('POST', `/v1/endpoints/${h}/isolate`,
    { body: { reason: 'tamper attempts detected' } });
  check('isolation succeeds', r.status === 201 && r.body.isolated === true);
  check('management channel explicitly preserved',
    r.body.management_channel_preserved === true);

  const posture = await call('GET', '/v1/endpoints');
  const iso = posture.body.data.find(x => x.hostname === 'SRV-APP-03');
  check('isolated host reports degraded, not protected',
    iso.effective_state === 'degraded', iso.effective_state);

  const rel = await call('POST', `/v1/endpoints/${h}/isolate`, { body: { release: true } });
  check('release clears isolation', rel.body.isolated === false);
}

section('EPS-BR-06 — self-protection disable is four-eyes');
{
  const h = await hostId('SRV-APP-01');
  const denied = await call('POST', `/v1/endpoints/${h}/selfprotect`,
    { body: { enabled: false, justification: 'x' } });
  check('Security Officer DENIED self-protection disable', denied.status === 403,
    String(denied.status));

  const r = await call('POST', `/v1/endpoints/${h}/selfprotect`,
    { token: SU, body: { enabled: false, justification: 'driver debugging session' } });
  check('disabling self-protection returns 202', r.status === 202, String(r.status));

  const state = await raw(
    `select selfprotect_active from citadel.endpoint_state where host_id='${h}'`);
  check('self-protection stays ON while pending', state[0].selfprotect_active === true);
}

section('EPS — tamper events');
{
  const r = await call('GET', '/v1/endpoints/tamper');
  check('tamper log returns events', r.body.data.length === 2, String(r.body.data.length));
  check('all seeded tamper attempts were blocked', r.body.data.every(t => t.blocked));
  check('tamper events name the actor', r.body.data.every(t => !!t.actor));
}

// ══════════════════════════════════════════════════ AI ANTIVIRUS (AAV)
section('AAV-BR-01 — explainability is mandatory');
{
  const v = await call('GET', '/v1/ai/verdicts?verdict=malicious');
  check('malicious verdicts listed', v.body.count === 2, String(v.body.count));
  check('every block carries features',
    v.body.data.every(x => Array.isArray(x.features) && x.features.length >= 5));

  const detail = await call('GET', `/v1/ai/verdicts/${v.body.data[0].id}`);
  check('verdict detail returns explanation', !!detail.body.explanation);
  check('features ranked by absolute weight', (() => {
    const f = detail.body.explanation.top_features;
    return f.every((x, i) => i === 0 || Math.abs(f[i-1].weight) >= Math.abs(x.weight));
  })());
  check('explanation includes reputation context',
    detail.body.explanation.reputation !== undefined);
  check('explanation includes tenant prevalence',
    detail.body.explanation.prevalence_in_tenant.n >= 1);

  const m = await call('GET', '/v1/ai/metrics');
  check('explainability coverage measured, not asserted',
    m.body.explainability_coverage_pct === 100,
    String(m.body.explainability_coverage_pct));
}

section('AAV-BR-05 — unsigned models never deploy');
{
  await raw(`insert into citadel.av_model (version, kind, artifact_ref, signature)
             values ('rogue-1.0','static','s3://x','NOT-A-SIGNATURE')`);
  const bad = (await raw(`select id from citadel.av_model where version='rogue-1.0'`))[0].id;

  const r = await call('POST', `/v1/ai/models/${bad}/promote`, { body: { ring: 'canary' } });
  check('unsigned model refused', r.status === 422, String(r.status));
  check('refusal names signature verification',
    /signature/.test(r.body.detail ?? ''), r.body.detail);

  const dep = await raw(
    `select count(*)::int n from citadel.av_model_deployment where model_id='${bad}'`);
  check('no deployment record created', dep[0].n === 0);

  const ev = await raw(
    `select count(*)::int n from citadel.audit_event
      where tenant_id='${tenant}' and action='aav.signature_verification_failed'`);
  check('failure audited durably', ev[0].n >= 1, String(ev[0].n));
}

section('AAV-BR-03 — staged rollout and automatic rollback');
{
  const models = await call('GET', '/v1/ai/models');
  check('deployed models listed by ring', models.body.deployed.length >= 4);
  const canary = models.body.deployed.find(m => m.version === 'behavioral-v10-rc');
  check('regressing canary flagged', canary.fp_regression === true);
  check('observed rate exceeds threshold',
    Number(canary.observed_fp_rate) > Number(canary.fp_threshold_pct));

  const chk = await call('POST', '/v1/ai/models/check-regression');
  check('regression check rolls back the canary', chk.body.rolled_back === 1,
    String(chk.body.rolled_back));

  const after = await raw(
    `select rolled_back_at, rollback_reason from citadel.av_model_deployment d
       join citadel.av_model m on m.id=d.model_id
      where d.tenant_id='${tenant}' and m.version='behavioral-v10-rc'`);
  check('rollback timestamped', !!after[0].rolled_back_at);
  check('rollback reason recorded', /exceeded threshold/.test(after[0].rollback_reason),
    after[0].rollback_reason);

  const ev = await raw(
    `select data from citadel.audit_event where tenant_id='${tenant}'
       and action='aav.model_rolled_back' order by seq desc limit 1`);
  check('automatic rollback audited as system action', ev[0].data.automatic === true);
}

section('AAV — promotion path and pinning');
{
  const models = await call('GET', '/v1/ai/models');
  const beh = models.body.deployed.find(m => m.version === 'behavioral-v9');
  const id = (await raw(`select id from citadel.av_model where version='behavioral-v9'`))[0].id;

  const p = await call('POST', `/v1/ai/models/${id}/promote`, { body: { ring: 'fleet' } });
  check('promotion to fleet succeeds', p.status === 201 && p.body.ring === 'fleet');
  check('shadow flag false at fleet', p.body.shadow === false);

  const pin = await call('POST', `/v1/ai/models/${id}/pin`,
    { token: SU, body: { pinned: true, reason: 'validated environment, freeze for audit' } });
  check('model pinned', pin.body.pinned === true);

  const rb = await call('POST', `/v1/ai/models/${id}/rollback`,
    { token: SU, body: { reason: 'audit window closed' } });
  check('manual rollback succeeds', rb.status === 201 && !!rb.body.rolled_back_at);

  const twice = await call('POST', `/v1/ai/models/${id}/rollback`, { token: SU, body: {} });
  check('rolling back twice is rejected', twice.status === 409);
}

section('AAV — shadow mode records without acting');
{
  const sh = await call('GET', '/v1/ai/verdicts?shadow=true');
  check('shadow verdicts isolated', sh.body.count === 1, String(sh.body.count));
  check('shadow verdict took no action',
    /shadow/.test(sh.body.data[0].action_taken), sh.body.data[0].action_taken);

  const an = await call('GET', '/v1/ai/shadow-analysis?days=7');
  check('shadow analysis aggregates would-blocks', an.body.data.length >= 1);
  check('analysis reports average latency',
    an.body.data.every(r => r.avg_latency_ms !== null));
}

section('AAV-BR-04 — feedback re-scores similar detections');
{
  const v = await call('GET', '/v1/ai/verdicts?verdict=malicious');
  const target = v.body.data[0];

  const fb = await call('POST', '/v1/ai/feedback',
    { body: { verdict_id: target.id, reported_as: 'clean',
              reason: 'internal signed build tool, verified with vendor' } });
  check('feedback accepted', fb.status === 201);
  check('similar detections counted for re-scoring', fb.body.similar_rescored >= 1,
    String(fb.body.similar_rescored));

  const rep = await raw(
    `select verdict, score from citadel.file_reputation where sha256='${target.sha256}'`);
  check('local reputation corrected to clean', rep[0].verdict === 'clean', rep[0].verdict);
  check('reputation score lowered', rep[0].score <= 15, String(rep[0].score));

  const ev = await raw(
    `select data from citadel.audit_event where tenant_id='${tenant}'
       and action='aav.false_positive_reported' order by seq desc limit 1`);
  check('feedback audited with training flag', ev[0].data.fed_to_training === true);
}

// ═══════════════════════════════════════════════════════ DASHBOARD (DSH)
section('DSH — role-appropriate defaults');
{
  const d = await call('GET', '/v1/dashboards');
  check('dashboards listed', d.body.data.length === 2, String(d.body.data.length));

  const def = await call('GET', '/v1/dashboards/default');
  check('default resolves for Security Officer',
    def.body.name === 'SOC Operations', def.body.name);
  check('matched role reported', def.body.matched_role === 'Security Officer');
}

section('DSH-BR-01 — widgets state their freshness');
{
  const d = await call('GET', '/v1/dashboards');
  const soc = d.body.data.find(x => x.slug === 'soc-operations');
  const data = await call('GET', `/v1/dashboards/${soc.id}/data`);

  check('widget data returns 200', data.status === 200);
  check('all 9 SOC widgets returned', data.body.widgets.length === 9,
    String(data.body.widgets.length));
  check('every widget carries generated_at',
    data.body.widgets.every(w => !!w.meta?.generated_at));
  check('every widget declares max age',
    data.body.widgets.filter(w => w.state === 'ok')
      .every(w => typeof w.meta.max_age_seconds === 'number'));
  check('query time measured per widget',
    data.body.widgets.filter(w => w.state === 'ok')
      .every(w => typeof w.meta.query_ms === 'number'));
}

section('DSH-BR-03/04 — drill-through, and empty distinct from zero');
{
  const d = await call('GET', '/v1/dashboards');
  const soc = d.body.data.find(x => x.slug === 'soc-operations');
  const data = await call('GET', `/v1/dashboards/${soc.id}/data`);

  check('every widget offers drill-through',
    data.body.widgets.filter(w => w.state === 'ok').every(w => !!w.drill_to));

  const protectedW = data.body.widgets.find(w => w.title === 'Protected endpoints');
  check('counter returns a real value', protectedW.value === 4, String(protectedW.value));
  check('populated widget state is ok', protectedW.state === 'ok');

  const grid = data.body.widgets.find(w => w.kind === 'status_grid');
  check('status grid returns rows', grid.rows.length === 5, String(grid.rows.length));

  const series = data.body.widgets.find(w => w.kind === 'timeseries');
  check('timeseries returns a continuous span', series.series.length === 8,
    String(series.series.length));
  check('days with no detections return zero, not absent',
    series.series.some(p => p.malicious === 0));
}

section('DSH-BR-02 — widgets respect the VIEWER permissions');
{
  const d = await call('GET', '/v1/dashboards');
  const soc = d.body.data.find(x => x.slug === 'soc-operations');

  // Helpdesk L1 holds endpoint.view + dashboard.view but not aav.view
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
             values ('${tenant}','user','l1@acme.co.in','L1 Analyst','{}')`);
  const l1 = (await raw(`select id from citadel.principal where upn='l1@acme.co.in'`))[0].id;
  const role = (await raw(
    `select id from citadel.admin_role where tenant_id='${tenant}' and name='Helpdesk L1'`))[0].id;
  await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
             values ('${role}','${l1}','tenant')`);

  const asL1 = await call('GET', `/v1/dashboards/${soc.id}/data`,
    { token: 'dev:l1@acme.co.in' });
  check('L1 can load the shared dashboard', asL1.status === 200);
  check('AI widgets are permission-limited for L1',
    asL1.body.permission_filtered === 3, String(asL1.body.permission_filtered));

  const limited = asL1.body.widgets.filter(w => w.state === 'permission_limited');
  check('limited widgets state which permission is required',
    limited.every(w => !!w.required_permission));
  check('limited widgets leak no data',
    limited.every(w => w.value === undefined && w.rows === undefined));

  const endpointW = asL1.body.widgets.find(w => w.title === 'Protected endpoints');
  check('permitted widgets still render for L1', endpointW.state === 'ok');

  // same dashboard, different viewer, different content
  const asSec = await call('GET', `/v1/dashboards/${soc.id}/data`);
  check('same dashboard shows more to a permitted viewer',
    asSec.body.permission_filtered === 0, String(asSec.body.permission_filtered));
}

section('DSH — one failing widget must not fail the dashboard');
{
  const d = await call('GET', '/v1/dashboards');
  const soc = d.body.data.find(x => x.slug === 'soc-operations');
  await raw(
    `insert into citadel.dashboard_widget (dashboard_id, kind, title, source, position)
     values ('${soc.id}','counter','Broken Widget','nonexistent.source','{}')`);

  const data = await call('GET', `/v1/dashboards/${soc.id}/data`);
  check('dashboard still returns 200 with a broken widget', data.status === 200);
  check('other widgets still render',
    data.body.widgets.filter(w => w.state === 'ok').length >= 8);
  const broken = data.body.widgets.find(w => w.title === 'Broken Widget');
  check('broken widget reports its own error', broken.state === 'error');
  check('error names the cause', /unknown source/.test(broken.error), broken.error);
}

section('DSH — creation validates sources');
{
  const bad = await call('POST', '/v1/dashboards', {
    body: { name: 'Bad', widgets: [{ kind: 'counter', title: 'X', source: 'made.up' }] } });
  check('unknown widget source rejected at creation', bad.status === 400, String(bad.status));

  const ok = await call('POST', '/v1/dashboards', {
    body: { name: 'My Endpoints', is_shared: false,
            widgets: [
              { kind: 'counter', title: 'At risk', source: 'endpoint.posture',
                params: { field: 'at_risk' }, drill_to: '/endpoints',
                required_permission: 'endpoint.view' },
              { kind: 'gauge', title: 'Coverage', source: 'endpoint.coverage',
                drill_to: '/endpoints', required_permission: 'endpoint.view' }] } });
  check('valid dashboard created', ok.status === 201);

  const data = await call('GET', `/v1/dashboards/${ok.body.id}/data`);
  check('custom dashboard renders', data.body.widgets.length === 2);
  check('at-risk counter reflects live posture',
    data.body.widgets[0].value === 1, String(data.body.widgets[0].value));

  const sources = await call('GET', '/v1/dashboards/sources');
  check('source catalogue exposed for the builder', sources.body.data.length >= 12,
    String(sources.body.data.length));
  check('catalogue suggests widget kinds',
    sources.body.data.every(s => Array.isArray(s.suggested_kinds)));
}

section('Phase 1 — audit coverage');
{
  const ev = await call('GET', '/v1/audit/events?limit=300');
  const actions = new Set(ev.body.data.map(e => e.action));
  const required = [
    'endpoint.policy_created', 'endpoint.policy_assigned', 'endpoint.scan_started',
    'endpoint.quarantine_restored', 'endpoint.isolated', 'endpoint.released',
    'endpoint.exclusion_expired', 'aav.model_deployed', 'aav.model_rolled_back',
    'aav.signature_verification_failed', 'aav.false_positive_reported',
    'dashboard.created', 'admin.approval_requested'
  ];
  for (const a of required)
    check(`${a} audited`, actions.has(a));

  const v = await call('GET', '/v1/audit/verify');
  check('audit chain still verifies after Phase 1 activity', v.body.ok === true,
    JSON.stringify(v.body));
}

section('Phase 1 — tenant isolation for new tables');
{
  const nova = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  const cross = await call('GET', '/v1/endpoints', { tenantId: nova });
  check('Nova context sees zero Acme endpoints', cross.body.count === 0,
    String(cross.body.count));

  const q = await call('GET', '/v1/quarantine', { tenantId: nova });
  check('Nova context sees zero Acme quarantine items', q.body.count === 0);

  const dash = await call('GET', '/v1/dashboards', { tenantId: nova });
  check('Nova context sees zero Acme dashboards', dash.body.data.length === 0);
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
