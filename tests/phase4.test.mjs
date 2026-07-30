/**
 * Phase 4 acceptance tests — SOAR, SOC Operations, Browser Security, Web Control.
 * Each block maps to acceptance criteria in Volume 2.
 */
import { createHash } from 'node:crypto';
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'phase4-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8802;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

for (const upn of ['root4@acme.co.in', 'root5@acme.co.in']) {
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
             values ('${tenant}','user','${upn}','${upn}','{}')`);
  await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
             values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='Super Admin'),
                     (select id from citadel.principal where upn='${upn}'),'tenant')`);
}
// Priya is a shift analyst, not a platform admin — she needs the Helpdesk L1
// admin role to appear on either side of a handover.
await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
           values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='Helpdesk L1'),
                   (select id from citadel.principal where upn='priya.nair@acme.co.in'),'tenant')`);

const SU = 'dev:root4@acme.co.in';
const SU2 = 'dev:root5@acme.co.in';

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
const svc = (m, p, b) => call(m, p, { body: b, token: 'phase4-service-token' });

const priya = (await raw(`select id from citadel.principal where upn='priya.nair@acme.co.in'`))[0].id;
const ravi  = (await raw(`select id from citadel.principal where upn='ravi.menon@acme.co.in'`))[0].id;
const host3 = (await raw(`select id from citadel.host where hostname='SRV-APP-03'`))[0].id;

// ══════════════════════════════════════════════════════════════════ SOAR
section('SOR-FR-05 — the action library declares its own blast radius');
{
  const a = await call('GET', '/v1/soar/actions');
  check('action library seeded', a.body.count >= 20, String(a.body.count));
  check('destructive actions are flagged', a.body.destructive >= 8,
    String(a.body.destructive));
  check('irreversible actions are a strict subset',
    a.body.irreversible > 0 && a.body.irreversible < a.body.destructive,
    `${a.body.irreversible}/${a.body.destructive}`);

  const kill = a.body.data.find(x => x.key === 'endpoint.kill_process');
  check('kill_process is destructive and irreversible',
    kill.destructive === true && kill.reversible === false);
  const isolate = a.body.data.find(x => x.key === 'endpoint.isolate');
  check('isolate is destructive but reversible',
    isolate.destructive === true && isolate.reversible === true);
  check('every action declares a timeout',
    a.body.data.every(x => x.timeout_seconds > 0 && x.timeout_seconds <= 3600));
  check('enrichment actions are never destructive',
    a.body.data.filter(x => x.category === 'enrich').every(x => !x.destructive));
}

section('SOR-AC-01 — a destructive step without approval fails at SAVE time');
{
  const bad = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Unsafe Kill', definition: [
      { id: 'kill', action: 'endpoint.kill_process', input: { host_id: host3, pid: 1 } }
    ] } });
  check('playbook with an ungated irreversible step is rejected',
    bad.status === 400, String(bad.status));
  check('rejection names the offending step',
    JSON.stringify(bad.body.errors ?? []).includes('kill'),
    JSON.stringify(bad.body.errors));
  check('rejection carries the VALIDATION_FAILED code',
    (bad.body.errors ?? []).some(e => e.code === 'VALIDATION_FAILED'));

  const stillGone = await raw(
    `select count(*)::int n from citadel.soar_playbook where name='Unsafe Kill'`);
  check('the rejected playbook was not created', stillGone[0].n === 0);

  const good = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Safe Kill', definition: [
      { id: 'kill', action: 'endpoint.kill_process', input: { host_id: host3, pid: 1 },
        approval: { required: true, timeout_minutes: 30 } }
    ] } });
  check('the same step with an approval gate is accepted', good.status === 201,
    JSON.stringify(good.body).slice(0, 160));
  check('version 1 published on create', good.body.current_version === 1);

  const noTimeout = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'No Timeout', definition: [
      { id: 'kill', action: 'endpoint.kill_process', input: {},
        approval: { required: true } }
    ] } });
  check('an approval step without a timeout is rejected', noTimeout.status === 400);

  const unknown = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Ghost Action', definition: [
      { id: 'x', action: 'endpoint.nuke_from_orbit', input: {} } ] } });
  check('an unknown action is rejected at save time', unknown.status === 400);
  check('unknown action reports ACTION_UNAVAILABLE',
    (unknown.body.errors ?? []).some(e => e.code === 'ACTION_UNAVAILABLE'));

  const loop = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Runaway', definition: [
      { id: 'w', action: 'control.wait', input: { seconds: 1 }, loop: {} } ] } });
  check('a loop without a cap is rejected', loop.status === 400);
  check('loop rejection reports LOOP_CAP_EXCEEDED',
    (loop.body.errors ?? []).some(e => e.code === 'LOOP_CAP_EXCEEDED'));

  const dup = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Duplicate Ids', definition: [
      { id: 'a', action: 'control.wait', input: { seconds: 1 } },
      { id: 'a', action: 'control.wait', input: { seconds: 1 } } ] } });
  check('duplicate step ids are rejected', dup.status === 400);
}

section('SOR-AC-03 — dry-run plans everything and touches nothing');
{
  const pbs = await call('GET', '/v1/soar/playbooks');
  const phish = pbs.body.data.find(p => p.name === 'Phishing Triage');
  check('seeded playbooks present', pbs.body.count >= 2, String(pbs.body.count));
  check('Phishing Triage is enabled', phish.state === 'enabled');

  const before = await raw(
    `select count(*)::int n from citadel.web_rule
      where tenant_id='${tenant}' and domain is not null`);

  const dry = await call('POST', `/v1/soar/playbooks/${phish.id}/execute`,
    { body: { dry_run: true, context: { signal: { ip: '89.64.12.7', domain: 'evil.test' },
                                        incident: { user: 'administrator',
                                                    title: 'Reported phish' } } } });
  check('dry run completes', dry.body.state === 'succeeded',
    JSON.stringify(dry.body).slice(0, 200));
  check('dry run declares no side effects', dry.body.side_effects === 'none');
  check('dry run produces the full planned action list',
    dry.body.planned.length === 5, String(dry.body.planned?.length));
  check('the plan resolves templates against context',
    dry.body.planned[0].input.ip === '89.64.12.7',
    JSON.stringify(dry.body.planned[0].input));
  check('the plan states which steps are destructive',
    dry.body.planned.some(p => p.destructive === true));

  const after = await raw(
    `select count(*)::int n from citadel.web_rule
      where tenant_id='${tenant}' and domain is not null`);
  check('AC-03: the dry run created no web rule', after[0].n === before[0].n,
    `${before[0].n} → ${after[0].n}`);

  const cases = await raw(`select count(*)::int n from citadel.soc_case
                            where tenant_id='${tenant}'`);
  check('AC-03: the dry run opened no case', cases[0].n === 2, String(cases[0].n));

  const steps = await raw(
    `select state from citadel.soar_step_run
      where execution_id='${dry.body.execution_id}'`);
  check('every dry-run step is recorded as skipped',
    steps.every(s => s.state === 'skipped'), JSON.stringify(steps.map(s => s.state)));
}

section('SOR — live execution applies real changes through the real tables');
{
  const pbs = await call('GET', '/v1/soar/playbooks');
  const phish = pbs.body.data.find(p => p.name === 'Phishing Triage');

  const live = await call('POST', `/v1/soar/playbooks/${phish.id}/execute`,
    { body: { context: { signal: { ip: '89.64.12.7', domain: 'evil-phish.test' },
                         incident: { user: 'administrator', title: 'Reported phish' } } } });
  check('live execution succeeds', live.body.state === 'succeeded',
    JSON.stringify(live.body.failure ?? live.body).slice(0, 220));
  check('live execution declares its side effects', live.body.side_effects === 'applied');

  const rule = await raw(
    `select decision::text, reason from citadel.web_rule
      where tenant_id='${tenant}' and domain='evil-phish.test'`);
  check('the domain really was blocked in web policy',
    rule.length === 1 && rule[0].decision === 'block', JSON.stringify(rule));

  const c = await raw(`select reference, source, severity from citadel.soc_case
                        where tenant_id='${tenant}' and source='soar'`);
  check('a SOC case really was opened', c.length === 1, JSON.stringify(c));
  check('the case records SOAR as its source', c[0]?.source === 'soar');

  const enrich = live.body.steps.find(s => s.step_id === 'lookup_domain');
  check('enrichment output is captured', typeof enrich.output.score === 'number',
    JSON.stringify(enrich.output));
  check('every step records a duration',
    live.body.steps.every(s => typeof s.duration_ms === 'number'));
}

section('SOR-BR-04 — the playbook is the actor, the trigger stays attached');
{
  const ev = await raw(
    `select actor, data from citadel.audit_event
      where tenant_id='${tenant}' and action='soar.step_executed'
      order by seq desc limit 1`);
  check('step execution is audited', ev.length === 1);
  check('the actor is the playbook, not the operator',
    ev[0].actor.kind === 'playbook', ev[0].actor.kind);
  check('the audit names the playbook', !!ev[0].actor.display_name);
  check('the audit pins the version', typeof ev[0].actor.playbook_version === 'number');
  check('the triggering human is preserved alongside',
    ev[0].actor.triggered_by === ravi, String(ev[0].actor.triggered_by));
  check('the audit records the execution id', !!ev[0].actor.execution_id);
}

section('SOR-BR-02 / AC-02 — an execution stays on the version it started with');
{
  const pbs = await call('GET', '/v1/soar/playbooks');
  const contain = pbs.body.data.find(p => p.name === 'Credential Theft Containment');

  // start it; it will pause at the first approval gate on v1
  const run = await call('POST', `/v1/soar/playbooks/${contain.id}/execute`,
    { body: { context: { host: host3, pid: 7712, principal: priya } } });
  check('execution pauses at the approval gate',
    run.body.state === 'waiting_approval', run.body.state);
  check('the pause names the step awaiting approval',
    run.body.awaiting_approval?.step_id === 'kill',
    JSON.stringify(run.body.awaiting_approval));
  check('the host was isolated before the gate',
    run.body.steps.some(s => s.step_id === 'isolate' && s.state === 'succeeded'));

  const iso = await raw(`select isolated from citadel.endpoint_state where host_id='${host3}'`);
  check('isolation really applied to the endpoint', iso[0].isolated === true);

  // now publish v2 while the execution is parked
  const v2 = await call('POST', `/v1/soar/playbooks/${contain.id}/versions`, {
    body: { definition: [
      { id: 'note', action: 'case.add_note', input: { case_id: '{{case}}', body: 'v2' } }
    ], notes: 'completely different playbook' } });
  check('a new version publishes while an execution is running',
    v2.body.version === 2, JSON.stringify(v2.body));
  check('editing an enabled playbook drops it back to testing',
    v2.body.state === 'testing', v2.body.state);

  const detail = await call('GET', `/v1/soar/executions/${run.body.execution_id}`);
  check('AC-02: the parked execution is still pinned to version 1',
    detail.body.ran_on_version === 1, String(detail.body.ran_on_version));

  // resume: it must run v1's remaining steps, not v2's
  const ap = await call('GET', '/v1/soar/approvals');
  const pending = ap.body.data.find(a => a.execution_id === run.body.execution_id);
  const dec = await call('POST', `/v1/soar/approvals/${pending.id}/approve`,
    { body: { note: 'confirmed malicious' }, token: SU });
  check('approval resumes the execution', dec.status === 201 || dec.status === 200,
    String(dec.status));
  check('AC-02: resumed steps come from version 1',
    dec.body.steps.some(s => s.step_id === 'kill'),
    JSON.stringify(dec.body.steps?.map(s => s.step_id)));

  const finalDetail = await call('GET', `/v1/soar/executions/${run.body.execution_id}`);
  check('the completed execution still reports version 1',
    finalDetail.body.ran_on_version === 1);
  check('a published version cannot be edited in place', await versionImmutable());
}

async function versionImmutable() {
  try {
    await raw(`update citadel.soar_playbook_version set notes='tampered'
                where version=1 and playbook_id in
                  (select id from citadel.soar_playbook where name='Credential Theft Containment')`);
    return false;
  } catch (e) { return /immutable/.test(e.message); }
}

section('SOR-BR-01 / AC-04 — approvals gate, expire and escalate; never auto-grant');
{
  const pbs = await call('GET', '/v1/soar/playbooks');
  const safe = pbs.body.data.find(p => p.name === 'Safe Kill');
  await call('POST', `/v1/soar/playbooks/${safe.id}/enable`, { body: {}, token: SU });

  const run = await call('POST', `/v1/soar/playbooks/${safe.id}/execute`,
    { body: { context: {} } });
  check('destructive playbook pauses immediately',
    run.body.state === 'waiting_approval', run.body.state);

  const self = await call('POST',
    `/v1/soar/approvals/${run.body.awaiting_approval.approval_id}/approve`, { body: {} });
  check('the principal who triggered the run cannot approve their own step',
    self.status === 403, String(self.status));

  // force expiry and sweep
  await raw(`update citadel.soar_approval set expires_at = now() - interval '1 minute'
              where execution_id='${run.body.execution_id}'`);
  const exp = await call('POST', '/v1/soar/approvals/expire', { body: {}, token: SU });
  check('the expiry sweep expires the approval', exp.body.expired >= 1,
    JSON.stringify(exp.body));
  check('AC-04: expiry never auto-approves', exp.body.auto_approved === 0);

  const after = await call('GET', `/v1/soar/executions/${run.body.execution_id}`);
  check('AC-04: the execution halted rather than proceeding',
    after.body.state === 'halted', after.body.state);
  check('the halt states its reason',
    /approval expired/.test(after.body.halt_reason ?? ''), after.body.halt_reason);
  check('SOR-BR-05: a remediation path is recorded',
    !!after.body.remediation, after.body.remediation);

  const late = await call('POST',
    `/v1/soar/approvals/${run.body.awaiting_approval.approval_id}/approve`,
    { body: {}, token: SU });
  check('an expired approval can no longer be granted', late.status === 409,
    String(late.status));

  const audit = await raw(`select severity, data from citadel.audit_event
    where tenant_id='${tenant}' and action='soar.approval_expired' order by seq desc limit 1`);
  check('expiry is audited as critical', audit[0].severity === 'critical');
}

section('SOR-BR-05 — a failure documents where it stopped');
{
  const pb = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Will Fail', definition: [
      { id: 'ok', action: 'notify.analyst', input: { principal_id: priya, message: 'hi' } },
      { id: 'boom', action: 'endpoint.isolate',
        input: { host_id: '00000000-0000-0000-0000-0000000000ff' } },
      { id: 'never', action: 'notify.email', input: { to: 'x@y.z' } }
    ] } });
  await call('POST', `/v1/soar/playbooks/${pb.body.id}/enable`, { body: {}, token: SU });
  const run = await call('POST', `/v1/soar/playbooks/${pb.body.id}/execute`, { body: {} });

  check('the execution reports failure', run.body.state === 'failed', run.body.state);
  check('the failing step is named', run.body.failure.step_id === 'boom',
    JSON.stringify(run.body.failure));
  check('the failure carries an error code', !!run.body.failure.code);
  check('the remediation lists what was already applied',
    /ok/.test(run.body.failure.remediation), run.body.failure.remediation);

  const steps = await raw(`select step_id, state from citadel.soar_step_run
    where execution_id='${run.body.execution_id}' order by step_index`);
  check('the step after the failure never ran',
    !steps.some(s => s.step_id === 'never'),
    JSON.stringify(steps.map(s => `${s.step_id}:${s.state}`)));
  check('the failed step is recorded as failed',
    steps.find(s => s.step_id === 'boom')?.state === 'failed');
  check('the failure message names the real cause',
    /not managed/.test(run.body.failure.message), run.body.failure.message);

  // SOR-BR-05 in the hard case: a SQL-level failure must still be recorded
  const pb2 = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Will Fail At SQL', definition: [
      { id: 'ok', action: 'notify.analyst', input: { principal_id: priya, message: 'hi' } },
      { id: 'sql', action: 'network.block_ip', input: { cidr: 'not-an-address' } }
    ] } });
  await call('POST', `/v1/soar/playbooks/${pb2.body.id}/enable`, { body: {}, token: SU });
  const run2 = await call('POST', `/v1/soar/playbooks/${pb2.body.id}/execute`, { body: {} });
  check('a SQL-level handler error is still recorded as a failure',
    run2.body.state === 'failed', JSON.stringify(run2.body).slice(0, 200));
  check('the aborted statement did not swallow the documented state',
    run2.body.failure?.step_id === 'sql', JSON.stringify(run2.body.failure));
  const ok2 = await raw(`select state from citadel.soar_step_run
    where execution_id='${run2.body.execution_id}' and step_id='ok'`);
  check('work completed before the failure is preserved',
    ok2[0]?.state === 'succeeded', JSON.stringify(ok2));
}

section('SOR-BR-06 — iteration and runtime caps');
{
  const steps = [];
  for (let i = 0; i < 8; i++)
    steps.push({ id: `s${i}`, action: 'control.wait', input: { seconds: 0 } });
  const pb = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Capped', max_iterations: 3, definition: steps } });
  await call('POST', `/v1/soar/playbooks/${pb.body.id}/enable`, { body: {}, token: SU });
  const run = await call('POST', `/v1/soar/playbooks/${pb.body.id}/execute`, { body: {} });

  check('the iteration cap halts the execution', run.body.state === 'halted',
    run.body.state);
  check('the halt reports LOOP_CAP_EXCEEDED', run.body.failure.code === 'LOOP_CAP_EXCEEDED',
    JSON.stringify(run.body.failure));
  const done = await raw(`select count(*)::int n from citadel.soar_step_run
    where execution_id='${run.body.execution_id}' and state='succeeded'`);
  check('no more steps ran than the cap allowed', done[0].n <= 3, String(done[0].n));
}

section('SOAR — permissions and metrics');
{
  const custom = await call('POST', '/v1/soar/actions',
    { body: { key: 'evil.exec', category: 'endpoint', justification: 'x' } });
  check('Security Officer is denied custom action registration',
    custom.status === 403, String(custom.status));

  const noJust = await call('POST', '/v1/soar/actions',
    { body: { key: 'custom.enrich', category: 'enrich' }, token: SU });
  check('a critical registration without justification is refused',
    noJust.status === 400, String(noJust.status));

  const asSu = await call('POST', '/v1/soar/actions',
    { body: { key: 'custom.enrich', category: 'enrich',
              description: 'tenant enrichment', sandbox_ref: 'wasm://acme/enrich',
              justification: 'CHG-6120 tenant-specific enrichment' },
      token: SU });
  check('custom action registration is four-eyes for a Super Admin',
    asSu.status === 202, String(asSu.status));
  check('the 202 explains why', /second approver/.test(asSu.body.message ?? ''));

  const m = await call('GET', '/v1/soar/metrics');
  check('metrics report executions', Number(m.body.executions) >= 5,
    String(m.body.executions));
  check('dry runs are counted separately', Number(m.body.dry_runs) >= 1);
  check('success rate excludes dry runs', m.body.success_rate !== null);
  check('time saved is estimated', Number(m.body.manual_minutes_saved) > 0);
  check('top actions are ranked', m.body.top_actions.length > 0);
}

// ═══════════════════════════════════════════════════════════════════ SOC
section('SOC-BR-02 / AC-01 — the clock starts at creation, ownership is immediate');
{
  const c = await call('POST', '/v1/soc/cases',
    { body: { title: 'Suspicious PowerShell on LNX-CAD-01', severity: 'high' } });
  check('case created', c.status === 201, JSON.stringify(c.body).slice(0, 160));
  check('a reference is issued', /^CASE-\d{6}-\d{4}$/.test(c.body.reference ?? ''),
    c.body.reference);
  check('BR-02: the ack deadline is set at creation', !!c.body.ack_due_at);
  check('BR-02: the resolve deadline is set at creation', !!c.body.resolve_due_at);
  check('AC-01: an unassigned case auto-assigns from the escalation matrix',
    c.body.auto_assigned === true);

  const detail = await call('GET', `/v1/soc/cases/${c.body.case_id}`);
  check('BR-01: the case has an owner from the first second', !!detail.body.owner_id);

  const reassign = await call('POST', `/v1/soc/cases/${c.body.case_id}/assign`,
    { body: { owner_id: priya } });
  check('a case can be reassigned to a named owner',
    reassign.body.owner_id === priya, String(reassign.body.owner_id));
  const back = await call('POST', `/v1/soc/cases/${c.body.case_id}/assign`,
    { body: { take: true } });
  check('BR-01: taking ownership never leaves the case unowned',
    !!back.body.owner_id);
  check('the SLA view reports on-track', detail.body.sla.risk === 'on_track',
    detail.body.sla?.risk);

  // the deadline derives from creation, not from the first human touch
  const row = await raw(`select
     extract(epoch from (resolve_due_at - created_at))/60 mins
     from citadel.soc_case where id='${c.body.case_id}'`);
  check('the resolve budget matches the high-severity SLA exactly',
    Math.round(Number(row[0].mins)) === 480, String(row[0].mins));

  const audit = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='soc.case_created' order by seq desc limit 1`);
  check('the audit records that the clock started at creation',
    audit[0].data.sla_clock_started === 'creation');
}

section('SOC-BR-05 / AC-04 — notes append; corrections never overwrite');
{
  const list = await call('GET', '/v1/soc/cases');
  const c = list.body.data.find(x => x.source === 'xdr');
  check('the seeded XDR-derived case is present', !!c, JSON.stringify(list.body.count));

  const n1 = await call('POST', `/v1/soc/cases/${c.id}/notes`,
    { body: { body: 'Attacker IP is 89.64.12.8' } });
  check('a note appends', n1.status === 201);

  const n2 = await call('POST', `/v1/soc/cases/${c.id}/notes`,
    { body: { body: 'Correction: the IP is 89.64.12.7', corrects: n1.body.id } });
  check('a correction is accepted', n2.status === 201);
  check('the correction is typed as such', n2.body.kind === 'correction');
  check('the correction references the original',
    String(n2.body.corrects_id) === String(n1.body.id));

  const detail = await call('GET', `/v1/soc/cases/${c.id}`);
  const bodies = detail.body.notes.map(n => n.body);
  check('AC-04: the original note is still visible',
    bodies.some(b => /89\.64\.12\.8/.test(b)), JSON.stringify(bodies));
  check('AC-04: the correction is visible alongside it',
    bodies.some(b => /Correction/.test(b)));

  let blocked = false;
  try {
    await raw(`update citadel.soc_case_note set body='rewritten' where id=${n1.body.id}`);
  } catch (e) { blocked = /append-only/.test(e.message); }
  check('BR-05: the database refuses to update a note', blocked);

  const bad = await call('POST', `/v1/soc/cases/${c.id}/notes`,
    { body: { body: 'x', corrects: 999999 } });
  check('a correction to a non-existent note is rejected', bad.status === 404);
}

section('SOC-AC-03 — SLA risk is reported before the breach, not after');
{
  const sla = await call('GET', '/v1/soc/sla');
  check('SLA definitions returned', sla.body.definitions.length === 4,
    String(sla.body.definitions.length));
  check('critical resolves fastest',
    sla.body.definitions[0].severity === 'critical' &&
    sla.body.definitions[0].resolve_minutes === 240);

  const risk = await raw(`select * from citadel.soc_sla_risk('${tenant}')`);
  const ageing = risk.find(r => /USB insertions/.test(r.title));
  check('the 22-hour-old medium case is visible in risk',  !!ageing);
  check('AC-03: it is flagged at_risk before it breaches',
    ageing.risk === 'at_risk', `${ageing?.risk} at ${ageing?.resolve_pct}%`);
  check('the consumed fraction is reported, not just elapsed time',
    Number(ageing.resolve_pct) > 80 && Number(ageing.resolve_pct) < 100,
    String(ageing.resolve_pct));
  check('minutes remaining is positive while at risk',
    Number(ageing.minutes_remaining) > 0, String(ageing.minutes_remaining));

  const sweep = await call('POST', '/v1/soc/sla/sweep', { body: {} });
  check('the sweep warns on at-risk cases', sweep.body.warned >= 1,
    JSON.stringify(sweep.body));

  const warn = await raw(`select severity, data from citadel.audit_event
    where tenant_id='${tenant}' and action='soc.sla_warning' order by seq desc limit 1`);
  check('the warning is audited before any breach', warn.length === 1);
  check('the warning states how much budget is left',
    Number(warn[0].data.minutes_remaining) > 0);

  // now push it past the deadline and confirm the breach is recorded with a cause
  await raw(`update citadel.soc_case set resolve_due_at = now() - interval '5 minutes'
              where tenant_id='${tenant}' and reference like '%9001'`);
  const sweep2 = await call('POST', '/v1/soc/sla/sweep', { body: {} });
  check('the sweep records the breach', sweep2.body.resolve_breaches >= 1,
    JSON.stringify(sweep2.body));
  const b = await raw(`select breach_resolve, breach_cause from citadel.soc_case
    where tenant_id='${tenant}' and reference like '%9001'`);
  check('SOC-E-003: the breach records a cause', !!b[0].breach_cause, b[0].breach_cause);
  const bev = await raw(`select severity from citadel.audit_event
    where tenant_id='${tenant}' and action='soc.sla_breached' order by seq desc limit 1`);
  check('the breach is audited as critical', bev[0]?.severity === 'critical');
}

section('SOC-BR-03 / AC-02 — accountability moves only on acceptance');
{
  const mine = await call('GET', '/v1/soc/cases?mine=true',
    { token: 'dev:priya.nair@acme.co.in' });
  const before = mine.body.count;
  check('Priya holds open cases at the start of the handover', before >= 1,
    String(before));

  const h = await call('POST', '/v1/soc/handover', {
    body: { summary: 'LSASS dump on SRV-APP-03 contained; awaiting account disable approval.',
            to_user_id: ravi },
    token: 'dev:priya.nair@acme.co.in' });
  check('handover offered', h.status === 201, JSON.stringify(h.body).slice(0, 160));
  check('AC-02: accountability has not moved yet',
    /remains with the outgoing owner/.test(h.body.accountability));

  const stillHers = await raw(
    `select owner_id from citadel.soc_case where id = any($1::uuid[])`,
    [h.body.case_ids]);
  check('AC-02: the cases still belong to the outgoing owner',
    stillHers.every(r => r.owner_id === priya),
    JSON.stringify(stillHers.map(r => r.owner_id)));

  const self = await call('POST', `/v1/soc/handover/${h.body.id}/accept`,
    { body: {}, token: 'dev:priya.nair@acme.co.in' });
  check('a handover cannot be accepted by its author', self.status === 403,
    String(self.status));

  const acc = await call('POST', `/v1/soc/handover/${h.body.id}/accept`, { body: {} });
  check('the incoming shift accepts', acc.status === 201 || acc.status === 200,
    String(acc.status));
  check('the acceptance reports how many cases moved',
    acc.body.cases_transferred >= 1, String(acc.body.cases_transferred));

  const nowHis = await raw(
    `select owner_id from citadel.soc_case where id = any($1::uuid[])`,
    [h.body.case_ids]);
  check('BR-03: ownership moved on acceptance',
    nowHis.every(r => r.owner_id === ravi));

  const note = await raw(`select body, kind from citadel.soc_case_note
    where kind='handover' order by id desc limit 1`);
  check('the handover summary is written into the case',
    /LSASS dump/.test(note[0].body), note[0].body);

  const ev = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='soc.handover_accepted' order by seq desc limit 1`);
  check('acceptance is audited as the transfer point',
    ev[0].data.accountability_transferred === true);

  // an unaccepted handover expires without moving anything
  const h2 = await call('POST', '/v1/soc/handover',
    { body: { summary: 'nothing outstanding', to_user_id: priya, case_ids: [] } });
  await raw(`update citadel.soc_handover set expires_at = now() - interval '1 minute'
              where id='${h2.body.id}'`);
  const exp = await call('POST', '/v1/soc/handover/expire', { body: {} });
  check('the expiry sweep expires an unaccepted handover', exp.body.expired >= 1,
    JSON.stringify(exp.body));
  check('AC-02: expiry leaves accountability with the outgoing owner',
    /remains with each outgoing owner/.test(exp.body.accountability));
  const late = await call('POST', `/v1/soc/handover/${h2.body.id}/accept`,
    { body: {}, token: 'dev:priya.nair@acme.co.in' });
  check('an expired handover cannot be accepted', late.status === 409,
    String(late.status));
}

section('SOC-BR-04 / AC-05 — escalation is tiered and never one person');
{
  const list = await call('GET', '/v1/soc/cases?severity=critical');
  const c = list.body.data[0];

  const e1 = await call('POST', `/v1/soc/cases/${c.id}/escalate`,
    { body: { reason: 'no progress in 30 minutes' } });
  check('escalation to tier 1 succeeds', e1.status === 201,
    JSON.stringify(e1.body).slice(0, 160));
  check('BR-04: tier 1 notifies more than one person',
    e1.body.notified.length >= 2, JSON.stringify(e1.body.notified));
  check('the escalation has an acknowledgement deadline',
    e1.body.ack_deadline_minutes > 0);

  const e2 = await call('POST', `/v1/soc/cases/${c.id}/escalate`, { body: {} });
  check('AC-05: escalation walks to the next tier', e2.body.tier === 2,
    String(e2.body.tier));
  check('tier 2 uses a different channel', e2.body.channel === 'pagerduty',
    e2.body.channel);

  const e3 = await call('POST', `/v1/soc/cases/${c.id}/escalate`, { body: {} });
  check('escalating past the top of the matrix is refused', e3.status === 409,
    String(e3.status));

  const audit = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='soc.case_escalated' order by seq desc limit 1`);
  check('the audit proves no single point of failure',
    audit[0].data.single_point_of_failure === false);

  let rejected = false;
  try {
    await raw(`insert into citadel.soc_escalation (tenant_id, severity, tier, members)
               values ('${tenant}','low',4, array['${ravi}']::uuid[])`);
  } catch (e) { rejected = /check/i.test(e.message); }
  check('BR-04: the database refuses a single-member tier', rejected);

  const team = await call('GET', '/v1/soc/team');
  check('the escalation matrix is reported', team.body.escalation_matrix.length >= 5);
  check('no configured tier is a single point of failure',
    team.body.escalation_matrix.every(t => !t.single_point_of_failure));
  check('workload is reported per owner', team.body.workload.length >= 1);
}

section('SOC-E-005 — closing requires a disposition');
{
  const list = await call('GET', '/v1/soc/cases?severity=high');
  const c = list.body.data[0];

  const bare = await call('POST', `/v1/soc/cases/${c.id}/close`, { body: {} });
  check('a close with no disposition is refused', bare.status === 400,
    String(bare.status));
  check('the refusal lists the valid options',
    /true_positive/.test(bare.body.detail ?? ''), bare.body.detail);

  const bogus = await call('POST', `/v1/soc/cases/${c.id}/close`,
    { body: { disposition: 'probably_fine' } });
  check('an invalid disposition is refused', bogus.status === 400);

  const ok = await call('POST', `/v1/soc/cases/${c.id}/close`,
    { body: { disposition: 'false_positive', note: 'admin-run script' } });
  check('a close with a disposition succeeds', ok.status === 201 || ok.status === 200,
    String(ok.status));
  check('the close reports whether the SLA held',
    typeof ok.body.sla_breached === 'boolean');

  const again = await call('POST', `/v1/soc/cases/${c.id}/close`,
    { body: { disposition: 'benign' } });
  check('a closed case cannot be closed twice', again.status === 409);

  let dbBlocked = false;
  try {
    await raw(`insert into citadel.soc_case
                 (tenant_id, reference, title, severity, state)
               values ('${tenant}','CASE-BAD','x','low','closed')`);
  } catch (e) { dbBlocked = /close_needs_disposition/.test(e.message); }
  check('the database itself refuses a closed case without a disposition', dbBlocked);
}

// ════════════════════════════════════════════════════════════ WEB CONTROL
section('WEB-BR-02 / AC-01 — one policy, on network and off');
{
  const p = await call('GET', '/v1/web/policy');
  check('a default policy is seeded', !!p.body.policy);
  check('rules are ordered', p.body.rules.length >= 10, String(p.body.rules.length));
  check('BR-02: every rule applies off-network',
    p.body.enforcement.identical === true);
  check('offline behaviour is last-known-good',
    p.body.enforcement.offline_behaviour === 'last_known_good');

  const onNet = await call('GET',
    '/v1/web/resolve?domain=login-microsoft-verify.com&off_network=false');
  const offNet = await call('GET',
    '/v1/web/resolve?domain=login-microsoft-verify.com&off_network=true');
  check('AC-01: the same decision on and off network',
    onNet.body.decision === offNet.body.decision, 
    `${onNet.body.decision} vs ${offNet.body.decision}`);
  check('AC-01: the same category on and off network',
    onNet.body.category === offNet.body.category);
  check('the phishing domain is blocked', onNet.body.decision === 'block');

  const newRule = await call('POST', '/v1/web/rules',
    { body: { domain: 'anon-relay.to', decision: 'block',
              reason: 'known anonymiser used in a download attempt' } });
  check('a rule can be added through the API', newRule.status === 201,
    String(newRule.status));
  check('a domain rule beats the category rule',
    (await call('GET', '/v1/web/resolve?domain=anon-relay.to')).body.matched_rule
      === newRule.body.id);

  const badRule = await call('POST', '/v1/web/rules',
    { body: { category_key: 'social', decision: 'allow', applies_off_network: false } });
  check('BR-02: an on-network-only rule is refused', badRule.status === 400,
    String(badRule.status));
  check('the refusal explains why',
    /identical on and off network/.test(badRule.body.detail ?? ''));
}

section('WEB-BR-03 / AC-03 — a block names its category and offers an appeal');
{
  const r = await call('GET', '/v1/web/resolve?domain=login-microsoft-verify.com');
  check('AC-03: the block page names the category',
    r.body.block_page.category === 'phishing', JSON.stringify(r.body.block_page));
  check('AC-03: the block page carries a reason', !!r.body.block_page.reason);
  check('AC-03: the block page offers an appeal link',
    /\/web\/appeals\/new\?domain=/.test(r.body.block_page.appeal_url ?? ''));

  const unknown = await call('GET', '/v1/web/resolve?domain=never-seen-before.test');
  check('WEB-E-001: an uncategorised site gets the configured default',
    unknown.body.decision === 'warn', unknown.body.decision);
  check('the reason says it is queued for classification',
    /queued for classification/.test(unknown.body.reason), unknown.body.reason);

  const req = await svc('POST', '/v1/web/requests',
    { hostname: 'SRV-APP-03', url: 'https://coinhive-proxy.net/miner.js',
      user_name: 'ACME\\priya', off_network: true });
  check('an agent-reported request is decided server-side',
    req.body.decision === 'block', req.body.decision);
  check('the response carries the block page', !!req.body.block_page);
  const ev = await raw(`select data, severity from citadel.audit_event
    where tenant_id='${tenant}' and action='web.request_blocked' order by seq desc limit 1`);
  check('the block is audited with its appeal route', !!ev[0].data.appeal_url);
  check('the audit records it happened off-network', ev[0].data.off_network === true);
}

section('WEB-BR-01 / AC-02 — TLS inspection excludes what it must');
{
  const bank = await call('GET', '/v1/web/resolve?domain=hdfcbank.com');
  check('AC-02: a finance site is never decrypted',
    bank.body.tls_inspected === false, String(bank.body.tls_inspected));
  check('the finance site is still allowed', bank.body.decision === 'allow');

  const health = await call('GET', '/v1/web/resolve?domain=apollohospitals.com');
  check('AC-02: a health site is never decrypted', health.body.tls_inspected === false);

  const gen = await call('GET', '/v1/web/resolve?domain=chat.openai.com');
  check('a non-excluded category is inspected', gen.body.tls_inspected === true);

  const denied = await call('PUT', '/v1/web/tls',
    { body: { enabled: true, excluded_categories: [] } });
  check('Security Officer is denied TLS configuration', denied.status === 403,
    String(denied.status));

  const strip = await call('PUT', '/v1/web/tls',
    { body: { enabled: true,
              excluded_categories: ['finance', 'health', 'government', 'legal', 'news'],
              justification: 'CHG-6200 exclude news on works-council advice' },
      token: SU });
  check('changing TLS scope is four-eyes', strip.status === 202, String(strip.status));

  // approve the change, then confirm the privacy floor still holds
  const ap = await raw(`select id from citadel.change_approval
    where tenant_id='${tenant}' and permission_key='web.tls.configure'
    order by created_at desc limit 1`);
  check('the TLS change queued an approval record', ap.length === 1);

  const direct = await call('PUT', '/v1/web/tls',
    { body: { enabled: true, excluded_categories: ['finance'] }, token: SU2 });
  check('BR-01: the privacy-sensitive floor cannot be removed',
    direct.status === 400, String(direct.status));
  check('the refusal names the categories that must stay excluded',
    /health/.test(direct.body.detail ?? ''), direct.body.detail);

  const bypass = await svc('POST', '/v1/web/requests',
    { hostname: 'SRV-APP-01', url: 'https://pinned.example/api',
      tls_bypass_reason: 'certificate pinning detected' });
  check('WEB-E-002: a decryption failure bypasses with a log',
    bypass.body.tls_inspected === false);
  const bev = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='web.tls_bypassed' order by seq desc limit 1`);
  check('the bypass is audited and the connection is not broken',
    bev[0].data.connection_broken === false);
}

section('WEB-FR-02 — policy by time of day');
{
  const tuesday10 = await raw(`select * from citadel.web_resolve('${tenant}','facebook.com',
    null, false, '2026-07-28 10:30:00+05:30'::timestamptz)`);
  const tuesday22 = await raw(`select * from citadel.web_resolve('${tenant}','facebook.com',
    null, false, '2026-07-28 22:30:00+05:30'::timestamptz)`);
  check('social media is blocked during working hours',
    tuesday10[0].out_decision === 'block', tuesday10[0].out_decision);
  check('the same site is allowed outside them',
    tuesday22[0].out_decision === 'allow', tuesday22[0].out_decision);
  check('the reason is carried through', !!tuesday10[0].out_reason);
}

section('WEB-BR-04 — appeals have a deadline and change the answer');
{
  const list = await call('GET', '/v1/web/appeals');
  check('the seeded appeal is open', list.body.count >= 1, String(list.body.count));
  check('appeals carry a one-business-day deadline',
    list.body.data.every(a => !!a.due_at));
  check('the appeal SLA is reported', Number(list.body.sla.open_appeals) >= 1);

  const raised = await call('POST', '/v1/web/appeals',
    { body: { domain: 'chat.openai.com', requested_category: 'business',
              justification: 'Used for approved code review under CHG-6001' } });
  check('an appeal can be raised through the API', raised.status === 201,
    String(raised.status));
  check('the appeal records the current category',
    raised.body.current_category === 'genai', raised.body.current_category);
  check('and states the one-business-day SLA',
    raised.body.sla === 'one business day');

  const a = list.body.data.find(x => x.domain === 'wetransfer.com');
  const before = await call('GET', '/v1/web/resolve?domain=wetransfer.com');
  check('before the appeal the site warns', before.body.decision === 'warn',
    before.body.decision);

  const dec = await call('POST', `/v1/web/appeals/${a.id}/decide`,
    { body: { approve: true, category: 'business', note: 'client delivery route' } });
  check('the appeal is approved', dec.body.state === 'approved');
  check('turnaround is measured', typeof dec.body.turnaround_hours === 'number');
  check('BR-04: the decision reports whether it met the one-day SLA',
    dec.body.within_sla === true);

  const after = await call('GET', '/v1/web/resolve?domain=wetransfer.com');
  check('after the appeal the category really changed',
    after.body.category === 'business', after.body.category);
  check('and the decision follows the new category',
    after.body.decision === 'allow', after.body.decision);

  const audit = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='web.category_overridden' order by seq desc limit 1`);
  check('the override records where it came from', audit[0].data.via === 'appeal');

  const again = await call('POST', `/v1/web/appeals/${a.id}/decide`,
    { body: { approve: false } });
  check('a decided appeal cannot be decided again', again.status === 409);
}

section('WEB-FR-07 — shadow IT');
{
  const s = await call('GET', '/v1/web/shadow-it');
  check('discovered applications listed', s.body.count >= 3, String(s.body.count));
  check('unsanctioned applications counted', s.body.unsanctioned >= 3);
  check('high-risk applications flagged', s.body.high_risk >= 1, String(s.body.high_risk));
  check('ranked by risk',
    Number(s.body.data[0].risk_score) >= Number(s.body.data[1].risk_score));
}

// ═══════════════════════════════════════════════════════ BROWSER SECURITY
section('BRW-BR-01 / AC-02 — credential reuse is detected on hashes alone');
{
  const salt = 'salt-priya';
  const digest = createHash('sha256').update(salt + 'CorporateP@ss1').digest('hex');

  const plain = await svc('POST', '/v1/browser/credential-check',
    { principal_id: priya, password: 'CorporateP@ss1', domain: 'evil.test' });
  check('BR-01: a plaintext password is refused outright', plain.status === 400,
    String(plain.status));
  check('the refusal says what it wants instead',
    /salted sha256 digest/.test(plain.body.detail ?? ''), plain.body.detail);

  const notHex = await svc('POST', '/v1/browser/credential-check',
    { principal_id: priya, hash: 'nonsense', domain: 'evil.test' });
  check('a non-digest hash is refused', notHex.status === 400);

  const reuse = await svc('POST', '/v1/browser/credential-check',
    { principal_id: priya, hash: digest, domain: 'login-microsoft-verify.com',
      hostname: 'SRV-APP-03', user_name: 'ACME\\priya',
      url: 'https://login-microsoft-verify.com/auth' });
  check('AC-02: reuse is detected by hash comparison',
    reuse.body.reuse_detected === true, JSON.stringify(reuse.body));
  check('the configured action is applied', reuse.body.action === 'block');
  check('AC-02: no plaintext was transmitted',
    reuse.body.plaintext_transmitted === false);
  check('BRW-E-004: a password reset is required',
    reuse.body.password_reset_required === true);

  const corporate = await svc('POST', '/v1/browser/credential-check',
    { principal_id: priya, hash: digest, domain: 'acme.co.in' });
  check('the same credential on a corporate site is not reuse',
    corporate.body.reuse_detected === false, JSON.stringify(corporate.body));
  check('the reason says why', /corporate site/.test(corporate.body.reason));

  const other = await svc('POST', '/v1/browser/credential-check',
    { principal_id: priya,
      hash: createHash('sha256').update('salt-priya' + 'personal123').digest('hex'),
      domain: 'evil.test' });
  check('a personal password is not corporate reuse',
    other.body.reuse_detected === false);

  const enrolPlain = await svc('POST', '/v1/browser/credentials',
    { principal_id: ravi, hash: 'x'.repeat(64), salt: 's', password: 'oops' });
  check('enrolment refuses any request carrying a password field',
    enrolPlain.status === 400, String(enrolPlain.status));

  const stored = await raw(`select hash, salt from citadel.browser_credential_hash
    where tenant_id='${tenant}' and principal_id='${priya}'`);
  check('only a digest is stored', /^[a-f0-9]{64}$/.test(stored[0].hash));

  const audit = await raw(`select severity, data from citadel.audit_event
    where tenant_id='${tenant}' and action='browser.credential_reuse'
    order by seq desc limit 1`);
  check('reuse is audited as critical', audit[0].severity === 'critical');
  check('the audit states plaintext never moved',
    audit[0].data.plaintext_transmitted === false);
}

section('BRW-BR-03 / AC-03 — extensions are allow-listed');
{
  const list = await call('GET', '/v1/browser/extensions');
  check('extension inventory returned', list.body.count === 4, String(list.body.count));
  check('BR-03: the mode is allow-list', list.body.mode === 'allowlist');
  check('unapproved extensions are blocked by default',
    list.body.unapproved_are_blocked === true);
  check('ranked by risk',
    Number(list.body.data[0].risk_score) >= Number(list.body.data[1].risk_score));

  const approved = await call('GET',
    '/v1/browser/extensions/check?extension_id=cjpalhdlnbpafiamejdnhcphjbkeiagm');
  check('an approved extension installs', approved.body.allowed === true);

  const pending = await call('GET',
    '/v1/browser/extensions/check?extension_id=ppmibgfeefcglejjlpeihfdimbkfbbnm');
  check('AC-03: a pending extension is blocked', pending.body.allowed === false,
    JSON.stringify(pending.body));
  check('the block explains the allow-list rule',
    /allow-list mode blocks by default/.test(pending.body.reason));
  check('BRW-E-002: an approval route is offered', !!pending.body.appeal_url);

  const never = await call('GET',
    '/v1/browser/extensions/check?extension_id=totally-unknown-extension');
  check('an unknown extension is blocked', never.body.allowed === false);
  check('its state is unreviewed', never.body.state === 'unreviewed');

  const pend = list.body.data.find(e => e.state === 'pending');
  const ok = await call('POST', `/v1/browser/extensions/${pend.id}/approve`,
    { body: { note: 'reviewed permissions, acceptable' } });
  check('an extension can be approved', ok.body.state === 'approved');
  const nowAllowed = await call('GET',
    '/v1/browser/extensions/check?extension_id=ppmibgfeefcglejjlpeihfdimbkfbbnm');
  check('approval takes effect immediately', nowAllowed.body.allowed === true);

  const audit = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='browser.extension_approved'
    order by seq desc limit 1`);
  check('approval records the permissions that were accepted',
    !!audit[0].data.permissions, JSON.stringify(audit[0].data.permissions));
}

section('BRW-BR-02 / BR-04 — blocks are explained, collection is disclosed');
{
  const a = await call('GET', '/v1/browser/activity');
  check('browser activity returned', a.body.count >= 4, String(a.body.count));
  check('BR-02: every recorded block carries a reason',
    a.body.all_blocks_have_reason === true);

  const blocked = a.body.data.find(x => x.kind === 'page_blocked');
  check('a blocked page offers an appeal route', !!blocked.appeal_url,
    blocked.appeal_url);

  const noReason = await svc('POST', '/v1/browser/events',
    { hostname: 'SRV-APP-01', kind: 'page_blocked', url: 'https://x.test/' });
  check('BR-02: an event with no reason is refused', noReason.status === 400,
    String(noReason.status));

  const page = await svc('POST', '/v1/browser/events',
    { hostname: 'SRV-APP-01', kind: 'page_blocked',
      url: 'https://secure-acme-portal.co/login',
      reason: 'Phishing page: impersonates the Acme staff portal' });
  check('a page block is recorded through the API', page.status === 201,
    String(page.status));

  const withReason = await svc('POST', '/v1/browser/events',
    { hostname: 'SRV-APP-01', kind: 'download_blocked',
      url: 'https://anon-relay.to/tool.exe',
      reason: 'Reputation 8/100', detail: { sha256: 'abc' } });
  check('an event with a reason is accepted', withReason.status === 201);
  check('an appeal url is generated from the domain',
    /anon-relay\.to/.test(withReason.body.appeal_url ?? ''));

  const pol = await call('GET', '/v1/browser/policy');
  check('BR-01: the policy states the comparison method',
    /no plaintext is transmitted/.test(pol.body.credential_protection_method));
  check('BR-04: the policy enumerates exactly what is collected',
    pol.body.data_collected.length === 4, JSON.stringify(pol.body.data_collected));
  check('BR-04: browsing history is not among it',
    !pol.body.data_collected.some(d => /history/i.test(d)));
  check('the collection notice is user-facing text',
    /not collected/.test(pol.body.collection_notice));
}

section('BRW-E-003 — isolation failure fails closed for high-risk content');
{
  const highRisk = await call('POST', '/v1/browser/isolate',
    { body: { url: 'https://anon-relay.to/whatever' } });
  check('a high-risk isolation request fails closed', highRisk.status === 503,
    String(highRisk.status));
  check('it says the service is unavailable', highRisk.body.available === false);
  check('the decision is to block', highRisk.body.decision === 'block');
  check('the reason is honest about why',
    /failing closed/.test(highRisk.body.reason), highRisk.body.reason);

  const lowRisk = await call('POST', '/v1/browser/isolate',
    { body: { url: 'https://thehindu.com/news' } });
  check('a low-risk request proceeds with a warning', lowRisk.status === 200,
    String(lowRisk.status));
  check('and is honest that isolation did not happen',
    lowRisk.body.isolated === false);
}

// ═══════════════════════════════════════════════════════════ CROSS-CUTTING
section('Phase 4 — audit coverage');
{
  const ev = await call('GET', '/v1/audit/events?limit=600');
  const actions = new Set(ev.body.data.map(e => e.action));
  const required = [
    'soar.playbook_created', 'soar.playbook_versioned', 'soar.playbook_enabled',
    'soar.execution_started', 'soar.execution_completed', 'soar.execution_failed',
    'soar.step_executed', 'soar.approval_requested', 'soar.approval_granted',
    'soar.approval_expired', 'soar.dryrun_executed',
    'soc.case_created', 'soc.case_assigned', 'soc.case_note_added',
    'soc.case_escalated', 'soc.case_closed', 'soc.sla_warning', 'soc.sla_breached',
    'soc.handover_initiated', 'soc.handover_accepted',
    'browser.credential_reuse', 'browser.extension_approved',
    'browser.page_blocked', 'browser.download_blocked',
    'web.request_blocked', 'web.category_appealed', 'web.category_overridden',
    'web.tls_bypassed', 'web.policy_changed',
    'admin.permission_denied'
  ];
  for (const a of required) check(`${a} audited`, actions.has(a));

  const v = await call('GET', '/v1/audit/verify');
  check('audit chain intact after Phase 4 activity', v.body.ok === true,
    JSON.stringify(v.body));
}

section('Phase 4 — tenant isolation for new tables');
{
  const nova = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  for (const [name, path] of [
    ['SOAR playbooks', '/v1/soar/playbooks'],
    ['SOAR executions', '/v1/soar/executions'],
    ['SOC cases', '/v1/soc/cases'],
    ['web activity', '/v1/web/activity'],
    ['web appeals', '/v1/web/appeals'],
    ['browser extensions', '/v1/browser/extensions'],
    ['browser activity', '/v1/browser/activity'],
    ['shadow IT', '/v1/web/shadow-it']
  ]) {
    const r = await call('GET', path, { tenantId: nova });
    const n = r.body.count ?? r.body.data?.length ?? 0;
    check(`Nova context sees zero Acme ${name}`, n === 0, String(n));
  }

  const pol = await call('GET', '/v1/web/policy', { tenantId: nova });
  check('Nova sees no Acme web policy', pol.body.policy === null);

  const resolve = await call('GET', '/v1/web/resolve?domain=login-microsoft-verify.com',
    { tenantId: nova });
  check('Nova falls back to allow with no policy of its own',
    resolve.body.decision === 'allow', resolve.body.decision);
  check('and says so plainly',
    /no web policy configured/.test(resolve.body.reason), resolve.body.reason);
}

section('Phase 4 — the action library is shared, not copied');
{
  const acme = await call('GET', '/v1/soar/actions');
  const nova = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  const other = await call('GET', '/v1/soar/actions', { tenantId: nova });
  check('builtin actions are visible to every tenant',
    other.body.count === acme.body.count, `${other.body.count} vs ${acme.body.count}`);
  check('the platform holds one action library, not one per tenant',
    (await raw(`select count(*)::int n from citadel.soar_action where builtin`))[0].n
      === acme.body.count);
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
