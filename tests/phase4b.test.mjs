/**
 * Phase 4 completion tests — custom action sandbox, schedule and webhook
 * triggers, on-call rotation, URL classification at scale.
 */
import { createHash, createHmac } from 'node:crypto';
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
import { lint, runSandbox } from '../packages/api/src/lib/sandbox.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'phase4b-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8803;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
for (const upn of ['root6@acme.co.in', 'root7@acme.co.in']) {
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
             values ('${tenant}','user','${upn}','${upn}','{}')`);
  await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
             values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='Super Admin'),
                     (select id from citadel.principal where upn='${upn}'),'tenant')`);
}
const SU = 'dev:root6@acme.co.in';
const SU2 = 'dev:root7@acme.co.in';

async function call(method, path, { body, token = 'dev:ravi.menon@acme.co.in',
                                    tenantId = tenant, headers = {}, rawText } = {}) {
  const res = await fetch(BASE + path, {
    method,
    headers: { authorization: `Bearer ${token}`, 'x-tenant-id': tenantId ?? '',
               'content-type': 'application/json', ...headers },
    body: rawText !== undefined ? rawText : (body ? JSON.stringify(body) : undefined)
  });
  const t = await res.text();
  let json; try { json = t ? JSON.parse(t) : null; } catch { json = { raw: t }; }
  return { status: res.status, body: json };
}
const svc = (m, p, b) => call(m, p, { body: b, token: 'phase4b-service-token' });

const priya = (await raw(`select id from citadel.principal where upn='priya.nair@acme.co.in'`))[0].id;
const ravi  = (await raw(`select id from citadel.principal where upn='ravi.menon@acme.co.in'`))[0].id;

// ═══════════════════════════════════════════════════ CUSTOM ACTION SANDBOX
section('SOR-FR-10 — the sandbox refuses the obvious escapes statically');
{
  check('require is refused',
    lint('const f=require("fs"); function handler(){}').problems
      .some(p => /require/.test(p)));
  check('process is refused',
    lint('function handler(){return process.env}').problems
      .some(p => /process/.test(p)));
  check('constructor chaining is refused',
    lint('function handler(){return "".constructor.constructor("return 1")()}')
      .problems.some(p => /constructor/.test(p)));
  check('dynamic import is refused',
    lint('function handler(){return import("fs")}').problems
      .some(p => /import/.test(p)));
  check('fetch is refused',
    lint('function handler(){return fetch("http://x")}').problems
      .some(p => /fetch/.test(p)));
  check('source without a handler is refused',
    lint('const x = 1;').problems.some(p => /handler/.test(p)));
  check('an oversized source is refused',
    lint('function handler(){}//' + 'x'.repeat(70000)).problems
      .some(p => /64 KB/.test(p)));
  check('a clean source passes',
    lint('function handler(input){ return { n: input.a + 1 }; }').ok);
}

section('SOR-FR-10 — the sandbox enforces its caps at runtime');
{
  const okRun = runSandbox('function handler(input){return {n:input.a+1}}', { a: 41 });
  check('a well-behaved action returns its output', okRun.outcome === 'ok'
    && okRun.output.n === 42, JSON.stringify(okRun));

  const loop = runSandbox('function handler(){ while(true){} }', {}, { maxMs: 200 });
  check('an infinite loop is interrupted', loop.outcome === 'timeout',
    JSON.stringify(loop));
  check('the timeout is enforced close to the cap', loop.duration_ms < 2000,
    String(loop.duration_ms));

  const big = runSandbox('function handler(){return {s:"x".repeat(200000)}}',
    {}, { maxOutputBytes: 1024 });
  check('oversized output is refused', big.outcome === 'oversize', big.outcome);

  const esc = runSandbox('function handler(){ return this.constructor; }', {});
  check('the host realm is not reachable', esc.outcome === 'error', esc.outcome);

  const helpers = runSandbox(
    'function handler(i,h){ return { d: h.sha256(i.s), u: h.parseUrl(i.u) }; }',
    { s: 'abc', u: 'https://evil.test/a?b=1' });
  check('the helper surface works', helpers.outcome === 'ok'
    && helpers.output.u.host === 'evil.test', JSON.stringify(helpers.output));
  check('the digest helper is a real sha256',
    helpers.output.d === createHash('sha256').update('abc').digest('hex'));

  const cyclic = runSandbox(
    'function handler(){ const a={}; a.self=a; return a; }', {});
  check('a non-serialisable return is caught, not thrown into the engine',
    cyclic.outcome === 'error', cyclic.outcome);
}

section('SOR-FR-10 — registration, separation of duties, immutability');
{
  const reg = await call('POST', '/v1/soar/actions',
    { body: { key: 'custom.risk_score', category: 'enrich',
              description: 'weighted risk from enrichment output',
              sandbox_ref: 'vm://acme/risk',
              justification: 'CHG-7001 tenant scoring' }, token: SU });
  check('custom action registration is four-eyes', reg.status === 202,
    String(reg.status));

  // approve it the way the platform does, then create the action directly
  await raw(`insert into citadel.soar_action
               (key, category, description, destructive, reversible,
                builtin, tenant_id, sandbox_ref, created_by)
             values ('custom.risk_score','enrich','weighted risk',
                     false,true,false,'${tenant}','vm://acme/risk','${ravi}')`);

  const src = await call('POST', '/v1/soar/actions/custom.risk_score/source',
    { body: { source:
        'function handler(input){ const s = (input.score||0); ' +
        'return { band: s >= 80 ? "high" : s >= 40 ? "medium" : "low", score: s }; }' },
      token: SU });
  check('a source revision publishes', src.status === 201,
    JSON.stringify(src.body).slice(0, 200));
  check('revision 1 is issued', src.body.revision === 1);
  check('the source hash is recorded', /^[a-f0-9]{64}$/.test(src.body.source_hash ?? ''));
  check('a new revision is inactive until activated', src.body.active === false);

  const bad = await call('POST', '/v1/soar/actions/custom.risk_score/source',
    { body: { source: 'function handler(){ return require("fs"); }' }, token: SU });
  check('a source that references require is refused at publish',
    bad.status === 400, String(bad.status));

  const selfAct = await call('POST', `/v1/soar/sandbox/${src.body.id}/activate`,
    { body: {}, token: SU });
  check('the author may not activate their own code', selfAct.status === 403,
    String(selfAct.status));
  check('the refusal says why',
    /may not activate their own code/.test(selfAct.body.detail ?? ''));

  const act = await call('POST', `/v1/soar/sandbox/${src.body.id}/activate`,
    { body: {}, token: SU2 });
  check('a second principal can activate it', act.status === 201 || act.status === 200,
    String(act.status));
  check('activation pins the source hash',
    act.body.source_hash === src.body.source_hash);

  const audit = await raw(`select severity, data from citadel.audit_event
    where tenant_id='${tenant}' and action='soar.sandbox_activated'
    order by seq desc limit 1`);
  check('activation is audited as critical', audit[0].severity === 'critical');
  check('the audit pins the hash that was approved',
    audit[0].data.source_hash === src.body.source_hash);

  let immutable = false;
  try {
    await raw(`update citadel.soar_sandbox_source
                 set source='function handler(){return "swapped"}'
               where id='${src.body.id}'`);
  } catch (e) { immutable = /immutable/.test(e.message); }
  check('published source cannot be swapped after approval', immutable);

  const test = await call('POST', `/v1/soar/sandbox/${src.body.id}/test`,
    { body: { input: { score: 91 } } });
  check('a revision can be tested against sample input', test.body.outcome === 'ok');
  check('the test returns the computed output', test.body.output.band === 'high',
    JSON.stringify(test.body.output));
  check('the response is honest about what vm is',
    /not a determined attacker/.test(test.body.sandbox));

  // only one revision may be active
  const src2 = await call('POST', '/v1/soar/actions/custom.risk_score/source',
    { body: { source: 'function handler(input){ return { band: "v2" }; }' },
      token: SU });
  await call('POST', `/v1/soar/sandbox/${src2.body.id}/activate`,
    { body: {}, token: SU2 });
  const active = await raw(`select count(*)::int n from citadel.soar_sandbox_source
    where action_key='custom.risk_score' and active`);
  check('exactly one revision is ever active', active[0].n === 1, String(active[0].n));
}

section('SOR-FR-10 — a custom action runs inside a real playbook');
{
  const pb = await call('POST', '/v1/soar/playbooks', {
    body: { name: 'Custom Scoring', definition: [
      { id: 'score', action: 'custom.risk_score', input: { score: 91 } }
    ] } });
  check('a playbook may use a custom action', pb.status === 201,
    JSON.stringify(pb.body).slice(0, 160));
  await call('POST', `/v1/soar/playbooks/${pb.body.id}/enable`, { body: {}, token: SU });

  const run = await call('POST', `/v1/soar/playbooks/${pb.body.id}/execute`, { body: {} });
  check('the execution succeeds', run.body.state === 'succeeded',
    JSON.stringify(run.body.failure ?? {}).slice(0, 200));
  check('the active revision produced the output',
    run.body.steps[0].output.band === 'v2', JSON.stringify(run.body.steps[0].output));

  const runs = await raw(`select outcome, execution_id from citadel.soar_sandbox_run
    where execution_id='${run.body.execution_id}'`);
  check('the sandbox run is recorded against the execution',
    runs.length === 1 && runs[0].outcome === 'ok', JSON.stringify(runs));

  // a runaway custom action must fail the step, not hang the API
  await raw(`update citadel.soar_sandbox_source set active=false
              where action_key='custom.risk_score'`);
  await raw(`insert into citadel.soar_sandbox_source
               (tenant_id, action_key, revision, source, source_hash, max_ms,
                active, created_by, approved_by)
             values ('${tenant}','custom.risk_score',99,
               'function handler(){ while(true){} }',
               repeat('a',64), 300, true, '${ravi}', '${priya}')`);
  const t0 = Date.now();
  const hang = await call('POST', `/v1/soar/playbooks/${pb.body.id}/execute`, { body: {} });
  const elapsed = Date.now() - t0;
  check('a runaway custom action fails the execution', hang.body.state === 'failed',
    hang.body.state);
  check('the failure names the timeout',
    /timeout/.test(hang.body.failure?.message ?? ''), hang.body.failure?.message);
  check('the API is not held hostage by it', elapsed < 5000, `${elapsed}ms`);
  const to = await raw(`select outcome from citadel.soar_sandbox_run
    order by id desc limit 1`);
  check('the timeout is recorded', to[0].outcome === 'timeout', to[0].outcome);
}

// ═════════════════════════════════════════════════════════════ SCHEDULES
section('SOR-FR-08 — schedules fire, respect windows and never stack up');
{
  const list = await call('GET', '/v1/soar/schedules');
  check('seeded schedules present', list.body.count >= 2, String(list.body.count));
  check('a due schedule is visible as due', list.body.due >= 1, String(list.body.due));

  const before = await raw(`select count(*)::int n from citadel.soar_execution
    where tenant_id='${tenant}' and trigger_on='schedule'`);

  const fired = await svc('POST', '/v1/soar/schedules/run-due', {});
  check('the dispatcher fires due schedules', fired.body.fired >= 1,
    JSON.stringify(fired.body).slice(0, 200));

  const after = await raw(`select count(*)::int n, min(trigger_on::text) k
    from citadel.soar_execution
    where tenant_id='${tenant}' and trigger_on='schedule'`);
  check('a scheduled execution really was created',
    after[0].n > before[0].n, `${before[0].n} → ${after[0].n}`);
  check('it is tagged as schedule-triggered', after[0].k === 'schedule');

  const adv = await raw(`select next_run_at > now() nx, runs from citadel.soar_schedule
    where tenant_id='${tenant}' and name='Hourly phishing sweep'`);
  check('the schedule advanced past now', adv[0].nx === true);
  check('the run counter incremented', Number(adv[0].runs) >= 1, String(adv[0].runs));

  const again = await svc('POST', '/v1/soar/schedules/run-due', {});
  check('a schedule that just ran is no longer due', again.body.fired === 0,
    JSON.stringify(again.body));

  // concurrency: park an execution, force the schedule due, confirm the skip
  const pbid = (await raw(`select playbook_id from citadel.soar_schedule
    where tenant_id='${tenant}' and name='Hourly phishing sweep'`))[0].playbook_id;
  const v = (await raw(`select current_version from citadel.soar_playbook where id='${pbid}'`))[0].current_version;
  await raw(`insert into citadel.soar_execution
               (tenant_id, playbook_id, version, state, trigger_on)
             values ('${tenant}','${pbid}',${v},'running','manual')`);
  await raw(`update citadel.soar_schedule set next_run_at = now() - interval '1 minute'
              where tenant_id='${tenant}' and name='Hourly phishing sweep'`);

  const skipped = await svc('POST', '/v1/soar/schedules/run-due', {});
  check('a schedule whose playbook is in flight is skipped',
    skipped.body.skipped >= 1, JSON.stringify(skipped.body));
  const sk = await raw(`select skips from citadel.soar_schedule
    where tenant_id='${tenant}' and name='Hourly phishing sweep'`);
  check('the skip is counted', Number(sk[0].skips) >= 1, String(sk[0].skips));
  const skev = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='soar.schedule_skipped'
    order by seq desc limit 1`);
  check('the skip is audited with its reason',
    /still in flight/.test(skev[0].data.reason), skev[0].data.reason);
  check('the schedule still advanced rather than falling behind',
    (await raw(`select next_run_at > now() nx from citadel.soar_schedule
                 where tenant_id='${tenant}' and name='Hourly phishing sweep'`))[0].nx === true);

  // the working-hours window is honoured
  await raw(`update citadel.soar_schedule
               set next_run_at = '2026-07-28 00:00:00+00'
             where tenant_id='${tenant}' and name='Working-hours sweep'`);
  const wh = await raw(`select * from citadel.soar_due_schedules(
    '2026-07-28 03:00:00+00'::timestamptz) where name='Working-hours sweep'`);
  check('a windowed schedule does not fire outside its window',
    wh.length === 0, String(wh.length));
  const wh2 = await raw(`select * from citadel.soar_due_schedules(
    '2026-07-28 06:00:00+00'::timestamptz) where name='Working-hours sweep'`);
  check('and does fire inside it (11:30 IST on a Tuesday)',
    wh2.length === 1, String(wh2.length));

  const created = await call('POST', '/v1/soar/schedules',
    { body: { playbook_id: pbid, name: 'Test schedule', every_minutes: 15 } });
  check('a schedule can be created through the API', created.status === 201);
  check('the first run is one interval away, not immediate',
    new Date(created.body.next_run_at) > new Date());
}

// ══════════════════════════════════════════════════════════════ WEBHOOKS
section('SOR-FR-08 — webhooks authenticate by HMAC over the raw body');
{
  const made = await call('POST', '/v1/soar/webhooks',
    { body: { playbook_id:
        (await raw(`select id from citadel.soar_playbook
                     where tenant_id='${tenant}' and name='Phishing Triage'`))[0].id,
              name: 'SIEM forwarder' } });
  check('a webhook can be created', made.status === 201,
    JSON.stringify(made.body).slice(0, 160));
  check('the secret is returned exactly once', /^[a-f0-9]{64}$/.test(made.body.secret ?? ''));
  check('the response warns it is not recoverable',
    /shown once/.test(made.body.warning ?? ''));

  const stored = await raw(`select secret_hash from citadel.soar_webhook
    where id='${made.body.id}'`);
  check('only the digest is stored',
    stored[0].secret_hash === createHash('sha256').update(made.body.secret).digest('hex'));
  check('the plaintext secret is nowhere in the row',
    stored[0].secret_hash !== made.body.secret);

  const payload = JSON.stringify({ signal: { ip: '89.64.12.7', domain: 'hook.test' },
                                   incident: { user: 'administrator', title: 'Hook' } });
  const secretHash = stored[0].secret_hash;
  const sig = 'sha256=' + createHmac('sha256', secretHash).update(payload).digest('hex');

  const unsigned = await fetch(`${BASE}/hooks/v1/${made.body.id}`,
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: payload });
  check('an unsigned call is rejected', unsigned.status === 401, String(unsigned.status));

  const wrong = await fetch(`${BASE}/hooks/v1/${made.body.id}`,
    { method: 'POST',
      headers: { 'content-type': 'application/json',
                 'x-citadel-signature': 'sha256=' + 'f'.repeat(64) },
      body: payload });
  check('a bad signature is rejected', wrong.status === 401, String(wrong.status));

  const good = await fetch(`${BASE}/hooks/v1/${made.body.id}`,
    { method: 'POST',
      headers: { 'content-type': 'application/json', 'x-citadel-signature': sig },
      body: payload });
  const goodBody = await good.json();
  check('a correctly signed call is accepted', good.status === 202,
    `${good.status} ${JSON.stringify(goodBody).slice(0, 160)}`);
  check('it starts an execution', !!goodBody.execution_id);

  const ex = await raw(`select trigger_on::text k from citadel.soar_execution
    where id='${goodBody.execution_id}'`);
  check('the execution is tagged webhook-triggered', ex[0].k === 'webhook');

  // tamper with the body, keep the signature
  const tampered = await fetch(`${BASE}/hooks/v1/${made.body.id}`,
    { method: 'POST',
      headers: { 'content-type': 'application/json', 'x-citadel-signature': sig },
      body: payload.replace('hook.test', 'attacker.test') });
  check('a modified body invalidates the signature', tampered.status === 401,
    String(tampered.status));

  const calls = await raw(`select outcome, count(*)::int n from citadel.soar_webhook_call
    where webhook_id='${made.body.id}' group by outcome order by outcome`);
  check('every call outcome is recorded',
    calls.some(c => c.outcome === 'accepted') &&
    calls.some(c => c.outcome === 'bad_signature'), JSON.stringify(calls));

  const rej = await raw(`select rejected from citadel.soar_webhook where id='${made.body.id}'`);
  check('rejections are counted on the webhook', Number(rej[0].rejected) === 3,
    String(rej[0].rejected));

  const audit = await raw(`select severity from citadel.audit_event
    where tenant_id='${tenant}' and action='soar.webhook_rejected'
    order by seq desc limit 1`);
  check('rejections are audited', audit[0]?.severity === 'warning');

  // rate limiting
  await raw(`update citadel.soar_webhook set rate_limit_per_hour=1
              where id='${made.body.id}'`);
  const limited = await fetch(`${BASE}/hooks/v1/${made.body.id}`,
    { method: 'POST',
      headers: { 'content-type': 'application/json', 'x-citadel-signature': sig },
      body: payload });
  check('an internet-facing trigger is rate limited', limited.status === 429,
    String(limited.status));

  // a disabled webhook fires nothing
  await raw(`update citadel.soar_webhook set enabled=false, rate_limit_per_hour=60
              where id='${made.body.id}'`);
  const off = await fetch(`${BASE}/hooks/v1/${made.body.id}`,
    { method: 'POST',
      headers: { 'content-type': 'application/json', 'x-citadel-signature': sig },
      body: payload });
  check('a disabled webhook is refused', off.status === 403, String(off.status));

  const missing = await fetch(`${BASE}/hooks/v1/00000000-0000-0000-0000-000000000000`,
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  check('an unknown webhook id is a 404, not a 500', missing.status === 404,
    String(missing.status));
}

// ═══════════════════════════════════════════════════════ ON-CALL ROTATION
section('SOC-FR-04 — the escalation matrix now knows who is awake');
{
  const oc = await call('GET', '/v1/soc/oncall');
  check('the seeded rotation is present', oc.body.count >= 1, String(oc.body.count));
  check('someone currently holds the pager', !!oc.body.data[0].current,
    JSON.stringify(oc.body.data[0].current));
  check('the current holder came from the ring, not a guess',
    oc.body.data[0].current.via === 'rotation', oc.body.data[0].current?.via);
  check('the shift has a start and an end',
    !!oc.body.data[0].current.shift_started && !!oc.body.data[0].current.shift_ends);
  check('the next holder is a different person',
    oc.body.data[0].next.principal_id !== oc.body.data[0].current.principal_id,
    `${oc.body.data[0].current.principal_id} vs ${oc.body.data[0].next.principal_id}`);

  const rot = oc.body.data[0].id;
  // the ring is arithmetic: three shifts on gives the same person back
  const a = await raw(`select principal_id from citadel.soc_oncall_at('${rot}')`);
  const b = await raw(`select principal_id from citadel.soc_oncall_at('${rot}',
    now() + interval '48 hours')`);
  check('the ring returns to the same person after a full cycle',
    a[0].principal_id === b[0].principal_id);
  const c = await raw(`select principal_id from citadel.soc_oncall_at('${rot}',
    now() + interval '24 hours')`);
  check('and hands over to the other member mid-cycle',
    c[0].principal_id !== a[0].principal_id);

  // escalation now resolves to a person on shift
  const target = await call('GET', '/v1/soc/escalation/target?severity=critical&tier=1');
  check('escalation resolves through the rotation',
    target.body.resolved_by === 'rotation', target.body.resolved_by);
  check('exactly one person is paged, not the whole tier',
    target.body.targets.length === 1, String(target.body.targets.length));
  check('and it is the person actually on shift',
    target.body.targets[0].principal_id === a[0].principal_id);

  // a tier with no rotation still notifies everyone, as in Phase 4
  const medium = await call('GET', '/v1/soc/escalation/target?severity=medium&tier=1');
  check('a tier without a rotation falls back to the whole list',
    medium.body.resolved_by === 'tier_list', medium.body.resolved_by);
  check('the fallback still names more than one person',
    medium.body.targets.length >= 2, String(medium.body.targets.length));

  // overrides win, because rotations never survive illness
  const onCallNow = a[0].principal_id;
  const other = onCallNow === priya ? ravi : priya;
  const ov = await call('POST', '/v1/soc/oncall/overrides',
    { body: { rotation_id: rot, principal_id: other,
              starts_at: new Date(Date.now() - 3600e3).toISOString(),
              ends_at: new Date(Date.now() + 3600e3).toISOString(),
              reason: 'primary is on sick leave' } });
  check('an override can be recorded', ov.status === 201, String(ov.status));

  const nowOverridden = await call('GET', '/v1/soc/escalation/target?severity=critical&tier=1');
  check('the override wins over the ring',
    nowOverridden.body.targets[0].principal_id === other,
    nowOverridden.body.targets[0]?.principal_id);
  check('and says it came from an override',
    nowOverridden.body.resolved_by === 'override', nowOverridden.body.resolved_by);

  const afterWindow = await raw(`select principal_id, via from citadel.soc_oncall_at('${rot}',
    now() + interval '4 hours')`);
  check('the override expires and the ring resumes',
    afterWindow[0].via === 'rotation', afterWindow[0].via);

  const madeRot = await call('POST', '/v1/soc/oncall/rotations',
    { body: { name: 'Secondary on-call', members: [ravi, priya], shift_hours: 12 } });
  check('a rotation can be created through the API', madeRot.status === 201,
    String(madeRot.status));
  check('its shift length is honoured', madeRot.body.shift_hours === 12);

  const single = await call('POST', '/v1/soc/oncall/rotations',
    { body: { name: 'Solo', members: [ravi] } });
  check('a rotation of one is refused', single.status === 400, String(single.status));
  check('the refusal names the reason',
    /single point of failure/.test(single.body.detail ?? ''));
}

// ══════════════════════════════════════════════════ URL CLASSIFICATION
section('WEB-FR-01 — classification at scale, with the reasoning shown');
{
  const cov = await call('GET', '/v1/web/coverage');
  check('the curated set is now substantial', Number(cov.body.curated_domains) >= 90,
    String(cov.body.curated_domains));
  check('classifier rules are loaded', Number(cov.body.classifier_rules) >= 30,
    String(cov.body.classifier_rules));

  const curated = await call('GET', '/v1/web/classify?domain=hdfcbank.com');
  check('a curated domain reports full confidence',
    curated.body.confidence === 100 && curated.body.via === 'curated',
    JSON.stringify(curated.body));
  check('and is not marked a guess', curated.body.is_guess === false);

  const parent = await call('GET', '/v1/web/classify?domain=mail.acme.co.in');
  check('a subdomain inherits from its parent',
    parent.body.category === 'corporate', JSON.stringify(parent.body));
  check('inheritance is marked as a guess with reduced confidence',
    parent.body.is_guess === true && parent.body.confidence < 100,
    String(parent.body.confidence));

  const heur = await call('GET', '/v1/web/classify?domain=xmrpool.example');
  check('a heuristic catches a mining pool',
    heur.body.category === 'cryptomining', JSON.stringify(heur.body));
  check('the rule that fired is named',
    /heuristic:keyword:xmrpool/.test(heur.body.via), heur.body.via);

  const brand = await call('GET',
    '/v1/web/classify?domain=login-microsoft-verify-secure.tk');
  check('brand plus credential verb is caught as phishing',
    brand.body.category === 'phishing', JSON.stringify(brand.body));

  const tld = await call('GET', '/v1/web/classify?domain=uidai.gov.in');
  check('a government TLD is classified', tld.body.category === 'government');
  const govResolve = await call('GET', '/v1/web/resolve?domain=uidai.gov.in');
  check('and inherits the privacy-sensitive exclusion',
    govResolve.body.tls_inspected === false, String(govResolve.body.tls_inspected));

  const unknown = await call('GET', '/v1/web/classify?domain=zzz-nothing-here.test');
  check('a genuinely unknown domain says so',
    unknown.body.category === null && unknown.body.via === 'unknown',
    JSON.stringify(unknown.body));

  // heuristics feed the live decision path
  const decided = await call('GET', '/v1/web/resolve?domain=cryptoloot.pro');
  check('the classifier drives the real policy decision',
    decided.body.decision === 'block' && decided.body.category === 'cryptomining',
    JSON.stringify(decided.body));
}

section('WEB-E-001 — unknowns become a ranked, actionable queue');
{
  for (let i = 0; i < 3; i++) {
    await svc('POST', '/v1/web/requests',
      { hostname: 'SRV-APP-01', url: 'https://mystery-vendor.test/api',
        user_name: 'ACME\\ravi' });
  }
  await svc('POST', '/v1/web/requests',
    { hostname: 'SRV-APP-01', url: 'https://another-unknown.test/x' });

  const queue = await call('GET', '/v1/web/classification-queue');
  check('unknown domains are queued', queue.body.count >= 2, String(queue.body.count));
  const top = queue.body.data.find(d => d.domain === 'mystery-vendor.test');
  check('repeat hits are counted', Number(top.hits) === 3, String(top?.hits));
  check('the queue is ranked by hits',
    Number(queue.body.data[0].hits) >= Number(queue.body.data[1].hits));
  check('each entry carries the classifier suggestion',
    'suggested_via' in queue.body.data[0]);

  const cov = await call('GET', '/v1/web/coverage');
  check('coverage is reported as a percentage', cov.body.coverage_pct !== null,
    String(cov.body.coverage_pct));
  check('the top unknowns are surfaced',
    Array.isArray(cov.body.top_unknown) && cov.body.top_unknown.length >= 1);

  const imported = await call('POST', '/v1/web/feed/import',
    { body: { entries: [
        { domain: 'mystery-vendor.test', category: 'business', confidence: 95 },
        { domain: 'another-unknown.test', category: 'business' },
        { domain: 'bad-entry.test', category: 'no-such-category' },
        { domain: null, category: 'business' }
      ] } });
  check('a feed imports', imported.body.imported === 2,
    JSON.stringify(imported.body));
  check('entries naming an unknown category are rejected, not guessed',
    imported.body.rejected === 2, String(imported.body.rejected));

  const after = await call('GET', '/v1/web/classification-queue');
  check('importing resolves the queued domains',
    !after.body.data.some(d => d.domain === 'mystery-vendor.test'),
    JSON.stringify(after.body.data.map(d => d.domain)));

  const now = await call('GET', '/v1/web/resolve?domain=mystery-vendor.test');
  check('the imported domain now resolves as curated',
    now.body.category === 'business', JSON.stringify(now.body));
  check('and is no longer warned on', now.body.decision === 'allow',
    now.body.decision);

  const dup = await call('POST', '/v1/web/feed/import',
    { body: { entries: [{ domain: 'mystery-vendor.test', category: 'business' }] } });
  check('re-importing counts as an update, not a duplicate',
    dup.body.updated === 1 && dup.body.imported === 0, JSON.stringify(dup.body));
}

// ═══════════════════════════════════════════════════════════ CROSS-CUTTING
section('Phase 4 completion — audit and isolation');
{
  const ev = await call('GET', '/v1/audit/events?limit=600');
  const actions = new Set(ev.body.data.map(e => e.action));
  for (const a of ['soar.sandbox_source_published', 'soar.sandbox_activated',
                   'soar.schedule_fired', 'soar.schedule_skipped',
                   'soar.webhook_created', 'soar.webhook_fired',
                   'soar.webhook_rejected', 'soc.rotation_created',
                   'soc.oncall_override_created', 'web.feed_imported'])
    check(`${a} audited`, actions.has(a));

  const v = await call('GET', '/v1/audit/verify');
  check('audit chain intact', v.body.ok === true, JSON.stringify(v.body));

  const nova = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  for (const [name, path] of [
    ['schedules', '/v1/soar/schedules'],
    ['webhooks', '/v1/soar/webhooks'],
    ['rotations', '/v1/soc/oncall'],
    ['classification queue', '/v1/web/classification-queue']
  ]) {
    const r = await call('GET', path, { tenantId: nova });
    const n = r.body.count ?? r.body.data?.length ?? 0;
    check(`Nova sees zero Acme ${name}`, n === 0, String(n));
  }

  // the global classifier is shared; tenant curation is not
  const novaClass = await call('GET', '/v1/web/classify?domain=xmrpool.example',
    { tenantId: nova });
  check('global classifier rules serve every tenant',
    novaClass.body.category === 'cryptomining');
  const novaCorp = await call('GET', '/v1/web/classify?domain=mail.acme.co.in',
    { tenantId: nova });
  check("one tenant's curation does not leak to another",
    novaCorp.body.category !== 'corporate', String(novaCorp.body.category));
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
