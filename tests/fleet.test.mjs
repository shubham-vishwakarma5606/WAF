/**
 * Agent Fleet acceptance tests.
 *
 * ── The defect these exist for ────────────────────────────────────────────
 *
 * Before migration 20260729002600, `POST /v1/agent/enroll` inserted a host,
 * returned 201, and nothing created the matching `endpoint_state` row. Every
 * inventory read goes through `v_endpoint_posture`, which INNER JOINs
 * `endpoint_state` — so a freshly installed agent was invisible in the
 * console, absent from `GET /v1/endpoints`, and uncounted by the dashboard.
 *
 * Measured before the fix:
 *     enroll NEW-LAPTOP-07 → 201 · host rows 6 · posture view 5 · endpoints 5
 *
 * It did not error. The operator saw a clean list of five healthy machines
 * with no way to know a sixth existed. In an inventory system that is the
 * worst possible shape for a bug, and it is exactly the machine most worth
 * looking at — the one whose agent has not reported.
 *
 * The first test below is a direct regression guard on that.
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'fleet-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8808;
const server = await start(PORT, { pglite });
const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const other  = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;

for (const upn of ['fleetroot@acme.co.in', 'fleetroot2@acme.co.in']) {
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
             values ('${tenant}','user','${upn}','${upn}','{}')`);
  await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
             values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='Super Admin'),
                     (select id from citadel.principal where upn='${upn}'),'tenant')`);
}
const SU = 'dev:fleetroot@acme.co.in';
const SU2 = 'dev:fleetroot2@acme.co.in';

async function call(method, path, { body, token = 'dev:ravi.menon@acme.co.in',
                                    tenantId = tenant } = {}) {
  const res = await fetch(`http://127.0.0.1:${PORT}` + path, {
    method,
    headers: { authorization: `Bearer ${token}`, 'x-tenant-id': tenantId,
               'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const t = await res.text();
  let j; try { j = t ? JSON.parse(t) : null; } catch { j = { raw: t }; }
  return { status: res.status, body: j };
}
const svc = (m, p, b, tid = tenant) =>
  call(m, p, { body: b, token: 'fleet-service-token', tenantId: tid });

/* ══════════════════════════════════ the regression that started this ═══ */
section('FLT-BR-01 — an enrolled agent is never invisible');
{
  const before = (await call('GET', '/v1/fleet')).body.count;

  const enrol = await svc('POST', '/v1/agent/enroll', {
    hostname: 'NEW-LAPTOP-07', os_family: 'windows', os_version: '11 24H2',
    arch: 'x86_64', agent_version: '4.2.1', capabilities: { edr: true }
  });
  check('a new agent enrols', enrol.status === 201, String(enrol.status));

  // the host table grew
  const hostCount = Number((await raw(
    `select count(*) c from citadel.host where tenant_id=$1`, [tenant]))[0].c);

  // ...and so did every view that should reflect it
  const fleet = await call('GET', '/v1/fleet');
  const endpoints = await call('GET', '/v1/endpoints');
  const postureRows = Number((await raw(
    `select count(*) c from citadel.v_endpoint_posture where tenant_id=$1`, [tenant]))[0].c);

  check('the fleet list grew by one', fleet.body.count === before + 1,
    `${before} → ${fleet.body.count}`);
  check('the fleet count matches the host table', fleet.body.count === hostCount,
    `fleet ${fleet.body.count} vs host ${hostCount}`);
  check('REGRESSION: the protection view no longer drops it',
    postureRows === hostCount, `posture ${postureRows} vs host ${hostCount}`);
  check('REGRESSION: /v1/endpoints no longer hides it',
    endpoints.body.count === hostCount,
    `endpoints ${endpoints.body.count} vs host ${hostCount}`);
  check('the new agent is findable by name',
    (fleet.body.data || []).some(h => h.hostname === 'NEW-LAPTOP-07'));

  const orphans = await raw(
    `select h.hostname from citadel.host h
       left join citadel.endpoint_state e on e.host_id = h.id
      where e.host_id is null`);
  check('no host anywhere lacks protection state', orphans.length === 0,
    orphans.map(o => o.hostname).join(', '));
}

section('An agent that has not reported says so, rather than looking healthy');
{
  const f = (await call('GET', '/v1/fleet')).body.data;
  const nu = f.find(h => h.hostname === 'NEW-LAPTOP-07');

  check('it is present', !!nu);
  check('protection state is unknown, not protected',
    nu.protection_state === 'unknown', nu.protection_state);
  check('it is flagged as awaiting a report',
    nu.fleet_status === 'awaiting_report', nu.fleet_status);
  check('has_reported is false', nu.has_reported === false, String(nu.has_reported));
  check('no engine is claimed to be running',
    !nu.realtime_active && !nu.behavioral_active && !nu.ml_active,
    'claiming unverified protection is worse than admitting ignorance');
  check('enrolment counts as a heartbeat, so it reads online',
    nu.connectivity === 'online', nu.connectivity);

  const unreported = await call('GET', '/v1/fleet?unreported=true');
  check('the unreported filter isolates exactly it',
    unreported.body.count === 1 && unreported.body.data[0].hostname === 'NEW-LAPTOP-07',
    `${unreported.body.count} rows`);
}

/* ══════════════════════════════════ connectivity is derived ════════════ */
section('FLT-BR-02 — connectivity comes from the heartbeat, not a column');
{
  // A host recorded as 'healthy' that last spoke two days ago is not healthy.
  await raw(`update citadel.host set state='healthy', health_score=100,
               last_heartbeat = now() - interval '2 days'
             where tenant_id=$1 and hostname='SRV-APP-03'`, [tenant]);

  const f = (await call('GET', '/v1/fleet')).body.data;
  const h = f.find(x => x.hostname === 'SRV-APP-03');
  check('the stored column still says healthy', h.host_state === 'healthy', h.host_state);
  check('but connectivity says offline', h.connectivity === 'offline', h.connectivity);
  check('and the verdict is unreachable, not healthy',
    h.fleet_status === 'unreachable', h.fleet_status);
  check('minutes since heartbeat is reported', Number(h.minutes_since_heartbeat) > 2000,
    String(h.minutes_since_heartbeat));

  // and the boundaries
  await raw(`update citadel.host set last_heartbeat = now() - interval '5 minutes'
             where tenant_id=$1 and hostname='SRV-APP-01'`, [tenant]);
  await raw(`update citadel.host set last_heartbeat = now() - interval '40 minutes'
             where tenant_id=$1 and hostname='SRV-APP-02'`, [tenant]);
  const g = (await call('GET', '/v1/fleet')).body.data;
  check('under 15 minutes is online',
    g.find(x => x.hostname === 'SRV-APP-01').connectivity === 'online');
  check('over 15 minutes but under a day is stale',
    g.find(x => x.hostname === 'SRV-APP-02').connectivity === 'stale');

  // a host that has never spoken at all
  await raw(`insert into citadel.host (tenant_id, hostname, os_family, agent_version)
             values ($1,'GHOST-01','linux','4.2.1')`, [tenant]);
  const k = (await call('GET', '/v1/fleet')).body.data.find(x => x.hostname === 'GHOST-01');
  check('a host that never heartbeated is never_reported',
    k.connectivity === 'never_reported', k.connectivity);
  check('and the trigger still gave it protection state',
    k.protection_state === 'unknown', k.protection_state);
  check('minutes_since_heartbeat is null rather than a fake zero',
    k.minutes_since_heartbeat === null, String(k.minutes_since_heartbeat));
}

/* ══════════════════════════════════ triage ordering ════════════════════ */
section('The list sorts by what needs attention');
{
  const f = (await call('GET', '/v1/fleet')).body.data;
  const rank = {
    never_reported: 0, unreachable: 1, at_risk: 2, isolated: 3,
    awaiting_report: 4, disabled: 5, stale: 6, degraded: 7, healthy: 8
  };
  let sorted = true;
  for (let i = 1; i < f.length; i++)
    if (rank[f[i].fleet_status] < rank[f[i - 1].fleet_status]) sorted = false;
  check('rows are ordered by triage priority', sorted,
    f.map(x => x.fleet_status).join(' > '));
  check('the never-reported host sorts first',
    f[0].fleet_status === 'never_reported', f[0].fleet_status);
  check('a healthy host never outranks a broken one',
    rank[f[f.length - 1].fleet_status] >= rank[f[0].fleet_status]);
}

/* ══════════════════════════════════ filters ════════════════════════════ */
section('Filters narrow without losing rows');
{
  const all = (await call('GET', '/v1/fleet')).body.count;
  const win = await call('GET', '/v1/fleet?os=windows');
  const lin = await call('GET', '/v1/fleet?os=linux');
  const mac = await call('GET', '/v1/fleet?os=macos');
  check('every platform filter works',
    win.status === 200 && lin.status === 200 && mac.status === 200);
  check('the platform filters partition the fleet',
    win.body.count + lin.body.count + mac.body.count === all,
    `${win.body.count}+${lin.body.count}+${mac.body.count} vs ${all}`);
  check('windows rows really are windows',
    win.body.data.every(h => h.os_family === 'windows'));

  const off = await call('GET', '/v1/fleet?connectivity=offline');
  check('the connectivity filter works',
    off.body.data.every(h => h.connectivity === 'offline'), String(off.body.count));

  const q = await call('GET', '/v1/fleet?q=SRV');
  check('hostname search matches a substring',
    q.body.count > 0 && q.body.data.every(h => /SRV/i.test(h.hostname)),
    String(q.body.count));

  const lim = await call('GET', '/v1/fleet?limit=2');
  check('limit is honoured', lim.body.count === 2, String(lim.body.count));
}

/* ══════════════════════════════════ summary ════════════════════════════ */
section('The summary agrees with the list');
{
  const s = (await call('GET', '/v1/fleet/summary')).body;
  const f = (await call('GET', '/v1/fleet?limit=500')).body.data;

  check('total matches the row count', Number(s.total) === f.length,
    `${s.total} vs ${f.length}`);
  check('online count matches',
    Number(s.online) === f.filter(x => x.connectivity === 'online').length);
  check('offline count matches',
    Number(s.offline) === f.filter(x => x.connectivity === 'offline').length);
  check('never_reported count matches',
    Number(s.never_reported) === f.filter(x => x.connectivity === 'never_reported').length);
  check('platform counts sum to the total',
    Number(s.windows) + Number(s.linux) + Number(s.macos) === Number(s.total),
    `${s.windows}+${s.linux}+${s.macos} vs ${s.total}`);
  check('the version spread is counted', Number(s.agent_versions) >= 1, String(s.agent_versions));
  check('the oldest agent version is named', !!s.oldest_agent, String(s.oldest_agent));
}

section('Agent version spread is visible');
{
  const v = (await call('GET', '/v1/fleet/versions')).body;
  check('versions are grouped', v.count >= 1, String(v.count));
  const total = v.data.reduce((a, r) => a + Number(r.hosts), 0);
  const fleetTotal = (await call('GET', '/v1/fleet?limit=500')).body.count;
  check('every host is accounted for in the version spread',
    total === fleetTotal, `${total} vs ${fleetTotal}`);
  check('platforms are listed per version',
    v.data.every(r => Array.isArray(r.platforms) || typeof r.platforms === 'string'));
  check('the old 4.1.9 agent is visible as a separate line',
    v.data.some(r => r.agent_version === '4.1.9'),
    v.data.map(r => r.agent_version).join(', '));
}

/* ══════════════════════════════════ detail ═════════════════════════════ */
section('The detail view evidences its claims');
{
  const f = (await call('GET', '/v1/fleet')).body.data;
  const target = f.find(x => x.hostname === 'SRV-APP-01');
  const d = (await call('GET', `/v1/fleet/${target.host_id}`)).body;

  check('the host resolves', !!d.hostname, JSON.stringify(d).slice(0, 120));
  check('platform detail is present', !!d.os_family && !!d.arch);
  check('recent jobs are included', Array.isArray(d.recent_jobs));
  check('recent scans are included', Array.isArray(d.recent_scans));
  check('recent tamper events are included', Array.isArray(d.recent_tamper));
  check('the audit trail is included', Array.isArray(d.recent_events));

  const missing = await call('GET', '/v1/fleet/00000000-0000-0000-0000-000000000000');
  check('an unknown host is 404, not an empty success', missing.status === 404,
    String(missing.status));
}

/* ══════════════════════════════════ tenancy ════════════════════════════ */
section('RLS holds — one tenant cannot see another fleet');
{
  await svc('POST', '/v1/agent/enroll', {
    hostname: 'NOVA-BOX-01', os_family: 'linux', agent_version: '4.2.1'
  }, other);

  const mine = (await call('GET', '/v1/fleet?limit=500')).body.data;
  check('the other tenant host is absent from this fleet',
    !mine.some(h => h.hostname === 'NOVA-BOX-01'));
  check('every row belongs to this tenant',
    mine.every(h => h.tenant_id === tenant));

  const novaHost = (await raw(
    `select id from citadel.host where tenant_id=$1 and hostname='NOVA-BOX-01'`, [other]))[0];
  const cross = await call('GET', `/v1/fleet/${novaHost.id}`);
  check('fetching another tenant host by id is 404', cross.status === 404,
    String(cross.status));

  const sum = (await call('GET', '/v1/fleet/summary')).body;
  check('the summary excludes the other tenant',
    Number(sum.total) === mine.length, `${sum.total} vs ${mine.length}`);
}

/* ══════════════════════════════════ permissions ════════════════════════ */
section('Permission gating');
{
  const noPerm = await call('GET', '/v1/fleet', { token: 'dev:priya.nair@acme.co.in' });
  check('a user without fleet.view is refused', noPerm.status === 403,
    String(noPerm.status));
  check('the refusal names the permission',
    JSON.stringify(noPerm.body).includes('fleet.view'),
    JSON.stringify(noPerm.body).slice(0, 140));

  // the refusal must survive the rolled-back transaction
  // the permission is recorded on the audit target, not in data
  const denials = await raw(
    `select count(*) c from citadel.audit_event
      where tenant_id=$1 and outcome='denied'
        and target->>'name' = 'fleet.view'`, [tenant]);
  check('the denial is durably audited', Number(denials[0].c) >= 1,
    'a 403 that leaves no trace is unauditable');
}

/* ══════════════════════════════════ retirement ═════════════════════════ */
section('FLT-BR-03 — retiring a host is four-eyes');
{
  const f = (await call('GET', '/v1/fleet')).body.data;
  const victim = f.find(x => x.hostname === 'GHOST-01');

  const noJust = await call('POST', `/v1/fleet/${victim.host_id}/retire`,
    { body: {}, token: SU });
  check('retirement without justification is rejected', noJust.status === 400,
    String(noJust.status));

  const queued = await call('POST', `/v1/fleet/${victim.host_id}/retire`,
    { body: { justification: 'decommissioned, returned to lessor' }, token: SU });
  check('a justified request returns 202, not 200', queued.status === 202,
    String(queued.status));
  check('the response says nothing has happened yet',
    !!queued.body.queued_for_approval, JSON.stringify(queued.body).slice(0, 140));

  const still = (await call('GET', `/v1/fleet/${victim.host_id}`)).body;
  check('the host is NOT retired while the approval is pending',
    still.host_state !== 'offline', still.host_state);

  const approvalId = queued.body.queued_for_approval.id
    ?? queued.body.queued_for_approval.approval_id
    ?? queued.body.queued_for_approval;

  // self-approval must be impossible
  const selfApprove = await call('POST', `/v1/approvals/${approvalId}/approve`,
    { body: {}, token: SU });
  check('the requester cannot approve their own retirement',
    selfApprove.status >= 400, String(selfApprove.status));

  const decided = await call('POST', `/v1/approvals/${approvalId}/approve`,
    { body: {}, token: SU2 });
  check('a second approver can authorise it', decided.status < 400,
    `${decided.status} ${JSON.stringify(decided.body).slice(0, 120)}`);

  const applied = await call('POST', `/v1/fleet/${victim.host_id}/retire`,
    { body: { justification: 'decommissioned, returned to lessor',
              approval_id: approvalId }, token: SU });
  check('with the approval, retirement goes through',
    applied.status < 300 && applied.body?.ok === true,
    `${applied.status} ${JSON.stringify(applied.body).slice(0, 140)}`);

  const after = (await call('GET', `/v1/fleet/${victim.host_id}`)).body;
  check('the host is now retired', after.host_state === 'offline', after.host_state);
  check('FLT-BR-04: the host record survives retirement', !!after.hostname);
  check('protection state is disabled, not deleted',
    after.protection_state === 'disabled', after.protection_state);

  // single-use
  const replay = await call('POST', `/v1/fleet/${victim.host_id}/retire`,
    { body: { justification: 'again', approval_id: approvalId, force: true }, token: SU });
  check('the approval cannot be replayed', replay.status === 409,
    String(replay.status));

  const audited = await raw(
    `select count(*) c from citadel.audit_event
      where tenant_id=$1 and action='fleet.host_retired'`, [tenant]);
  check('retirement is audited', Number(audited[0].c) >= 1);
}

/* ══════════════════════════════════ heartbeat round trip ═══════════════ */
section('A real agent heartbeat moves the fleet view');
{
  await raw(`update citadel.host set last_heartbeat = now() - interval '3 days'
             where tenant_id=$1 and hostname='NEW-LAPTOP-07'`, [tenant]);
  const before = (await call('GET', '/v1/fleet?limit=500')).body.data
    .find(h => h.hostname === 'NEW-LAPTOP-07');
  check('the host reads offline before the heartbeat',
    before.connectivity === 'offline', before.connectivity);

  const hb = await svc('POST', '/v1/agent/heartbeat',
    { hostname: 'NEW-LAPTOP-07', health_score: 98 });
  check('the agent heartbeat is accepted', hb.status < 300 && hb.body?.ok === true,
    `${hb.status} ${JSON.stringify(hb.body).slice(0, 90)}`);

  const after = (await call('GET', '/v1/fleet?limit=500')).body.data
    .find(h => h.hostname === 'NEW-LAPTOP-07');
  check('the fleet view reflects it immediately',
    after.connectivity === 'online', after.connectivity);
  check('and the health score came through',
    Number(after.health_score) === 98, String(after.health_score));
}

console.log(out.join('\n'));
console.log('\n' + '═'.repeat(62));
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62) + '\n');
server.close();
process.exit(fail ? 1 : 0);
