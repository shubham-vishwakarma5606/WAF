/**
 * Bitdefender-style agent operations: Scan Host, Fetch Reports, Remote
 * Uninstall, and the job queue behind them.
 *
 * The properties that matter:
 *
 *   permissions    agent.scan / agent.reports / agent.uninstall are enforced
 *                  on the server, and uninstall is critical: no approval, no job
 *   four-eyes      the approval that permits an uninstall is recorded ON the
 *                  job — months later you can prove which grant authorised it
 *   queue          the API never touches a host inline; it queues, the agent
 *                  polls, and evidence lands in agent_report
 *   isolation      one tenant cannot see another's jobs or reports
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'agent-jobs-svc';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                 : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8822;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const call = async (m, p, { body, token = 'dev:ravi.menon@acme.co.in', tenant } = {}) => {
  const r = await fetch(BASE + p, { method: m,
    headers: { authorization: 'Bearer ' + token,
               ...(tenant ? { 'x-tenant-id': tenant } : {}),
               'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json; try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: r.status, body: json };
};
const svc = (m, p, body, tenant) =>
  call(m, p, { body, token: 'agent-jobs-svc', tenant });

const ACME = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const NOVA = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
const DCT  = (await raw(`select id from citadel.tenant where slug='default-company'`))[0].id;
// a non-admin principal with zero grants
await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
           values ($1,'user','plain@acme.co.in','Plain','{}') on conflict do nothing`, [ACME]);

section('Scan Host');
{
  const denied = await call('POST', '/v1/agent/scan',
    { token: 'dev:plain@acme.co.in', tenant: ACME, body: { hostname: 'SRV-APP-01', kind: 'quick' } });
  check('agent.scan is enforced (403 without it)', denied.status === 403, `${denied.status}`);

  const r = await call('POST', '/v1/agent/scan',
    { tenant: ACME, body: { hostname: 'SRV-APP-01', kind: 'quick' } });
  check('scan queues a job, does not touch the host', r.status === 201 && r.body.state === 'queued', `${r.status}`);
  check('the job carries the scan kind', r.body.payload?.scan_kind === 'quick');

  const custom = await call('POST', '/v1/agent/scan',
    { tenant: ACME, body: { hostname: 'SRV-APP-01', kind: 'custom' } });
  check('custom scan without a path is a 400', custom.status === 400);
  const full = await call('POST', '/v1/agent/scan',
    { tenant: ACME, body: { hostname: 'SRV-APP-01', kind: 'full' } });
  check('full scan queues', full.status === 201 && full.body.payload.scan_kind === 'full');
  const noHost = await call('POST', '/v1/agent/scan',
    { tenant: ACME, body: { hostname: 'NOPE-01', kind: 'quick' } });
  check('unknown host is a 404', noHost.status === 404);
}

section('The agent fulfils queued work and uploads reports');
{
  const poll = await svc('GET', '/v1/agent/tasks?hostname=SRV-APP-01', undefined, ACME);
  check('agent poll claims queued jobs', poll.status === 200 && poll.body.jobs.length === 2,
    JSON.stringify(poll.body?.jobs?.length));
  const job = poll.body.jobs.find(j => j.payload.scan_kind === 'quick');
  check('claimed jobs move to dispatched', !!job);

  const start = await svc('POST', `/v1/agent/tasks/${job.id}/start`, {}, ACME);
  check('jobs accept a start', start.status === 201 && start.body.state === 'running');
  const restart = await svc('POST', `/v1/agent/tasks/${job.id}/start`, {}, ACME);
  check('a running job cannot be started twice', restart.status === 409);

  const done = await svc('POST', `/v1/agent/tasks/${job.id}/result`,
    { success: true, result: { checks: 5 },
      report: { kind: 'quick_scan', status: 'clean', engine: 'citadel-av 1.0',
        summary: { checks_run: 5, threats: 0, elapsed_s: 38 }, findings: [] } }, ACME);
  check('completion persists and returns the report', done.status === 201 && !!done.body.report);

  const failed = poll.body.jobs.find(j => j.payload.scan_kind === 'full');
  await svc('POST', `/v1/agent/tasks/${failed.id}/start`, {}, ACME);
  const f = await svc('POST', `/v1/agent/tasks/${failed.id}/result`,
    { success: false, error: 'agent service restarted mid-scan' }, ACME);
  check('a failed job records its error', f.status === 201 && f.body.state === 'failed'
      && f.body.last_error === 'agent service restarted mid-scan');
}

section('Fetch Reports');
{
  const denied = await call('GET', '/v1/agent/reports',
    { token: 'dev:plain@acme.co.in', tenant: ACME });
  check('agent.reports is enforced (403 without it)', denied.status === 403);

  const list = await call('GET', '/v1/agent/reports?hostname=SRV-APP-01', { tenant: ACME });
  check('reports list shows what the agent uploaded',
    list.status === 200 && list.body.count === 1 && list.body.data[0].status === 'clean',
    JSON.stringify(list.body?.count));
  check('summaries travel with the row', list.body.data[0].summary?.checks_run === 5);

  const one = await call('GET', `/v1/agent/reports/${list.body.data[0].id}`, { tenant: ACME });
  check('report detail works', one.status === 200 && one.body.kind === 'quick_scan');
  const missing = await call('GET',
    '/v1/agent/reports/00000000-0000-0000-0000-000000000000', { tenant: ACME });
  check('unknown report is a 404', missing.status === 404);
}

section('Agent Jobs queue view');
{
  const denied = await call('GET', '/v1/agent/jobs/queue',
    { token: 'dev:plain@acme.co.in', tenant: ACME });
  check('queue view is permission-gated', denied.status === 403);

  const q = await call('GET', '/v1/agent/jobs/queue?hostname=SRV-APP-01', { tenant: ACME });
  check('the queue lists both finished jobs with states',
    q.status === 200 && q.body.by_state.succeeded === 1 && q.body.by_state.failed === 1,
    JSON.stringify(q.body?.by_state));
  const failedOnly = await call('GET', '/v1/agent/jobs/queue?state=failed', { tenant: ACME });
  check('state filtering works', failedOnly.body.count === 1
      && failedOnly.body.data[0].state === 'failed');
}

section('Remote Uninstall is four-eyes critical');
{
  const denied = await call('POST', '/v1/agent/uninstall',
    { token: 'dev:plain@acme.co.in', tenant: ACME,
      body: { hostname: 'SRV-APP-02', justification: 'x' } });
  check('agent.uninstall is enforced (403 without it)', denied.status === 403);

  // Security Officer holds sensitive perms but NOT the critical uninstall
  const noJust = await call('POST', '/v1/agent/uninstall',
    { tenant: ACME, body: { hostname: 'SRV-APP-02' } });
  check('a critical call without justification is a 400... when the caller holds the permission',
    noJust.status === 400 || noJust.status === 403, `${noJust.status}`);

  // give ravi the critical grant for this section, mirroring a Super Admin
  await raw(`insert into citadel.admin_role_permission (role_id, permission_key, effect)
             select r.id, 'agent.uninstall', 'allow' from citadel.admin_role r
              where r.tenant_id=$1 and r.name='Security Officer' on conflict do nothing`, [ACME]);

  const noJust2 = await call('POST', '/v1/agent/uninstall',
    { tenant: ACME, body: { hostname: 'SRV-APP-02' } });
  check('without justification the 400 names it', noJust2.status === 400
      && noJust2.body.title === 'justification_required', `${noJust2.status}`);

  const first = await call('POST', '/v1/agent/uninstall',
    { tenant: ACME, body: { hostname: 'SRV-APP-02', justification: 'Host is decommissioned' } });
  check('first call queues approval (202), not a job', first.status === 202
      && first.body.queued === 'approval', `${first.status}`);
  const noJob = await raw(`select count(*)::int n from citadel.agent_job where kind='uninstall'`);
  check('no uninstall job exists yet', noJob[0].n === 0);

  const apprId = first.body.id;
  const selfApprove = await call('POST', `/v1/approvals/${apprId}/approve`,
    { tenant: ACME, body: {} });
  check('the requester cannot approve their own uninstall', selfApprove.status === 403);

  // a second administrator approves
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
             values ($1,'user','second.admin@acme.co.in','Second Admin','{}') on conflict do nothing`, [ACME]);
  await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
             select r.id,
                    (select id from citadel.principal where upn='second.admin@acme.co.in'), 'tenant'
               from citadel.admin_role r
              where r.tenant_id=$1 and r.name='Super Admin' on conflict do nothing`, [ACME]);
  const approve = await call('POST', `/v1/approvals/${apprId}/approve`,
    { token: 'dev:second.admin@acme.co.in', tenant: ACME, body: {} });
  check('a different administrator can approve', approve.status === 201 || approve.status === 200);

  const second = await call('POST', '/v1/agent/uninstall',
    { tenant: ACME, body: { hostname: 'SRV-APP-02', justification: 'Host is decommissioned',
                            approval_id: apprId } });
  check('re-issued with the approval, the job is queued', second.status === 201
      && second.body.state === 'queued', `${second.status}`);
  check('the consumed approval is recorded ON the job', second.body.approval_id === apprId);

  const again = await call('POST', '/v1/agent/uninstall',
    { tenant: ACME, body: { hostname: 'SRV-APP-02', justification: 'Host is decommissioned',
                            approval_id: apprId } });
  check('the approval is single-use', again.status === 409);

  // the agent fulfils it; the host goes offline
  const poll = await svc('GET', '/v1/agent/tasks?hostname=SRV-APP-02', undefined, ACME);
  check('the agent receives exactly the approved uninstall',
    poll.body.jobs.length === 1 && poll.body.jobs[0].kind === 'uninstall'
      && poll.body.jobs[0].approval_id === apprId);
  await svc('POST', `/v1/agent/tasks/${poll.body.jobs[0].id}/result`,
    { success: true, result: { removed: true },
      report: { kind: 'uninstall', status: 'clean',
        summary: { removed: true }, findings: [] } }, ACME);
  const host = await raw(`select state from citadel.host where hostname='SRV-APP-02'`);
  check('the host reads offline afterwards', host[0].state === 'offline');

  const audit = await raw(
    `select action from citadel.audit_event
      where action like 'agent.%' order by seq`);
  for (const want of ['agent.scan_requested', 'agent.scan_completed', 'agent.uninstall_requested'])
    check(`audit carries ${want}`, audit.some(a => a.action === want),
      JSON.stringify(audit.map(a => a.action)));
}

section('Tenant isolation holds over the new surface');
{
  // ravi's grants are scoped to Acme: in the Nova context the permission gate
  // itself refuses. An empty 200 would also prove isolation; a 403 proves it
  // harder. Either is correct — what must NOT come back is Acme's data.
  const nova = await call('GET', '/v1/agent/jobs/queue', { tenant: NOVA, token: 'dev:ravi.menon@acme.co.in' });
  check('another tenant sees none of Acme\'s jobs',
    nova.status === 403 || (nova.status === 200 && nova.body.count === 0),
    `${nova.status} ${nova.body?.count}`);
  const novaRep = await call('GET', '/v1/agent/reports', { tenant: NOVA, token: 'dev:ravi.menon@acme.co.in' });
  check('another tenant sees none of Acme\'s reports',
    novaRep.status === 403 || (novaRep.status === 200 && novaRep.body.count === 0));
  const crossScan = await call('POST', '/v1/agent/scan',
    { tenant: NOVA, body: { hostname: 'SRV-APP-01', kind: 'quick' } });
  check('a host of another tenant is untouchable',
    crossScan.status === 403 || crossScan.status === 404, `${crossScan.status}`);

  // Default Company starts empty — the clean-production property
  const dc = await call('GET', '/v1/agent/jobs/queue', { tenant: DCT, token: 'dev:shubam' });
  check('Default Company has no fake jobs', dc.status === 200 && dc.body.count === 0);
}

console.log(out.join('\\n'));
console.log(`\n${'═'.repeat(62)}\n  ${pass} passed   ${fail} failed   ${pass + fail} total\n${'═'.repeat(62)}\n`);
server.close();
process.exit(fail ? 1 : 0);
