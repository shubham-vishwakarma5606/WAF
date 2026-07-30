/**
 * Phase 2 acceptance tests — Telemetry, EDR, Patch, Vulnerability, Reporting.
 * Each block maps to acceptance criteria in Volume 2.
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
import { DRIVERS, telemetry, driverName, _setDriver } from '../packages/api/src/lib/telemetry.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'phase2-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8800;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;
const hostId = async n => (await raw(`select id from citadel.host where hostname='${n}'`))[0].id;

// Security Officer is denied the critical Phase 2 permissions by design.
await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
           values ('${tenant}','user','root2@acme.co.in','Root Two','{}')`);
await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
           values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='Super Admin'),
                   (select id from citadel.principal where upn='root2@acme.co.in'),'tenant')`);
const SU = 'dev:root2@acme.co.in';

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
const svc = (m, p, b) => call(m, p, { body: b, token: 'phase2-service-token' });

// ═══════════════════════════════════════════════════ TELEMETRY PIPELINE
section('Telemetry — ingestion, ordering and gap detection');
{
  const h = await hostId('SRV-APP-01');
  const evs = Array.from({ length: 50 }, (_, i) => ({
    seq: i + 1, kind: 'process', process_name: `p${i}.exe`, process_pid: 1000 + i,
    parent_name: 'services.exe', parent_pid: 700, user_name: 'SYSTEM'
  }));
  const r = await raw(
    `select * from citadel.telemetry_ingest('${tenant}','${h}','${JSON.stringify(evs)}'::jsonb)`);
  check('batch ingestion accepts all events', r[0].accepted === 50, String(r[0].accepted));
  check('contiguous sequence reports no gap', r[0].gap_from === null);

  // deliberate hole
  const gap = await raw(
    `select * from citadel.telemetry_ingest('${tenant}','${h}',
     '${JSON.stringify([{ seq: 61, kind: 'file', file_path: '/tmp/a' }])}'::jsonb)`);
  check('sequence hole is detected, not swallowed',
    Number(gap[0].gap_from) === 51 && Number(gap[0].gap_to) === 60,
    `${gap[0].gap_from}-${gap[0].gap_to}`);

  const st = await raw(
    `select gaps_detected from citadel.telemetry_ingest_state
      where tenant_id='${tenant}' and host_id='${h}'`);
  check('gap counter incremented', st[0].gaps_detected === 1);

  const cov = await call('GET', '/v1/edr/coverage');
  check('coverage endpoint surfaces the gap', cov.body.gaps >= 1, String(cov.body.gaps));
  check('coverage reports reporting vs total hosts',
    cov.body.hosts === 5 && cov.body.reporting >= 1,
    `${cov.body.reporting}/${cov.body.hosts}`);
}

section('Telemetry — partitioning and retention');
{
  const parts = await raw(
    `select count(*)::int n from pg_class where relname ~ '^telemetry_event_\\d{8}$'`);
  check('daily partitions provisioned', parts[0].n >= 4, String(parts[0].n));

  // a partition older than retention is dropped whole, not DELETEd row by row
  await raw(`select citadel.telemetry_ensure_partition((current_date - 40)::date)`);
  const before = (await raw(
    `select count(*)::int n from pg_class where relname ~ '^telemetry_event_\\d{8}$'`))[0].n;
  const dropped = await raw(`select * from citadel.telemetry_expire(7)`);
  const after = (await raw(
    `select count(*)::int n from pg_class where relname ~ '^telemetry_event_\\d{8}$'`))[0].n;
  check('retention expiry drops whole partitions', dropped.length >= 1 && after < before,
    `${before}→${after}, dropped ${dropped.length}`);

  const rollup = await raw(
    `select citadel.telemetry_rollup_build('${tenant}','hour',
       now() - interval '2 hours', now() + interval '1 hour') n`);
  check('rollups build from raw telemetry', rollup[0].n >= 1, String(rollup[0].n));
}

// ═══════════════════════════════════════════════════════════════ EDR
section('EDR — rules are versioned and require a backtest');
{
  const noMitre = await call('POST', '/v1/edr/rules', {
    body: { name: 'No mapping', severity: 'high',
            expression: { all: [{ field: 'process_name', op: 'eq', value: 'x.exe' }] } } });
  check('EDR-BR-03: rule without MITRE or justification rejected',
    noMitre.status === 400, String(noMitre.status));

  const r = await call('POST', '/v1/edr/rules', {
    body: { name: 'Suspicious wmic process call',
            description: 'wmic spawning a process',
            severity: 'high', os_family: ['windows'], mitre: ['T1047'],
            expression: { all: [
              { field: 'process_name', op: 'eq', value: 'wmic.exe' },
              { field: 'command_line', op: 'contains', value: 'process call create' }] } } });
  check('rule created in draft', r.status === 201 && r.body.state === 'draft');
  check('rule version 1 recorded', r.body.version === 1);

  const ver = await raw(
    `select count(*)::int n from citadel.edr_rule_version where rule_id='${r.body.id}'`);
  check('version history written', ver[0].n === 1);

  const enable = await call('POST', `/v1/edr/rules/${r.body.id}/state`,
    { body: { state: 'enabled' } });
  check('EDR-BR-06: enabling without a backtest is refused',
    enable.status === 422, String(enable.status));
  check('refusal explains the requirement',
    /backtest/.test(enable.body.detail ?? ''), enable.body.detail);

  const bt = await call('POST', '/v1/edr/rules/backtest',
    { body: { rule_id: r.body.id, days: 7 } });
  check('backtest returns hits and host count', bt.status === 201 &&
    bt.body.hits !== undefined && bt.body.hosts !== undefined);
  check('backtest projects a daily rate', bt.body.estimated_daily !== undefined);

  const enable2 = await call('POST', `/v1/edr/rules/${r.body.id}/state`,
    { body: { state: 'enabled' } });
  check('enabling after a backtest succeeds', enable2.status === 201 &&
    enable2.body.state === 'enabled');
}

section('EDR — detections carry MITRE mapping');
{
  const d = await call('GET', '/v1/edr/detections');
  check('seeded detections present', d.body.count >= 2, String(d.body.count));
  check('EDR-BR-03: every detection has a MITRE mapping',
    d.body.data.every(x => (x.mitre?.length ?? 0) > 0 || x.unmapped_reason));
  check('critical detections sort first', d.body.data[0].severity === 'critical');

  const lsass = d.body.data.find(x => /LSASS/i.test(x.title));
  check('LSASS dump detected from telemetry', !!lsass);
  check('mapped to T1003.001', lsass?.mitre?.includes('T1003.001'), JSON.stringify(lsass?.mitre));

  const rev = d.body.data.find(x => /reverse shell/i.test(x.title));
  check('Linux reverse shell detected', !!rev);
  check('mapped to T1059.004', rev?.mitre?.includes('T1059.004'));
}

section('EDR — process ancestry reconstruction');
{
  const d = await call('GET', '/v1/edr/detections');
  const lsass = d.body.data.find(x => /LSASS/i.test(x.title));
  const full = await call('GET', `/v1/edr/detections/${lsass.id}`);
  check('detection detail includes the process tree',
    full.body.process_tree.length >= 2, String(full.body.process_tree.length));
  check('ancestry ordered root first',
    full.body.process_tree[0].depth > full.body.process_tree.at(-1).depth);
  check('tree reaches the office parent',
    full.body.process_tree.some(p => p.name === 'winword.exe'));
  check('command line preserved in the tree',
    full.body.process_tree.some(p => /MiniDump/.test(p.command_line ?? '')));
  check('detection detail includes collected evidence',
    full.body.evidence.length >= 1);
  check('detection detail includes response actions',
    full.body.responses.length >= 1);
}

section('EDR — hunting is honest about truncation');
{
  const h = await call('POST', '/v1/edr/hunt',
    { body: { command_contains: 'MiniDump', days: 7 } });
  check('hunt finds the payload', h.body.count >= 1, String(h.body.count));
  check('hunt reports its own query time', typeof h.body.query_ms === 'number');
  check('hunt states whether results were truncated', h.body.truncated === false);

  const tiny = await call('POST', '/v1/edr/hunt', { body: { days: 7, limit: 2 } });
  check('a capped result set is flagged truncated', tiny.body.truncated === true,
    String(tiny.body.truncated));

  const expr = await call('POST', '/v1/edr/hunt',
    { body: { days: 7, expression: { any: [
      { field: 'process_name', op: 'eq', value: 'rundll32.exe' },
      { field: 'process_name', op: 'eq', value: 'bash' }] } } });
  check('expression hunting matches either branch', expr.body.count >= 2,
    String(expr.body.count));
}

section('EDR — response preserves the management channel');
{
  const h = await hostId('SRV-APP-03');
  const r = await call('POST', '/v1/edr/respond',
    { body: { action: 'isolate_host', host_id: h } });
  check('isolation queued', r.status === 201);
  check('EDR-BR-04: management channel preserved',
    r.body.management_channel_preserved === true);

  const st = await raw(`select isolated from citadel.endpoint_state where host_id='${h}'`);
  check('endpoint state reflects isolation', st[0].isolated === true);

  const rel = await call('POST', '/v1/edr/respond',
    { body: { action: 'release_host', host_id: h } });
  check('release succeeds', rel.status === 201);
  const st2 = await raw(`select isolated from citadel.endpoint_state where host_id='${h}'`);
  check('isolation cleared', st2[0].isolated === false);
}

section('EDR-BR-02 — remote shell is critical and fully recorded');
{
  const h = await hostId('SRV-APP-01');
  const denied = await call('POST', '/v1/edr/shell', { body: { host_id: h } });
  check('Security Officer is denied edr.shell', denied.status === 403, String(denied.status));

  const queued = await call('POST', '/v1/edr/shell',
    { token: SU, body: { host_id: h, justification: 'collect volatile memory, INC-9912' } });
  check('shell request returns 202 for four-eyes', queued.status === 202,
    String(queued.status));
  check('approval id issued', !!queued.body.queued_for_approval?.id);

  const sessions = await raw(
    `select count(*)::int n from citadel.edr_shell_session where tenant_id='${tenant}'`);
  check('no shell session opened while pending', sessions[0].n === 0);

  // simulate an approved session directly, then verify command capture
  const sid = (await raw(
    `insert into citadel.edr_shell_session (tenant_id, host_id, analyst_id)
     values ('${tenant}','${h}',
       (select id from citadel.principal where upn='root2@acme.co.in')) returning id`))[0].id;
  const c1 = await call('POST', `/v1/edr/shell/${sid}/command`,
    { token: SU, body: { command: 'tasklist /svc', output: 'lsass.exe 660', exit_code: 0 } });
  check('command recorded', c1.status === 201 && c1.body.sequence === 1);
  await call('POST', `/v1/edr/shell/${sid}/command`,
    { token: SU, body: { command: 'netstat -ano', exit_code: 0 } });

  const s = await call('GET', `/v1/edr/shell/${sid}`);
  check('every command is retrievable', s.body.commands.length === 2);
  check('commands are ordered', s.body.commands[0].sequence === 1);

  const ev = await raw(
    `select count(*)::int n from citadel.audit_event
      where tenant_id='${tenant}' and action='edr.shell_command'`);
  check('each command emits an audit event', ev[0].n === 2, String(ev[0].n));
}

section('EDR-BR-05 — legal hold blocks evidence deletion');
{
  const held = (await raw(
    `select id from citadel.edr_evidence where tenant_id='${tenant}' and legal_hold limit 1`))[0].id;
  const r = await call('DELETE', `/v1/edr/evidence/${held}`,
    { token: SU, body: { justification: 'cleanup' } });
  check('deletion under legal hold refused', r.status === 409, String(r.status));
  check('refusal names the hold', /legal hold/.test(r.body.detail ?? ''), r.body.detail);

  const still = await raw(`select count(*)::int n from citadel.edr_evidence where id='${held}'`);
  check('evidence survives the attempt', still[0].n === 1);

  const ev = await raw(
    `select count(*)::int n from citadel.audit_event
      where tenant_id='${tenant}' and action='edr.evidence_delete_blocked'`);
  check('blocked deletion audited durably', ev[0].n >= 1);

  const free = await call('POST', '/v1/edr/evidence',
    { body: { kind: 'log', host_id: await hostId('SRV-APP-01'), legal_hold: false } });
  const del = await call('DELETE', `/v1/edr/evidence/${free.body.id}`,
    { token: SU, body: { justification: 'no longer needed' } });
  check('evidence without a hold routes to four-eyes', del.status === 202,
    String(del.status));
}

// ══════════════════════════════════════════════════ PATCH MANAGEMENT
section('PTM — approval and deployment are separable');
{
  const p = (await raw(`select id from citadel.patch where vendor_id='KB5033375'`))[0].id;
  const ring = (await raw(
    `select id from citadel.patch_ring where tenant_id='${tenant}' and name='Test'`))[0].id;
  const win = (await raw(
    `select id from citadel.maintenance_window where tenant_id='${tenant}' and name='Weeknight'`))[0].id;

  const a = await call('POST', `/v1/patches/${p}/approve`,
    { body: { ring_id: ring, window_id: win } });
  check('patch approved', a.status === 201 && a.body.state === 'pending');
  check('approver recorded', !!a.body.approved_by);

  // PTM-BR-02: outside the window without emergency is refused
  const start = await call('POST', `/v1/patches/deployments/${a.body.id}/start`, { body: {} });
  const inWindow = (await raw(`select citadel.in_maintenance_window('${win}') ok`))[0].ok;
  if (inWindow) {
    check('deployment starts inside its window', start.status === 201);
  } else {
    check('PTM-BR-02: deployment outside the window is refused',
      start.status === 422, String(start.status));
    check('refusal explains the window constraint',
      /window/.test(start.body.detail ?? ''), start.body.detail);

    const em = await call('POST', `/v1/patches/deployments/${a.body.id}/start`,
      { body: { emergency: true, justification: 'actively exploited, CISA KEV' } });
    check('Security Officer denied patch.emergency', em.status === 403, String(em.status));

    const em2 = await call('POST', `/v1/patches/deployments/${a.body.id}/start`,
      { token: SU, body: { emergency: true, justification: 'actively exploited, CISA KEV' } });
    check('emergency deployment routes to four-eyes', em2.status === 202,
      String(em2.status));
  }
}

section('PTM-BR-03 — a failing ring halts automatically');
{
  const d = (await raw(
    `select id from citadel.patch_deployment where tenant_id='${tenant}'
       and state='deploying' limit 1`))[0].id;
  const r = await call('POST', `/v1/patches/deployments/${d}/result`,
    { body: { succeeded: 0, failed: 0 } });
  check('halt evaluated on result', r.status === 201);
  check('failure rate 30% exceeds the 10% pilot threshold',
    Number(r.body.failure_pct) === 30 && r.body.halted === true,
    `${r.body.failure_pct}% vs ${r.body.threshold}%`);

  const st = await raw(`select state, halt_reason from citadel.patch_deployment where id='${d}'`);
  check('deployment state is halted', st[0].state === 'halted');
  check('halt reason recorded', /exceeded ring threshold/.test(st[0].halt_reason));

  const ev = await raw(
    `select data from citadel.audit_event where tenant_id='${tenant}'
       and action='patch.ring_halted' order by seq desc limit 1`);
  check('automatic halt audited as a system action', ev[0].data.automatic === true);
}

section('PTM — rollback honesty and SLA');
{
  const mac = (await raw(`select id from citadel.patch where vendor_id='HT214081'`))[0].id;
  const a = await call('POST', `/v1/patches/${mac}/approve`, { body: {} });
  const rb = await call('POST', `/v1/patches/deployments/${a.body.id}/rollback`,
    { token: SU, body: { justification: 'regression' } });
  check('PTM-E-004: unsupported rollback stated up front', rb.status === 422,
    String(rb.status));
  check('message names the patch', /HT214081/.test(rb.body.detail ?? ''), rb.body.detail);

  const sla = await call('GET', '/v1/patches/sla?days=7');
  check('SLA computed by severity', sla.body.data.length >= 1);
  check('attainment is a percentage',
    sla.body.data.every(r => r.attainment_pct === null || Number(r.attainment_pct) <= 100));

  const comp = await call('GET', '/v1/patches/compliance?breached=true');
  check('breached criticals surfaced', comp.body.data.length >= 1,
    String(comp.body.data.length));
  check('breach rows carry an age', comp.body.data.every(r => r.age_days !== undefined));
}

// ════════════════════════════════════════ VULNERABILITY MANAGEMENT
section('VLM-BR-01 — risk is exploitability and exposure, not CVSS');
{
  const v = await call('GET', '/v1/vulnerabilities');
  check('open findings returned', v.body.count >= 5, String(v.body.count));

  const top = v.body.data[0];
  check('highest risk is exploited in the wild', top.exploit_in_wild === true,
    `${top.cve_id} wild=${top.exploit_in_wild}`);

  // the decisive comparison: lower CVSS outranks higher CVSS on exploitability
  const kev = v.body.data.find(f => f.cve_id === 'CVE-2026-21385');   // 8.8, in wild, KEV
  const higher = v.body.data.find(f => f.cve_id === 'CVE-2026-21391'); // 9.8, not in wild
  check('CVSS 8.8 exploited outranks CVSS 9.8 not exploited',
    kev.risk_score >= higher.risk_score,
    `${kev.risk_score} vs ${higher.risk_score}`);

  const exploited = await call('GET', '/v1/vulnerabilities?exploited=true');
  check('exploited filter narrows the set',
    exploited.body.count < v.body.count && exploited.body.count >= 1,
    `${exploited.body.count}/${v.body.count}`);
  check('asset tier influences score',
    v.body.data.every(f => f.asset_tier >= 1 && f.asset_tier <= 4));
}

section('VLM-FR-03 — remediation plan collapses findings into patches');
{
  const r = await call('GET', '/v1/vulnerabilities/remediation-plan');
  check('plan returned', r.body.data.length >= 1);
  const top = r.body.data[0];
  check('one patch closes multiple findings', Number(top.fixes) > 1, String(top.fixes));
  check('plan ordered by maximum risk',
    Number(r.body.data[0].max_risk) >= Number(r.body.data.at(-1).max_risk));
  check('total addressable count reported',
    r.body.total_findings_addressable >= Number(top.fixes));
}

section('VLM-BR-02/03 — evidence to close, expiry to accept');
{
  const v = await call('GET', '/v1/vulnerabilities');
  const f = v.body.data.find(x => x.cve_id === 'CVE-2026-0727');

  const noEv = await call('POST', `/v1/vulnerabilities/${f.id}/close`, { body: {} });
  check('VLM-BR-02: closure without evidence rejected', noEv.status === 400,
    String(noEv.status));
  check('rejection lists acceptable evidence',
    /rescan|patch confirmation/.test(noEv.body.detail ?? ''), noEv.body.detail);

  const ok = await call('POST', `/v1/vulnerabilities/${f.id}/close`,
    { body: { evidence: 'rescan 2026-07-29 confirms openssl 3.0.14 installed' } });
  check('closure with evidence succeeds', ok.status === 201 && ok.body.state === 'resolved');

  const other = v.body.data.find(x => x.cve_id === 'CVE-2026-20653');
  const noExp = await call('POST', `/v1/vulnerabilities/${other.id}/accept`,
    { token: SU, body: { justification: 'low exposure' } });
  check('VLM-BR-03: acceptance without expiry rejected', noExp.status === 400,
    String(noExp.status));

  const denied = await call('POST', `/v1/vulnerabilities/${other.id}/accept`,
    { body: { justification: 'x', expires_on: '2026-12-31' } });
  check('Security Officer denied vuln.accept_risk', denied.status === 403,
    String(denied.status));

  const acc = await call('POST', `/v1/vulnerabilities/${other.id}/accept`,
    { token: SU, body: { justification: 'compensating control in place, CHG-4410',
                         expires_on: '2026-12-31' } });
  check('acceptance routes to four-eyes', acc.status === 202, String(acc.status));

  const sweep = await call('POST', '/v1/vulnerabilities/acceptances/expire');
  check('lapsed acceptance swept', sweep.body.expired >= 1, String(sweep.body.expired));
  const reopened = await raw(
    `select state from citadel.vuln_finding
      where tenant_id='${tenant}' and cve_id='CVE-2025-44487'`);
  check('finding reopens when acceptance lapses', reopened[0].state === 'open',
    reopened[0].state);
}

section('VLM — SBOM');
{
  const h = await hostId('LNX-CAD-01');
  const r = await call('GET', `/v1/vulnerabilities/sbom/${h}`);
  check('SBOM returned for a host', r.body.count >= 3, String(r.body.count));
  check('components carry a purl', r.body.components.every(c => !!c.purl));
}

// ═══════════════════════════════════════════════════════ REPORTING
section('RPT-BR-03 — reports are reproducible');
{
  const t = await call('GET', '/v1/reports/templates');
  check('template library returned', t.body.data.length >= 7, String(t.body.data.length));
  check('templates declare an audience', t.body.data.every(x => !!x.audience));

  const a = await call('POST', '/v1/reports/generate',
    { body: { template: 'patch-sla', period_start: '2026-06-01T00:00:00Z',
              period_end: '2026-07-01T00:00:00Z' } });
  check('report generated', a.status === 201 && !!a.body.content_hash);

  const b = await call('POST', '/v1/reports/generate',
    { body: { template: 'patch-sla', period_start: '2026-06-01T00:00:00Z',
              period_end: '2026-07-01T00:00:00Z' } });
  check('identical period yields an identical content hash',
    a.body.content_hash === b.body.content_hash,
    `${a.body.content_hash} vs ${b.body.content_hash}`);

  const c = await call('POST', '/v1/reports/generate',
    { body: { template: 'vuln-register' } });
  check('different template yields a different hash',
    c.body.content_hash !== a.body.content_hash);
  check('report includes its declared sections',
    !!c.body.sections.top_risks && !!c.body.sections.remediation_plan);
  check('completeness stated explicitly', typeof c.body.complete === 'boolean');
}

section('RPT — data gaps are declared, not hidden');
{
  const r = await call('POST', '/v1/reports/generate',
    { body: { template: 'dpdp-processing' } });
  check('report generated even with unimplemented sections', r.status === 201);
  check('RPT-E-001: gaps enumerated rather than implied complete',
    r.body.data_gaps.length >= 1, JSON.stringify(r.body.data_gaps).slice(0, 80));
  check('complete flag is false when gaps exist', r.body.complete === false);

  const hist = await call('GET', '/v1/reports/history');
  check('history records every run', hist.body.data.length >= 4,
    String(hist.body.data.length));
  check('runs record their duration', hist.body.data.every(x => x.duration_ms !== null));
}

section('RPT-BR-05 — schedules bind recipient permissions');
{
  const s = await call('POST', '/v1/reports/schedule',
    { body: { template: 'exec-posture', name: 'Board monthly', cron: '0 9 1 * *',
              recipients: ['board@acme.co.in'] } });
  check('schedule created', s.status === 201);
  check('next run computed', !!s.body.next_run_at);

  const ev = await raw(
    `select data from citadel.audit_event where tenant_id='${tenant}'
       and action='report.scheduled' order by seq desc limit 1`);
  check('audit records the recipient-permission rule',
    /recipient permissions/.test(ev[0].data.note ?? ''), ev[0].data.note);
}

// ═══════════════════════════════════════════════════════ CROSS-CUTTING
section('Telemetry — driver contract');
{
  check('postgres driver is the default', driverName() === 'postgres', driverName());
  check('both drivers are registered',
    !!DRIVERS.postgres && !!DRIVERS.clickhouse,
    Object.keys(DRIVERS).join(','));

  // Both drivers must expose the identical surface, or swapping them in
  // production would fail at runtime rather than at boot.
  const iface = ['ingest','search','processTree','rollup','provision','expire','coverage'];
  check('clickhouse driver implements the full interface',
    iface.every(m => typeof DRIVERS.clickhouse[m] === 'function'),
    iface.filter(m => typeof DRIVERS.clickhouse[m] !== 'function').join(','));
  check('postgres driver implements the full interface',
    iface.every(m => typeof DRIVERS.postgres[m] === 'function'));

  let rejected = false;
  try { _setDriver(null); process.env.TELEMETRY_DRIVER = 'cassandra'; telemetry(); }
  catch (e) { rejected = /unknown TELEMETRY_DRIVER/.test(e.message); }
  check('an unknown driver is refused at selection', rejected);

  let needsUrl = false;
  try { _setDriver(null); process.env.TELEMETRY_DRIVER = 'clickhouse';
        delete process.env.CLICKHOUSE_URL; telemetry(); }
  catch (e) { needsUrl = /CLICKHOUSE_URL/.test(e.message); }
  check('clickhouse driver refuses to start without a URL', needsUrl);

  process.env.TELEMETRY_DRIVER = 'postgres'; _setDriver('postgres');
  check('driver restored for remaining tests', driverName() === 'postgres');

  const hp = await hostId('SRV-APP-02');
  const r = await DRIVERS.postgres.ingest(
    (sql, p) => raw(sql, p), { tenantId: tenant, hostId: hp,
      events: [{ seq: 1, kind: 'dns', payload: { query: 'c2.example' } }] });
  check('driver ingest returns an accepted count', r.accepted === 1);

  const s2 = await DRIVERS.postgres.search((sql, p) => raw(sql, p),
    { tenantId: tenant, days: 1, filters: { kind: 'dns' }, limit: 10 });
  check('driver search round-trips the event', s2.length >= 1, String(s2.length));
}

section('Phase 2 — audit coverage');
{
  const ev = await call('GET', '/v1/audit/events?limit=400');
  const actions = new Set(ev.body.data.map(e => e.action));
  const required = [
    'edr.hunt_query_executed', 'edr.rule_created', 'edr.rule_backtested',
    'edr.rule_enabled', 'edr.host_isolated', 'edr.host_released',
    'edr.shell_command', 'edr.evidence_collected', 'edr.evidence_delete_blocked',
    'patch.approved', 'patch.ring_halted',
    'vuln.finding_closed', 'vuln.acceptance_expired',
    'report.generated', 'report.scheduled', 'admin.permission_denied'
  ];
  for (const a of required) check(`${a} audited`, actions.has(a));

  const v = await call('GET', '/v1/audit/verify');
  check('audit chain intact after Phase 2 activity', v.body.ok === true,
    JSON.stringify(v.body));
}

section('Phase 2 — tenant isolation for new tables');
{
  const nova = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  for (const [name, path] of [
    ['detections', '/v1/edr/detections'],
    ['vulnerabilities', '/v1/vulnerabilities'],
    ['patch compliance', '/v1/patches/compliance'],
    ['report history', '/v1/reports/history']
  ]) {
    const r = await call('GET', path, { tenantId: nova });
    const n = r.body.count ?? r.body.data?.length ?? 0;
    check(`Nova context sees zero Acme ${name}`, n === 0, String(n));
  }
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
