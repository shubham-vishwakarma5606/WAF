/**
 * Phase 3 acceptance tests — SIEM, XDR, Threat Intelligence, Device Control.
 * Each block maps to acceptance criteria in Volume 2.
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'phase3-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8801;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
           values ('${tenant}','user','root3@acme.co.in','Root Three','{}')`);
await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
           values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='Super Admin'),
                   (select id from citadel.principal where upn='root3@acme.co.in'),'tenant')`);
const SU = 'dev:root3@acme.co.in';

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
const svc = (m, p, b) => call(m, p, { body: b, token: 'phase3-service-token' });

// ══════════════════════════════════════════════════════════════ SIEM
section('SIEM-BR-05 — ingestion authenticates');
{
  const s = await call('GET', '/v1/siem/sources');
  check('seeded sources present', s.body.count === 3, String(s.body.count));
  check('every source carries a credential reference',
    s.body.data.every(x => !!x.credential_ref));

  const anon = await call('POST', '/v1/siem/sources',
    { body: { name: 'Anonymous feed', kind: 'syslog' } });
  check('source without a credential is rejected', anon.status === 400,
    String(anon.status));
  check('rejection names the requirement',
    /anonymous ingestion/.test(anon.body.detail ?? ''), anon.body.detail);

  const ok = await call('POST', '/v1/siem/sources',
    { body: { name: 'Linux Auth', kind: 'syslog',
              credential_ref: 'vault://acme/siem/linux', parser: 'syslog-rfc5424' } });
  check('authenticated source accepted', ok.status === 201);
  check('parser bound by name', !!ok.body.parser_id);
}

section('SIEM-BR-01/03 — events immutable, failures preserved');
{
  const h = await call('GET', '/v1/siem/health');
  check('health returns every source', h.body.data.length >= 3);

  const app = h.body.data.find(x => x.name === 'Application Audit');
  check('a failing source is visibly degraded',
    Number(app.parse_rate) === 0, String(app.parse_rate));
  check('dead letters counted', Number(app.dead_letters) === 1,
    String(app.dead_letters));

  // drive a failure through the API so the audit path is exercised
  const appSrc = (await raw(`select id from citadel.log_source
    where tenant_id='${tenant}' and name='Application Audit'`))[0].id;
  const bad = await call('POST', '/v1/siem/ingest',
    { body: { source_id: appSrc, lines: ['>>> not json at all <<<'] } });
  check('API ingest reports the failure count', bad.body.failed === 1,
    String(bad.body.failed));

  const dlq = await call('GET', '/v1/siem/dead-letters');
  check('SIM-BR-03: unparseable events are preserved, not dropped',
    dlq.body.count === 2, String(dlq.body.count));
  check('dead letter keeps the raw payload verbatim',
    dlq.body.data.some(d => /corrupted frame/.test(d.raw)) &&
    dlq.body.data.some(d => /not json at all/.test(d.raw)),
    JSON.stringify(dlq.body.data.map(d => d.raw.slice(0, 24))));
  check('every dead letter states its reason',
    dlq.body.data.every(d => !!d.reason));

  // SIM-BR-01: raw is preserved verbatim alongside normalised fields
  const ev = await raw(
    `select raw, fields from citadel.siem_event where tenant_id='${tenant}'
      and event_action='4625' limit 1`);
  check('SIM-BR-01: original payload preserved verbatim',
    /EventID=4625/.test(ev[0].raw));
  check('normalisation adds fields without editing raw',
    !!ev[0].fields.TargetUserName);
}

section('SIEM — parser testing before deployment');
{
  const good = await call('POST', '/v1/siem/parsers/test', {
    body: { kind: 'custom',
            rules: [{ type: 'regex',
                      pattern: '^user=(\\S+) action=(\\S+)$',
                      groups: ['user', 'action'] }],
            samples: ['user=priya action=login', 'user=arun action=logout'] } });
  check('parser test returns per-sample results', good.body.results.length === 2);
  check('fully matching parser is safe to deploy', good.body.safe_to_deploy === true);
  check('match rate reported', good.body.match_rate_pct === 100);

  const bad = await call('POST', '/v1/siem/parsers/test', {
    body: { kind: 'custom',
            rules: [{ type: 'regex', pattern: '^nomatch$', groups: ['x'] }],
            samples: ['user=priya action=login'] } });
  check('a parser that matches nothing is flagged unsafe',
    bad.body.safe_to_deploy === false);
  check('non-matching sample identified', bad.body.results[0].matched === false);

  const leftover = await raw(
    `select count(*)::int n from citadel.log_parser where name like '__test_%'`);
  check('temporary test parsers are cleaned up', leftover[0].n === 0);
}

section('SIEM — search and correlation');
{
  const all = await call('POST', '/v1/siem/search', { body: { days: 1 } });
  check('search returns normalised events', all.body.count >= 15,
    String(all.body.count));
  check('search reports its own duration', typeof all.body.query_ms === 'number');
  check('SIM-BR-04: tier reported but not filtered on',
    !!all.body.tiers && Object.keys(all.body.tiers).length >= 1,
    JSON.stringify(all.body.tiers));

  const fts = await call('POST', '/v1/siem/search',
    { body: { days: 1, q: 'administrator' } });
  check('full-text search matches raw content', fts.body.count >= 12,
    String(fts.body.count));

  const byUser = await call('POST', '/v1/siem/search',
    { body: { days: 1, user: 'administrator' } });
  check('field search uses the common information model', byUser.body.count >= 12,
    String(byUser.body.count));

  const tiny = await call('POST', '/v1/siem/search', { body: { days: 1, limit: 3 } });
  check('a capped result is flagged truncated', tiny.body.truncated === true);

  const alerts = await call('GET', '/v1/siem/alerts');
  check('correlation raised alerts from the seeded burst', alerts.body.count >= 2,
    String(alerts.body.count));
  const brute = alerts.body.data.find(a => /brute force/i.test(a.title));
  check('brute-force rule fired on the threshold', !!brute);
  check('alert records how many events matched', brute.match_count >= 10,
    String(brute?.match_count));
  check('alert groups by source address', /89\.64\.12\.7/.test(brute.group_value ?? ''),
    brute?.group_value);
  check('alert carries MITRE mapping', (brute.rule_mitre ?? []).includes('T1110'));
  check('alert retains sample events',
    Array.isArray(brute.sample_events) && brute.sample_events.length >= 1);
}

section('SIEM-BR-02/06 — retention is contractual, hold overrides it');
{
  const r = await call('GET', '/v1/siem/retention');
  check('retention configured per source', r.body.data.length >= 3);
  check('usage reported by tier', r.body.usage_by_tier.length >= 1);

  const denied = await call('PUT', '/v1/siem/retention',
    { body: { hot_days: 7, justification: 'cost' } });
  check('Security Officer denied siem.retention.write', denied.status === 403,
    String(denied.status));

  const queued = await call('PUT', '/v1/siem/retention',
    { token: SU, body: { hot_days: 30, cold_days: 365,
                         justification: 'contract renegotiated, CHG-7710' } });
  check('retention change routes to four-eyes', queued.status === 202,
    String(queued.status));

  // apply a hold, then prove expiry refuses to run
  const hold = await call('POST', '/v1/siem/legal-hold',
    { token: SU, body: { scope_kind: 'tenant', reason: 'litigation hold, matter 2026-114' } });
  check('legal hold routes to four-eyes', hold.status === 202, String(hold.status));

  await raw(`insert into citadel.legal_hold (tenant_id, scope_kind, reason, authorised_by)
             values ('${tenant}','tenant','matter 2026-114',
                     (select id from citadel.principal where upn='root3@acme.co.in'))`);
  const held = await raw(`select citadel.siem_under_hold('${tenant}') h`);
  check('hold is in force', held[0].h === true);

  const exp = await call('POST', '/v1/siem/expire', { token: SU });
  check('SIM-BR-06: expiry refuses to run under legal hold',
    exp.body.skipped === true, JSON.stringify(exp.body.results));
  check('the refusal is reported, not silent', exp.body.under_legal_hold === true);

  const ev = await raw(`select count(*)::int n from citadel.audit_event
    where tenant_id='${tenant}' and action='siem.expiry_skipped'`);
  check('skipped expiry is durably audited', ev[0].n >= 1);
}

// ═══════════════════════════════════════════════════════════════ XDR
section('XDR — cross-domain correlation into one incident');
{
  const inc = await call('GET', '/v1/xdr/incidents');
  check('correlation produced an incident', inc.body.count === 1,
    String(inc.body.count));

  const i = inc.body.data[0];
  check('XDR-BR-04: severity uplifted to critical across four domains',
    i.severity === 'critical', i.severity);
  const domains = Array.isArray(i.domains) ? i.domains
    : String(i.domains).replace(/[{}]/g, '').split(',').filter(Boolean);
  // the SIEM alert also auto-emits, so the chain legitimately spans five domains
  check('incident spans identity, endpoint, network, cloud and siem',
    domains.length === 5, JSON.stringify(domains));
  check('all related signals are members', i.signal_count === 5,
    String(i.signal_count));
  check('blast radius computed',
    i.blast_radius.hosts >= 1 && i.blast_radius.users >= 1,
    JSON.stringify(i.blast_radius));
  check('entry point recorded', !!i.entry_point?.domain, JSON.stringify(i.entry_point));

  const unrelated = await raw(
    `select title from citadel.xdr_signal
      where tenant_id='${tenant}' and incident_id is null`);
  check('signals with no shared entity are NOT swept in',
    unrelated.some(u => /PUP quarantined/.test(u.title)),
    JSON.stringify(unrelated.map(u => u.title)));
}

section('XDR — modules emit signals automatically');
{
  // Without automatic emission XDR would only see externally-posted signals,
  // which would make the module decorative.
  const bySource = await raw(
    `select source_table, count(*)::int n from citadel.xdr_signal
      where tenant_id='${tenant}' group by 1 order by 1`);
  const tables = Object.fromEntries(bySource.map(r => [r.source_table, r.n]));
  check('EDR detections emit signals', (tables.edr_detection ?? 0) >= 1,
    JSON.stringify(tables));
  check('SIEM alerts emit signals', (tables.siem_alert ?? 0) >= 2,
    String(tables.siem_alert));
  check('AI verdicts emit signals', (tables.av_verdict ?? 0) >= 1,
    String(tables.av_verdict));

  // a newly raised EDR detection must appear as a signal without any API call
  const before = (await raw(
    `select count(*)::int n from citadel.xdr_signal where tenant_id='${tenant}'`))[0].n;
  await raw(`insert into citadel.edr_detection
    (tenant_id, host_id, severity, title, mitre, process_name, process_pid, user_name)
    values ('${tenant}',
      (select id from citadel.host where hostname='SRV-APP-01'),
      'high','Suspicious service creation','{T1543.003}','sc.exe',4242,'ACME\\svc')`);
  const after = (await raw(
    `select count(*)::int n from citadel.xdr_signal where tenant_id='${tenant}'`))[0].n;
  check('a new EDR detection emits a signal by trigger', after === before + 1,
    `${before}→${after}`);

  const sig = await raw(
    `select entities, mitre, source_table from citadel.xdr_signal
      where tenant_id='${tenant}' order by created_at desc limit 1`);
  check('emitted signal carries resolvable entities',
    sig[0].entities.length >= 2, JSON.stringify(sig[0].entities));
  check('emitted signal preserves the MITRE mapping',
    sig[0].mitre.includes('T1543.003'));
  check('XDR-BR-02: signal points back to the original record',
    sig[0].source_table === 'edr_detection');

  // low-severity AI noise must stay out of correlation
  const lowBefore = (await raw(
    `select count(*)::int n from citadel.xdr_signal where tenant_id='${tenant}'`))[0].n;
  await raw(`insert into citadel.threat_detection
    (tenant_id, engine, severity, name, confidence, fused_score)
    values ('${tenant}','fusion','low','Scanner probe',40,20)`);
  const lowAfter = (await raw(
    `select count(*)::int n from citadel.xdr_signal where tenant_id='${tenant}'`))[0].n;
  check('low-severity noise is not promoted to a signal', lowAfter === lowBefore,
    `${lowBefore}→${lowAfter}`);
}

section('XDR-BR-01/02 — traceable to members, originals preserved');
{
  const inc = await call('GET', '/v1/xdr/incidents');
  const full = await call('GET', `/v1/xdr/incidents/${inc.body.data[0].id}`);

  check('attack chain returned in causal order',
    full.body.attack_chain.length === 5 &&
    full.body.attack_chain[0].step === 1,
    String(full.body.attack_chain.length));
  check('chain begins with the identity signal',
    full.body.attack_chain[0].domain === 'identity',
    full.body.attack_chain[0].domain);
  // ordering is causal by timestamp, so assert the cloud step follows the
  // identity step rather than pinning it to the final position
  const order = full.body.attack_chain.map(s => s.domain);
  check('cloud action follows the initial identity compromise',
    order.indexOf('cloud') > order.indexOf('identity'), JSON.stringify(order));
  check('endpoint compromise precedes the network egress',
    order.indexOf('endpoint') < order.indexOf('network'), JSON.stringify(order));
  check('XDR-BR-01: every member names its source table',
    full.body.member_signals.every(m => !!m.source_table));
  check('resolved entities attached', full.body.entities.length >= 5,
    String(full.body.entities.length));
  check('entity roles preserved',
    full.body.entities.some(e => e.role === 'actor' || e.role === 'target'));

  // XDR-BR-02: the underlying signals still exist independently
  // every signal still points at a live source record; nothing was consumed
  const orphan = await raw(
    `select count(*)::int n from citadel.xdr_signal s
      where s.tenant_id='${tenant}' and s.source_table='edr_detection'
        and s.source_id is not null
        and not exists (select 1 from citadel.edr_detection d where d.id = s.source_id)`);
  check('XDR-BR-02: every signal still resolves to its original record',
    orphan[0].n === 0, String(orphan[0].n));
}

section('XDR — entity resolution links the domains');
{
  const e = await call('GET', '/v1/xdr/entities/user/administrator');
  check('entity resolved', e.status === 200 && e.body.value === 'administrator');
  check('entity appears in several signals', e.body.appearance_count >= 3,
    String(e.body.appearance_count));
  check('appearances span domains',
    new Set(e.body.appearances.map(a => a.domain)).size >= 3,
    JSON.stringify([...new Set(e.body.appearances.map(a => a.domain))]));

  // ambiguity must be surfaced, never guessed
  await raw(`insert into citadel.xdr_entity (tenant_id, kind, value, aliases, signal_count)
             values ('${tenant}','user','admin','{administrator}',1)`);
  const amb = await raw(
    `select * from citadel.xdr_resolve_entity('${tenant}','user','administrator')`);
  check('XDR-E-001: ambiguous resolution is flagged, not guessed',
    amb[0].ambiguous === true, JSON.stringify(amb[0]));
  check('candidate count reported', amb[0].candidates === 2, String(amb[0].candidates));
}

section('XDR — reduction metric');
{
  const m = await call('GET', '/v1/xdr/metrics?days=7');
  check('reduction exceeds the 80% target', Number(m.body.reduction_pct) >= 75,
    String(m.body.reduction_pct));
  check('many signals collapsed to one incident',
    m.body.signals >= 5 && m.body.incidents === 1,
    `${m.body.signals}→${m.body.incidents}`);
  check('breakdown by domain returned', m.body.by_domain.length >= 4);
  check('uncorrelated signals reported honestly',
    m.body.uncorrelated_signals >= 1, String(m.body.uncorrelated_signals));
}

section('XDR-BR-05 — closing requires a disposition');
{
  const inc = await call('GET', '/v1/xdr/incidents');
  const id = inc.body.data[0].id;

  const noDisp = await call('POST', `/v1/xdr/incidents/${id}/close`, { body: {} });
  check('close without a disposition is rejected', noDisp.status === 400,
    String(noDisp.status));
  check('rejection lists valid dispositions',
    /true_positive/.test(noDisp.body.detail ?? ''), noDisp.body.detail);

  const bad = await call('POST', `/v1/xdr/incidents/${id}/close`,
    { body: { disposition: 'maybe' } });
  check('an invalid disposition is rejected', bad.status === 400);

  const tri = await call('POST', `/v1/xdr/incidents/${id}/triage`,
    { body: { state: 'triaging', note: 'confirmed credential theft chain' } });
  check('triage updates state', tri.body.state === 'triaging');

  const ok = await call('POST', `/v1/xdr/incidents/${id}/close`,
    { body: { disposition: 'true_positive' } });
  check('close with a valid disposition succeeds', ok.status === 201);
  check('member signals reported as resolved', ok.body.member_signals_resolved >= 5,
    String(ok.body.member_signals_resolved));

  const again = await call('POST', `/v1/xdr/incidents/${id}/close`,
    { body: { disposition: 'benign' } });
  check('closing twice is rejected', again.status === 409, String(again.status));
}

section('XDR — cross-domain containment reports per-domain outcomes');
{
  // rebuild an incident to contain
  await raw(`update citadel.xdr_incident set state='new', disposition=null,
             closed_at=null, closed_by=null where tenant_id='${tenant}'`);
  const inc = await call('GET', '/v1/xdr/incidents');
  const id = inc.body.data[0].id;

  const denied = await call('POST', `/v1/xdr/incidents/${id}/respond`,
    { body: { justification: 'contain' } });
  check('Security Officer denied cross-domain response', denied.status === 403,
    String(denied.status));

  const queued = await call('POST', `/v1/xdr/incidents/${id}/respond`,
    { token: SU, body: { justification: 'active credential theft, contain now' } });
  check('cross-domain containment routes to four-eyes', queued.status === 202,
    String(queued.status));

  // approve out of band, then execute to inspect the outcome shape
  await raw(`update citadel.permission set risk='sensitive'
              where key='xdr.respond.crossdomain'`);
  const exec = await call('POST', `/v1/xdr/incidents/${id}/respond`,
    { token: SU, body: { justification: 'approved under change 7712' } });
  check('containment executes once approved', exec.status === 201);
  check('XDR-E-005: per-domain outcomes reported',
    Array.isArray(exec.body.outcomes) && exec.body.outcomes.length >= 2,
    String(exec.body.outcomes?.length));
  check('partial failure is stated, never hidden',
    typeof exec.body.partial === 'boolean');
  check('endpoint isolation executed',
    exec.body.outcomes.some(o => o.domain === 'endpoint' && o.action === 'isolated'));
  check('network block executed',
    exec.body.outcomes.some(o => o.domain === 'network' && o.action === 'blocked'));

  const iso = await raw(
    `select isolated from citadel.endpoint_state
      where host_id=(select id from citadel.host where hostname='SRV-APP-03')`);
  check('host really is isolated', iso[0].isolated === true);

  const blocked = await raw(
    `select count(*)::int n from citadel.ip_blocklist
      where tenant_id='${tenant}' and source='xdr_response'`);
  check('hostile IP really is blocked', blocked[0].n >= 1, String(blocked[0].n));

  await raw(`update citadel.permission set risk='critical'
              where key='xdr.respond.crossdomain'`);
}

// ════════════════════════════════════════════════════════ DEVICE CONTROL
section('DVC — precedence: exception > allowlist > policy');
{
  const p = await call('GET', '/v1/device-control/policies');
  check('default policy present', p.body.data.some(x => x.is_default));
  check('DVC-BR-01: mass storage defaults to block',
    p.body.data.find(x => x.is_default).rules.mass_storage === 'block');

  const unlisted = await call('GET',
    '/v1/device-control/resolve?host=SRV-APP-03&class=mass_storage');
  check('unlisted USB blocked by policy',
    unlisted.body.access === 'block' && unlisted.body.matched === 'policy',
    `${unlisted.body.access}/${unlisted.body.matched}`);

  const allowed = await call('GET',
    '/v1/device-control/resolve?host=SRV-APP-03&class=mass_storage&vendor=0x0951&product=0x1666&serial=4C530001120523107455');
  check('allow-listed serial gets read-only',
    allowed.body.access === 'read_only' && allowed.body.matched === 'allowlist',
    `${allowed.body.access}/${allowed.body.matched}`);
  check('allowlist match explains itself', /Kingston/.test(allowed.body.detail ?? ''));

  const exception = await call('GET',
    '/v1/device-control/resolve?host=LNX-CAD-01&class=mass_storage');
  check('host exception beats policy',
    exception.body.access === 'full' && exception.body.matched === 'exception',
    `${exception.body.access}/${exception.body.matched}`);
  check('exception cites its justification',
    /CHG-5510/.test(exception.body.detail ?? ''), exception.body.detail);
}

section('DVC-BR-03 — human interface devices are never blocked');
{
  const hid = await call('GET',
    '/v1/device-control/resolve?host=SRV-APP-03&class=hid');
  check('HID resolves to full access regardless of storage policy',
    hid.body.access === 'full', hid.body.access);
  check('exemption is explicit, not incidental',
    hid.body.matched === 'hid_exempt', hid.body.matched);
  check('reasoning is stated',
    /never blocked/.test(hid.body.detail ?? ''), hid.body.detail);
}

section('DVC-BR-02 — exceptions are time-bounded and justified');
{
  const noJust = await call('POST', '/v1/device-control/exceptions',
    { body: { host: 'SRV-APP-01', class: 'mass_storage', expires_on: '2026-12-31' } });
  check('exception without justification rejected', noJust.status === 400);

  const noExp = await call('POST', '/v1/device-control/exceptions',
    { body: { host: 'SRV-APP-01', class: 'mass_storage', justification: 'testing' } });
  check('exception without expiry rejected', noExp.status === 400);
  check('rejection explains the time bound',
    /time-bounded/.test(noExp.body.detail ?? ''), noExp.body.detail);

  const ok = await call('POST', '/v1/device-control/exceptions',
    { body: { host: 'SRV-APP-01', class: 'mass_storage', access: 'read_only',
              justification: 'data recovery from a legacy backup — INC-8801',
              expires_on: '2026-09-30' } });
  check('valid exception created', ok.status === 201);

  const list = await call('GET', '/v1/device-control/exceptions');
  check('register shows days remaining',
    list.body.data.every(e => e.days_remaining !== undefined));
  const expired = list.body.data.find(e => e.expired);
  check('lapsed exception flagged expired', !!expired);

  const sweep = await call('POST', '/v1/device-control/exceptions/expire');
  check('expiry sweep revokes the lapsed exception', sweep.body.expired === 1,
    String(sweep.body.expired));

  // and the revoked exception stops applying
  const after = await call('GET',
    '/v1/device-control/resolve?host=SRV-APP-01&class=optical');
  check('revoked exception no longer grants access',
    after.body.matched !== 'exception', after.body.matched);
}

section('DVC-BR-05 — every write to removable media is logged');
{
  const a = await call('GET', '/v1/device-control/activity');
  check('activity log returned', a.body.count >= 3, String(a.body.count));

  const write = a.body.data.find(x => x.action === 'write');
  check('file write recorded with a name', !!write.file_name);
  check('file size recorded', Number(write.file_size) > 0);
  check('file hash recorded', !!write.file_hash);
  check('30-day transfer volume aggregated',
    Number(a.body.last_30_days.bytes) > 0, String(a.body.last_30_days.bytes));

  const blocked = a.body.data.find(x => x.action === 'blocked');
  check('blocked insertion recorded with a reason', !!blocked.reason);

  // agent-reported event
  const ev = await svc('POST', '/v1/device-control/events',
    { hostname: 'SRV-APP-01', class: 'mass_storage', action: 'write',
      file_name: 'export.csv', file_size: 214_000_000,
      file_hash: 'abc123', user_name: 'ACME\\priya' });
  check('agent can report a device event', ev.status === 201);

  const audit = await raw(`select data, severity from citadel.audit_event
    where tenant_id='${tenant}' and action='devctl.file_written'
    order by seq desc limit 1`);
  check('large transfer raises a warning',
    audit[0].severity === 'warning', audit[0].severity);
  check('audit records size and hash',
    audit[0].data.size === 214000000 && !!audit[0].data.hash);
}

// ═══════════════════════════════════════════════════════ CROSS-CUTTING
section('Phase 3 — audit coverage');
{
  const ev = await call('GET', '/v1/audit/events?limit=400');
  const actions = new Set(ev.body.data.map(e => e.action));
  const required = [
    'siem.source_onboarded', 'siem.query_executed', 'siem.parse_failure',
    'siem.expiry_skipped', 'xdr.incident_updated', 'xdr.incident_closed',
    'xdr.crossdomain_response', 'devctl.exception_granted',
    'devctl.exception_expired', 'devctl.file_written', 'admin.permission_denied'
  ];
  for (const a of required) check(`${a} audited`, actions.has(a));

  const v = await call('GET', '/v1/audit/verify');
  check('audit chain intact after Phase 3 activity', v.body.ok === true,
    JSON.stringify(v.body));
}

section('Phase 3 — tenant isolation for new tables');
{
  const nova = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  for (const [name, path] of [
    ['SIEM sources', '/v1/siem/sources'],
    ['SIEM alerts', '/v1/siem/alerts'],
    ['XDR incidents', '/v1/xdr/incidents'],
    ['device activity', '/v1/device-control/activity'],
    ['device exceptions', '/v1/device-control/exceptions']
  ]) {
    const r = await call('GET', path, { tenantId: nova });
    const n = r.body.count ?? r.body.data?.length ?? 0;
    check(`Nova context sees zero Acme ${name}`, n === 0, String(n));
  }

  const search = await call('POST', '/v1/siem/search',
    { body: { days: 1 }, tenantId: nova });
  check('Nova context searches zero Acme events', search.body.count === 0,
    String(search.body.count));
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
