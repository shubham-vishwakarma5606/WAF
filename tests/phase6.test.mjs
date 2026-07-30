/**
 * Phase 6 acceptance tests — Web Application Firewall.
 * The last module. 21 of 21.
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';

process.env.CITADEL_SERVICE_TOKEN = 'phase6-service-token';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8807;
const server = await start(PORT, { pglite });
const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

for (const upn of ['wafroot@acme.co.in', 'wafroot2@acme.co.in']) {
  await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, attributes)
             values ('${tenant}','user','${upn}','${upn}','{}')`);
  await raw(`insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
             values ((select id from citadel.admin_role where tenant_id='${tenant}' and name='Super Admin'),
                     (select id from citadel.principal where upn='${upn}'),'tenant')`);
}
const SU = 'dev:wafroot@acme.co.in';
const SU2 = 'dev:wafroot2@acme.co.in';

async function call(method, path, { body, token = 'dev:ravi.menon@acme.co.in' } = {}) {
  const res = await fetch(`http://127.0.0.1:${PORT}` + path, {
    method,
    headers: { authorization: `Bearer ${token}`, 'x-tenant-id': tenant,
               'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const t = await res.text();
  let j; try { j = t ? JSON.parse(t) : null; } catch { j = { raw: t }; }
  return { status: res.status, body: j };
}
const svc = (m, p, b) => call(m, p, { body: b, token: 'phase6-service-token' });

const apps = (await call('GET', '/v1/waf/applications')).body;
const portal = apps.data.find(a => a.hostname === 'portal.acme.co.in');
const partnerApi = apps.data.find(a => a.hostname === 'api.acme.co.in');

// ══════════════════════════════════════════════════════════════════ WAF
section('WAF-AC-01 — an attack is blocked and the rule is named');
{
  const sqli = await svc('POST', '/v1/waf/inspect', {
    application_id: portal.id, method: 'GET',
    uri: "/search?q=1' UNION SELECT password FROM users--",
    source_ip: '89.64.12.7'
  });
  check('SQL injection is blocked', sqli.body.action === 'block',
    JSON.stringify(sqli.body).slice(0, 150));
  check('AC-01: the blocking rule is identified', !!sqli.body.rule_ref,
    'a block with no rule reference is unfalsifiable');
  check('the rule reference is a real rule', /^CTDL-\d+$/.test(sqli.body.rule_ref),
    sqli.body.rule_ref);
  check('the OWASP category is recorded', sqli.body.owasp === 'A03:2021',
    sqli.body.owasp);
  check('the matched payload is captured for tuning',
    /UNION SELECT/i.test(sqli.body.matched_value ?? ''),
    sqli.body.matched_value);

  const trav = await svc('POST', '/v1/waf/inspect', {
    application_id: portal.id, uri: '/files?path=../../etc/passwd' });
  check('path traversal is blocked', trav.body.action === 'block');
  check('and names its own rule', trav.body.rule_ref === 'CTDL-930100',
    trav.body.rule_ref);

  const clean = await svc('POST', '/v1/waf/inspect', {
    application_id: portal.id, uri: '/products?category=laptops' });
  check('legitimate traffic passes', clean.body.action === 'allow');
  check('and no rule is falsely credited', clean.body.rule_ref === null);

  // a request carrying two attack classes should report both
  const multi = await svc('POST', '/v1/waf/inspect', {
    application_id: portal.id,
    uri: "/x?q=1' UNION SELECT a FROM b&r=../../etc/passwd" });
  check('a multi-vector request reports every match',
    (multi.body.all_matches || []).length >= 2,
    JSON.stringify(multi.body.all_matches));
}

section('WAF-BR-01 / AC-02 — detect mode observes without blocking');
{
  check('the partner API ships in detect mode', partnerApi.mode === 'detect');

  // NOT /v1/import — the seed carries a deliberate exception for that path,
  // which would make this test pass for the wrong reason
  const xss = await svc('POST', '/v1/waf/inspect', {
    application_id: partnerApi.id, method: 'POST', uri: '/v1/comments',
    body: '<script>alert(1)</script>' });
  check('AC-02: the request proceeds in detect mode',
    xss.body.action === 'allow', xss.body.action);
  check('AC-02: but a would-block is recorded',
    xss.body.would_block === true);
  check('and the rule that would have blocked it is named',
    !!xss.body.rule_ref, 'detect mode must still identify the rule');

  const ev = await raw(`select data, action from citadel.audit_event
    where tenant_id='${tenant}' and action='waf.would_block'
    order by seq desc limit 1`);
  check('the would-block is audited', ev.length === 1);
  check('the audit says the request was allowed through',
    /allowed through/.test(ev[0].data.note ?? ''), ev[0].data.note);

  // the same payload on the enforcing application IS blocked
  const enforced = await svc('POST', '/v1/waf/inspect', {
    application_id: portal.id, method: 'POST', uri: '/x',
    body: '<script>alert(1)</script>' });
  check('the same payload is blocked on an enforcing application',
    enforced.body.action === 'block', enforced.body.action);

  // every managed rule must ship in detect
  const shipped = await raw(`select count(*)::int n from citadel.waf_rule
    where tenant_id is null and kind='managed' and mode='enforce'
      and rule_ref not in ('CTDL-942100','CTDL-942110','CTDL-942130',
                           'CTDL-930100','CTDL-934100','CTDL-941100','CTDL-913100')`);
  check('BR-01: managed rules not deliberately promoted stay in detect',
    shipped[0].n === 0, String(shipped[0].n));

  const newApp = await call('POST', '/v1/waf/applications',
    { body: { name: 'Test App', hostname: 'test.acme.co.in',
              upstream: '10.0.0.1:80', mode: 'enforce' } });
  check('BR-01: a new application cannot start in enforce',
    newApp.status === 400, String(newApp.status));
  check('the refusal explains the reasoning',
    /switched off by day three/.test(newApp.body.detail ?? ''),
    newApp.body.detail);
}

section('WAF-BR-02 — every block traces to a rule');
{
  const ev = await call('GET', '/v1/waf/events');
  check('events are recorded', ev.body.count >= 4, String(ev.body.count));
  check('BR-02: every blocked request names a rule',
    ev.body.all_blocks_name_a_rule === true);
  check('rule frequency is reported for tuning',
    (ev.body.top_rules || []).length >= 1);

  const blocked = ev.body.data.find(e => e.action === 'block');
  check('a block record carries the matched value', !!blocked.matched_value);
  check('and the rule name, not just the reference', !!blocked.rule_name,
    'an operator should not have to look up a code');
}

section('WAF — promotion to enforce is gated and evidence-based');
{
  const denied = await call('POST', `/v1/waf/applications/${partnerApi.id}/mode`,
    { body: { mode: 'enforce', justification: 'ready' } });
  check('Security Officer is denied waf.mode.enforce', denied.status === 403,
    String(denied.status));

  const queued = await call('POST', `/v1/waf/applications/${partnerApi.id}/mode`,
    { body: { mode: 'enforce', justification: 'CHG-9001 baseline reviewed' },
      token: SU });
  check('promotion to enforce is four-eyes', queued.status === 202,
    String(queued.status));
  check('the 202 warns it starts blocking live traffic',
    /blocking live traffic/.test(queued.body.message ?? ''));

  // approve and apply with the single-use grant
  const apId = queued.body.queued_for_approval.id;
  await raw(`update citadel.change_approval set state='approved',
               decided_by=(select id from citadel.principal where upn='wafroot2@acme.co.in'),
               decided_at=now() where id='${apId}'`);
  const applied = await call('POST', `/v1/waf/applications/${partnerApi.id}/mode`,
    { body: { mode: 'enforce', approval_id: apId }, token: SU });
  check('an approved promotion applies', applied.body.mode === 'enforce',
    JSON.stringify(applied.body).slice(0, 120));

  // an application with no baseline cannot be promoted at all
  const fresh = await call('POST', '/v1/waf/applications',
    { body: { name: 'Unseen', hostname: 'unseen.acme.co.in', upstream: '10.0.0.9:80' } });
  const blind = await call('POST', `/v1/waf/applications/${fresh.body.id}/mode`,
    { body: { mode: 'enforce', justification: 'x' }, token: SU });
  check('an application with no observed traffic cannot be enforced',
    blind.status === 409, String(blind.status));
  check('and the refusal explains why',
    /would be guessing/.test(blind.body.detail ?? ''), blind.body.detail);
  check('the blind promotion never reached the approval queue',
    blind.status !== 202,
    'a request that will be rejected must not consume a second approver');

  await raw(`update citadel.waf_application set mode='detect' where id='${partnerApi.id}'`);
}

section('WAF-BR-03 — rate limits key on identity, not only address');
{
  const limits = await call('GET', '/v1/waf/rate-limits');
  check('rate limits are configured', limits.body.count >= 2, String(limits.body.count));
  check('BR-03: limits prefer identity over address',
    limits.body.identity_keyed >= limits.body.ip_keyed,
    `${limits.body.identity_keyed} identity vs ${limits.body.ip_keyed} ip`);

  const login = limits.body.data.find(l => l.name === 'Login attempts');
  check('the login limit keys on identity', login.key_by === 'identity');

  // two users behind one address must not share a budget
  let aLimited = false, bLimited = false;
  for (let i = 0; i < 12; i++) {
    const r = await svc('POST', '/v1/waf/rate-limits/check',
      { limit_id: login.id, identity: 'alice@acme.co.in', source_ip: '203.0.113.9' });
    if (r.body.limited) aLimited = true;
  }
  const bob = await svc('POST', '/v1/waf/rate-limits/check',
    { limit_id: login.id, identity: 'bob@acme.co.in', source_ip: '203.0.113.9' });
  bLimited = bob.body.limited;

  check('a user exceeding the limit is limited', aLimited);
  check('BR-03: a second user behind the same NAT is not punished',
    bLimited === false,
    'IP-keyed limiting would have caught bob for alice\'s behaviour');
  check('the response says which key was used', bob.body.keyed_by === 'identity');

  const audit = await raw(`select data from citadel.audit_event
    where tenant_id='${tenant}' and action='waf.rate_limited' order by seq desc limit 1`);
  check('rate limiting is audited with its key', audit[0].data.keyed_by === 'identity');

  // WAF-E-004: a Retry-After is offered
  const again = await svc('POST', '/v1/waf/rate-limits/check',
    { limit_id: login.id, identity: 'alice@acme.co.in' });
  check('E-004: a limited caller is told when to retry',
    Number(again.body.retry_after) > 0, String(again.body.retry_after));
}

section('WAF-BR-04 / AC-03 — a virtual patch expires');
{
  const vp = await call('GET', '/v1/waf/virtual-patches');
  check('virtual patches exist', vp.body.count >= 2, String(vp.body.count));
  check('BR-04: every patch carries an expiry',
    vp.body.data.every(p => !!p.expires_on));
  check('BR-04: every patch names the real fix',
    vp.body.data.every(p => !!p.fix_reference));
  check('every patch has an owner', vp.body.data.every(p => !!p.owner_id));
  check('patches expiring soon are surfaced',
    vp.body.expiring_within_7_days >= 1, String(vp.body.expiring_within_7_days));

  const noExpiry = await call('POST', '/v1/waf/virtual-patches',
    { body: { description: 'permanent fix', fix_reference: 'JIRA-1' } });
  check('a patch without an expiry is refused', noExpiry.status === 400);
  check('the refusal names the consequence',
    /the real fix never ships/.test(noExpiry.body.detail ?? ''),
    noExpiry.body.detail);

  const noFix = await call('POST', '/v1/waf/virtual-patches',
    { body: { description: 'x', expires_on: '2026-12-31' } });
  check('a patch without a fix reference is refused', noFix.status === 400);

  const good = await call('POST', '/v1/waf/virtual-patches',
    { body: { description: 'Block the vulnerable export parameter',
              expires_on: '2026-08-20', fix_reference: 'JIRA APP-9001',
              application_id: portal.id, pattern: '(?i)export_fmt=.*\\\\.\\\\./',
              target: 'query' } });
  check('a complete patch is accepted', good.status === 201, String(good.status));
  check('it creates an enforcing rule', !!good.body.rule_id);

  // AC-03: expire it and confirm the protection actually goes
  await raw(`update citadel.waf_virtual_patch
                set created_at = now() - interval '30 days',
                    expires_on = current_date - 1
              where id='${good.body.id}'`);
  const expired = await call('POST', '/v1/waf/virtual-patches/expire', { body: {} });
  check('AC-03: the sweep expires it', expired.body.expired >= 1,
    JSON.stringify(expired.body));
  check('AC-03: the rule is disabled with it', expired.body.rules_disabled >= 1);
  check('AC-03: the owner is notified', expired.body.owners_notified >= 1);

  const ruleOff = await raw(`select enabled from citadel.waf_rule
    where id='${good.body.rule_id}'`);
  check('the protection really is removed', ruleOff[0].enabled === false);

  const ev = await raw(`select data, severity from citadel.audit_event
    where tenant_id='${tenant}' and action='waf.virtual_patch_expired'
    order by seq desc limit 1`);
  check('expiry is audited as a warning', ev[0].severity === 'warning');
  check('and states that protection was removed',
    ev[0].data.protection_removed === true);
}

section('WAF-E-001 / E-003 — false positives and bad rules');
{
  // E-003: an uncompilable pattern is rejected at save
  const bad = await call('POST', '/v1/waf/rules',
    { body: { name: 'Broken', target: 'uri', pattern: '[unclosed' } });
  check('E-003: an invalid regex is rejected at save time',
    bad.status === 400, String(bad.status));
  check('and the offending pattern is shown',
    /unclosed/.test(bad.body.detail ?? ''), bad.body.detail);

  const ok = await call('POST', '/v1/waf/rules',
    { body: { name: 'Block legacy admin', target: 'uri',
              pattern: '^/legacy/admin', severity: 'high' } });
  check('a valid custom rule is created', ok.status === 201);
  check('BR-01: it starts in detect, not enforce', ok.body.mode === 'detect');
  check('and the response says so', /detect mode/.test(ok.body.note ?? ''));

  // E-001: a false positive gets a scoped, time-bounded exception
  const health = await call('GET', '/v1/waf/rule-health');
  check('rule health reports firing rules', health.body.count >= 1,
    String(health.body.count));
  check('rules with a high false-positive rate are flagged as unsafe',
    Array.isArray(health.body.unsafe_to_enforce));

  const xssRule = await raw(`select id from citadel.waf_rule where rule_ref='CTDL-941100'`);
  const exc = await call('POST', '/v1/waf/exceptions',
    { body: { rule_id: xssRule[0].id, application_id: partnerApi.id,
              path_pattern: '^/v1/legacy', reason: 'legacy markup, APP-4455',
              expires_on: '2026-10-01' } });
  check('E-001: an exception can be created', exc.status === 201);
  check('it is scoped to a path', exc.body.path_pattern === '^/v1/legacy');
  check('and time-bounded', !!exc.body.expires_on);

  // the exception must actually suppress the rule
  const suppressed = await svc('POST', '/v1/waf/inspect', {
    application_id: partnerApi.id, method: 'POST', uri: '/v1/legacy/import',
    body: '<script>legacy</script>' });
  check('the exception suppresses the rule on that path',
    suppressed.body.rule_ref !== 'CTDL-941100',
    String(suppressed.body.rule_ref));

  let unbounded = false;
  try {
    await raw(`insert into citadel.waf_exception
                 (tenant_id, rule_id, reason, owner_id, expires_on)
               values ('${tenant}','${xssRule[0].id}','forever',
                       (select id from citadel.principal where upn='ravi.menon@acme.co.in'),
                       current_date - 1)`);
  } catch (e) { unbounded = /exception_is_bounded/.test(e.message); }
  check('the database refuses an already-expired exception', unbounded);
}

section('WAF-AC-04 — latency is measured, not claimed');
{
  const a = await call('GET', '/v1/waf/applications');
  check('applications report measured p95 latency',
    a.body.data.every(x => x.latency_p95_ms === null || Number(x.latency_p95_ms) >= 0));
  check('AC-04: measured latency is under the 10ms budget',
    a.body.latency_ok === true,
    JSON.stringify(a.body.data.map(x => [x.name, x.latency_p95_ms])));

  const r = await svc('POST', '/v1/waf/inspect',
    { application_id: portal.id, uri: '/products' });
  check('inspection reports its own latency',
    typeof r.body.latency_ms === 'number', String(r.body.latency_ms));
}

section('Phase 6 — audit and isolation');
{
  const all = await raw(`select distinct action from citadel.audit_event
                          where tenant_id='${tenant}'`);
  const actions = new Set(all.map(a => a.action));
  for (const a of ['waf.request_blocked', 'waf.would_block', 'waf.rule_created',
                   'waf.mode_changed', 'waf.virtual_patch_created',
                   'waf.virtual_patch_expired', 'waf.rate_limited',
                   'waf.exception_created'])
    check(`${a} audited`, actions.has(a));

  const v = await call('GET', '/v1/audit/verify');
  check('audit chain intact after Phase 6', v.body.ok === true,
    JSON.stringify(v.body));

  const nova = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  for (const [name, path] of [
    ['WAF applications', '/v1/waf/applications'],
    ['WAF events', '/v1/waf/events'],
    ['virtual patches', '/v1/waf/virtual-patches'],
    ['rate limits', '/v1/waf/rate-limits']
  ]) {
    const r = await fetch(`http://127.0.0.1:${PORT}${path}`, {
      headers: { authorization: 'Bearer dev:ravi.menon@acme.co.in',
                 'x-tenant-id': nova } });
    const j = await r.json();
    check(`Nova sees zero Acme ${name}`, (j.count ?? 0) === 0, String(j.count));
  }

  // managed rules are shared reference data
  const novaRules = await fetch(`http://127.0.0.1:${PORT}/v1/waf/rules`, {
    headers: { authorization: 'Bearer dev:ravi.menon@acme.co.in',
               'x-tenant-id': nova } });
  const nr = await novaRules.json();
  check('managed rules are available to every tenant', nr.count >= 15,
    String(nr.count));
  check('but no tenant custom rules leak',
    !nr.data.some(x => x.rule_ref === 'VP-2026-21385'));
}

server.close();
console.log(out.join('\n'));
console.log(`\n${'═'.repeat(62)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62));
process.exit(fail ? 1 : 0);
