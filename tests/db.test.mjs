import { freshDb } from '../scripts/db-harness.mjs';

let pass = 0, fail = 0;
const results = [];
function check(name, cond, detail = '') {
  if (cond) { pass++; results.push(` ✓ ${name}`); }
  else { fail++; results.push(` ✗ ${name}${detail ? '  → ' + detail : ''}`); }
}
function section(s) { results.push(`\n── ${s} ${'─'.repeat(Math.max(0, 58 - s.length))}`); }

const db = await freshDb({ quiet: true });
const one = async (sql, p) => (await db.query(sql, p)).rows[0];
const all = async (sql, p) => (await db.query(sql, p)).rows;

const tenant = (await one(`select id from citadel.tenant where slug='acme-india'`)).id;
const priya  = (await one(`select id from citadel.principal where upn='priya.nair@acme.co.in'`)).id;
const ravi   = (await one(`select id from citadel.principal where upn='ravi.menon@acme.co.in'`)).id;
const arun   = (await one(`select id from citadel.principal where upn='arun.kulkarni@acme.co.in'`)).id;
const dev    = (await one(`select id from citadel.principal where upn='dev.varma@acme.co.in'`)).id;

// ═══════════════════════════════════════════════ RBAC: dynamic membership
section('RBAC — dynamic role membership');
{
  const roles = await all(`select role_name, via from citadel.effective_roles($1) order by role_name`, [priya]);
  const names = roles.map(r => r.role_name);
  check('Priya gains Finance via attribute rule (department=Finance)',
    names.includes('Finance'), JSON.stringify(names));
  check('Finance role arrives via "rule", not static assignment',
    roles.find(r => r.role_name === 'Finance')?.via === 'rule');
  check('Base-User inherited through role hierarchy',
    names.includes('Base-User'));

  const devRoles = (await all(`select role_name from citadel.effective_roles($1)`, [dev])).map(r => r.role_name);
  check('Dev Varma (Design dept) does NOT get Finance',
    !devRoles.includes('Finance'), JSON.stringify(devRoles));

  const arunRoles = (await all(`select role_name from citadel.effective_roles($1)`, [arun])).map(r => r.role_name);
  check('Arun (Finance, Pune) also matches the same rule',
    arunRoles.includes('Finance'));
}

// ═══════════════════════════════════════════════ Policy resolution
section('Policy resolver — precedence & provenance');
{
  const cfg = Object.fromEntries(
    (await all(`select setting_key, value, scope_kind, locked from citadel.resolve_config($1,$2)`,
      [tenant, priya])).map(r => [r.setting_key, r]));

  check('most_restrictive: role Finance (15) beats Base-User & system (30)',
    cfg['session.idle_timeout_min'].value === 15,
    String(cfg['session.idle_timeout_min'].value));
  check('winning scope reported as access_role',
    cfg['session.idle_timeout_min'].scope_kind === 'access_role');

  check('user-scope override beats system default',
    cfg['redirect.clipboard_out'].value === false);
  check('user override flagged as locked',
    cfg['redirect.clipboard_out'].locked === true);
  check('locked system binding cannot be overridden (redirect.drives)',
    cfg['redirect.drives'].value === false && cfg['redirect.drives'].locked === true);

  check('intersection: Finance ["IN","AE"] narrows Base ["IN","AE","SG","GB"]',
    JSON.stringify(cfg['security.allowed_countries'].value) === '["IN","AE"]',
    JSON.stringify(cfg['security.allowed_countries'].value));

  check('unbound setting falls back to catalogue default',
    cfg['session.max_duration_min'].value === 720 &&
    cfg['session.max_duration_min'].scope_kind === 'default');

  // provenance chain
  const prov = (await one(
    `select provenance from citadel.resolve_config($1,$2)
      where setting_key='session.idle_timeout_min'`, [tenant, priya])).provenance;
  check('provenance chain records all 3 candidates',
    prov.chain.length === 3, `len=${prov.chain.length}`);
  check('exactly one chain entry marked applied',
    prov.chain.filter(c => c.applied).length === 1);
  check('applied entry is the Finance value (15)',
    prov.chain.find(c => c.applied)?.value === 15);
}

section('Policy resolver — OS scoping (Windows/Linux/macOS)');
{
  const lin = (await all(`select setting_key from citadel.resolve_config($1,$2,null,null,'linux')`,
    [tenant, priya])).map(r => r.setting_key);
  const mac = (await all(`select setting_key from citadel.resolve_config($1,$2,null,null,'macos')`,
    [tenant, priya])).map(r => r.setting_key);
  const win = (await all(`select setting_key from citadel.resolve_config($1,$2,null,null,'windows')`,
    [tenant, priya])).map(r => r.setting_key);

  check('linux.allow_sudo visible to Linux hosts only',
    lin.includes('linux.allow_sudo') && !mac.includes('linux.allow_sudo') && !win.includes('linux.allow_sudo'));
  check('macos.fda_required visible to macOS hosts only',
    mac.includes('macos.fda_required') && !lin.includes('macos.fda_required'));
  check('redirect.usb_classes on Windows+Linux, not macOS',
    win.includes('redirect.usb_classes') && lin.includes('redirect.usb_classes')
    && !mac.includes('redirect.usb_classes'));
  check('cross-platform settings present on all three',
    ['session.idle_timeout_min','security.mfa_required']
      .every(k => win.includes(k) && lin.includes(k) && mac.includes(k)));
}

// ═══════════════════════════════════════════════ Admin RBAC
section('Admin RBAC — scope, deny-wins, separation of duties');
{
  check('Security Officer CAN read audit',
    (await one(`select citadel.has_permission($1,'audit.read') ok`, [ravi])).ok === true);
  check('Security Officer CAN write policy',
    (await one(`select citadel.has_permission($1,'policy.write') ok`, [ravi])).ok === true);
  check('Security Officer CANNOT delegate roles (explicit deny)',
    (await one(`select citadel.has_permission($1,'rbac.delegate') ok`, [ravi])).ok === false);
  check('Security Officer CANNOT delete recordings (explicit deny)',
    (await one(`select citadel.has_permission($1,'recording.delete') ok`, [ravi])).ok === false);
  check('unheld permission returns false, not null',
    (await one(`select citadel.has_permission($1,'tenant.manage') ok`, [priya])).ok === false);
  check('ordinary user holds no admin permissions',
    (await one(`select citadel.has_permission($1,'session.view') ok`, [priya])).ok === false);
}

section('Separation of duties — DB-enforced');
{
  let blocked = false;
  try {
    await db.query(
      `insert into citadel.change_approval
        (tenant_id, requested_by, permission_key, payload, justification, decided_by, state)
       values ($1,$2,'policy.geo_open','{}','test',$2,'approved')`, [tenant, ravi]);
  } catch (e) { blocked = /no_self_approval/.test(e.message); }
  check('CHECK constraint blocks self-approval', blocked);

  const okOther = await db.query(
    `insert into citadel.change_approval
      (tenant_id, requested_by, permission_key, payload, justification, decided_by, state)
     values ($1,$2,'policy.geo_open','{}','test',$3,'approved') returning id`,
    [tenant, ravi, priya]).then(() => true).catch(() => false);
  check('approval by a different principal is accepted', okOther);
}

// ═══════════════════════════════════════════════ Audit chain
section('Audit — hash chain integrity');
{
  const before = (await one(`select count(*)::int n from citadel.audit_event where tenant_id=$1`, [tenant])).n;
  for (let i = 0; i < 5; i++) {
    await db.query(`select * from citadel.audit_append($1,'session','session.started','success','info',
      $2::jsonb, $3::jsonb)`,
      [tenant, JSON.stringify({ kind: 'user', display_name: 'Priya Nair' }),
        JSON.stringify({ kind: 'session', id: `s${i}` })]);
  }
  const after = (await one(`select count(*)::int n from citadel.audit_event where tenant_id=$1`, [tenant])).n;
  check('audit_append inserts events', after === before + 5, `${before}→${after}`);

  const seqs = (await all(`select seq from citadel.audit_event where tenant_id=$1 order by seq`, [tenant]))
    .map(r => Number(r.seq));
  check('sequence numbers are gapless',
    seqs.every((s, i) => s === i + 1), JSON.stringify(seqs));

  const links = await all(
    `select seq, prev_hash, hash, lag(hash) over (order by seq) prior
       from citadel.audit_event where tenant_id=$1 order by seq`, [tenant]);
  check('each prev_hash equals the prior event hash',
    links.every(r => r.prior === null || r.prev_hash === r.prior));
  check('genesis event chains from 64 zeroes',
    links[0].prev_hash === '0'.repeat(64));

  const v = await one(`select * from citadel.audit_verify($1)`, [tenant]);
  check('audit_verify reports chain intact', v.ok === true, JSON.stringify(v));
  check('audit_verify counted every event', v.checked === after);

  let uBlocked = false, dBlocked = false;
  try { await db.query(`update citadel.audit_event set action='tampered' where tenant_id=$1`, [tenant]); }
  catch (e) { uBlocked = /append-only/.test(e.message); }
  try { await db.query(`delete from citadel.audit_event where tenant_id=$1`, [tenant]); }
  catch (e) { dBlocked = /append-only/.test(e.message); }
  check('UPDATE on audit_event is blocked', uBlocked);
  check('DELETE on audit_event is blocked', dBlocked);
}

// ═══════════════════════════════════════════════ Cross-OS provisioning
section('Local users — cross-OS command planner');
{
  const w = await one(`select citadel.plan_local_user('windows','create_user','vendor_bpo02',
    $1::jsonb) p`, [JSON.stringify({ primary_group: 'Remote Desktop Users', full_name: 'BPO 02', expires_on: '2026-09-30' })]);
  const wj = JSON.stringify(w.p.steps);
  check('Windows create → New-LocalUser', wj.includes('New-LocalUser'));
  check('Windows create → Add-LocalGroupMember', wj.includes('Add-LocalGroupMember'));
  check('Windows expiry → net user /expires', wj.includes('/expires:2026-09-30'));

  const l = await one(`select citadel.plan_local_user('linux','create_user','svc_render',
    $1::jsonb) p`, [JSON.stringify({ primary_group: 'render', login_shell: '/usr/sbin/nologin', rotate_days: 180 })]);
  const lj = JSON.stringify(l.p.steps);
  check('Linux create → useradd', lj.includes('useradd'));
  check('Linux create honours login shell', lj.includes('/usr/sbin/nologin'));
  check('Linux create → chage rotation policy', lj.includes('chage --maxdays 180'));

  const m = await one(`select citadel.plan_local_user('macos','create_user','build_agent',
    $1::jsonb) p`, [JSON.stringify({ primary_group: 'staff', login_shell: '/bin/zsh' })]);
  const mj = JSON.stringify(m.p.steps);
  check('macOS create → dscl record creation', mj.includes('dscl . -create /Users/build_agent'));
  check('macOS create → createhomedir', mj.includes('createhomedir'));
  check('macOS create → dseditgroup for group', mj.includes('dseditgroup'));
  check('macOS uses zsh when requested', mj.includes('/bin/zsh'));

  // all operations produce a plan on all three platforms
  const ops = ['create_user','delete_user','enable_user','disable_user',
    'reset_password','add_group','remove_group','set_expiry'];
  let complete = true, missing = [];
  for (const os of ['windows','linux','macos']) {
    for (const op of ops) {
      const r = await one(`select citadel.plan_local_user($1::citadel.os_family,$2,'u',$3::jsonb) p`,
        [os, op, JSON.stringify({ group: 'g', primary_group: 'g' })]);
      if (!r.p.step_count || r.p.step_count < 1) { complete = false; missing.push(`${os}/${op}`); }
    }
  }
  check(`all ${ops.length} operations planned on all 3 platforms (${ops.length * 3} combos)`,
    complete, missing.join(','));

  const del = await one(`select citadel.plan_local_user('linux','delete_user','tmp_engineer','{}'::jsonb) p`);
  check('Linux delete removes home dir', JSON.stringify(del.p.steps).includes('userdel --remove'));
  const macDel = await one(`select citadel.plan_local_user('macos','delete_user','build_agent','{}'::jsonb) p`);
  check('macOS delete uses sysadminctl', JSON.stringify(macDel.p.steps).includes('sysadminctl -deleteUser'));
}

section('Local users — provisioning queue');
{
  const host = await one(`select id, os_family from citadel.host where hostname='LNX-CAD-01'`);
  const lu = await one(`select id, username from citadel.local_user where username='tmp_engineer'`);
  const job = await one(`select citadel.enqueue_provisioning($1,$2,$3,'reset_password',$4::jsonb,$5) id`,
    [tenant, host.id, lu.id, JSON.stringify({ rotate_days: 90 }), ravi]);
  check('enqueue_provisioning returns a job id', !!job.id);

  const row = await one(`select * from citadel.provisioning_job where id=$1`, [job.id]);
  check('job inherits host OS family automatically', row.os_family === 'linux');
  check('job state starts queued', row.state === 'queued');
  check('job plan is rendered for Linux (chpasswd)',
    JSON.stringify(row.plan).includes('chpasswd'));
}

section('Local users — status view');
{
  const rows = await all(`select * from citadel.v_local_user_status order by username`);
  check('view returns all non-deleted accounts', rows.length === 7, String(rows.length));
  const overdue = rows.filter(r => r.rotation_overdue);
  check('rotation_overdue flags the 210-day password',
    overdue.some(r => r.username === 'audit_ro'), JSON.stringify(overdue.map(r=>r.username)));
  check('password_age_days computed', rows.every(r => r.password_age_days !== null));
  const byOs = rows.reduce((a,r)=>(a[r.os_family]=(a[r.os_family]||0)+1,a),{});
  check('accounts span all three platforms',
    byOs.windows === 4 && byOs.linux === 2 && byOs.macos === 1, JSON.stringify(byOs));
}

// ═══════════════════════════════════════════════ AI threat engine
section('AI threat engine — IP reputation');
{
  const tor = await one(`select * from citadel.ip_reputation_score('185.220.101.44'::inet)`);
  check('known TOR/C2 IP scores 100', tor.score === 100, String(tor.score));
  check('categories include tor', tor.categories.includes('tor'));

  const clean = await one(`select * from citadel.ip_reputation_score('49.36.220.14'::inet)`);
  check('clean residential IP scores 0', clean.score === 0);

  const scanner = await one(`select * from citadel.ip_reputation_score('45.155.205.233'::inet)`);
  check('CIDR containment matches /24 for scanner range', scanner.score === 82);
}

section('AI threat engine — score fusion');
{
  const sigAlone = await one(`select citadel.fuse_threat_score(94::smallint,0::smallint,0::smallint) s`);
  check('decisive signature (94) dominates even with no other signal',
    sigAlone.s === 94, String(sigAlone.s));

  const behavioural = await one(`select citadel.fuse_threat_score(0::smallint,22::smallint,84::smallint) s`);
  check('behavioural 84 + iprep 22 fuses to a high score',
    behavioural.s >= 55 && behavioural.s <= 60, String(behavioural.s));

  const quiet = await one(`select citadel.fuse_threat_score(0::smallint,0::smallint,10::smallint) s`);
  check('low behavioural signal stays low', quiet.s <= 10, String(quiet.s));

  const sat = await one(`select citadel.fuse_threat_score(100::smallint,100::smallint,100::smallint) s`);
  check('fusion saturates at 100', sat.s === 100);
}

section('AI threat engine — end-to-end evaluation');
{
  const signals = JSON.stringify([
    { engine: 'behavioral', name: 'impossible_travel', weight: 45 },
    { engine: 'behavioral', name: 'new_device', weight: 20 },
    { engine: 'behavioral', name: 'data_volume_anomaly', weight: 19 }
  ]);
  const r = await one(
    `select * from citadel.evaluate_threat($1,$2,null,'89.64.12.7'::inet,$3::jsonb)`,
    [tenant, priya, signals]);
  check('impossible-travel scenario reaches high/critical',
    ['high','critical'].includes(r.severity), `${r.fused}/${r.severity}`);
  check('autoresponse triggers terminate above threshold',
    r.action === 'terminate', r.action);
  check('detail breaks down contribution per engine',
    r.detail.behavioral === 84 && r.detail.iprep === 91,
    JSON.stringify(r.detail));
  check('IP categories surfaced in detail',
    r.detail.ip_categories.includes('bruteforce'));

  const benign = await one(
    `select * from citadel.evaluate_threat($1,$2,null,'49.36.220.14'::inet,'[]'::jsonb)`,
    [tenant, priya]);
  check('benign session scores low and takes no action',
    benign.fused === 0 && benign.action === 'none', `${benign.fused}/${benign.action}`);
}

// ═══════════════════════════════════════════════ Licensing
section('Licensing — seats, modules, enforcement');
{
  const ok = await one(`select * from citadel.license_check($1,'access')`, [tenant]);
  check('access module allowed on Ultimate licence', ok.allowed === true);

  const ai = await one(`select * from citadel.license_check($1,'ai')`, [tenant]);
  check('ai module allowed on Ultimate licence', ai.allowed === true);

  const nova = (await one(`select id from citadel.tenant where slug='nova-textiles'`)).id;
  const novaAi = await one(`select * from citadel.license_check($1,'ai')`, [nova]);
  check('ai module denied on Web Mobile licence',
    novaAi.allowed === false, novaAi.reason);
  check('denial gives a readable reason',
    /no active licence/.test(novaAi.reason));

  const pixel = (await one(`select id from citadel.tenant where slug='pixel-labs'`)).id;
  const pixelAccess = await one(`select * from citadel.license_check($1,'access')`, [pixel]);
  check('unsupported (expired) licence denies access',
    pixelAccess.allowed === false, pixelAccess.reason);

  const acts = await all(`select * from citadel.license_activation`);
  check('licence bound to 3 host fingerprints', acts.length === 3);

  const mrr = await one(`select sum(mrr_usd)::numeric total from citadel.subscription_plan`);
  check('MRR computed column sums across plans',
    Number(mrr.total) > 0, String(mrr.total));
}

// ═══════════════════════════════════════════════ Multi-tenancy / RLS
section('Multi-tenancy — RLS isolation');
{
  await db.exec(`create role tenant_user nologin;
                 grant usage on schema citadel to tenant_user;
                 grant select, insert, update, delete on all tables in schema citadel to tenant_user;`);

  const nova = (await one(`select id from citadel.tenant where slug='nova-textiles'`)).id;

  await db.exec(`set role tenant_user`);
  await db.query(`select set_config('citadel.tenant_id',$1,false)`, [tenant]);
  const seenAcme = (await all(`select id from citadel.host`)).length;

  await db.query(`select set_config('citadel.tenant_id',$1,false)`, [nova]);
  const seenNova = (await all(`select id from citadel.host`)).length;

  await db.exec(`reset role`);
  await db.query(`select set_config('citadel.tenant_id','',false)`);

  check('Acme tenant context sees its 5 hosts', seenAcme === 5, String(seenAcme));
  check('Nova tenant context sees 0 Acme hosts (isolation holds)', seenNova === 0, String(seenNova));

  const total = (await all(`select id from citadel.host`)).length;
  check('service role (no RLS) still sees everything', total === 5);
}

section('Config history — point-in-time reconstruction');
{
  // pick the Finance binding explicitly (value 15) so the assertion is deterministic
  const b = await one(`select sb.id, sb.value from citadel.setting_binding sb
     join citadel.access_role ar on ar.id = sb.scope_id
    where sb.tenant_id=$1 and sb.setting_key='session.idle_timeout_min'
      and sb.scope_kind='access_role' and ar.name='Finance'`, [tenant]);
  check('baseline Finance binding is 15', b.value === 15, String(b.value));
  await db.query(`update citadel.setting_binding set value='20' where id=$1`, [b.id]);

  const h = await all(`select operation, old_value, new_value from citadel.setting_binding_history
     where binding_id=$1 order by id`, [b.id]);
  check('history captured the create', h[0].operation === 'create');
  check('history captured the update with before/after',
    h.at(-1).operation === 'update' && h.at(-1).old_value === 15 && h.at(-1).new_value === 20,
    JSON.stringify(h.at(-1)));

  await db.query(`delete from citadel.setting_binding where id=$1`, [b.id]);
  const h2 = await all(`select operation from citadel.setting_binding_history
     where binding_id=$1 order by id`, [b.id]);
  check('history captured the delete', h2.at(-1).operation === 'delete');
}

section('Live session view');
{
  const host = (await one(`select id from citadel.host where hostname='SRV-APP-02'`)).id;
  const roles = (await all(`select role_id from citadel.effective_roles($1)`, [priya])).map(r => r.role_id);
  await db.query(
    `insert into citadel.session (tenant_id, principal_id, host_id, client_kind, source_ip,
        geo_country, geo_city, applied_roles, risk_score, mfa_method, state)
     values ($1,$2,$3,'html5','49.36.220.14','IN','Mumbai',$4::uuid[],12,'totp','active')`,
    [tenant, priya, host, roles]);

  const live = await all(`select * from citadel.v_live_session where tenant_id=$1`, [tenant]);
  check('live view returns the active session', live.length === 1);
  check('view joins user display name', live[0].user_name === 'Priya Nair');
  check('view resolves host and OS family',
    live[0].host === 'SRV-APP-02' && live[0].os_family === 'windows');
  check('view expands applied role ids to names',
    live[0].roles.includes('Finance'), JSON.stringify(live[0].roles));
  check('duration computed from started_at', live[0].duration_s >= 0);
}

console.log(results.join('\n'));
console.log(`\n${'═'.repeat(64)}`);
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(64));
process.exit(fail ? 1 : 0);
