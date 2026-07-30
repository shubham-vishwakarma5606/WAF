#!/usr/bin/env node
/**
 * CITADEL go-live: take an empty Supabase project to a working install.
 *
 * ── Why this exists rather than a list of instructions ────────────────────
 *
 * DEPLOY.md said "skip the *_seed.sql files in production if you do not want
 * the demo tenant". That advice was wrong and would have produced an unusable
 * system. Measured:
 *
 *     all migrations, no seeds  →  2 permissions, 0 roles, 0 tenants
 *     all migrations + seeds    →  129 permissions + a fake company called
 *                                  Acme India with five invented hosts
 *
 * Neither is what you want in production. Every seed file mixes essential
 * reference data (permissions, editions, WAF rules, URL categories, threat
 * feeds) with demo data, separated by a `-- DEMO TENANT` marker. This splits
 * them at that marker, applies only the reference half, and then creates YOUR
 * tenant and YOUR first administrator.
 *
 * ── What it will not do ───────────────────────────────────────────────────
 *
 * It takes no credentials as arguments — everything comes from the
 * environment, so nothing ends up in your shell history or a file. It refuses
 * to run against a database that already has tenants unless you pass --force,
 * and it always shows you what it is about to do before it does it.
 *
 * Usage:
 *   export DATABASE_URL='postgresql://...5432/postgres'   # DIRECT port
 *   export CITADEL_TENANT_SLUG='acme'
 *   export CITADEL_TENANT_NAME='Acme Corporation'
 *   export CITADEL_ADMIN_EMAIL='you@company.com'
 *   export CITADEL_ADMIN_NAME='Your Name'
 *
 *   npm run go-live -- --check     # show the plan, change nothing
 *   npm run go-live                # do it
 */
import fs from 'node:fs';
import path from 'node:path';
import postgres from 'postgres';

const args = process.argv.slice(2);
const checkOnly = args.includes('--check') || args.includes('--dry-run');
const force = args.includes('--force');
const withDemo = args.includes('--with-demo');

const c = {
  b: s => `\x1b[1m${s}\x1b[0m`, d: s => `\x1b[90m${s}\x1b[0m`,
  g: s => `\x1b[32m${s}\x1b[0m`, y: s => `\x1b[33m${s}\x1b[0m`,
  r: s => `\x1b[31m${s}\x1b[0m`, cy: s => `\x1b[36m${s}\x1b[0m`
};

function die(msg, hint) {
  console.error(`\n  ${c.r('✗')} ${msg}`);
  if (hint) console.error(`    ${c.d(hint)}`);
  console.error('');
  process.exit(1);
}

/* ── configuration ───────────────────────────────────────────────────────── */

const url = process.env.DATABASE_URL;
if (!url) die('DATABASE_URL is not set.',
  'Supabase → Settings → Database → Connection string → URI');

/* TRANSACTION mode (6543) silently breaks DDL: pgbouncer cannot hold the
   advisory locks and session state that CREATE TYPE and multi-statement DO
   blocks need. Failures surface halfway through, leaving a half-migrated
   schema. Refusing beats half-applying. Port 5432 — direct OR session
   pooler — is what migrations need. */
if (/:6543\b/.test(url)) die(
  'DATABASE_URL points at the TRANSACTION pooler (port 6543).',
  'Migrations need port 5432 — either the Direct connection or the Session '
  + 'pooler. Transaction mode cannot hold the locks DDL requires. Port 6543 '
  + 'is for the running API only.');

/* Supabase's direct host (db.<ref>.supabase.co) is IPv6-ONLY unless you pay
   for the IPv4 add-on. Most hosts cannot reach it: Render, Railway, GitHub
   Actions and many corporate networks are IPv4-only. The failure is a bare
   ENETUNREACH or ENOTFOUND several seconds in, which reads like a wrong
   password or a firewall rule and sends people hunting in the wrong place.
   Check it up front and name the fix. */
async function preflightDns(u) {
  const dns = await import('node:dns/promises');
  let host;
  try { host = new URL(u.replace(/^postgres(ql)?:/, 'http:')).hostname; }
  catch { return; }

  /* A literal IP or a local hostname has nothing to preflight. resolve4()
     throws ENOTFOUND on '127.0.0.1' because it is not a DNS name, which made
     this refuse perfectly good local and IP-based connection strings. */
  const net = await import('node:net');
  if (net.isIP(host) || host === 'localhost' || host.endsWith('.local')) return;

  let v4 = [], v6 = [];
  try { v4 = await dns.resolve4(host); } catch {}
  try { v6 = await dns.resolve6(host); } catch {}

  if (!v4.length && !v6.length) die(
    `'${host}' does not resolve.`,
    'Check the hostname. Supabase → Connect shows the exact string.');

  if (!v4.length && v6.length) {
    // Can this machine actually route IPv6, or only look it up?
    const reachable = await new Promise(res => {
      const sock = net.connect({ host: v6[0], port: 5432, family: 6 });
      const done = ok => { sock.destroy(); res(ok); };
      sock.setTimeout(6000);
      sock.on('connect', () => done(true));
      sock.on('error',   () => done(false));
      sock.on('timeout', () => done(false));
    });
    if (!reachable) {
      const ref = /db\.([a-z0-9]+)\.supabase\.co/.exec(host)?.[1];
      die(`'${host}' is IPv6-only and this machine has no IPv6 route.`,
        'Supabase direct connections are IPv6-only without the paid IPv4 '
        + 'add-on. Use the SESSION POOLER instead — same port 5432, works '
        + 'over IPv4:\n\n'
        + `      postgresql://postgres.${ref ?? '<ref>'}:<password>`
        + '@aws-0-<region>.pooler.supabase.com:5432/postgres\n\n'
        + '    Supabase → Connect → Session pooler. Note the username is '
        + `postgres.${ref ?? '<ref>'}, not postgres.\n`
        + '    Render is IPv4-only, so it needs the pooler too.');
    }
  }
}
await preflightDns(url);

/* The pooler rewrites the username: postgres.<ref>, not postgres. Getting
   this wrong yields "Tenant or user not found", which says nothing useful. */
if (/pooler\.supabase\.com/.test(url) && /:\/\/postgres:/.test(url)) die(
  'Pooler connections need the project ref in the username.',
  'Use postgres.<project-ref> rather than postgres — e.g.\n'
  + '      postgresql://postgres.abcdefgh:<password>@aws-0-...pooler.supabase.com:5432/postgres\n'
  + '    Copy it from Supabase → Connect → Session pooler, which fills it in.');

/* A password with $ @ : / ? # & in it must be percent-encoded or the URL
   parser mis-splits it and you get an authentication error for a password
   that is completely correct. */
{
  /* An unencoded @ inside the password mis-splits the URL before any of this
     runs, so catch it by counting: a well-formed URL has exactly one @
     separating credentials from host. More than one means the password
     contains a raw @ and the parser has already taken the WRONG one as the
     separator — which is why the error you get is a confusing authentication
     failure for a password that is perfectly correct. */
  const afterScheme = url.replace(/^postgres(?:ql)?:\/\//, '');
  const ats = (afterScheme.match(/@/g) || []).length;
  if (ats > 1) {
    const lastAt = afterScheme.lastIndexOf('@');
    const creds = afterScheme.slice(0, lastAt);
    const user = creds.slice(0, creds.indexOf(':'));
    const pw = creds.slice(creds.indexOf(':') + 1);
    die('The password in DATABASE_URL contains an unencoded @.',
      `Percent-encode it. Your connection string should be:\n\n`
      + `      postgresql://${user}:${encodeURIComponent(pw)}@${afterScheme.slice(lastAt + 1)}\n\n`
      + '    ($ → %24, @ → %40, : → %3A, / → %2F, ? → %3F, # → %23, & → %26)');
  }

  const m = /^postgres(?:ql)?:\/\/[^:/@]+:([^@]*)@/.exec(url);
  if (m) {
    const raw = m[1];
    const decoded = (() => { try { return decodeURIComponent(raw); } catch { return null; } })();
    if (decoded === null) die(
      'The password in DATABASE_URL contains an invalid percent-escape.');
    // An unencoded @ would have already broken the split above, so what we
    // catch here is the rest: $ : / ? # & and friends left raw.
    if (/[$:/?#&\[\]]/.test(raw)) {
      const enc = encodeURIComponent(raw);
      die('The password in DATABASE_URL contains characters that must be percent-encoded.',
        `Replace the password with: ${enc}\n`
        + '    ($ → %24, @ → %40, : → %3A, / → %2F, ? → %3F, # → %23, & → %26)');
    }
  }
}

const slug = (process.env.CITADEL_TENANT_SLUG || '').trim().toLowerCase();
const name = (process.env.CITADEL_TENANT_NAME || '').trim();
const adminEmail = (process.env.CITADEL_ADMIN_EMAIL || '').trim().toLowerCase();
const adminName = (process.env.CITADEL_ADMIN_NAME || '').trim();

if (!withDemo) {
  if (!slug) die('CITADEL_TENANT_SLUG is not set.', "e.g. 'acme'");
  if (!/^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/.test(slug)) die(
    `CITADEL_TENANT_SLUG '${slug}' is not a valid slug.`,
    'lowercase letters, digits and hyphens; 3-40 characters');
  if (!name) die('CITADEL_TENANT_NAME is not set.', "e.g. 'Acme Corporation'");
  if (!adminEmail) die('CITADEL_ADMIN_EMAIL is not set.',
    'the person who will hold Super Admin — must match their Supabase Auth email');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(adminEmail))
    die(`CITADEL_ADMIN_EMAIL '${adminEmail}' does not look like an email address.`);
}

const sql = postgres(url, { max: 1, prepare: false, idle_timeout: 20,
                            connect_timeout: 20 });

/* ── migration ledger ────────────────────────────────────────────────────── */

const dir = new URL('../supabase/migrations/', import.meta.url).pathname;
const files = fs.readdirSync(dir).filter(f => f.endsWith('.sql')).sort();

/**
 * Split a seed file at its demo marker.
 *
 * Reference data — permissions, editions, the setting catalogue, WAF rules,
 * URL categories, threat feeds — sits above the marker and is REQUIRED: with
 * no permissions there is nothing to grant, and the console is a set of locked
 * doors. Demo data sits below it.
 */
function referenceOnly(body, file) {
  if (!file.includes('seed')) return { sql: body, trimmed: false };
  const i = body.search(/^-- DEMO\b/m);
  if (i < 0) return { sql: body, trimmed: false };
  return { sql: body.slice(0, i), trimmed: true };
}

console.log('');
console.log(`  ${c.b('CITADEL')} ${c.d('· go-live')}`);
console.log(`  ${c.d('─'.repeat(58))}`);

let host = 'unknown';
try { host = new URL(url.replace(/^postgres(ql)?:/, 'http:')).host; } catch {}
console.log(`  ${c.d('target')}    ${host}`);
console.log(`  ${c.d('mode')}      ${withDemo ? c.y('demo data INCLUDED')
  : 'production (reference data only, no demo tenant)'}`);
if (!withDemo) {
  console.log(`  ${c.d('tenant')}    ${name} ${c.d(`(${slug})`)}`);
  console.log(`  ${c.d('admin')}     ${adminName || adminEmail} ${c.d(`<${adminEmail}>`)}`);
}
console.log('');

/* ── preflight ───────────────────────────────────────────────────────────── */

try {
  await sql`select 1`;
} catch (e) {
  const m = e.message || '';
  if (/tenant.{0,10}user .*not found/i.test(m)) {
    const ref = /postgres\.([a-z0-9]+)/.exec(url)?.[1];
    die('The pooler does not recognise this project.',
      'Two causes, both common:\n'
      + '      • wrong REGION in the hostname — aws-0 and aws-1 are different\n'
      + '        clusters, and a project lives on exactly one of them\n'
      + `      • username is not postgres.<ref>${ref ? ` (yours: postgres.${ref})` : ''}\n\n`
      + '    Copy the string verbatim from Supabase → Connect → Session pooler.');
  }
  if (/password authentication failed/i.test(m)) {
    die('The password was rejected.',
      'The host is correct and reachable — this is only the password.\n'
      + '    If it contains $ @ : / ? # &, percent-encode it, or reset it to\n'
      + '    something alphanumeric in Supabase → Settings → Database.');
  }
  die(`cannot connect: ${m}`,
    'Check the password, and that your IP is allowed in Supabase → Settings → Database.');
}

await sql`create table if not exists citadel_migrations (
  name text primary key, applied_at timestamptz not null default now(), checksum text)`;

const applied = new Set(
  (await sql`select name from citadel_migrations`).map(r => r.name));

// Is this already a live system?
let existingTenants = [];
try {
  existingTenants = await sql`select slug, display_name from citadel.tenant order by slug`;
} catch { /* schema not created yet — expected on a first run */ }

if (existingTenants.length && !force && !checkOnly) {
  console.log(`  ${c.y('!')} This database already has ${existingTenants.length} tenant(s):`);
  for (const t of existingTenants) console.log(`      ${t.slug} ${c.d(`— ${t.display_name}`)}`);
  die('Refusing to bootstrap over an existing install.',
    'Re-run with --force if you are certain, or --check to see the plan.');
}

const pending = files.filter(f => !applied.has(f));
console.log(`  ${c.d('migrations')} ${applied.size} applied, ${c.b(String(pending.length))} pending`);
for (const f of pending) {
  const { trimmed } = referenceOnly(fs.readFileSync(path.join(dir, f), 'utf8'), f);
  console.log(`      ${c.d('→')} ${f}${trimmed && !withDemo
    ? c.d('  (reference data only)') : ''}`);
}

if (checkOnly) {
  console.log(`\n  ${c.cy('--check')}: nothing was changed.\n`);
  await sql.end();
  process.exit(0);
}

/* ── apply ───────────────────────────────────────────────────────────────── */

console.log('');
let n = 0;
for (const f of pending) {
  const raw = fs.readFileSync(path.join(dir, f), 'utf8');
  const { sql: body, trimmed } = withDemo
    ? { sql: raw, trimmed: false }
    : referenceOnly(raw, f);

  process.stdout.write(`  ${c.d('…')} ${f}`);
  try {
    await sql.unsafe(body);
    // The ledger records the FILE as applied. Re-running with --with-demo
    // later will not replay it, which is correct: demo data is a one-time
    // decision at install, not something to bolt on afterwards.
    await sql`insert into citadel_migrations (name, checksum)
              values (${f}, ${trimmed && !withDemo ? 'reference-only' : 'full'})`;
    process.stdout.write(`\r  ${c.g('✓')} ${f}${trimmed && !withDemo
      ? c.d('  (reference only)') : ''}          \n`);
    n++;
  } catch (e) {
    process.stdout.write(`\r  ${c.r('✗')} ${f}                    \n`);
    die(e.message, 'Nothing further was applied. Fix and re-run — completed '
      + 'migrations are recorded and will be skipped.');
  }
}
console.log(`\n  ${n} migration(s) applied.`);

/* ── bootstrap the real tenant ───────────────────────────────────────────── */

if (!withDemo) {
  console.log(`\n  ${c.b('Bootstrapping your tenant')}`);

  const [tenant] = await sql`
    insert into citadel.tenant (slug, display_name, status)
    values (${slug}, ${name}, 'active')
    on conflict (slug) do update set display_name = excluded.display_name
    returning id, slug, display_name`;
  console.log(`  ${c.g('✓')} tenant ${c.d(tenant.id)}`);

  /* Built-in admin roles. Super Admin gets every permission EXCEPT the
     critical ones it should not hold unilaterally — no, it gets all of them,
     because a first administrator who cannot grant anything is useless. What
     stops unilateral action is four-eyes at the point of use, not a missing
     grant: critical permissions route to an approval that the requester
     cannot decide themselves. */
  const roles = [
    ['Super Admin', 'Full administrative control. Critical actions still require a second approver.'],
    ['Security Officer', 'Day-to-day security operations. Denied destructive and evidence-deleting actions.'],
    ['Helpdesk L1', 'First-line support. Read-mostly, no policy changes.'],
    ['Auditor', 'Read-only across everything, including the audit chain.']
  ];
  const roleIds = {};
  for (const [rname, desc] of roles) {
    const [r] = await sql`
      insert into citadel.admin_role (tenant_id, name, description, is_builtin)
      values (${tenant.id}, ${rname}, ${desc}, true)
      on conflict do nothing
      returning id`;
    roleIds[rname] = r?.id
      ?? (await sql`select id from citadel.admin_role
                     where tenant_id=${tenant.id} and name=${rname}`)[0].id;
  }
  console.log(`  ${c.g('✓')} ${roles.length} built-in admin roles`);

  // Super Admin: everything.
  await sql`
    insert into citadel.admin_role_permission (role_id, permission_key, effect)
    select ${roleIds['Super Admin']}, key, 'allow' from citadel.permission
    on conflict do nothing`;

  // Auditor: read-only. Anything named .view/.read, plus the audit chain.
  await sql`
    insert into citadel.admin_role_permission (role_id, permission_key, effect)
    select ${roleIds['Auditor']}, key, 'allow' from citadel.permission
     where key like '%.view' or key like '%.read' or key like 'audit.%'
    on conflict do nothing`;

  /* Security Officer: everything non-critical, plus sensitive operational
     work — but explicitly NOT the actions that destroy evidence. Deleting
     quarantined malware is how an insider removes the proof. */
  await sql`
    insert into citadel.admin_role_permission (role_id, permission_key, effect)
    select ${roleIds['Security Officer']}, key, 'allow' from citadel.permission
     where risk in ('normal','sensitive')
    on conflict do nothing`;

  // Helpdesk L1: read plus the few benign actions.
  await sql`
    insert into citadel.admin_role_permission (role_id, permission_key, effect)
    select ${roleIds['Helpdesk L1']}, key, 'allow' from citadel.permission
     where (key like '%.view' or key like '%.read'
            or key in ('session.shadow','endpoint.scan.trigger'))
       and risk = 'normal'
    on conflict do nothing`;

  const [{ count: permCount }] = await sql`
    select count(*)::int from citadel.admin_role_permission
     where role_id = ${roleIds['Super Admin']}`;
  console.log(`  ${c.g('✓')} permissions granted ${c.d(`(Super Admin: ${permCount})`)}`);

  /* The first administrator.

     Created here rather than auto-provisioned on first login, deliberately.
     Supabase Auth will happily issue a token to anyone who signs up to the
     project; if CITADEL created principals on sight, signing up would be a
     privilege escalation into a security console. The principal must exist
     first, and an administrator has to put it there. */
  const [admin] = await sql`
    insert into citadel.principal
      (tenant_id, kind, upn, email, display_name, enabled)
    values (${tenant.id}, 'user', ${adminEmail}, ${adminEmail},
            ${adminName || adminEmail}, true)
    on conflict do nothing
    returning id`;
  const adminId = admin?.id
    ?? (await sql`select id from citadel.principal
                   where tenant_id=${tenant.id} and upn=${adminEmail}`)[0].id;

  await sql`
    insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
    values (${roleIds['Super Admin']}, ${adminId}, 'tenant')
    on conflict do nothing`;
  console.log(`  ${c.g('✓')} ${adminEmail} ${c.d('→ Super Admin')}`);

  /* Four-eyes needs two people who can approve, or every critical action
     deadlocks: `CHECK (decided_by <> requested_by)` means the only Super Admin
     in the system can request a critical action and then cannot approve it.
     Nobody discovers this until the first emergency. */
  console.log('');
  console.log(`  ${c.y('!')} ${c.b('Four-eyes needs a second administrator.')}`);
  console.log(`    ${c.d('Critical actions — deleting quarantined evidence, enforcing a WAF')}`);
  console.log(`    ${c.d('rule, retiring a host — require an approver who is not the requester.')}`);
  console.log(`    ${c.d('With one Super Admin they can be requested and never performed.')}`);
  console.log('');
  console.log(`    ${c.cy('npm run add-admin')} ${c.d('-- colleague@company.com "Their Name"')}`);
}

/* ── verify ──────────────────────────────────────────────────────────────── */

console.log(`\n  ${c.b('Verifying')}`);
const checks = [
  ['permissions', `select count(*)::int c from citadel.permission`, v => v >= 120],
  ['tenants',     `select count(*)::int c from citadel.tenant`,     v => v >= 1],
  ['admin roles', `select count(*)::int c from citadel.admin_role`, v => v >= 1],
  ['principals',  `select count(*)::int c from citadel.principal`,  v => v >= 1],
  ['WAF rules',   `select count(*)::int c from citadel.waf_rule`,   v => v >= 1],
  ['RLS enabled', `select count(*)::int c from pg_tables
                    where schemaname='citadel' and rowsecurity`,    v => v >= 20]
];
let bad = 0;
for (const [label, q, ok] of checks) {
  try {
    const [row] = await sql.unsafe(q);
    const v = Number(row.c);
    const good = ok(v);
    if (!good) bad++;
    console.log(`  ${good ? c.g('✓') : c.r('✗')} ${label.padEnd(14)}${v}`);
  } catch (e) {
    bad++;
    console.log(`  ${c.r('✗')} ${label.padEnd(14)}${e.message.slice(0, 60)}`);
  }
}

// Demo data must NOT be here in production mode.
if (!withDemo) {
  const [{ c: demo }] = await sql`
    select count(*)::int c from citadel.tenant where slug in ('acme-india','nova-textiles')`;
  console.log(`  ${Number(demo) === 0 ? c.g('✓') : c.r('✗')} no demo tenants  ${
    Number(demo) ? c.r(`${demo} found`) : ''}`);
  if (Number(demo)) bad++;
}

const tenantRow = withDemo ? null
  : (await sql`select id from citadel.tenant where slug=${slug}`)[0];

console.log('');
if (bad) {
  console.log(`  ${c.r(`${bad} check(s) failed.`)} The install is not usable as-is.\n`);
  await sql.end();
  process.exit(1);
}

console.log(`  ${c.g('Database is live.')}\n`);
console.log(`  ${c.b('Next')}`);
if (tenantRow) {
  console.log(`   1. Render → environment variables:`);
  console.log(`      ${c.d('DATABASE_URL')}          the ${c.b('POOLED')} string (port ${c.b('6543')})`);
  console.log(`      ${c.d('SUPABASE_JWT_ISSUER')}   https://<ref>.supabase.co/auth/v1`);
  console.log(`      ${c.d('SUPABASE_JWKS_URL')}     https://<ref>.supabase.co/auth/v1/.well-known/jwks.json`);
  console.log(`      ${c.d('CITADEL_CORS_ORIGINS')}  https://<your-site>.netlify.app`);
  console.log(`   2. Netlify → environment variables:`);
  console.log(`      ${c.d('CITADEL_API_URL')}       https://<your-api>.onrender.com`);
  console.log(`      ${c.d('CITADEL_TENANT_ID')}     ${c.cy(tenantRow.id)}`);
  console.log(`   3. Create ${c.cy(adminEmail)} in Supabase → Authentication → Users`);
  console.log(`      ${c.d('The principal exists; the login does not yet.')}`);
  console.log(`   4. ${c.cy('npm run add-admin')} ${c.d('-- second@company.com "Name"')}  ${c.d('(four-eyes)')}`);
}
console.log('');
await sql.end();
process.exit(0);
