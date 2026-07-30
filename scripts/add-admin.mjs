#!/usr/bin/env node
/**
 * Add an administrator to a live CITADEL install.
 *
 * ── Why this is a separate tool ───────────────────────────────────────────
 *
 * CITADEL never auto-provisions principals. Supabase Auth answers "who is
 * this?"; CITADEL answers "may they do anything here?". If a principal were
 * created the first time an unknown-but-validly-signed token arrived, then
 * signing up to your Supabase project would be a privilege escalation into a
 * security console. Someone with access has to add people deliberately, and
 * this is that step.
 *
 * ── Four-eyes ─────────────────────────────────────────────────────────────
 *
 * A single Super Admin is a broken install. `CHECK (decided_by <> requested_by)`
 * means a lone administrator can request a critical action — deleting
 * quarantined evidence, enforcing a WAF rule, retiring a host — and then has
 * nobody to approve it. It can be requested and never performed, and nobody
 * finds out until the first emergency. This tool warns until there are two.
 *
 * Usage:
 *   export DATABASE_URL='postgresql://...'          # 5432 or 6543 both fine
 *   npm run add-admin -- someone@company.com "Their Name"
 *   npm run add-admin -- someone@company.com "Their Name" --role "Auditor"
 *   npm run add-admin -- --list
 */
import postgres from 'postgres';

const c = {
  b: s => `\x1b[1m${s}\x1b[0m`, d: s => `\x1b[90m${s}\x1b[0m`,
  g: s => `\x1b[32m${s}\x1b[0m`, y: s => `\x1b[33m${s}\x1b[0m`,
  r: s => `\x1b[31m${s}\x1b[0m`, cy: s => `\x1b[36m${s}\x1b[0m`
};
const die = (m, h) => {
  console.error(`\n  ${c.r('✗')} ${m}`);
  if (h) console.error(`    ${c.d(h)}`);
  console.error(''); process.exit(1);
};

const url = process.env.DATABASE_URL;
if (!url) die('DATABASE_URL is not set.');

const argv = process.argv.slice(2);
const list = argv.includes('--list');
const roleIdx = argv.indexOf('--role');
const role = roleIdx >= 0 ? argv[roleIdx + 1] : 'Super Admin';

/* Filter by index, not by value.
   The previous version compared `i !== roleIdx + 1`, which is right, but it
   also dropped nothing else — so with no --role flag, roleIdx is -1 and
   `roleIdx + 1` is 0, silently discarding the FIRST positional argument. The
   email vanished and the name slid into its place, producing
   "'priya nair' does not look like an email address" for a perfectly good
   command. An off-by-one that only triggers when the optional flag is absent,
   which is the common case. */
const skip = new Set(roleIdx >= 0 ? [roleIdx, roleIdx + 1] : []);
const positional = argv.filter((a, i) => !skip.has(i) && !a.startsWith('--'));

const tenantSlug = (process.env.CITADEL_TENANT_SLUG || '').trim().toLowerCase();
const sql = postgres(url, { max: 1, prepare: false, idle_timeout: 20 });

/* Resolve the tenant. With exactly one, do not make the user name it. */
async function resolveTenant() {
  const rows = tenantSlug
    ? await sql`select id, slug, display_name from citadel.tenant where slug=${tenantSlug}`
    : await sql`select id, slug, display_name from citadel.tenant order by created_at limit 2`;
  if (!rows.length) die(tenantSlug
    ? `no tenant with slug '${tenantSlug}'`
    : 'no tenants exist — run `npm run go-live` first');
  if (!tenantSlug && rows.length > 1) die(
    'this database has more than one tenant',
    'set CITADEL_TENANT_SLUG to say which one');
  return rows[0];
}

const tenant = await resolveTenant();

/* ── --list ──────────────────────────────────────────────────────────────── */

if (list) {
  const admins = await sql`
    select p.upn, p.display_name, p.enabled, r.name role,
           (p.attributes->>'sub') is not null as has_logged_in
      from citadel.admin_role_assignment a
      join citadel.principal p on p.id = a.principal_id
      join citadel.admin_role r on r.id = a.role_id
     where p.tenant_id = ${tenant.id}
     order by r.name, p.upn`;

  console.log(`\n  ${c.b(tenant.display_name)} ${c.d(`(${tenant.slug})`)}\n`);
  if (!admins.length) console.log(`  ${c.y('no administrators')}\n`);
  for (const a of admins) {
    const flags = [
      a.enabled ? null : c.r('disabled'),
      a.has_logged_in ? null : c.d('never logged in')
    ].filter(Boolean).join(' ');
    console.log(`  ${a.role.padEnd(18)} ${a.upn.padEnd(34)} ${flags}`);
  }

  const supers = admins.filter(a => a.role === 'Super Admin' && a.enabled).length;
  console.log('');
  if (supers < 2) {
    console.log(`  ${c.y('!')} ${supers} enabled Super Admin. Four-eyes needs two:`);
    console.log(`    ${c.d('critical actions require an approver who is not the requester,')}`);
    console.log(`    ${c.d('so with one they can be requested and never performed.')}\n`);
  } else {
    console.log(`  ${c.g('✓')} ${supers} Super Admins — four-eyes can complete.\n`);
  }
  await sql.end();
  process.exit(0);
}

/* ── add ─────────────────────────────────────────────────────────────────── */

const email = (positional[0] || '').trim().toLowerCase();
const name = (positional[1] || '').trim();

if (!email) die('no email address given',
  'npm run add-admin -- someone@company.com "Their Name"');
if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
  die(`'${email}' does not look like an email address`);

const [roleRow] = await sql`
  select id, name from citadel.admin_role
   where tenant_id = ${tenant.id} and name = ${role}`;
if (!roleRow) {
  const avail = await sql`select name from citadel.admin_role
                           where tenant_id=${tenant.id} order by name`;
  die(`no admin role named '${role}'`,
    'available: ' + avail.map(r => r.name).join(', '));
}

const [existing] = await sql`
  select id, enabled from citadel.principal
   where tenant_id = ${tenant.id} and upn = ${email}`;

const [principal] = existing
  ? [existing]
  : await sql`
      insert into citadel.principal (tenant_id, kind, upn, email, display_name, enabled)
      values (${tenant.id}, 'user', ${email}, ${email}, ${name || email}, true)
      returning id, enabled`;

await sql`
  insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
  values (${roleRow.id}, ${principal.id}, 'tenant')
  on conflict do nothing`;

console.log('');
console.log(`  ${c.g('✓')} ${email} ${c.d('→')} ${c.b(roleRow.name)} ${
  c.d(`in ${tenant.display_name}`)}`);
if (existing) console.log(`    ${c.d('(principal already existed; role added)')}`);
if (!principal.enabled) console.log(`  ${c.y('!')} this principal is disabled and cannot log in`);

console.log('');
console.log(`  ${c.b('They still need a Supabase login.')}`);
console.log(`  ${c.d('Supabase → Authentication → Users → Add user →')} ${c.cy(email)}`);
console.log(`  ${c.d('The principal is the authorisation; the Supabase user is the identity.')}`);
console.log(`  ${c.d('Both are required, and CITADEL will not create the second for you.')}`);

const [{ count: supers }] = await sql`
  select count(*)::int from citadel.admin_role_assignment a
    join citadel.admin_role r on r.id = a.role_id
    join citadel.principal p on p.id = a.principal_id
   where r.tenant_id = ${tenant.id} and r.name = 'Super Admin' and p.enabled`;

console.log('');
console.log(supers >= 2
  ? `  ${c.g('✓')} ${supers} Super Admins — four-eyes approvals can complete.`
  : `  ${c.y('!')} ${supers} Super Admin — four-eyes still cannot complete.`);
console.log('');

await sql.end();
process.exit(0);
