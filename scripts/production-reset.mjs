#!/usr/bin/env node
/**
 * Production reset — remove every demo/fake row, keep exactly one tenant and
 * one administrator.
 *
 * ── Why this exists ───────────────────────────────────────────────────────
 *
 * A database that ever ran the full *_seed.sql chain (the dev default, the
 * demo environment, a rehearsed deployment) contains Acme India, five invented
 * hosts, fake sessions, fake threats and fake approvals. That is fine for a
 * demo and disqualifying for a production install: an operator cannot tell a
 * real incident from seeded theatre.
 *
 * Migrating forwards, `20260729002700_agent_console.sql` guarantees the anchor
 * (tenant "Default Company", super admin `shubam`). This script removes
 * everything AROUND the anchor. Deleting a tenant cascades to its hosts,
 * sessions, detections, approvals and audit events, so removing every other
 * tenant removes their whole demo estate with them.
 *
 * What it keeps: reference data (permissions, editions, settings catalogue,
 * threat signatures, feeds) and the anchor. What it will not do: run without
 * typing an explicit confirmation, or run against a missing DATABASE_URL.
 *
 * Usage:
 *   export DATABASE_URL='postgresql://...5432/postgres'
 *   npm run production-reset -- --check    # show what would go
 *   npm run production-reset -- --yes      # do it
 */
import postgres from 'postgres';

const c = {
  b: s => `\x1b[1m${s}\x1b[0m`, d: s => `\x1b[90m${s}\x1b[0m`,
  g: s => `\x1b[32m${s}\x1b[0m`, y: s => `\x1b[33m${s}\x1b[0m`, r: s => `\x1b[31m${s}\x1b[0m`
};
const die = (m, h) => {
  console.error(`\n  ${c.r('✗')} ${m}`);
  if (h) console.error(`    ${c.d(h)}`);
  console.error(''); process.exit(1);
};

const args = process.argv.slice(2);
const checkOnly = args.includes('--check') || args.includes('--dry-run');
const yes = args.includes('--yes');

const url = process.env.DATABASE_URL;
if (!url) die('DATABASE_URL is not set.');
if (!checkOnly && !yes)
  die('Refusing without --yes.',
    'This deletes every tenant except Default Company and every principal '
    + 'except shubam. Preview first: npm run production-reset -- --check');

const sql = postgres(url, { max: 1, prepare: false, idle_timeout: 20 });

const tenants = await sql`select id, slug, display_name from citadel.tenant order by created_at`;
const principals = await sql`select upn, display_name, enabled from citadel.principal order by upn`;
const anchorSlug = 'default-company';
const doomed = tenants.filter(t => t.slug !== anchorSlug);

console.log(`\n  ${c.b('CITADEL production reset')}\n`);
console.log(`  tenants (${tenants.length}):`);
for (const t of tenants)
  console.log(`    ${t.slug === anchorSlug ? c.g('KEEP') : c.r('DROP')}  ${t.slug} ${c.d('— ' + t.display_name)}`);
console.log(`  principals (${principals.length}):`);
for (const p of principals)
  console.log(`    ${p.upn === 'shubam' ? c.g('KEEP') : c.r('DROP')}  ${p.upn} ${c.d(p.display_name)}`);

if (checkOnly) {
  console.log(`\n  ${c.y('--check')}: nothing was changed.\n`);
  await sql.end(); process.exit(0);
}

// ensure the anchor exists (someone may run this before migration 2700)
await sql`
  insert into citadel.tenant (slug, display_name, status)
  values (${anchorSlug}, 'Default Company', 'active')
  on conflict (slug) do nothing`;

// tenant.parent_id has no ON DELETE CASCADE (the only tenant FK without one —
// verified against the migrations), so unlink the doomed tree first
await sql`update citadel.tenant set parent_id = null where slug <> ${anchorSlug}`;

/* The schema's guard triggers — audit_event is append-only, soar playbook
   versions are uneditable, case notes are append-only — exist to stop an
   APPLICATION quietly rewriting history, and the list grows with every
   module. A full-estate reset trips them on purpose: this script is not an
   application; it is the database owner saying "I mean it", out loud, at
   the CLI. Every *user* trigger in the schema therefore comes down for
   exactly the duration of the operation (constraint triggers are UNTOUCHED —
   disabling those would stop the cascades themselves working) and goes
   straight back up in the finally. The list is read from the catalogue, so
   the next module's guard is covered without editing this script. From the
   moment this becomes the real install, every promise holds again. */
const guardedTables = await sql`
  select tablename from pg_tables where schemaname = 'citadel'`;
for (const t of guardedTables)
  await sql.unsafe(`alter table citadel."${t.tablename}" disable trigger user`)
    .catch(() => {});

try {
  /* ~90 columns reference principal(id) with NO delete action — the audit-
     trail "who did this" fields (created_by, approved_by, changed_by …).
     Nine of them are NOT NULL. None of those tables cascade to principal,
     and the ordering of tenant cascades against them is not dependable, so
     the reset clears them deliberately, driven by the live constraint
     catalogue rather than a hand-maintained list: a module added later is
     handled without editing this script. Every one of those rows belongs to
     a doomed tenant and is deleted wholesale by the cascade a moment later;
     nulling first is what lets the principal rows die first. */
  const principalRefs = await sql`
    select c.conrelid::regclass::text tbl, a.attname col, a.attnotnull
      from pg_constraint c
      join pg_attribute a on a.attrelid = c.conrelid and a.attnum = any(c.conkey)
     where c.contype = 'f' and c.confrelid = 'citadel.principal'::regclass
       and c.confdeltype = 'a'`;

  // identifiers cannot be bound parameters, so these are built as text. Every
  // fragment comes from pg_constraint and this file — never from the network.
  for (const r of principalRefs) {
    const doomedPrincipals = `
      select p.id from citadel.principal p
       join citadel.tenant t on t.id = p.tenant_id
       where t.slug <> '${anchorSlug}'
          or (p.upn <> 'shubam' and t.slug = '${anchorSlug}')`;
    await sql.unsafe(r.attnotnull
      // rows that cannot outlive their principal: delete them outright
      ? `delete from ${r.tbl} where "${r.col}" in (${doomedPrincipals})`
      // the who-did-it fields NULL on their own FK definition (SET NULL
      // would be nicer; the migrations chose plain NO ACTION)
      : `update ${r.tbl} set "${r.col}" = null where "${r.col}" in (${doomedPrincipals})`);
  }

  for (const t of doomed)
    await sql`delete from citadel.tenant where id = ${t.id}`;

  // inside the anchor tenant, shubam is the only principal
  await sql`
    delete from citadel.principal
     where upn <> 'shubam'
       and tenant_id = (select id from citadel.tenant where slug = ${anchorSlug})`;
} finally {
  for (const t of guardedTables)
    await sql.unsafe(`alter table citadel."${t.tablename}" enable trigger user`)
      .catch(() => {});
}

// the reset itself goes on the new chain, through the one sanctioned writer
await sql`
  select citadel.audit_append(
    (select id from citadel.tenant where slug = ${anchorSlug}),
    'system', 'system.production_reset', 'success', 'notice',
    '{"kind":"cli","display_name":"production-reset"}'::jsonb,
    jsonb_build_object('kind','tenant','name','Default Company'),
    '{}'::jsonb, '{}'::jsonb, '{}'::jsonb,
    jsonb_build_object('dropped_tenants', ${doomed.length},
                       'kept_principal', 'shubam'))`
  .catch(() => {});   // audit_append exists on any full install; reset is already done

const left = await sql`select slug from citadel.tenant`;
const users = await sql`
  select upn from citadel.principal
   where tenant_id = (select id from citadel.tenant where slug = ${anchorSlug})`;

console.log(`\n  ${c.g('✓')} tenants now: ${left.map(t => t.slug).join(', ') || 'none'}`);
console.log(`  ${c.g('✓')} principals in Default Company: ${users.map(u => u.upn).join(', ') || 'none'}`);
console.log(`  ${c.d('sign in as shubam with the documented default password, and change it.')}\n`);
await sql.end();
process.exit(0);
