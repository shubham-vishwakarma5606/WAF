#!/usr/bin/env node
/**
 * Apply CITADEL migrations to a Supabase project.
 *   node scripts/supabase-deploy.mjs                 # apply
 *   node scripts/supabase-deploy.mjs --check         # verify only
 * Requires DATABASE_URL (direct connection, port 5432).
 */
import fs from 'node:fs';
import path from 'node:path';
import postgres from 'postgres';

const url = process.env.DATABASE_URL;
if (!url) { console.error('DATABASE_URL is required'); process.exit(1); }
const checkOnly = process.argv.includes('--check');

const sql = postgres(url, { max: 1, prepare: false, idle_timeout: 20 });
const dir = new URL('../supabase/migrations/', import.meta.url).pathname;

await sql`create table if not exists citadel_migrations (
  name text primary key, applied_at timestamptz not null default now(), checksum text)`;

const applied = new Set((await sql`select name from citadel_migrations`).map(r => r.name));
const files = fs.readdirSync(dir).filter(f => f.endsWith('.sql')).sort();

let n = 0;
for (const f of files) {
  if (applied.has(f)) { console.log(' ·', f, '(already applied)'); continue; }
  if (checkOnly) { console.log(' →', f, '(pending)'); n++; continue; }
  const body = fs.readFileSync(path.join(dir, f), 'utf8');
  process.stdout.write(` … ${f}`);
  try {
    await sql.unsafe(body);
    await sql`insert into citadel_migrations (name) values (${f})`;
    console.log('\r ✓', f, '            ');
    n++;
  } catch (e) {
    console.log('\r ✗', f); console.error('   ', e.message); process.exit(1);
  }
}
console.log(checkOnly ? `\n${n} migration(s) pending.` : `\n${n} migration(s) applied.`);

if (!checkOnly && n) {
  const t = await sql`select count(*)::int n from citadel.tenant`;
  const h = await sql`select os_family, count(*)::int n from citadel.host group by 1`;
  console.log(`tenants: ${t[0].n} · hosts: ${h.map(r => `${r.os_family}=${r.n}`).join(' ')}`);
}
await sql.end();
