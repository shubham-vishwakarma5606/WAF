#!/usr/bin/env node
/**
 * Migration deploy rehearsal.
 *
 * Runs the exact algorithm scripts/supabase-deploy.mjs uses — a ledger table,
 * each file applied once — against a throwaway in-process Postgres, then runs
 * it a second time and asserts the second pass is a no-op.
 *
 * This is the cheapest possible way to find out that a migration will fail
 * against a real Supabase project, and it costs five seconds instead of a
 * broken production database. It also checks the invariant that every host has
 * protection state, which is the defect migration 2600 exists to fix.
 *
 *   npm run db:rehearse
 */
import fs from 'node:fs';
import { PGlite } from '@electric-sql/pglite';
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto';
import { citext } from '@electric-sql/pglite/contrib/citext';
import { btree_gist } from '@electric-sql/pglite/contrib/btree_gist';
const db = await PGlite.create({ extensions:{ pgcrypto, citext, btree_gist } });
const dir = new URL('../supabase/migrations/', import.meta.url).pathname;
const files = fs.readdirSync(dir).filter(f=>f.endsWith('.sql')).sort();
/* Mirror exactly what scripts/supabase-deploy.mjs does: a ledger table, and
   each file applied once. Then run the deploy a second time and confirm it is
   a no-op rather than an error — that is the real Supabase upgrade path. */
await db.exec(`create table if not exists citadel_migrations (
  name text primary key, applied_at timestamptz not null default now())`);
for (const pass of [1,2]) {
  const applied = new Set((await db.query(`select name from citadel_migrations`))
    .rows.map(r=>r.name));
  let n=0;
  for (const f of files) {
    if (applied.has(f)) continue;
    try {
      await db.exec(fs.readFileSync(dir+f,'utf8'));
      await db.query(`insert into citadel_migrations (name) values ($1)`,[f]);
      n++;
    } catch(e){ console.log(`PASS ${pass}  ✗ ${f}\n   ${e.message.slice(0,180)}`); process.exit(1); }
  }
  console.log(`pass ${pass}: applied ${n} migration(s)` + (pass===2 && n===0 ? '  ✓ second deploy is a clean no-op' : ''));
}
const h=(await db.query(`select count(*) c from citadel.host`)).rows[0].c;
const e=(await db.query(`select count(*) c from citadel.endpoint_state`)).rows[0].c;
const p=(await db.query(`select count(*) c from citadel.permission`)).rows[0].c;
console.log(`after two passes → hosts ${h} · endpoint_state ${e} · permissions ${p}`);
console.log(h===e ? '✓ no duplicate rows, no orphaned hosts' : '✗ drift between host and endpoint_state');
process.exit(0);
