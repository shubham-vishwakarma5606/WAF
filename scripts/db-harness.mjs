import { PGlite } from '@electric-sql/pglite';
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto';
import { citext }   from '@electric-sql/pglite/contrib/citext';
import { btree_gist } from '@electric-sql/pglite/contrib/btree_gist';
import fs from 'node:fs';
import path from 'node:path';

export async function freshDb({quiet=false}={}) {
  const db = new PGlite({ extensions: { pgcrypto, citext, btree_gist } });
  await db.waitReady;
  /* Create the extensions FIRST — which is also what a real Supabase project
     has already done for you. Migrations replay `create extension if not
     exists` harmlessly; pre-creating just keeps the binding step out of the
     migration chain entirely, where some PGlite builds have left catalogue
     rows without the backing implementation. */
  await db.exec('create extension if not exists pgcrypto');
  await db.exec('create extension if not exists citext');
  await db.exec('create extension if not exists btree_gist');
  const dir = new URL('../supabase/migrations/', import.meta.url).pathname;
  const files = fs.readdirSync(dir).filter(f=>f.endsWith('.sql')).sort();
  for (const f of files) {
    const sql = fs.readFileSync(path.join(dir,f),'utf8');
    try { await db.exec(sql); if(!quiet) console.log(' ✓', f); }
    catch(e){ console.log(' ✗', f, '\n   ', e.message); throw e; }
  }
  /* PGlite is ONE long-lived session: a migration's `set search_path` stays
     in force for every query that runs afterwards. Restore the shape the API
     expects (`citadel, public` — public carries pgcrypto) so a migration
     that narrows the path cannot silently break digest()/crypt() at runtime.
     withTenant() also sets it per transaction; this is the belt to those
     braces for code paths that query outside a tenant scope. */
  await db.exec(`set search_path = citadel, public`);
  return db;
}
