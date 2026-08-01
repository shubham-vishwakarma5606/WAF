import { PGlite } from '@electric-sql/pglite';
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto';
import { citext }   from '@electric-sql/pglite/contrib/citext';
import { btree_gist } from '@electric-sql/pglite/contrib/btree_gist';
import fs from 'node:fs';
import path from 'node:path';

export async function freshDb({quiet=false}={}) {
  const db = new PGlite({ extensions: { pgcrypto, citext, btree_gist } });
  await db.waitReady;
  const dir = new URL('../supabase/migrations/', import.meta.url).pathname;
  const files = fs.readdirSync(dir).filter(f=>f.endsWith('.sql')).sort();
  for (const f of files) {
    const sql = fs.readFileSync(path.join(dir,f),'utf8');
    try { await db.exec(sql); if(!quiet) console.log(' ✓', f); }
    catch(e){ console.log(' ✗', f, '\n   ', e.message); throw e; }
  }
  return db;
}
