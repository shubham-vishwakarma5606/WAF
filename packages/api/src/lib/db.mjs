/**
 * Database access layer.
 *
 * Works against either:
 *   - a real Supabase/Postgres instance  (DATABASE_URL set)
 *   - an in-process PGlite instance      (dev / test / CI, no server needed)
 *
 * Every request runs inside a transaction that sets the tenant + principal
 * GUCs, so RLS enforces isolation at the query layer rather than in app code.
 */
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

let impl = null;

export async function initDb({ url = process.env.DATABASE_URL, pglite = null } = {}) {
  if (impl) return impl;

  if (pglite) {
    impl = { kind: 'pglite', db: pglite };
  } else if (url) {
    const postgres = (await import('postgres')).default;
    /* `connection.search_path` is sent as a startup parameter on every new
       pooled connection, so it is right even for queries that never enter
       withTenant() — raw(), health checks, the durable-audit flush. The
       per-transaction set_config in withTenant stays as well: pgbouncer in
       transaction mode does not always replay startup parameters, and this
       failure mode is too total to protect against only once. */
    impl = { kind: 'postgres', sql: postgres(url, {
      max: 10, prepare: false,
      connection: { search_path: 'citadel, public' }
    }) };
  } else {
    // dev fallback: ephemeral in-process Postgres with migrations applied
    const { freshDb } = await import('../../../../scripts/db-harness.mjs');
    impl = { kind: 'pglite', db: await freshDb({ quiet: true }) };
  }
  return impl;
}

export function dbKind() { return impl?.kind; }

/** Raw parameterised query, no tenant context. Use only for bootstrap/health. */
export async function raw(text, params = []) {
  if (!impl) throw new Error('db not initialised');
  if (impl.kind === 'pglite') return (await impl.db.query(text, params)).rows;
  return await impl.sql.unsafe(text, params);
}

/**
 * Run a callback inside a tenant-scoped transaction.
 * ctx = { tenantId, principalId, serviceRole }
 */
export async function withTenant(ctx, fn) {
  if (!impl) throw new Error('db not initialised');
  const { tenantId = null, principalId = null, serviceRole = false } = ctx || {};

  if (impl.kind === 'pglite') {
    const db = impl.db;
    await db.exec('begin');
    try {
      /* Same protection the postgres branch below has, and for the reason
         documented there: PGlite is one long-lived session, so whatever
         search_path the LAST migration set would otherwise stay in force
         for runtime queries. A migration that narrows it (forgetting
         `public`, where pgcrypto lives) silently disables digest()/crypt()
         — every audit insert dies 42883 while 100% of table refs keep
         working. Set it per transaction; never trust leak-over state. */
      await db.query(`select set_config('search_path','citadel, public',true)`);
      await db.query(`select set_config('citadel.tenant_id',$1,true)`, [tenantId ?? '']);
      await db.query(`select set_config('citadel.principal_id',$1,true)`, [principalId ?? '']);
      await db.query(`select set_config('citadel.service_role',$1,true)`, [serviceRole ? 'on' : 'off']);
      const q = async (text, params = []) => (await db.query(text, params)).rows;
      const out = await fn(q);
      await db.exec('commit');
      return out;
    } catch (e) {
      try { await db.exec('rollback'); } catch {}
      throw e;
    }
  }

  return await impl.sql.begin(async (tx) => {
    /* search_path must be set per transaction on a real server.
       ────────────────────────────────────────────────────────────────────
       The migrations open with `set search_path = citadel, public`, and 83
       of the 109 PL/pgSQL functions reference tables unqualified on the
       strength of it — `admin_role_assignment`, not `citadel.admin_role_
       assignment`.

       Under PGlite that works by accident: it is one long-lived session, so
       the search_path set by the last migration is still in force when the
       first query runs. A real Postgres pool hands out a fresh session per
       connection with the default `"$user", public`, and every one of those
       functions fails with `relation "admin_role_assignment" does not exist`.

       The effect was total: has_permission() is called on every authenticated
       request, so ALL of them returned 500. Not a subtle degradation — the
       entire API, dead on arrival, on the deployment target. 2,208 tests
       passed throughout, because every one of them ran against PGlite.

       Setting it here rather than editing 83 functions: it is one line, it
       cannot be forgotten by the next function someone writes, and it is
       transaction-local so it cannot leak between pooled connections. */
    await tx`select set_config('search_path', 'citadel, public', true)`;
    await tx`select set_config('citadel.tenant_id', ${tenantId ?? ''}, true)`;
    await tx`select set_config('citadel.principal_id', ${principalId ?? ''}, true)`;
    await tx`select set_config('citadel.service_role', ${serviceRole ? 'on' : 'off'}, true)`;
    const q = async (text, params = []) => await tx.unsafe(text, params);
    return await fn(q);
  });
}

/** Convenience: single-row query inside a tenant transaction. */
export async function one(ctx, text, params) {
  const rows = await withTenant(ctx, (q) => q(text, params));
  return rows[0] ?? null;
}
