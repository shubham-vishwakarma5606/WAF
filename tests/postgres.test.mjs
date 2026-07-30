/**
 * The postgres driver path.
 *
 * ── The defect this exists for ────────────────────────────────────────────
 *
 * Every other test in this suite runs against PGlite, which is real Postgres
 * but ONE LONG-LIVED SESSION. The migrations open with
 * `set search_path = citadel, public`, and 83 of the 109 PL/pgSQL functions
 * reference tables unqualified on the strength of it.
 *
 * Under PGlite that works by accident — the search_path from the last
 * migration is still in force. A real Postgres connection pool hands out a
 * fresh session with the default `"$user", public`, and every one of those
 * functions fails:
 *
 *     relation "admin_role_assignment" does not exist
 *
 * has_permission() is called on every authenticated request, so the effect
 * was total: the entire API returned 500 on the actual deployment target,
 * while 2,208 tests passed against PGlite.
 *
 * This is the same shape as the CORS defect — 1,706 passing tests, a working
 * API and a working console that could not speak, because every test called
 * the API from Node instead of a browser. A test suite only covers the
 * environment it runs in.
 *
 * ── Running it ────────────────────────────────────────────────────────────
 *
 * Needs a real Postgres. Skips cleanly when there is none, so CI without a
 * database does not fail — it says so instead.
 *
 *     DATABASE_URL=postgresql://... npm run test:postgres
 */
import crypto from 'node:crypto';
import { initDb, raw, dbKind } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
const SECRET='prod-test-secret-at-least-32-bytes-long!!', ISS='https://ref.supabase.co/auth/v1';
process.env.SUPABASE_JWT_SECRET=SECRET; process.env.SUPABASE_JWT_ISSUER=ISS;
process.env.SUPABASE_JWT_AUDIENCE='authenticated';
process.env.CITADEL_SERVICE_TOKEN='prod-svc-token';
if (!process.env.DATABASE_URL) {
  console.log('  DATABASE_URL not set — postgres driver tests skipped');
  console.log('  (these are the only tests that exercise a real connection pool)');
  process.exit(0);
}
try {
  await initDb({ url: process.env.DATABASE_URL });
  await raw('select 1');
} catch (e) {
  console.log(`  no reachable Postgres — skipped (${e.message.split('\n')[0]})`);
  process.exit(0);
}
if (dbKind() !== 'postgres') {
  console.log(`  expected the postgres driver, got ${dbKind()} — skipped`);
  process.exit(0);
}
console.log(`\n  driver: ${dbKind()}  (a real connection pool, not PGlite)`);
const s = await start(8895);
/* Whatever tenant this install has — the test must work against any database
   `go-live` produced, not one particular slug. */
const tRow = (await raw(`select id, slug from citadel.tenant order by created_at limit 1`))[0];
if (!tRow) { console.log('  no tenant — run `npm run go-live` first; skipped'); process.exit(0); }
const t = tRow.id;
const admins = await raw(
  `select p.upn from citadel.admin_role_assignment a
     join citadel.admin_role r on r.id=a.role_id
     join citadel.principal p on p.id=a.principal_id
    where r.tenant_id=$1 and r.name='Super Admin' and p.enabled
    order by p.upn`, [t]);
if (admins.length < 2) {
  console.log(`  needs two Super Admins for the four-eyes test (found ${admins.length}); skipped`);
  console.log('  npm run add-admin -- second@example.com "Second Admin"');
  process.exit(0);
}
const ADMIN1 = admins[0].upn, ADMIN2 = admins[1].upn;
const auditorRow = (await raw(
  `select p.upn from citadel.admin_role_assignment a
     join citadel.admin_role r on r.id=a.role_id
     join citadel.principal p on p.id=a.principal_id
    where r.tenant_id=$1 and r.name='Auditor' and p.enabled limit 1`, [t]))[0];
console.log(`  tenant: ${tRow.slug}   admins: ${ADMIN1}, ${ADMIN2}`);
const b64=o=>Buffer.from(typeof o==='string'?o:JSON.stringify(o)).toString('base64url');
const now=()=>Math.floor(Date.now()/1000);
const jwt=(email)=>{const h=b64({alg:'HS256',typ:'JWT'}),
  p=b64({sub:'sub-'+email,email,aud:'authenticated',iss:ISS,iat:now(),exp:now()+3600});
  return `${h}.${p}.${crypto.createHmac('sha256',SECRET).update(`${h}.${p}`).digest('base64url')}`};
const call=async(path,tok,opt={})=>{
  const r=await fetch('http://127.0.0.1:8895'+path,{...opt,
    headers:{authorization:'Bearer '+tok,'x-tenant-id':t,'content-type':'application/json',...opt.headers}});
  return {status:r.status, body:await r.json().catch(()=>null)};
};
let pass=0, fail=0;
const ok=(n,c,d='')=>{ c?pass++:fail++;
  console.log(`  ${c?'✓':'✗'} ${n}${c?'':'  → '+d}`); };

/* Re-runnable against the same database: a fixed hostname would collide with
   the previous run and make the test fail for a reason that is not a defect. */
const HOST = 'PGTEST-' + Math.random().toString(36).slice(2, 8).toUpperCase();

console.log('\n── Every request path works on a pooled connection ─────────');
const tok=jwt(ADMIN1);
let r=await call('/v1/fleet',tok);
ok('JWT auth works on the postgres driver', r.status===200, `${r.status} ${JSON.stringify(r.body).slice(0,90)}`);
const demo = (r.body?.data||[]).filter(h => /SRV-APP|LNX-CAD|MAC-BUILD/.test(h.hostname));
ok('no demo hosts leaked into a production install', demo.length===0,
   JSON.stringify(demo.map(h=>h.hostname)));

r=await call('/v1/fleet/summary',tok);
ok('summary works', r.status===200, String(r.status));

r=await call('/v1/endpoints',tok);
ok('endpoints work', r.status===200, String(r.status));

r=await call('/v1/waf/rules',tok);
ok('WAF reference rules survived the trim', (r.body?.data||[]).length>0, `${(r.body?.data||[]).length} rules`);

// agent enrolment against real postgres
r=await call('/v1/agent/enroll','prod-svc-token',{method:'POST',
  body:JSON.stringify({hostname:HOST,os_family:'linux',os_version:'24.04',agent_version:'4.2.1'})});
ok('an agent enrols', r.status===201, `${r.status} ${JSON.stringify(r.body).slice(0,80)}`);

r=await call('/v1/fleet',tok);
const names=(r.body?.data||[]).map(h=>h.hostname);
ok('and appears in the fleet immediately', names.includes(HOST), JSON.stringify(names));
const mine = (r.body?.data||[]).find(h=>h.hostname===HOST);
ok('with protection state created by the trigger',
   mine?.protection_state==='unknown', String(mine?.protection_state));

// RLS + permissions on the real driver
if (auditorRow) {
  r=await call('/v1/fleet',jwt(auditorRow.upn));
  ok('the Auditor can read the fleet', r.status===200, String(r.status));
  r=await call('/v1/fleet/'+(await raw(`select id from citadel.host where hostname=$1`,[HOST]))[0].id+'/retire',
    jwt(auditorRow.upn),{method:'POST',body:JSON.stringify({justification:'x'})});
  ok('the Auditor is DENIED retirement — read-only means read-only', r.status===403, `${r.status}`);
}

// four-eyes end to end on real postgres
const hid=(await raw(`select id from citadel.host where hostname=$1`,[HOST]))[0].id;
r=await call(`/v1/fleet/${hid}/retire`,tok,{method:'POST',body:JSON.stringify({justification:'decommissioned'})});
ok('a critical action returns 202, not done', r.status===202, String(r.status));
const aid=r.body?.queued_for_approval?.id;
r=await call(`/v1/approvals/${aid}/approve`,tok,{method:'POST',body:'{}'});
ok('the requester CANNOT approve their own', r.status>=400, String(r.status));
r=await call(`/v1/approvals/${aid}/approve`,jwt(ADMIN2),{method:'POST',body:'{}'});
ok('the second Super Admin CAN approve', r.status<400, `${r.status} ${JSON.stringify(r.body).slice(0,80)}`);
r=await call(`/v1/fleet/${hid}/retire`,tok,{method:'POST',body:JSON.stringify({justification:'decommissioned',approval_id:aid})});
ok('and then the action completes', r.body?.ok===true, `${r.status} ${JSON.stringify(r.body).slice(0,80)}`);

// audit chain on real postgres
const chain=await raw(`select count(*) c from citadel.audit_event where tenant_id=$1`,[t]);
ok('audit events are being written', Number(chain[0].c)>0, String(chain[0].c));
r=await call('/v1/audit/verify',tok);
ok('the hash chain verifies on real Postgres', r.body?.ok===true, JSON.stringify(r.body).slice(0,100));

/* The health check is the deployment gate. It used to lie.
   ────────────────────────────────────────────────────────────────────────
   It returned {status:'ok'} without touching the database. Pointed at
   Supabase with a wrong password the process starts, /health answers 200,
   and Render marks the service healthy and sends live traffic to an API
   where every request 500s. A health check that cannot fail is a green
   light wired to nothing. */
console.log('\n── The health check actually checks ────────────────────────');
{
  const h = await fetch('http://127.0.0.1:8895/health');
  const j = await h.json();
  ok('a working database gives 200', h.status === 200, String(h.status));
  ok('and says the database is reachable', j.db === 'reachable', JSON.stringify(j));
  ok('it reports which engine is in use', j.engine === 'postgres', String(j.engine));
  ok('and how long the probe took', typeof j.latency_ms === 'number', String(j.latency_ms));

  const l = await fetch('http://127.0.0.1:8895/healthz');
  ok('liveness is separate from readiness', l.status === 200, String(l.status));
}

/* The regression guard, stated directly: a fresh pooled connection must be
   able to resolve an unqualified table name. If someone removes the
   search_path configuration, this is the test that says so. */
console.log('\n── search_path survives on a fresh pooled connection ────────');
{
  const r = await raw(`select count(*) c from admin_role_assignment`)
    .then(rows => Number(rows[0].c)).catch(e => e.message);
  ok('an unqualified table name resolves outside withTenant',
    typeof r === 'number', String(r));

  const p = await raw(`select citadel.has_permission(
      (select id from citadel.principal where upn=$1),
      'fleet.view','tenant',null) ok`, [ADMIN1])
    .then(rows => rows[0].ok).catch(e => e.message);
  ok('has_permission() executes — the function every request calls',
    p === true, String(p));
}

await raw(`delete from citadel.host where hostname like 'PGTEST-%'`).catch(()=>{});

console.log('\n' + '═'.repeat(62));
console.log(`  ${pass} passed   ${fail} failed   ${pass+fail} total`);
console.log('═'.repeat(62) + '\n');
s.close();
process.exit(fail ? 1 : 0);
