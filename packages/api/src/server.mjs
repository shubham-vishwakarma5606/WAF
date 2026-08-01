/**
 * CITADEL API — dependency-free HTTP server (node:http only).
 *
 * Design rules enforced here:
 *   1. Every mutation emits an audit event. No exceptions.
 *   2. Every permission check is scope-aware and logged when it denies.
 *   3. Tenant context is set per-request; RLS does the isolation.
 *   4. Critical permissions route to four-eyes approval instead of executing.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { URL } from 'node:url';
import { initDb, withTenant, raw, dbKind } from './lib/db.mjs';
import { emit, actorOf, sourceOf, flushDurable } from './lib/audit.mjs';
import { verifyJwt, jwtConfig } from './lib/jwt.mjs';

import { registerIdentity }   from './routes/identity.mjs';
import { registerPolicy }     from './routes/policy.mjs';
import { registerSessions }   from './routes/sessions.mjs';
import { registerLocalUsers } from './routes/localusers.mjs';
import { registerThreat }     from './routes/threat.mjs';
import { registerLicense }    from './routes/license.mjs';
import { registerMsp }        from './routes/msp.mjs';
import { registerAudit }      from './routes/audit.mjs';
import { registerAgent }      from './routes/agent.mjs';
import { registerAuth }       from './routes/auth.mjs';
import { registerEndpoint }   from './routes/endpoint.mjs';
import { registerAntivirus }  from './routes/antivirus.mjs';
import { registerDashboard }  from './routes/dashboard.mjs';
import { registerEdr }        from './routes/edr.mjs';
import { registerPosture }    from './routes/posture.mjs';
import { registerSiem }       from './routes/siem.mjs';
import { registerXdr }        from './routes/xdr.mjs';
import { registerSoar }       from './routes/soar.mjs';
import { registerSoc }        from './routes/soc.mjs';
import { registerWeb }        from './routes/web.mjs';
import { registerTriggers }   from './routes/triggers.mjs';
import { registerCloud }      from './routes/cloud.mjs';
import { registerMdm }        from './routes/mdm.mjs';
import { registerCopilot }    from './routes/copilot.mjs';
import { registerWaf }        from './routes/waf.mjs';
import { registerFleet }      from './routes/fleet.mjs';

// ───────────────────────────────────────────────────────── router ──────────
const routes = [];
export function route(method, pattern, handler, opts = {}) {
  const keys = [];
  const rx = new RegExp('^' + pattern.replace(/:([A-Za-z_]+)/g, (_, k) => {
    keys.push(k); return '([^/]+)';
  }) + '$');
  // Specificity: a literal segment must always beat a parameter, regardless of
  // registration order. Without this, GET /v1/endpoints/scans is swallowed by
  // GET /v1/endpoints/:id depending purely on which file registered first.
  const segments = pattern.split('/').filter(Boolean);
  const specificity = segments.reduce(
    (a, seg) => a + (seg.startsWith(':') ? 1 : 2), 0) * 100 + segments.length;
  routes.push({ method, rx, keys, handler, pattern, specificity, ...opts });
  routes.sort((a, b) => b.specificity - a.specificity);
}

/**
 * The registered route table, for tooling.
 *
 * The documentation generator reads THIS rather than a hand-maintained
 * catalogue. A spec derived from the planned API drifts the moment an endpoint
 * is added, and nothing fails when it does — which is exactly what happened
 * between Phase 1 and Phase 5, leaving ~170 operations undocumented and ~48
 * documented that never existed.
 */
export function listRoutes() {
  return routes.map(r => ({
    method: r.method,
    pattern: r.pattern,
    params: r.keys,
    public: Boolean(r.public),
    specificity: r.specificity
  })).sort((a, b) => a.pattern.localeCompare(b.pattern) || a.method.localeCompare(b.method));
}

export class HttpError extends Error {
  constructor(status, title, detail) { super(detail || title); this.status = status; this.title = title; }
}

// ─────────────────────────────────────────────────── auth / context ────────
/**
 * Is `Bearer dev:<upn>` — which trusts the header and asks for no proof —
 * allowed to work?
 *
 * It is refused whenever real auth is configured, and refused whenever
 * NODE_ENV is production, whichever comes first. Both, because either alone
 * fails open: someone deploys without NODE_ENV set, or configures Supabase and
 * leaves the back door standing next to it. CITADEL_ALLOW_DEV_AUTH=1 forces it
 * on for a staging box that genuinely wants it, and that has to be typed
 * deliberately.
 */
function devAuthAllowed(cfg) {
  if (process.env.CITADEL_ALLOW_DEV_AUTH === '1') return true;
  if (process.env.NODE_ENV === 'production') return false;
  return !cfg.enabled;
}

/**
 * Map a verified JWT onto a CITADEL principal.
 *
 * Deliberately does NOT auto-create principals. Supabase Auth answers "who is
 * this?"; CITADEL answers "may they do anything here?". Auto-provisioning on
 * first sight would mean anyone who can sign up to the Supabase project
 * becomes a principal in a security console. An administrator invites people;
 * the token only proves they are who the invitation named.
 */
async function principalForClaims(claims) {
  const email = claims.email
    ?? claims.user_metadata?.email
    ?? claims['https://citadel/upn']
    ?? null;

  // Match on the Supabase user id first — it is stable across email changes —
  // then fall back to email/UPN for principals invited before first login.
  const rows = await raw(
    `select p.id, p.tenant_id, p.display_name, p.upn, p.enabled
       from citadel.principal p
      where p.attributes->>'sub' = $1
         or ($2::text is not null and (p.upn = $2 or p.email = $2))
      order by (p.attributes->>'sub' = $1) desc
      limit 1`,
    [claims.sub ?? '', email]);

  if (!rows.length)
    throw new HttpError(401, 'unauthorized', 'no principal is provisioned for this identity');
  if (!rows[0].enabled)
    throw new HttpError(401, 'unauthorized', 'principal is disabled');

  // Bind the Supabase subject on first successful login so later logins match
  // on `sub` even if the address changes.
  if (claims.sub && rows[0].id) {
    await raw(
      `update citadel.principal
          set attributes = jsonb_set(coalesce(attributes,'{}'::jsonb),'{sub}', to_jsonb($2::text), true)
        where id = $1 and coalesce(attributes->>'sub','') <> $2`,
      [rows[0].id, claims.sub]).catch(() => { /* non-fatal: auth still succeeded */ });
  }
  return rows[0];
}

async function resolveContext(req) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  const tenantHeader = req.headers['x-tenant-id'] || null;

  if (!token) throw new HttpError(401, 'unauthorized', 'missing or invalid bearer token');

  // Service tokens bypass RLS — used by agents and internal jobs.
  // Compared in constant time: a plain `===` on a secret leaks its prefix to
  // anyone patient enough to measure.
  const svc = process.env.CITADEL_SERVICE_TOKEN;
  if (svc && token.length === svc.length &&
      crypto.timingSafeEqual(Buffer.from(token), Buffer.from(svc))) {
    return { serviceRole: true, tenantId: tenantHeader, principalId: null,
             displayName: 'service' };
  }

  // Console session bears — issued by POST /v1/auth/login, stored as sha256
  // only. These are real credentials verified against the database on every
  // request, so they are honoured in every environment (unlike dev: tokens).
  if (token.startsWith('ctdl_sess_')) {
    const hash = crypto.createHash('sha256').update(token).digest('hex');
    const rows = await raw(
      `select p.id, p.tenant_id, p.display_name, p.upn, p.enabled,
              s.expires_at, s.revoked_at
         from citadel.auth_session s
         join citadel.principal p on p.id = s.principal_id
        where s.token_hash = $1`, [hash]);
    const s = rows[0];
    // Same reason for every refusal: which check failed is information an
    // attacker should not get and the audit trail already has.
    if (!s || s.revoked_at || new Date(s.expires_at) < new Date() || !s.enabled)
      throw new HttpError(401, 'unauthorized', 'session is invalid, expired or revoked');
    return {
      serviceRole: false,
      tenantId: tenantHeader || s.tenant_id,
      principalId: s.id, displayName: s.display_name, upn: s.upn,
      authKind: 'session'
    };
  }

  const cfg = jwtConfig();

  // Real auth: a Supabase JWT.
  if (cfg.enabled && !token.startsWith('dev:')) {
    let claims;
    try {
      claims = await verifyJwt(token, cfg);
    } catch (e) {
      // The reason is logged, never returned. Telling a caller *which* check
      // failed hands them a debugger for forging tokens.
      console.warn('[auth] jwt rejected:', e.message);
      throw new HttpError(401, 'unauthorized', 'invalid or expired token');
    }
    const p = await principalForClaims(claims);
    return {
      serviceRole: false,
      tenantId: tenantHeader || p.tenant_id,
      principalId: p.id, displayName: p.display_name, upn: p.upn,
      authKind: 'jwt'
    };
  }

  // Demo/dev auth: `Bearer dev:<upn>`. Trusts the header entirely.
  if (token.startsWith('dev:')) {
    if (!devAuthAllowed(cfg))
      throw new HttpError(401, 'unauthorized',
        'dev authentication is disabled; present a valid bearer token');
    const upn = token.slice(4);
    const rows = await raw(
      `select p.id, p.tenant_id, p.display_name, p.upn
         from citadel.principal p where p.upn = $1 and p.enabled`, [upn]);
    if (!rows.length) throw new HttpError(401, 'unauthorized', 'unknown principal');
    const p = rows[0];
    return {
      serviceRole: false,
      tenantId: tenantHeader || p.tenant_id,
      principalId: p.id, displayName: p.display_name, upn: p.upn,
      authKind: 'dev'
    };
  }

  throw new HttpError(401, 'unauthorized', 'missing or invalid bearer token');
}

/** Scope-aware permission gate. Denials are audited. */
export async function requirePerm(q, ctx, perm, scopeKind = 'tenant', scopeId = null) {
  if (ctx.serviceRole) return true;
  const rows = await q(`select citadel.has_permission($1,$2,$3,$4) ok`,
    [ctx.principalId, perm, scopeKind, scopeId]);
  if (!rows[0]?.ok) {
    await emit(q, {
      tenantId: ctx.tenantId, category: 'admin', action: 'admin.permission_denied',
      outcome: 'denied', severity: 'warning',
      actor: actorOf(ctx), target: { kind: 'permission', name: perm },
      data: { scope_kind: scopeKind, scope_id: scopeId }, durable: true
    });
    throw new HttpError(403, 'forbidden', `missing permission ${perm}`);
  }
  return true;
}

/**
 * Critical permissions never execute inline — they queue for four-eyes.
 *
 * Returning null means "proceed". That happens in two cases: the permission is
 * not critical, or the caller presented an approval that a second person has
 * already granted for this exact permission.
 *
 * The second case was missing until Phase 5. Without it a critical action could
 * be requested and approved but never actually performed — the approval queue
 * filled up and nothing could ever drain it. Every test had asserted the 202
 * and stopped there, so four-eyes looked complete while being a dead end.
 */
export async function requireApprovalIfCritical(q, ctx, perm, payload, justification,
                                                approvalId = null) {
  const rows = await q(`select risk from citadel.permission where key=$1`, [perm]);
  if (rows[0]?.risk !== 'critical') return null;

  if (approvalId) {
    const a = await q(
      `select * from citadel.change_approval
        where id=$1 and tenant_id=$2 and permission_key=$3`,
      [approvalId, ctx.tenantId, perm]);
    if (!a.length) throw new HttpError(404, 'not_found',
      'no approval of that id exists for this permission');
    if (a[0].state === 'applied') throw new HttpError(409, 'already_applied',
      'this approval has already been used; approvals are single-use');
    if (a[0].state !== 'approved') throw new HttpError(409, 'not_approved',
      `approval is ${a[0].state}, not approved`);
    if (new Date(a[0].expires_at) < new Date()) throw new HttpError(409, 'expired',
      'this approval expired before it was used');
    // the grant is consumed here, so one approval authorises exactly one action
    await q(`update citadel.change_approval set state='applied' where id=$1`,
      [approvalId]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'admin', action: 'admin.approval_applied',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'permission', name: perm },
      data: { approval_id: approvalId, decided_by: a[0].decided_by,
              requested_by: a[0].requested_by, single_use: true }
    });
    return null;
  }

  if (!justification) throw new HttpError(400, 'justification_required',
    'critical changes require a justification');

  const ins = await q(
    `insert into citadel.change_approval
       (tenant_id, requested_by, permission_key, payload, justification)
     values ($1,$2,$3,$4::jsonb,$5) returning id, state, expires_at`,
    [ctx.tenantId, ctx.principalId, perm, JSON.stringify(payload), justification]);

  await emit(q, {
    tenantId: ctx.tenantId, category: 'admin', action: 'admin.approval_requested',
    outcome: 'pending', severity: 'notice', actor: actorOf(ctx),
    target: { kind: 'permission', name: perm }, data: { approval_id: ins[0].id, payload }
  });
  return ins[0];
}

// ─────────────────────────────────────────────────────── plumbing ──────────
function send(res, status, body, headers = {}) {
  const payload = body === null ? '' : JSON.stringify(body, null, 2);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'x-citadel-api': 'v1',
    ...headers
  });
  res.end(payload);
}

/** Non-JSON payload (installer scripts and the like): the handler returns
    `{ __raw, filename, content_type, __status? }` and owns the bytes; the
    shell owns the headers that make it a download. */
function sendRaw(res, { __raw, filename, content_type, __status = 200 }) {
  res.writeHead(__status, {
    'content-type': content_type ?? 'application/octet-stream',
    ...(filename ? { 'content-disposition': `attachment; filename="${filename}"` } : {}),
    'x-citadel-api': 'v1'
  });
  res.end(__raw);
}

function problem(res, status, title, detail) {
  res.writeHead(status, { 'content-type': 'application/problem+json' });
  res.end(JSON.stringify({ type: `https://citadel.dev/errors/${title}`, title, status, detail }, null, 2));
}

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  // The raw text is retained because HMAC signatures are computed over the
  // bytes as sent. Re-serialising parsed JSON reorders keys and changes
  // whitespace, which would break every webhook signature.
  const rawText = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
  req.rawBody = rawText;
  if (!rawText) return {};
  try { return JSON.parse(rawText); }
  catch { throw new HttpError(400, 'invalid_json', 'request body is not valid JSON'); }
}

// ───────────────────────────────────────────────────── registration ────────
registerIdentity({ route, requirePerm, HttpError });
registerPolicy({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerSessions({ route, requirePerm, HttpError });
registerLocalUsers({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerThreat({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerLicense({ route, requirePerm, HttpError });
registerMsp({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerAudit({ route, requirePerm, HttpError });
registerAuth({ route, requirePerm, HttpError });
registerAgent({ route, requirePerm, requireApprovalIfCritical, HttpError, resolveContext });
registerEndpoint({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerAntivirus({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerDashboard({ route, requirePerm, HttpError });
registerEdr({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerPosture({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerSiem({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerXdr({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerSoar({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerSoc({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerWeb({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerTriggers({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerCloud({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerMdm({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerCopilot({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerWaf({ route, requirePerm, requireApprovalIfCritical, HttpError });
registerFleet({ route, requirePerm, requireApprovalIfCritical, HttpError });

// health + discovery are unauthenticated
/**
 * Health check.
 *
 * This used to return {status:'ok'} without touching the database, which made
 * it worse than useless as a deployment gate: pointed at a Supabase project
 * with the wrong password, the process starts fine, /health answers 200, and
 * Render marks the service healthy and routes live traffic to an API where
 * every single request will 500.
 *
 * Verified: with a deliberately wrong password the old endpoint returned
 *   {"status":"ok","engine":"postgres"}
 *
 * A health check that cannot fail is a green light wired to nothing. This one
 * runs a real query, and a real query is the only thing that proves the pooled
 * connection, the credentials and the search_path all work.
 *
 * Kept cheap — `select 1` plus a schema probe — because Render polls it
 * continuously and this is a free-tier database with a connection limit.
 */
route('GET', '/health', async () => {
  const started = Date.now();
  try {
    // `select 1` proves the socket and the credentials.
    await raw('select 1');
    // An unqualified table name proves search_path is set on this pooled
    // connection — the defect that took the whole API down on real Postgres.
    await raw('select 1 from permission limit 1');
    return {
      status: 'ok',
      engine: dbKind(),
      db: 'reachable',
      latency_ms: Date.now() - started,
      ts: new Date().toISOString()
    };
  } catch (e) {
    // 503, not 200: the orchestrator must be able to tell the difference
    // between "the process is up" and "the service works".
    return {
      __status: 503,
      status: 'degraded',
      engine: dbKind(),
      db: 'unreachable',
      // Enough to diagnose from a deploy log, without leaking the connection
      // string or credentials into a public endpoint.
      reason: /password/i.test(e.message) ? 'authentication failed'
            : /tenant|user .*not found/i.test(e.message) ? 'pooler did not recognise the project'
            : /ENOTFOUND|EAI_AGAIN/i.test(e.message) ? 'host does not resolve'
            : /ENETUNREACH|ECONNREFUSED|ETIMEDOUT/i.test(e.message) ? 'host unreachable'
            : /does not exist/i.test(e.message) ? 'schema missing — migrations not applied'
            : 'database error',
      latency_ms: Date.now() - started,
      ts: new Date().toISOString()
    };
  }
}, { public: true });

/** Liveness, as distinct from readiness: is the process running at all? */
route('GET', '/healthz', async () => ({
  status: 'ok', ts: new Date().toISOString()
}), { public: true });

route('GET', '/v1', async () => ({
  name: 'CITADEL API', version: 'v1',
  endpoints: routes.map(r => `${r.method} ${r.rx.source.replace(/^\^|\$$/g, '').replace(/\(\[\^\/\]\+\)/g, ':id')}`)
    .filter((v, i, a) => a.indexOf(v) === i).sort()
}), { public: true });

// ────────────────────────────────────────────────────────── server ─────────
/**
 * CORS.
 *
 * The console is served from a different origin to the API, so without these
 * headers a browser refuses every request before it leaves the tab. This was
 * missing entirely until a real-browser test found it: every other test called
 * the API from Node, where the same-origin policy does not apply, so the whole
 * console was untestably broken in exactly the way a user would experience it.
 *
 * `CITADEL_CORS_ORIGINS` is a comma-separated allow-list. The default covers
 * local development only. Credentials are not used — the console sends a bearer
 * token explicitly — so a wildcard would be safe, but an allow-list is the
 * right default and forces a deliberate decision at deployment.
 */
/* Resolved per request, not at module load. A module-level const is read once
   at import time, so anything that sets the variable afterwards — a test, a
   process manager, a wrapper script — is silently ignored. Exactly the defect
   that made the agent spool path unconfigurable in Phase 2. */
function corsOrigins() {
  return (process.env.CITADEL_CORS_ORIGINS
    ?? 'http://127.0.0.1:3000,http://localhost:3000')
    .split(',').map(s => s.trim()).filter(Boolean);
}

function applyCors(req, res) {
  const origin = req.headers.origin;
  if (!origin) return;                       // same-origin or non-browser
  const list = corsOrigins();
  const allowed = list.includes('*') || list.includes(origin);
  if (!allowed) return;                      // silently omit; the browser blocks
  res.setHeader('access-control-allow-origin', origin);
  res.setHeader('vary', 'origin');
  res.setHeader('access-control-allow-methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
  res.setHeader('access-control-allow-headers',
    'authorization,content-type,x-tenant-id,idempotency-key,x-citadel-signature');
  // downloads need the filename visible to browser fetch()
  res.setHeader('access-control-expose-headers', 'x-citadel-api, content-disposition');
  res.setHeader('access-control-max-age', '600');
}

export function createServer() {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    applyCors(req, res);

    // preflight: answer before routing, since OPTIONS matches no route
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

    const match = routes.find(r => r.method === req.method && r.rx.test(url.pathname));

    if (!match) return problem(res, 404, 'not_found', `${req.method} ${url.pathname}`);

    try {
      const m = url.pathname.match(match.rx);
      const params = Object.fromEntries(match.keys.map((k, i) => [k, m[i + 1]]));
      const query = Object.fromEntries(url.searchParams);
      const body = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)
        ? await readBody(req) : {};

      if (match.public) {
        const out = await match.handler({ params, query, body, req });
        if (out && out.__raw !== undefined) return sendRaw(res, out);
        if (out && out.__status) { const { __status, ...rest } = out; return send(res, __status, rest); }
        return send(res, 200, out);
      }

      const ctx = await resolveContext(req);
      req.ip = req.socket.remoteAddress;

      const out = await withTenant(ctx, async (q) =>
        match.handler({ q, ctx, params, query, body, req, source: sourceOf(req) }));

      await flushDurable(withTenant);
      if (out && out.__raw !== undefined) return sendRaw(res, out);
      if (out && out.__status) { const { __status, ...rest } = out; return send(res, __status, rest); }
      return send(res, req.method === 'POST' ? 201 : 200, out ?? null);

    } catch (e) {
      // durable events (denials) are committed even though the request rolled back
      try { await flushDurable(withTenant); } catch {}
      if (e instanceof HttpError) return problem(res, e.status, e.title, e.message);
      console.error('[api]', e);
      return problem(res, 500, 'internal_error', e.message);
    }
  });
}

export async function start(port = process.env.PORT || 8787, opts = {}) {
  await initDb(opts);
  const server = createServer();
  await new Promise(r => server.listen(port, r));
  // the demo prints its own banner; a second line mid-progress looks broken
  if (!process.env.CITADEL_QUIET)
    console.log(`CITADEL API listening on :${port}  (db: ${dbKind()})`);
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) start();
