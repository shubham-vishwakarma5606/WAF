/**
 * Console authentication — sign-in, registration, password reset, TOTP.
 *
 * Business rules enforced here:
 *   AUTH-BR-01  every login failure returns the same generic 401 — the
 *               response never says which of "no such account", "wrong
 *               password" or "account locked" happened; the audit log gets
 *               the specific reason, the caller never does.
 *   AUTH-BR-02  repeated failures lock the credential (5 attempts → 15 min),
 *               and the lockout itself is audited.
 *   AUTH-BR-03  "create account" from the login screen is a REQUEST, not an
 *               account: the principal is created disabled and an existing
 *               administrator activates it. Self-service access to a
 *               security console would be a contradiction.
 *   AUTH-BR-04  reset and 2FA challenges are single-use, hashed at rest, and
 *               short-lived (30 min / 5 min).
 *   AUTH-BR-05  forgot-password answers identically whether or not the
 *               account exists. In non-production only, the reset token is
 *               returned in the response — there is no mail system behind the
 *               login screen yet, and pretending the email was sent would
 *               leave nobody able to complete the flow in dev.
 */
import { raw } from '../lib/db.mjs';
import { emit } from '../lib/audit.mjs';
import {
  hashPassword, verifyPassword, passwordPolicyError,
  newToken, tokenHash, newTotpSecret, verifyTotp, otpauthUrl
} from '../lib/localauth.mjs';

/** auth tables are service-role territory; query them without a tenant txn. */
const q = (text, params = []) => raw(text, params);
const auditAuth = (tenantId, entry) =>
  emit((t, p) => raw(t, p), { tenantId, ...entry });

const GENERIC_401 = 'invalid username or password';
const MAX_FAILED = 5;
const LOCK_MINUTES = 15;

async function findPrincipalByUpn(upn) {
  const rows = await q(
    `select p.id, p.tenant_id, p.display_name, p.upn, p.enabled
       from citadel.principal p
      where p.upn = $1
      order by p.enabled desc, p.created_at asc
      limit 1`, [upn]);
  return rows[0] ?? null;
}

async function totpEnrollment(principalId, { confirmed = true } = {}) {
  // mfa_enrollment has no created_at; id is random, so "latest" means the
  // newest insert — Postgres does not keep insert order for us, but a
  // principal only ever has one live row because setup() revokes the rest.
  return await q(
    `select id, secret_ref, confirmed_at, revoked_at
       from citadel.mfa_enrollment
      where principal_id = $1 and method = 'totp'
        and ($2::boolean is false or confirmed_at is not null)
        and revoked_at is null`, [principalId, confirmed]);
}

/** Destination tenant for self-service registration: the production anchor. */
async function registrationTenant() {
  const rows = await q(
    `select id from citadel.tenant
      where status <> 'archived'
      order by (slug = 'default-company') desc, created_at asc
      limit 1`);
  if (!rows.length) return null;
  return rows[0].id;
}

/** What the console needs to build its shell after any successful sign-in. */
async function sessionPayload(tenantId, principal) {
  const roles = await q(
    `select r.name from citadel.admin_role_assignment a
       join citadel.admin_role r on r.id = a.role_id
      where a.principal_id = $1`, [principal.id]);
  const totp = await totpEnrollment(principal.id);
  const cred = await q(
    `select must_rotate from citadel.auth_credential where principal_id = $1`,
    [principal.id]);
  return {
    principal_id: principal.id,
    upn: principal.upn,
    display_name: principal.display_name,
    tenant_id: principal.tenant_id ?? tenantId,
    roles: roles.map(r => r.name),
    is_admin: roles.some(r => r.name === 'Super Admin'),
    totp_enrolled: totp.length > 0,
    must_rotate: Boolean(cred[0]?.must_rotate)
  };
}

async function createSession(principal, req, { rotated = false } = {}) {
  const token = newToken('ctdl_sess');
  // house-keeping: dead sessions and challenges are worthless rows
  await q(`delete from citadel.auth_session where expires_at < now() - interval '7 days'`);
  await q(`delete from citadel.auth_challenge where expires_at < now() - interval '1 day'`);
  await q(
    `insert into citadel.auth_session (token_hash, principal_id, tenant_id, ip, user_agent)
     values ($1,$2,$3,$4::inet,$5)`,
    [tokenHash(token), principal.id, principal.tenant_id,
     req?.ip ?? null, req?.headers?.['user-agent']?.slice(0, 400) ?? null]);
  return { token, expires_in: 12 * 3600, live: !rotated };
}

export function registerAuth({ route, requirePerm, HttpError }) {

  /* ───────────────────────────────────────── sign in ─────────────────── */
  /**
   * Sign in with a local console credential.
   * Returns a session bearer, or `{requires_2fa:true, challenge}` when the
   * account has TOTP enrolled — complete with POST /v1/auth/login/2fa.
   */
  route('POST', '/v1/auth/login', async ({ body, req }) => {
    const upn = String(body.upn ?? body.username ?? '').trim();
    const password = String(body.password ?? '');
    if (!upn || !password)
      throw new HttpError(400, 'validation_error', 'upn and password are required');

    const p = await findPrincipalByUpn(upn);
    const cred = p && await q(
      `select password_hash, failed_attempts, locked_until
         from citadel.auth_credential where principal_id = $1`, [p.id]).then(r => r[0]);

    const fail = async (reason) => {
      if (p) await auditAuth(p.tenant_id, {
        category: 'auth', action: 'auth.login_failed', outcome: 'failure', severity: 'warning',
        actor: { kind: 'user', display_name: upn },
        target: { kind: 'principal', id: p.id, name: upn },
        source: { ip: req?.ip ?? null }, data: { reason } });
      throw new HttpError(401, 'unauthorized', GENERIC_401);  // AUTH-BR-01
    };

    if (!p || !p.enabled || !cred) await fail(!p ? 'unknown_principal'
      : !p.enabled ? 'principal_disabled' : 'no_credential');

    if (cred.locked_until && new Date(cred.locked_until) > new Date())
      await fail('account_locked');

    if (!verifyPassword(password, cred.password_hash)) {
      const attempts = cred.failed_attempts + 1;
      const locked = attempts >= MAX_FAILED;
      await q(
        `update citadel.auth_credential
            set failed_attempts = $2,
                locked_until = case when $3 then now() + interval '${LOCK_MINUTES} minutes'
                                    else locked_until end
          where principal_id = $1`, [p.id, locked ? 0 : attempts, locked]);
      if (locked) await auditAuth(p.tenant_id, {          // AUTH-BR-02
        category: 'auth', action: 'auth.account_locked', outcome: 'failure', severity: 'warning',
        actor: { kind: 'user', display_name: upn },
        target: { kind: 'principal', id: p.id, name: upn },
        source: { ip: req?.ip ?? null },
        data: { attempts, locked_for_minutes: LOCK_MINUTES }, durable: false });
      await fail('bad_password');
    }

    // second factor enrolled? password ok → challenge, not session
    const totp = await totpEnrollment(p.id);
    if (totp.length) {
      const challenge = newToken('ctdl_mfa');
      await q(
        `insert into citadel.auth_challenge (token_hash, principal_id, purpose, expires_at)
         values ($1,$2,'mfa', now() + interval '5 minutes')`,
        [tokenHash(challenge), p.id]);
      await auditAuth(p.tenant_id, {
        category: 'auth', action: 'auth.mfa_challenge_issued',
        actor: { kind: 'user', display_name: upn },
        target: { kind: 'principal', id: p.id, name: upn },
        source: { ip: req?.ip ?? null } });
      return { requires_2fa: true, challenge, expires_in: 300,
               principal: { upn: p.upn, display_name: p.display_name } };
    }

    const s = await createSession(p, req);
    await q(`update citadel.auth_credential
                set failed_attempts = 0, locked_until = null where principal_id = $1`, [p.id]);
    await auditAuth(p.tenant_id, {
      category: 'auth', action: 'auth.login_succeeded',
      actor: { kind: 'user', display_name: p.display_name, upn: p.upn },
      target: { kind: 'principal', id: p.id, name: p.upn },
      source: { ip: req?.ip ?? null }, data: { mfa: false } });
    return { token: s.token, token_type: 'Bearer', expires_in: s.expires_in,
             ...(await sessionPayload(p.tenant_id, p)) };
  }, { public: true });

  /** Complete a sign-in that was held for a second factor. Single-use. */
  route('POST', '/v1/auth/login/2fa', async ({ body, req }) => {
    const ch = await q(
      `select c.token_hash, c.principal_id, c.expires_at, c.consumed_at,
              p.tenant_id, p.display_name, p.upn, p.enabled
         from citadel.auth_challenge c
         join citadel.principal p on p.id = c.principal_id
        where c.token_hash = $1 and c.purpose = 'mfa'`, [tokenHash(body.challenge ?? '')]);
    const c = ch[0];
    if (!c || c.consumed_at || new Date(c.expires_at) < new Date() || !c.enabled)
      throw new HttpError(401, 'unauthorized', 'invalid or expired challenge');

    const totp = (await totpEnrollment(c.principal_id))[0];
    if (!totp || !verifyTotp(totp.secret_ref, body.code)) {
      await auditAuth(c.tenant_id, {
        category: 'auth', action: 'auth.mfa_failed', outcome: 'failure', severity: 'warning',
        actor: { kind: 'user', display_name: c.upn },
        target: { kind: 'principal', id: c.principal_id, name: c.upn },
        source: { ip: req?.ip ?? null } });
      throw new HttpError(401, 'unauthorized', 'invalid authentication code');
    }

    await q(`update citadel.auth_challenge set consumed_at = now() where token_hash = $1`,
      [c.token_hash]);
    await q(`update citadel.auth_credential
                set failed_attempts = 0, locked_until = null where principal_id = $1`,
      [c.principal_id]);
    const s = await createSession(
      { id: c.principal_id, tenant_id: c.tenant_id }, req);
    await auditAuth(c.tenant_id, {
      category: 'auth', action: 'auth.login_succeeded',
      actor: { kind: 'user', display_name: c.display_name, upn: c.upn },
      target: { kind: 'principal', id: c.principal_id, name: c.upn },
      source: { ip: req?.ip ?? null }, data: { mfa: 'totp' } });
    return { token: s.token, token_type: 'Bearer', expires_in: s.expires_in,
             ...(await sessionPayload(c.tenant_id, c)) };
  }, { public: true });

  /* ─────────────────────────────── register (Auth-BR-03) ─────────────── */
  /**
   * Create-account from the login screen. Creates a DISABLED principal and
   * its credential; an administrator enables it. Responds identically when
   * the address is already registered — the existence of an account is not
   * public information.
   */
  route('POST', '/v1/auth/register', async ({ body, req }) => {
    const upn = String(body.upn ?? body.email ?? '').trim().toLowerCase();
    const name = String(body.display_name ?? '').trim();
    const password = String(body.password ?? '');
    if (!upn || !name || !password)
      throw new HttpError(400, 'validation_error',
        'upn, display_name and password are required');
    if (!/^[^@\s]+(@[^@\s]+\.[^@\s]+)?$/.test(upn))
      throw new HttpError(400, 'validation_error', 'upn must be a username or email address');
    const pwErr = passwordPolicyError(password);
    if (pwErr) throw new HttpError(400, 'password_policy', pwErr);

    const tenantId = body.tenant
      ? (await q(`select id from citadel.tenant
                   where (slug = $1 or id::text = $1) and status = 'active'`, [body.tenant]))[0]?.id
      : await registrationTenant();
    if (!tenantId) throw new HttpError(404, 'not_found', 'no active tenant accepts registrations');

    const existing = await q(
      `select id from citadel.principal where tenant_id = $1 and upn = $2`, [tenantId, upn]);
    if (!existing.length) {
      const rows = await q(
        `insert into citadel.principal (tenant_id, kind, upn, display_name, email, enabled, attributes)
         values ($1,'user',$2,$3,$4,false,$5::jsonb) returning id`,
        [tenantId, upn, name, upn.includes('@') ? upn : null,
         JSON.stringify({ registered_self_service: true })]);
      await q(
        `insert into citadel.auth_credential (principal_id, password_hash)
         values ($1,$2)`, [rows[0].id, hashPassword(password)]);
      await auditAuth(tenantId, {
        category: 'auth', action: 'auth.registration_requested', outcome: 'pending', severity: 'notice',
        actor: { kind: 'user', display_name: upn },
        target: { kind: 'principal', id: rows[0].id, name: upn },
        source: { ip: req?.ip ?? null },
          data: { note: 'principal created disabled; an administrator must enable it' } });
    }
    return {
      __status: 202, ok: true, status: 'pending_activation',
      detail: 'If this address can be registered, an administrator will activate the account. '
            + 'You will not be able to sign in until then.'
    };
  }, { public: true });

  /** Admin-invited principal — the console's "+ Invite". Authenticated
     (rbac.write) unlike register: self-service entry is a request coming
     from the unauthenticated edge; an invitation is an administrator's act,
     and the audit trail must name them. The invited user sets their own
     password through the forgot-password flow after activation. */
  route('POST', '/v1/principals/invite', async ({ q, ctx, body, req }) => {
    await requirePerm(q, ctx, 'rbac.write');
    const upn = String(body.upn ?? '').trim().toLowerCase();
    const name = String(body.display_name ?? '').trim();
    if (!upn || !name)
      throw new HttpError(400, 'validation_error', 'upn and display_name are required');
    if (!/^[^@\s]+(@[^@\s]+\.[^@\s]+)?$/.test(upn))
      throw new HttpError(400, 'validation_error', 'upn must be a username or email address');

    const existing = await q(
      `select id from citadel.principal where tenant_id = $1 and upn = $2`, [ctx.tenantId, upn]);
    if (existing.length) throw new HttpError(409, 'conflict', 'a principal with that upn already exists');

    // A password nobody knows: activation later + forgot-password is the
    // only way in. The row exists so the credential machinery is uniform.
    const { randomBytes } = await import('node:crypto');
    const rows = await q(
      `insert into citadel.principal (tenant_id, kind, upn, display_name, email, enabled, attributes)
       values ($1,'user',$2,$3,$4,false,$5::jsonb) returning id, upn, display_name`,
      [ctx.tenantId, upn, name, upn.includes('@') ? upn : null,
       JSON.stringify({ invited: true })]);
    await q(`insert into citadel.auth_credential (principal_id, password_hash, must_rotate)
             values ($1,$2,true)`, [rows[0].id, hashPassword(randomBytes(96).toString('base64url'))]);

    await auditAuth(ctx.tenantId, {
      category: 'rbac', action: 'rbac.principal_invited', outcome: 'pending', severity: 'notice',
      actor: { kind: 'user', display_name: ctx.displayName ?? ctx.upn ?? 'administrator', upn: ctx.upn },
      target: { kind: 'principal', id: rows[0].id, name: upn },
      source: { ip: req?.ip ?? null },
      data: { note: 'disabled until an administrator activates; sets own password via forgot flow' } });

    return { __status: 202, ok: true, status: 'pending_activation', ...rows[0] };
  });

  /* ─────────────────────────────── password reset ────────────────────── */
  /** Begin a reset. Same answer either way (Auth-BR-05). */
  route('POST', '/v1/auth/password/forgot', async ({ body, req }) => {
    const upn = String(body.upn ?? '').trim();
    const p = upn && await findPrincipalByUpn(upn);
    let devToken;
    if (p && p.enabled) {
      const hasCred = await q(
        `select 1 from citadel.auth_credential where principal_id = $1`, [p.id]);
      if (hasCred.length) {
        const t = newToken('ctdl_rst');
        await q(
          `insert into citadel.auth_challenge (token_hash, principal_id, purpose, expires_at)
           values ($1,$2,'password_reset', now() + interval '30 minutes')`,
          [tokenHash(t), p.id]);
        await auditAuth(p.tenant_id, {
          category: 'auth', action: 'auth.password_reset_requested',
          actor: { kind: 'user', display_name: upn },
          target: { kind: 'principal', id: p.id, name: upn },
          source: { ip: req?.ip ?? null } });
        // authentic delivery (email) is not wired to the login flow yet; in
        // non-production the token comes back in the body so the flow can be
        // exercised end to end. Gated on NODE_ENV so a real deployment never
        // leaks it.
        if (process.env.NODE_ENV !== 'production') devToken = t;
      }
    }
    return { ok: true,
      detail: 'If the account exists, password reset instructions are on their way.',
      ...(devToken ? { dev_reset_token: devToken,
        warning: 'development build: the reset token is returned inline because email delivery is not configured' } : {}) };
  }, { public: true });

  /** Complete a reset. Revokes every existing session on success. */
  route('POST', '/v1/auth/password/reset', async ({ body, req }) => {
    const pwErr = passwordPolicyError(body.password);
    if (pwErr) throw new HttpError(400, 'password_policy', pwErr);
    const rows = await q(
      `select c.token_hash, c.principal_id, c.expires_at, c.consumed_at, p.tenant_id, p.upn
         from citadel.auth_challenge c join citadel.principal p on p.id = c.principal_id
        where c.token_hash = $1 and c.purpose = 'password_reset'`, [tokenHash(body.token ?? '')]);
    const c = rows[0];
    if (!c || c.consumed_at || new Date(c.expires_at) < new Date())
      throw new HttpError(400, 'invalid_token', 'this reset link is invalid or has expired');

    await q(`update citadel.auth_credential
                set password_hash = $2, failed_attempts = 0, locked_until = null,
                    must_rotate = false, password_set_at = now()
              where principal_id = $1`, [c.principal_id, hashPassword(body.password)]);
    await q(`update citadel.auth_challenge set consumed_at = now() where token_hash = $1`,
      [c.token_hash]);
    await q(`update citadel.auth_session set revoked_at = now()
              where principal_id = $1 and revoked_at is null`, [c.principal_id]);
    await auditAuth(c.tenant_id, {
      category: 'auth', action: 'auth.password_reset', severity: 'notice',
      actor: { kind: 'user', display_name: c.upn },
      target: { kind: 'principal', id: c.principal_id, name: c.upn },
      source: { ip: req?.ip ?? null }, data: { sessions_revoked: true } });
    return { ok: true, detail: 'Password updated. All previous sessions were signed out.' };
  }, { public: true });

  /* ─────────────────────────────── authenticated ─────────────────────── */
  /** Who am I, right now? The console calls this after storing its token. */
  route('GET', '/v1/auth/session', async ({ q: tq, ctx }) => {
    const base = await sessionPayload(ctx.tenantId,
      { id: ctx.principalId, upn: ctx.upn, display_name: ctx.displayName,
        tenant_id: ctx.tenantId });
    return { ...base, auth_kind: ctx.authKind ?? 'unknown', service_role: !!ctx.serviceRole };
  });

  /** Sign out: revoke exactly this bearer. */
  route('POST', '/v1/auth/logout', async ({ ctx, req }) => {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (token.startsWith('ctdl_sess_'))
      await q(`update citadel.auth_session set revoked_at = now()
                where token_hash = $1 and revoked_at is null`, [tokenHash(token)]);
    await auditAuth(ctx.tenantId, {
      category: 'auth', action: 'auth.logout',
      actor: { kind: 'user', display_name: ctx.upn ?? ctx.displayName },
      target: { kind: 'principal', id: ctx.principalId, name: ctx.upn } });
    return { ok: true };
  });

  /** Change your own password. Other sessions die; this one survives. */
  route('POST', '/v1/auth/password', async ({ ctx, body, req }) => {
    const cred = (await q(
      `select password_hash from citadel.auth_credential where principal_id = $1`,
      [ctx.principalId]))[0];
    if (!cred || !verifyPassword(body.current_password ?? '', cred.password_hash))
      throw new HttpError(403, 'forbidden', 'current password is incorrect');
    const pwErr = passwordPolicyError(body.new_password);
    if (pwErr) throw new HttpError(400, 'password_policy', pwErr);

    await q(`update citadel.auth_credential
                set password_hash = $2, must_rotate = false, failed_attempts = 0,
                    locked_until = null, password_set_at = now()
              where principal_id = $1`, [ctx.principalId, hashPassword(body.new_password)]);
    const auth = req.headers.authorization || '';
    const current = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    await q(`update citadel.auth_session set revoked_at = now()
              where principal_id = $1 and revoked_at is null and token_hash <> $2`,
      [ctx.principalId, tokenHash(current)]);
    await auditAuth(ctx.tenantId, {
      category: 'auth', action: 'auth.password_changed', severity: 'notice',
      actor: { kind: 'user', display_name: ctx.upn }, data: { other_sessions_revoked: true },
      target: { kind: 'principal', id: ctx.principalId, name: ctx.upn } });
    return { ok: true, must_rotate: false };
  });

  /** Start TOTP enrolment: a fresh secret, unconfirmed until enable proves it. */
  route('GET', '/v1/auth/2fa/setup', async ({ ctx }) => {
    const confirmed = await totpEnrollment(ctx.principalId);
    if (confirmed.length)
      throw new HttpError(409, 'already_enrolled', 'two-factor authentication is already enabled');
    const secret = newTotpSecret();
    // one pending enrolment at a time — rotate any earlier unconfirmed rows
    await q(`update citadel.mfa_enrollment set revoked_at = now()
              where principal_id = $1 and method = 'totp' and confirmed_at is null
                and revoked_at is null`, [ctx.principalId]);
    await q(`insert into citadel.mfa_enrollment (principal_id, method, label, secret_ref)
             values ($1,'totp','console',$2)`, [ctx.principalId, secret]);
    return { secret, otpauth_url: otpauthUrl(secret, ctx.upn ?? 'admin'),
             note: 'Add this to an authenticator, then POST /v1/auth/2fa/enable with a code.' };
  });

  /** Prove possession of the secret; enrolment becomes active. */
  route('POST', '/v1/auth/2fa/enable', async ({ ctx, body }) => {
    const pending = (await totpEnrollment(ctx.principalId, { confirmed: false }))
      .filter(r => !r.confirmed_at)[0];
    if (!pending) throw new HttpError(404, 'not_found', 'no pending enrolment — call setup first');
    if (!verifyTotp(pending.secret_ref, body.code))
      throw new HttpError(400, 'invalid_code', 'that code does not match; check the clock and retry');
    await q(`update citadel.mfa_enrollment set confirmed_at = now()
              where id = $1`, [pending.id]);
    await auditAuth(ctx.tenantId, {
      category: 'auth', action: 'auth.mfa_enabled', severity: 'notice',
      actor: { kind: 'user', display_name: ctx.upn },
      target: { kind: 'principal', id: ctx.principalId, name: ctx.upn } });
    return { ok: true, totp_enrolled: true };
  });

  /** Turn 2FA off from a signed-in, second-factor-verified session. */
  route('POST', '/v1/auth/2fa/disable', async ({ ctx, body }) => {
    const cur = (await totpEnrollment(ctx.principalId))[0];
    if (!cur) return { ok: true, totp_enrolled: false };
    if (!verifyTotp(cur.secret_ref, body.code))
      throw new HttpError(400, 'invalid_code', 'a valid current code is required to disable 2FA');
    await q(`update citadel.mfa_enrollment set revoked_at = now()
              where principal_id = $1 and method = 'totp' and revoked_at is null`,
      [ctx.principalId]);
    await auditAuth(ctx.tenantId, {
      category: 'auth', action: 'auth.mfa_disabled', severity: 'notice',
      actor: { kind: 'user', display_name: ctx.upn },
      target: { kind: 'principal', id: ctx.principalId, name: ctx.upn } });
    return { ok: true, totp_enrolled: false };
  });
}
