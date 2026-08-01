/**
 * Local console authentication — the sign-in behind the login screen.
 *
 * These tests are adversarial for the same reason auth.test.mjs is: this is
 * the code that decides who anyone is. The properties that matter:
 *
 *   enumeration    unknown account, wrong password and locked account are
 *                  indistinguishable to the caller
 *   lockout        five bad passwords lock the credential for fifteen minutes
 *   sessions       bearers are stored hashed, revocable, and die with the
 *                  principal's enabled flag
 *   registration   self-service sign-up yields a DISABLED principal; no
 *                  answer ever reveals whether the address already existed
 *   reset tokens   single-use, expiring, hashed, and every session is
 *                  revoked when the password changes
 *   TOTP           the enrollment is inert until a valid code confirms it,
 *                  and a login then demands the second factor
 */
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
import {
  hashPassword, verifyPassword, totpCode, newTotpSecret, base32Decode
} from '../packages/api/src/lib/localauth.mjs';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                 : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8821;
const server = await start(PORT, { pglite });
const BASE = `http://127.0.0.1:${PORT}`;

const call = async (m, p, { body, token, tenant } = {}) => {
  const r = await fetch(BASE + p, { method: m,
    headers: { ...(token ? { authorization: 'Bearer ' + token } : {}),
               ...(tenant ? { 'x-tenant-id': tenant } : {}),
               'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json; try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: r.status, body: json };
};

const DCT = (await raw(`select id from citadel.tenant where slug='default-company'`))[0].id;

// a test account distinct from shubam
await raw(`insert into citadel.principal (tenant_id, kind, upn, display_name, enabled)
           values ($1,'user','test.op@default.company','Test Operator',true)`, [DCT]);
await raw(`insert into citadel.auth_credential (principal_id, password_hash)
           values ((select id from citadel.principal where upn='test.op@default.company'), $1)`,
  [hashPassword('Operator#123')]);

section('The production anchor exists and is clean');
{
  const tenants = await raw(`select slug from citadel.tenant order by created_at`);
  check('Default Company tenant exists', tenants.some(t => t.slug === 'default-company'));
  const shubam = await raw(
    `select r.name role from citadel.principal p
       join citadel.admin_role_assignment a on a.principal_id = p.id
       join citadel.admin_role r on r.id = a.role_id where p.upn='shubam'`);
  check('shubam exists and is Super Admin', shubam.length === 1 && shubam[0].role === 'Super Admin');
  check('agent permissions exist',
    (await raw(`select key, risk from citadel.permission where key like 'agent.%' order by key`))
      .map(x => `${x.key}:${x.risk}`).join(',')
      === 'agent.deploy:sensitive,agent.reports:normal,agent.scan:sensitive,agent.uninstall:critical');
}

section('scrypt primitives');
{
  const h = hashPassword('Some#Password1');
  check('hash format is scrypt PHC-ish', /^scrypt:16384:8:1\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/.test(h));
  check('verification accepts the right password', verifyPassword('Some#Password1', h));
  check('verification rejects a wrong password', !verifyPassword('Wrong#Password1', h));
  check('verification rejects garbage without throwing', !verifyPassword('x', 'not-a-hash'));
  check('salts differ per hash', hashPassword('Same#Pass12') !== hashPassword('Same#Pass12'));
}

section('Sign-in');
{
  const r = await call('POST', '/v1/auth/login',
    { body: { upn: 'test.op@default.company', password: 'Operator#123' } });
  check('correct credentials issue a session bearer',
    r.status === 200 && r.body.token?.startsWith('ctdl_sess_'), `${r.status}`);
  check('the payload identifies the principal and tenant',
    r.body.upn === 'test.op@default.company' && r.body.tenant_id === DCT && r.body.is_admin === false);
  const tok = r.body.token;

  // test.op holds no role: /v1/principals would 403 at the permission gate.
  // That is authorisation working, not authentication failing — so assert the
  // bearer resolves its identity via the ungated endpoint instead.
  const authed = await call('GET', '/v1/me/permissions', { token: tok, tenant: DCT });
  check('the session bearer authenticates API calls',
    authed.status === 200 && authed.body.principal_id === r.body.principal_id);

  const me = await call('GET', '/v1/auth/session', { token: tok, tenant: DCT });
  check('session introspection works', me.status === 200 && me.body.auth_kind === 'session');

  for (const [name, body] of [
    ['unknown account', { upn: 'nobody@default.company', password: 'Operator#123' }],
    ['wrong password', { upn: 'test.op@default.company', password: 'NotThe#Pass1' }]]) {
    const bad = await call('POST', '/v1/auth/login', { body });
    check(`${name}: 401 with the generic message`,
      bad.status === 401 && bad.body.detail === 'invalid username or password');
  }
  const bad = await call('POST', '/v1/auth/login', { body: { upn: 'x', password: '' } });
  check('missing fields are a 400', bad.status === 400);

  const hashRow = await raw(`select token_hash from citadel.auth_session limit 1`);
  check('only the sha256 of the bearer is stored',
    /^[0-9a-f]{64}$/.test(hashRow[0].token_hash) && !hashRow[0].token_hash.startsWith('ctdl_sess'));

  const logout = await call('POST', '/v1/auth/logout', { token: tok, tenant: DCT });
  check('logout succeeds', logout.status === 201 || logout.status === 200);
  const after = await call('GET', '/v1/auth/session', { token: tok, tenant: DCT });
  check('a revoked session is rejected identically to a forged one',
    after.status === 401);

  const forged = await call('GET', '/v1/auth/session',
    { token: 'ctdl_sess_' + '0'.repeat(64), tenant: DCT });
  check('a forged bearer gets the same generic 401', forged.status === 401);
}

section('Lockout after repeated failure');
{
  for (let i = 0; i < 5; i++)
    await call('POST', '/v1/auth/login',
      { body: { upn: 'test.op@default.company', password: 'Wrong#Wrong99' } });
  const locked = await call('POST', '/v1/auth/login',
    { body: { upn: 'test.op@default.company', password: 'Operator#123' } });
  check('the right password is refused while locked, with the same message',
    locked.status === 401 && locked.body.detail === 'invalid username or password');
  const audit = await raw(
    `select action from citadel.audit_event
      where action in ('auth.account_locked','auth.login_failed') order by seq desc limit 6`);
  check('the lockout and the failures are audited',
    audit.some(a => a.action === 'auth.account_locked')
      && audit.filter(a => a.action === 'auth.login_failed').length >= 5,
    JSON.stringify(audit.map(a => a.action)));
  await raw(`update citadel.auth_credential set failed_attempts=0, locked_until=null
              where principal_id=(select id from citadel.principal where upn='test.op@default.company')`);
}

section('Self-service registration creates a DISABLED principal');
{
  const r = await call('POST', '/v1/auth/register',
    { body: { upn: 'new.hire@default.company', display_name: 'New Hire', password: 'Hire#Pass1234' } });
  check('registration is accepted (202) and parked', r.status === 202 && r.body.status === 'pending_activation', `${r.status}`);
  const pre = await call('POST', '/v1/auth/login',
    { body: { upn: 'new.hire@default.company', password: 'Hire#Pass1234' } });
  check('an unactivated account cannot sign in', pre.status === 401);
  const again = await call('POST', '/v1/auth/register',
    { body: { upn: 'new.hire@default.company', display_name: 'New Hire', password: 'Hire#Pass1234' } });
  check('re-registering an existing address answers identically',
    again.status === 202 && again.body.status === 'pending_activation');
  const count = await raw(`select count(*)::int n from citadel.principal where upn='new.hire@default.company'`);
  check('no duplicate principal was created', count[0].n === 1);
  const weak = await call('POST', '/v1/auth/register',
    { body: { upn: 'weak@default.company', display_name: 'Weak', password: 'short' } });
  check('a policy-breaking password is a 400', weak.status === 400);

  await raw(`update citadel.principal set enabled=true where upn='new.hire@default.company'`);
  const post = await call('POST', '/v1/auth/login',
    { body: { upn: 'new.hire@default.company', password: 'Hire#Pass1234' } });
  check('once an administrator enables the account it signs in', post.status === 200);
  check('a registered user holds no admin role', post.body.is_admin === false && post.body.roles.length === 0);
}

section('Password reset is single-use and revokes sessions');
{
  const login = await call('POST', '/v1/auth/login',
    { body: { upn: 'new.hire@default.company', password: 'Hire#Pass1234' } });
  const victim = login.body.token;

  const f = await call('POST', '/v1/auth/password/forgot', { body: { upn: 'new.hire@default.company' } });
  check('forgot returns ok', f.status === 200 || f.status === 201);
  check('dev builds return the token inline (no mail system is wired)', !!f.body.dev_reset_token);
  const anon = await call('POST', '/v1/auth/password/forgot', { body: { upn: 'ghost@default.company' } });
  check('an unknown address gets the same shape, no token', anon.status === f.status && !anon.body.dev_reset_token);

  const rs = await call('POST', '/v1/auth/password/reset',
    { body: { token: f.body.dev_reset_token, password: 'Reset#Pass99' } });
  check('reset succeeds', rs.status === 201 || rs.status === 200);
  const replay = await call('POST', '/v1/auth/password/reset',
    { body: { token: f.body.dev_reset_token, password: 'Reset#Pass99' } });
  check('the token cannot be used twice', replay.status === 400);
  const dead = await call('GET', '/v1/auth/session', { token: victim, tenant: DCT });
  check('the reset revoked every prior session', dead.status === 401);
  const relogin = await call('POST', '/v1/auth/login',
    { body: { upn: 'new.hire@default.company', password: 'Reset#Pass99' } });
  check('the new password works', relogin.status === 200);
}

section('TOTP second factor');
{
  const login = await call('POST', '/v1/auth/login',
    { body: { upn: 'test.op@default.company', password: 'Operator#123' } });
  const tok = login.body.token;

  const setup = await call('GET', '/v1/auth/2fa/setup', { token: tok, tenant: DCT });
  check('setup returns a base32 secret and otpauth URL',
    setup.status === 200 && base32Decode(setup.body.secret).length === 20
      && setup.body.otpauth_url.startsWith('otpauth://totp/'));
  const preLogin = await call('POST', '/v1/auth/login',
    { body: { upn: 'test.op@default.company', password: 'Operator#123' } });
  check('an unconfirmed enrollment does NOT gate login', preLogin.status === 200 && !!preLogin.body.token);

  const badEnable = await call('POST', '/v1/auth/2fa/enable',
    { token: tok, tenant: DCT, body: { code: '000000' } });
  check('a wrong code cannot enable 2FA', badEnable.status === 400);
  const en = await call('POST', '/v1/auth/2fa/enable',
    { token: tok, tenant: DCT, body: { code: totpCode(setup.body.secret) } });
  check('the right code confirms enrollment', en.status === 200 || en.status === 201);

  const gated = await call('POST', '/v1/auth/login',
    { body: { upn: 'test.op@default.company', password: 'Operator#123' } });
  check('login now issues a challenge, not a session',
    gated.status === 200 && gated.body.requires_2fa === true && !gated.body.token);
  const bad2fa = await call('POST', '/v1/auth/login/2fa',
    { body: { challenge: gated.body.challenge, code: '123456' } });
  check('a bad TOTP code is refused', bad2fa.status === 401);
  const ok2fa = await call('POST', '/v1/auth/login/2fa',
    { body: { challenge: gated.body.challenge, code: totpCode(setup.body.secret) } });
  check('a valid code completes sign-in', ok2fa.status === 200 && !!ok2fa.body.token);
  const reused = await call('POST', '/v1/auth/login/2fa',
    { body: { challenge: gated.body.challenge, code: totpCode(setup.body.secret) } });
  check('the challenge is single-use', reused.status === 401);

  const off = await call('POST', '/v1/auth/2fa/disable',
    { token: ok2fa.body.token, tenant: DCT, body: { code: totpCode(setup.body.secret) } });
  check('2FA can be disabled from a verified session', off.status === 200 || off.status === 201);
}

section('shubam signs in with the documented default and rotates');
{
  const r = await call('POST', '/v1/auth/login', { body: { upn: 'shubam', password: 'Citadel#2026' } });
  check('shubam default credential works', r.status === 200, `${r.status} ${r.body?.detail}`);
  check('shubam is flagged must_rotate', r.body.must_rotate === true);
  check('shubam is admin with the full grant set',
    r.body.is_admin === true && r.body.roles.includes('Super Admin'));
  const perms = await call('GET', '/v1/me/permissions', { token: r.body.token, tenant: DCT });
  const granted = new Set(perms.body.permissions.filter(p => p.granted).map(p => p.key));
  check('shubam holds every permission incl. agent.*',
    granted.size === perms.body.permissions.length
      && ['agent.scan', 'agent.reports', 'agent.uninstall'].every(k => granted.has(k)),
    `${granted.size}/${perms.body.permissions.length}`);

  const rotate = await call('POST', '/v1/auth/password',
    { token: r.body.token, tenant: DCT,
      body: { current_password: 'Citadel#2026', new_password: 'Shubam#New123' } });
  check('password change clears must_rotate', (rotate.status === 200 || rotate.status === 201)
      && rotate.body.must_rotate === false, `${rotate.status}`);
  const relogin = await call('POST', '/v1/auth/login', { body: { upn: 'shubam', password: 'Shubam#New123' } });
  check('login with the new password is clean', relogin.status === 200 && relogin.body.must_rotate === false);
  const wrongCurrent = await call('POST', '/v1/auth/password',
    { token: relogin.body.token, tenant: DCT,
      body: { current_password: 'Citadel#2026', new_password: 'Whatever#1234' } });
  check('a wrong current password is refused', wrongCurrent.status === 403);
  // restore the documented default for anyone following the README afterwards
  await call('POST', '/v1/auth/password',
    { token: relogin.body.token, tenant: DCT,
      body: { current_password: 'Shubam#New123', new_password: 'Citadel#2026x' } });
  await raw(`update citadel.auth_credential set password_hash=$1, must_rotate=true
              where principal_id=(select id from citadel.principal where upn='shubam')`,
    [hashPassword('Citadel#2026')]);
}

console.log(out.join('\\n'));
console.log(`\n${'═'.repeat(62)}\n  ${pass} passed   ${fail} failed   ${pass + fail} total\n${'═'.repeat(62)}\n`);
server.close();
process.exit(fail ? 1 : 0);
