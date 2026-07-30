/**
 * Supabase JWT authentication.
 *
 * This is the code that decides who anyone is, so the tests are adversarial
 * rather than illustrative. Every classic JWT bypass gets its own case:
 *
 *   alg=none            an unsigned token accepted as signed
 *   alg confusion       an RS256 public key used as an HS256 shared secret
 *   signature swap      a valid signature moved onto a different payload
 *   expiry              a token that outlives its exp
 *   cross-project       a validly signed token from a DIFFERENT Supabase project
 *   auto-provisioning   a real Supabase user who was never invited to CITADEL
 *
 * Every one of those must fail closed, and the 401 must never say which check
 * it failed — an error message that distinguishes "bad signature" from "no
 * such principal" is a debugger for forging tokens.
 */
import crypto from 'node:crypto';
import http from 'node:http';
import { freshDb } from '../scripts/db-harness.mjs';
import { initDb, raw } from '../packages/api/src/lib/db.mjs';
import { start } from '../packages/api/src/server.mjs';
import { verifyJwt, _resetJwksCache } from '../packages/api/src/lib/jwt.mjs';

let pass = 0, fail = 0; const out = [];
const check = (n, c, d = '') => c ? (pass++, out.push(` ✓ ${n}`))
                                  : (fail++, out.push(` ✗ ${n}${d ? '  → ' + d : ''}`));
const section = s => out.push(`\n── ${s} ${'─'.repeat(Math.max(0, 56 - s.length))}`);

const b64 = (o) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o))
  .toString('base64url');

/** Mint an HS256 token. */
function hs256(claims, secret, header = {}) {
  const h = b64({ alg: 'HS256', typ: 'JWT', ...header });
  const p = b64(claims);
  const sig = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${sig}`;
}

/** Mint an RS256 token. */
function rs256(claims, privateKey, header = {}) {
  const h = b64({ alg: 'RS256', typ: 'JWT', kid: 'test-key-1', ...header });
  const p = b64(claims);
  const sig = crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`), privateKey)
    .toString('base64url');
  return `${h}.${p}.${sig}`;
}

const SECRET = 'a-supabase-jwt-secret-at-least-32-bytes-long';
const ISS = 'https://testproj.supabase.co/auth/v1';
const now = () => Math.floor(Date.now() / 1000);
const baseClaims = (over = {}) => ({
  sub: '11111111-2222-3333-4444-555555555555',
  email: 'ravi.menon@acme.co.in',
  aud: 'authenticated', iss: ISS,
  iat: now(), exp: now() + 3600, ...over
});

/* ══════════════════════════════ unit: the verifier ═════════════════════ */
section('The verifier rejects every classic bypass');
{
  const good = hs256(baseClaims(), SECRET);
  const opts = { secret: SECRET, issuer: ISS, audience: 'authenticated' };

  const ok = await verifyJwt(good, opts).then(c => c.sub).catch(e => e.message);
  check('a correctly signed token verifies',
    ok === '11111111-2222-3333-4444-555555555555', String(ok));

  const reject = async (name, token, o = opts, why = '') => {
    const r = await verifyJwt(token, o).then(() => null).catch(e => e.message);
    check(name, r !== null, why || 'ACCEPTED — this is a bypass');
  };

  // alg=none, in all its spellings
  const noneHeader = b64({ alg: 'none', typ: 'JWT' });
  const nonePayload = b64(baseClaims());
  await reject('alg=none is rejected', `${noneHeader}.${nonePayload}.`);
  await reject('alg=NONE is rejected (case juggling)',
    `${b64({ alg: 'NONE', typ: 'JWT' })}.${nonePayload}.`);
  await reject('a missing alg is rejected',
    `${b64({ typ: 'JWT' })}.${nonePayload}.sig`);

  // tampering
  const [h, p, s] = good.split('.');
  const evil = b64(baseClaims({ email: 'attacker@evil.test' }));
  await reject('a swapped payload invalidates the signature', `${h}.${evil}.${s}`);
  await reject('a truncated signature is rejected', `${h}.${p}.${s.slice(0, -4)}`);
  await reject('an empty signature is rejected', `${h}.${p}.`);
  await reject('a two-segment token is rejected', `${h}.${p}`);
  await reject('garbage is rejected', 'not-a-jwt-at-all');

  // wrong secret
  await reject('a token signed with another secret is rejected',
    hs256(baseClaims(), 'the-wrong-secret-entirely-32-bytes!!'));

  // time
  await reject('an expired token is rejected',
    hs256(baseClaims({ exp: now() - 120 }), SECRET));
  await reject('a token with no exp is rejected',
    hs256({ sub: 'x', email: 'a@b.c', aud: 'authenticated', iss: ISS }, SECRET));
  await reject('a not-yet-valid token is rejected',
    hs256(baseClaims({ nbf: now() + 600 }), SECRET));

  const skew = await verifyJwt(hs256(baseClaims({ exp: now() - 20 }), SECRET), opts)
    .then(() => true).catch(() => false);
  check('a token 20s past exp still passes inside clock tolerance', skew);

  // provenance — the cross-project attack
  await reject('a token from a DIFFERENT Supabase project is rejected',
    hs256(baseClaims({ iss: 'https://someoneelse.supabase.co/auth/v1' }), SECRET),
    opts, 'any other project could authenticate here');
  await reject('a token with the wrong audience is rejected',
    hs256(baseClaims({ aud: 'anon' }), SECRET));

  // no material configured
  await reject('verification with no key configured is refused',
    good, { issuer: ISS });
}

section('ES256 — what current Supabase projects actually issue');
{
  /* Added after checking a real project's JWKS and finding ES256, not RS256.
     The verifier claimed to support it; nothing had ever exercised it.

     ECDSA has a trap RSA does not: JWS requires the signature as raw R||S
     (IEEE P1363), while `crypto.sign` defaults to DER. Get it wrong and every
     valid token is rejected — or, if the check were sloppy in the other
     direction, malformed signatures would be accepted. */
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec',
    { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const srv = http.createServer((q, r) => {
    r.writeHead(200, { 'content-type': 'application/json' });
    r.end(JSON.stringify({ keys: [{ ...jwk, kid: 'es-1', alg: 'ES256', use: 'sig' }] }));
  });
  await new Promise(r => srv.listen(8896, r));
  _resetJwksCache();
  const opts = { jwksUrl: 'http://127.0.0.1:8896/jwks.json',
                 issuer: ISS, audience: 'authenticated' };

  const sign = (claims, enc = 'ieee-p1363') => {
    const h = b64({ alg: 'ES256', typ: 'JWT', kid: 'es-1' }), p = b64(claims);
    const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`),
      { key: privateKey, ...(enc ? { dsaEncoding: enc } : {}) }).toString('base64url');
    return `${h}.${p}.${sig}`;
  };

  const okc = await verifyJwt(sign(baseClaims()), opts)
    .then(c => c.sub).catch(e => e.message);
  check('an ES256 token verifies against a JWKS',
    okc === '11111111-2222-3333-4444-555555555555', String(okc));

  const der = await verifyJwt(sign(baseClaims(), 'der'), opts)
    .then(() => null).catch(e => e.message);
  check('a DER-encoded ECDSA signature is rejected', der !== null,
    'JWS requires raw R||S; accepting DER would mean the check is not real');

  const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const h2 = b64({ alg: 'ES256', typ: 'JWT', kid: 'es-1' }), p2 = b64(baseClaims());
  const badSig = crypto.sign('sha256', Buffer.from(`${h2}.${p2}`),
    { key: other.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  const wrong = await verifyJwt(`${h2}.${p2}.${badSig}`, opts)
    .then(() => null).catch(e => e.message);
  check('an ES256 token from a different key is rejected', wrong !== null);

  const expd = await verifyJwt(sign(baseClaims({ exp: now() - 100 })), opts)
    .then(() => null).catch(e => e.message);
  check('an expired ES256 token is rejected', expd !== null);

  const xproj = await verifyJwt(sign(baseClaims({ iss: 'https://other.supabase.co/auth/v1' })), opts)
    .then(() => null).catch(e => e.message);
  check('an ES256 token from another project is rejected', xproj !== null);

  srv.close();
  _resetJwksCache();
}

section('Algorithm confusion cannot be used to forge tokens');
{
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa',
    { modulusLength: 2048 });
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

  // Serve a JWKS so the API can be configured asymmetrically.
  const jwk = publicKey.export({ format: 'jwk' });
  const jwks = { keys: [{ ...jwk, kid: 'test-key-1', alg: 'RS256', use: 'sig' }] };
  const jwksServer = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(jwks));
  });
  await new Promise(r => jwksServer.listen(8891, r));
  const JWKS_URL = 'http://127.0.0.1:8891/jwks.json';
  _resetJwksCache();

  const rsOpts = { jwksUrl: JWKS_URL, issuer: ISS, audience: 'authenticated' };

  const good = rs256(baseClaims(), privateKey);
  const okSub = await verifyJwt(good, rsOpts).then(c => c.sub).catch(e => e.message);
  check('an RS256 token verifies against JWKS',
    okSub === '11111111-2222-3333-4444-555555555555', String(okSub));

  /* THE attack: the RSA public key is public. If the server will accept
     alg=HS256 while configured for RS256, an attacker HMACs the payload with
     the public key as the secret and mints any identity they like. */
  const forged = hs256(baseClaims({ email: 'attacker@evil.test' }), pubPem);
  const confused = await verifyJwt(forged, rsOpts).then(() => null).catch(e => e.message);
  check('CRITICAL: HS256 signed with the RSA public key is rejected',
    confused !== null, 'algorithm confusion — anyone could mint any identity');

  const wrongKid = await verifyJwt(
    rs256(baseClaims(), privateKey, { kid: 'no-such-key' }), rsOpts)
    .then(() => null).catch(e => e.message);
  check('an unknown kid is rejected', wrongKid !== null);

  // a different keypair entirely
  const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const otherTok = await verifyJwt(rs256(baseClaims(), other.privateKey), rsOpts)
    .then(() => null).catch(e => e.message);
  check('a token signed by an unrelated key is rejected', otherTok !== null);

  // and the reverse: asymmetric token when configured for a shared secret
  const rev = await verifyJwt(good, { secret: SECRET, issuer: ISS })
    .then(() => null).catch(e => e.message);
  check('an RS256 token is rejected when a shared secret is configured',
    rev !== null);

  jwksServer.close();
}

/* ══════════════════════════════ integration: the API ═══════════════════ */
process.env.CITADEL_SERVICE_TOKEN = 'auth-test-service-token';
process.env.SUPABASE_JWT_SECRET = SECRET;
process.env.SUPABASE_JWT_ISSUER = ISS;
process.env.SUPABASE_JWT_AUDIENCE = 'authenticated';
delete process.env.SUPABASE_JWKS_URL;
delete process.env.CITADEL_ALLOW_DEV_AUTH;
delete process.env.NODE_ENV;

const pglite = await freshDb({ quiet: true });
await initDb({ pglite });
const PORT = 8892;
const server = await start(PORT, { pglite });
const tenant = (await raw(`select id from citadel.tenant where slug='acme-india'`))[0].id;

async function call(path, token, { tenantId = tenant } = {}) {
  const res = await fetch(`http://127.0.0.1:${PORT}${path}`, {
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}),
               'x-tenant-id': tenantId, 'content-type': 'application/json' }
  });
  const t = await res.text();
  let j; try { j = t ? JSON.parse(t) : null; } catch { j = { raw: t }; }
  return { status: res.status, body: j };
}

section('A real Supabase token authenticates against the API');
{
  const tok = hs256(baseClaims(), SECRET);
  const r = await call('/v1/fleet', tok);
  check('a valid JWT is accepted', r.status === 200,
    `${r.status} ${JSON.stringify(r.body).slice(0, 120)}`);

  // Prove the identity mapping through the audit trail: the actor recorded
  // against the request is stronger evidence than any /me endpoint, because
  // it is what an investigator would actually rely on.
  /* Prove the identity mapping through the audit trail rather than a /me
     endpoint: the actor recorded against a request is what an investigator
     actually relies on, so it is the stronger assertion.

     Ravi is deliberately denied quarantine deletion, and a denial is durably
     audited with the actor attached — it survives the rolled-back
     transaction, which is the whole point of durable audit. */
  await fetch(`http://127.0.0.1:${PORT}/v1/quarantine/00000000-0000-0000-0000-000000000000`, {
    method: 'DELETE',
    headers: { authorization: `Bearer ${tok}`, 'x-tenant-id': tenant,
               'content-type': 'application/json' },
    body: JSON.stringify({ justification: 'probe' })
  });
  await new Promise(r => setTimeout(r, 300));
  const acted = await raw(
    `select actor->>'display_name' who, actor->>'upn' upn
       from citadel.audit_event
      where tenant_id=$1 and outcome='denied'
      order by ts desc limit 1`, [tenant]);
  check('the JWT resolves to the right principal in the audit trail',
    /ravi/i.test(`${acted[0]?.who} ${acted[0]?.upn}`),
    `${acted[0]?.who} / ${acted[0]?.upn}`);

  // the subject is bound on first login, so later logins match on sub
  const bound = await raw(
    `select attributes->>'sub' sub from citadel.principal where upn='ravi.menon@acme.co.in'`);
  check('the Supabase subject is bound to the principal',
    bound[0]?.sub === '11111111-2222-3333-4444-555555555555', String(bound[0]?.sub));

  // and a token whose email changed still resolves via sub
  const renamed = hs256(baseClaims({ email: 'ravi.menon+new@acme.co.in' }), SECRET);
  const r2 = await call('/v1/fleet', renamed);
  check('a changed email still resolves via the bound subject', r2.status === 200,
    String(r2.status));
}

section('Bad tokens are refused, and say nothing useful');
{
  const cases = [
    ['no token at all', null],
    ['garbage', 'nonsense'],
    ['alg=none', `${b64({ alg: 'none' })}.${b64(baseClaims())}.`],
    ['wrong secret', hs256(baseClaims(), 'wrong-secret-but-long-enough-here!!')],
    ['expired', hs256(baseClaims({ exp: now() - 3600 }), SECRET)],
    ['another project', hs256(baseClaims({ iss: 'https://evil.supabase.co/auth/v1' }), SECRET)],
    ['wrong audience', hs256(baseClaims({ aud: 'anon' }), SECRET)]
  ];
  const bodies = [];
  for (const [name, tok] of cases) {
    const r = await call('/v1/fleet', tok);
    check(`${name} → 401`, r.status === 401, `${r.status}`);
    bodies.push(JSON.stringify(r.body));
  }

  // Every rejection must look identical from outside.
  const distinct = new Set(bodies.slice(1));   // skip "no token", which differs legitimately
  check('every invalid token yields an indistinguishable 401',
    distinct.size === 1,
    `${distinct.size} distinct bodies: ${[...distinct].slice(0, 2).join(' | ')}`);
  /* The generic message may say "invalid or expired token" — that is the same
     sentence for every failure, which is the point. What must never appear is
     a message that DISTINGUISHES the failures: "bad signature" vs "issuer
     mismatch" tells a forger exactly which knob to turn next. */
  const only = [...distinct][0] || '';
  check('the 401 does not name which check failed',
    !/signature|issuer|audience|algorithm|not yet valid|kid|malformed/i.test(only),
    only);
  check('the same sentence is used for a bad signature and a bad issuer',
    distinct.size === 1, `${distinct.size} variants`);
}

section('A valid Supabase user who was never invited gets nothing');
{
  /* This is the one that matters most. Supabase Auth will happily issue a
     token to anyone who can sign up to the project. If CITADEL auto-created a
     principal on first sight, signing up would grant a foothold in a security
     console. Identity is not authorisation. */
  const stranger = hs256(baseClaims({
    sub: '99999999-9999-9999-9999-999999999999',
    email: 'random.signup@gmail.com'
  }), SECRET);

  const r = await call('/v1/fleet', stranger);
  check('a validly signed token for an unknown identity is refused',
    r.status === 401, `${r.status} — identity is not authorisation`);

  const created = await raw(
    `select count(*) c from citadel.principal where email='random.signup@gmail.com'`);
  check('and no principal was auto-provisioned', Number(created[0].c) === 0,
    'auto-provisioning would make sign-up a privilege escalation');
}

section('A disabled principal cannot authenticate');
{
  await raw(`update citadel.principal set enabled=false where upn='priya.nair@acme.co.in'`);
  const tok = hs256(baseClaims({ sub: 'aaaa-priya', email: 'priya.nair@acme.co.in' }), SECRET);
  const r = await call('/v1/fleet', tok);
  check('a disabled principal is refused even with a valid token', r.status === 401,
    String(r.status));
  await raw(`update citadel.principal set enabled=true where upn='priya.nair@acme.co.in'`);
}

section('dev: auth switches off the moment real auth exists');
{
  const r = await call('/v1/fleet', 'dev:ravi.menon@acme.co.in');
  check('dev tokens are refused while Supabase auth is configured',
    r.status === 401, `${r.status} — the back door must close on its own`);

  // the escape hatch, for a staging box that wants it
  process.env.CITADEL_ALLOW_DEV_AUTH = '1';
  const r2 = await call('/v1/fleet', 'dev:ravi.menon@acme.co.in');
  check('CITADEL_ALLOW_DEV_AUTH=1 re-enables it deliberately', r2.status === 200,
    String(r2.status));
  delete process.env.CITADEL_ALLOW_DEV_AUTH;

  // NODE_ENV=production closes it even with no JWT configured
  const savedSecret = process.env.SUPABASE_JWT_SECRET;
  delete process.env.SUPABASE_JWT_SECRET;
  process.env.NODE_ENV = 'production';
  const r3 = await call('/v1/fleet', 'dev:ravi.menon@acme.co.in');
  check('NODE_ENV=production alone also closes it', r3.status === 401,
    `${r3.status} — belt and braces, because either alone fails open`);
  delete process.env.NODE_ENV;
  process.env.SUPABASE_JWT_SECRET = savedSecret;
}

section('The service token is compared in constant time');
{
  const r = await call('/v1/fleet', 'auth-test-service-token');
  check('the real service token still works', r.status === 200, String(r.status));

  const near = await call('/v1/fleet', 'auth-test-service-tokeX');
  check('a near-miss service token is refused', near.status === 401, String(near.status));

  const shorter = await call('/v1/fleet', 'auth-test');
  check('a prefix of the service token is refused', shorter.status === 401,
    String(shorter.status));
}

section('Tenant isolation still holds under JWT auth');
{
  const other = (await raw(`select id from citadel.tenant where slug='nova-textiles'`))[0].id;
  const tok = hs256(baseClaims(), SECRET);
  const r = await call('/v1/fleet', tok, { tenantId: other });
  check('an Acme principal cannot read the Nova tenant',
    r.status === 403 || (r.status === 200 && (r.body.data || []).length === 0),
    `${r.status} returned ${(r.body.data || []).length} rows`);
}

console.log(out.join('\n'));
console.log('\n' + '═'.repeat(62));
console.log(`  ${pass} passed   ${fail} failed   ${pass + fail} total`);
console.log('═'.repeat(62) + '\n');
server.close();
process.exit(fail ? 1 : 0);
