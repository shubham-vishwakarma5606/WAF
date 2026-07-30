/**
 * JWT verification for Supabase Auth.
 *
 * ── Why this is hand-rolled ───────────────────────────────────────────────
 *
 * The rest of this API has no web framework and no runtime dependencies
 * beyond a Postgres driver. Pulling in `jose` or `jsonwebtoken` to verify a
 * signature that `node:crypto` can already check would be the first crack in
 * that. Verification is ~80 lines; the libraries are mostly algorithm
 * negotiation we deliberately do not want.
 *
 * ── What it refuses to do ─────────────────────────────────────────────────
 *
 * The classic JWT vulnerabilities are all failures to say no:
 *
 *   alg=none          → an unsigned token accepted as signed
 *   alg confusion     → an RS256 public key used as an HS256 shared secret,
 *                       letting anyone who knows the public key mint tokens
 *   unbounded kid     → `kid` used as a file path, reading arbitrary files
 *   missing exp       → a token that never expires
 *   missing aud/iss   → a valid token from a *different* project accepted here
 *
 * So: the algorithm is pinned by configuration, never read from the token
 * header to decide what to do. `alg=none` is rejected before anything else.
 * `kid` only ever selects from keys already fetched from the configured JWKS
 * URL. `exp` is required. `iss` and `aud` are checked when configured.
 *
 * ── Supabase specifics ────────────────────────────────────────────────────
 *
 * Supabase issues both kinds depending on project age and settings:
 *   - Legacy: HS256 signed with the project's JWT secret
 *   - Current: RS256/ES256 with a per-project JWKS at
 *     https://<ref>.supabase.co/auth/v1/.well-known/jwks.json
 *
 * Both are supported. Set SUPABASE_JWT_SECRET for the first, or
 * SUPABASE_JWKS_URL for the second. If both are set, JWKS wins.
 */
import crypto from 'node:crypto';

const b64urlToBuf = (s) =>
  Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

const decodeJson = (s) => JSON.parse(b64urlToBuf(s).toString('utf8'));

/** Constant-time compare that does not leak length through early return. */
function timingSafeEqual(a, b) {
  if (a.length !== b.length) {
    // still burn a comparison so the failure path costs the same
    crypto.timingSafeEqual(a, a);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/* ── JWKS cache ─────────────────────────────────────────────────────────────
   Keys rotate, so this cannot be fetched once at boot and trusted forever —
   the same "resolved at module load" mistake that has bitten this codebase
   three times. Cached with a TTL, and refreshed on an unknown `kid` (rate
   limited, so an attacker cannot use bogus kids to hammer the JWKS endpoint). */
const jwksCache = { keys: new Map(), fetchedAt: 0, lastMiss: 0 };
const JWKS_TTL_MS = 10 * 60 * 1000;
const JWKS_MISS_COOLDOWN_MS = 30 * 1000;

async function loadJwks(url, { force = false } = {}) {
  const now = Date.now();
  if (!force && jwksCache.keys.size && now - jwksCache.fetchedAt < JWKS_TTL_MS)
    return jwksCache.keys;

  const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`JWKS fetch failed: HTTP ${res.status}`);
  const body = await res.json();

  const keys = new Map();
  for (const jwk of body.keys ?? []) {
    if (jwk.use && jwk.use !== 'sig') continue;
    try {
      keys.set(jwk.kid, {
        key: crypto.createPublicKey({ key: jwk, format: 'jwk' }),
        alg: jwk.alg
      });
    } catch { /* a key we cannot parse is a key we will not trust */ }
  }
  if (!keys.size) throw new Error('JWKS contained no usable signing keys');

  jwksCache.keys = keys;
  jwksCache.fetchedAt = now;
  return keys;
}

const NODE_ALG = {
  RS256: 'RSA-SHA256', RS384: 'RSA-SHA384', RS512: 'RSA-SHA512',
  ES256: 'sha256',     ES384: 'sha384',     ES512: 'sha512',
  HS256: 'sha256',     HS384: 'sha384',     HS512: 'sha512'
};

/**
 * Verify a JWT and return its claims.
 *
 * @param token   the raw compact JWS
 * @param opts    { secret, jwksUrl, issuer, audience, clockToleranceSec }
 * @throws Error with a message safe to log but NOT to return to the caller —
 *         the route layer turns any failure into a flat 401 so we never tell
 *         an attacker which check they failed.
 */
export async function verifyJwt(token, opts = {}) {
  const {
    secret = null, jwksUrl = null,
    issuer = null, audience = null,
    clockToleranceSec = 60
  } = opts;

  if (typeof token !== 'string') throw new Error('token must be a string');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('malformed token: expected 3 segments');

  const [h64, p64, s64] = parts;

  let header, claims;
  try { header = decodeJson(h64); } catch { throw new Error('malformed header'); }
  try { claims = decodeJson(p64); } catch { throw new Error('malformed payload'); }

  const alg = header.alg;

  // 1. alg=none, always and forever, no.
  if (!alg || alg === 'none' || alg.toLowerCase() === 'none')
    throw new Error('unsigned tokens are not accepted');
  if (!NODE_ALG[alg]) throw new Error(`unsupported algorithm ${alg}`);

  // 2. The algorithm FAMILY is decided by our configuration, not by the token.
  //    This is the alg-confusion defence: if we are configured for JWKS we
  //    will only ever verify asymmetrically, so a token claiming HS256 cannot
  //    trick us into using the public key as an HMAC secret.
  const signingInput = Buffer.from(`${h64}.${p64}`, 'utf8');
  const sig = b64urlToBuf(s64);

  if (jwksUrl) {
    if (alg.startsWith('HS'))
      throw new Error('symmetric algorithm rejected when JWKS is configured');

    let keys = await loadJwks(jwksUrl);
    let entry = header.kid ? keys.get(header.kid) : [...keys.values()][0];

    // Unknown kid may mean rotation. Refetch once, with a cooldown so an
    // attacker cannot use random kids to make us hammer the JWKS endpoint.
    if (!entry && Date.now() - jwksCache.lastMiss > JWKS_MISS_COOLDOWN_MS) {
      jwksCache.lastMiss = Date.now();
      keys = await loadJwks(jwksUrl, { force: true });
      entry = header.kid ? keys.get(header.kid) : [...keys.values()][0];
    }
    if (!entry) throw new Error('no signing key matches the token kid');
    if (entry.alg && entry.alg !== alg)
      throw new Error('token alg does not match the key alg');

    const ok = alg.startsWith('ES')
      ? crypto.verify(NODE_ALG[alg], signingInput,
          { key: entry.key, dsaEncoding: 'ieee-p1363' }, sig)
      : crypto.verify(NODE_ALG[alg], signingInput, entry.key, sig);
    if (!ok) throw new Error('signature verification failed');

  } else if (secret) {
    if (!alg.startsWith('HS'))
      throw new Error('asymmetric algorithm rejected when a shared secret is configured');
    const expected = crypto.createHmac(NODE_ALG[alg], secret)
      .update(signingInput).digest();
    if (!timingSafeEqual(expected, sig))
      throw new Error('signature verification failed');

  } else {
    throw new Error('no verification material configured');
  }

  // 3. Time. `exp` is mandatory — a token that never expires is a password
  //    that looks like a session.
  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number')
    throw new Error('token has no exp claim');
  if (now > claims.exp + clockToleranceSec)
    throw new Error('token expired');
  if (typeof claims.nbf === 'number' && now < claims.nbf - clockToleranceSec)
    throw new Error('token not yet valid');

  // 4. Provenance. Without these, a valid token from any other Supabase
  //    project would authenticate here.
  if (issuer && claims.iss !== issuer)
    throw new Error('issuer mismatch');
  if (audience) {
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(audience)) throw new Error('audience mismatch');
  }

  return claims;
}

/** Read auth config from the environment once per call, never at module load. */
export function jwtConfig() {
  const jwksUrl = process.env.SUPABASE_JWKS_URL || null;
  const secret = process.env.SUPABASE_JWT_SECRET || null;
  return {
    enabled: Boolean(jwksUrl || secret),
    jwksUrl,
    secret,
    issuer: process.env.SUPABASE_JWT_ISSUER || null,
    audience: process.env.SUPABASE_JWT_AUDIENCE || 'authenticated'
  };
}

/** Test seam: drop cached keys so a test can install a new JWKS. */
export function _resetJwksCache() {
  jwksCache.keys = new Map();
  jwksCache.fetchedAt = 0;
  jwksCache.lastMiss = 0;
}
