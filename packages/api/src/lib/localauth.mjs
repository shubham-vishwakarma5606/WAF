/**
 * Local console authentication primitives.
 *
 * Why this exists alongside Supabase JWT auth:
 *
 * The console needs a sign-in screen that works before any external identity
 * provider is configured — the first administrator of a fresh install cannot
 * present a Supabase token for a project that may not exist yet. So the API
 * itself can verify a password credential (scrypt), issue an opaque session
 * bearer, and run a TOTP second factor, with the password hashes and session
 * rows living in tables that only the service role can read.
 *
 * Supabase JWT auth is untouched; both token kinds resolve through the same
 * principal table, so permissions, RLS and four-eyes behave identically no
 * matter which door somebody came in.
 *
 *   password  →  scrypt, timing-safe compare, lockout after repeated failure
 *   2FA       →  RFC 6238 TOTP (SHA-1, 30s step, ±1 window)
 *   tokens    →  256-bit random, stored as sha256 only
 */
import crypto from 'node:crypto';

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 32 };

/* ─────────────────────────────────────────── passwords ────────────────── */

/** Hash a password as  scrypt:N:r:p$<salt b64>$<key b64>  */
export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(String(password), salt, SCRYPT.keylen,
    { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return `scrypt:${SCRYPT.N}:${SCRYPT.r}:${SCRYPT.p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

/** Timing-safe verification. Unknown formats simply fail — no oracle. */
export function verifyPassword(password, stored) {
  try {
    const [header, saltB64, keyB64] = String(stored).split('$');
    const [algo, N, r, p] = String(header).split(':');
    if (algo !== 'scrypt' || !saltB64 || !keyB64) return false;
    const salt = Buffer.from(saltB64, 'base64');
    const expected = Buffer.from(keyB64, 'base64');
    const actual = crypto.scryptSync(String(password), salt, expected.length,
      { N: Number(N), r: Number(r), p: Number(p) });
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}

/** The floor the reset and register paths enforce. */
export function passwordPolicyError(pw) {
  const s = String(pw ?? '');
  if (s.length < 10) return 'passwords must be at least 10 characters';
  if (!/[a-z]/.test(s) || !/[A-Z]/.test(s)) return 'passwords need lower and upper case letters';
  if (!/[0-9]/.test(s)) return 'passwords need at least one digit';
  return null;
}

/* ─────────────────────────────────────────── tokens ───────────────────── */

/** A new opaque bearer. The `ctdl_sess_` prefix lets resolveContext route it. */
export const newToken = (prefix = 'ctdl_sess') =>
  `${prefix}_${crypto.randomBytes(32).toString('hex')}`;

/** What is actually stored — possession of the table proves nothing. */
export const tokenHash = (token) =>
  crypto.createHash('sha256').update(String(token)).digest('hex');

/* ─────────────────────────────────────────── TOTP (RFC 6238) ─────────── */

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  let bits = 0, value = 0; const out = [];
  for (const ch of String(str).replace(/=+$/, '').toUpperCase()) {
    const idx = B32.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

export function newTotpSecret() { return base32Encode(crypto.randomBytes(20)); }

export function totpCode(secret, epochMs = Date.now(), step = 0) {
  const counter = Math.floor(epochMs / 1000 / 30) + step;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(buf).digest();
  const off = h[h.length - 1] & 0x0f;
  return String(((h.readUInt32BE(off) & 0x7fffffff) % 1000000)).padStart(6, '0');
}

/** Accept the current step and one either side: clocks drift. */
export function verifyTotp(secret, code) {
  const c = String(code ?? '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(c)) return false;
  for (const step of [-1, 0, 1])
    if (crypto.timingSafeEqual(Buffer.from(totpCode(secret, Date.now(), step)), Buffer.from(c)))
      return true;
  return false;
}

export function otpauthUrl(secret, upn, issuer = 'CITADEL') {
  const label = encodeURIComponent(`${issuer}:${upn}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}`;
}
