/**
 * CITADEL Console — access gate.
 *
 * The console used to open straight into ten fake sessions. Production
 * consoles do not show you the fleet before they know who you are, so the
 * boot sequence now waits on one question: does this browser hold a Citadel
 * session bearer?
 *
 *   yes → boot (localStorage citadel.token, written by a successful login,
 *         or a dev:/service token placed there by tooling and tests)
 *   no  → the login card: sign in, two-factor, create user, forgot password
 *
 * A session token is a `ctdl_sess_…` bearer minted by POST /v1/auth/login.
 * Dev tokens (dev:<upn>) remain valid wherever the API accepts them — they
 * are how the test suites and local development get past the gate without
 * clicking through it, which is exactly why the API refuses them when
 * NODE_ENV=production.
 *
 * Loaded in <head>, before the portal's inline script: the inline script
 * calls CitadelAuth.hasSession() to decide whether boot() may play at all.
 */
(function () {
  'use strict';

  const ENV = (typeof window !== 'undefined' && window.CITADEL_ENV) || {};

  /* Configuration — same precedence as live.js so the two never disagree:
       1. localStorage (operator override / LIVE badge configuration)
       2. window.CITADEL_ENV (config.js, written at deploy time)
       3. localhost default — but ONLY when the console is served from localhost.
          On a deployed origin with no CITADEL_API_URL the base is '' (prototype
          only), so the login form never tells a visitor to look at 127.0.0.1. */
  const LOCALHOST = 'http://127.0.0.1:8787';
  const onLocalhost = () => {
    try { return /^(127\.0\.0\.1|localhost|\[::1\])$/.test(location.hostname); }
    catch { return false; }
  };
  const base = () => {
    try { const s = localStorage.getItem('citadel.api'); if (s) return s; } catch {}
    if (ENV.api) return ENV.api;
    return onLocalhost() ? LOCALHOST : '';
  };

  const token = () => { try { return localStorage.getItem('citadel.token') || ''; } catch { return ''; } };
  const setToken = (t) => { try { t ? localStorage.setItem('citadel.token', t) : localStorage.removeItem('citadel.token'); } catch {} };

  /* ───────────────────────────────────────────────────────── transport ── */

  async function api(path, { method = 'GET', body } = {}) {
    const res = await fetch(base() + path, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(token() ? { authorization: 'Bearer ' + token() } : {}),
        ...(localStorage.getItem('citadel.tenant')
              ? { 'x-tenant-id': localStorage.getItem('citadel.tenant') } : {})
      },
      body: body ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let json; try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
    // 202 (registration accepted, actions queued) is a real answer, not a failure
    if (!res.ok && res.status !== 202) {
      const err = new Error(json?.detail || `${res.status} ${path}`);
      err.status = res.status; err.body = json;
      throw err;
    }
    return json;
  }

  /* ───────────────────────────────────────────── who is signed in ── */

  function who() {
    try { return JSON.parse(localStorage.getItem('citadel.who') || 'null'); }
    catch { return null; }
  }

  /** Persist the identity the login flow learned, and repaint the header. */
  function setIdentity(w) {
    try { localStorage.setItem('citadel.who', JSON.stringify(w || {})); } catch {}
    document.dispatchEvent(new CustomEvent('citadel:identity', { detail: w }));
    try { window.paintIdentity?.(); } catch {}
  }

  function hasSession() {
    // an explicit prototype-mode choice also opens the gate, but only for
    // this browser tab — it never survives a new session
    try { if (sessionStorage.getItem('citadel.prototype') === '1') return true; } catch {}
    return Boolean(token());
  }

  /* ─────────────────────────────────────────────── login screen ── */

  const $ = (id) => document.getElementById(id);

  const PANES = { signin: 'lpSignin', '2fa': 'lp2fa', register: 'lpRegister',
                  forgot: 'lpForgot', reset: 'lpReset' };

  let onEntry = null;          // the callback the portal gave us
  let mfaChallenge = null;     // held between /login and /login/2fa
  let lastFocus = null;

  function showError(pane, msg) {
    const el = $('le' + pane.charAt(0).toUpperCase() + pane.slice(1));
    if (!el) return;
    document.querySelectorAll('#login .lerr, #login .lok').forEach(x => x.classList.remove('on'));
    el.textContent = msg; el.classList.add('on');
    el.focus?.();
  }
  function showOk(pane, msg) {
    const el = $('lo' + pane.charAt(0).toUpperCase() + pane.slice(1));
    if (!el) return;
    document.querySelectorAll('#login .lerr, #login .lok').forEach(x => x.classList.remove('on'));
    el.textContent = msg; el.classList.add('on');
  }

  function pane(name) {
    Object.entries(PANES).forEach(([k, id]) => $(id)?.classList.toggle('on', k === name));
    // focus the first empty field — a gate that traps the keyboard before it
    // opens is a gate that discriminates
    setTimeout(() => {
      const p = $(PANES[name]);
      const f = p && [...p.querySelectorAll('input')].find(i => !i.value);
      (f || p?.querySelector('input,button'))?.focus();
    }, 40);
  }

  async function post(fn, paneName, btn, busyLabel) {
    const b = $(btn);
    if (b) { b.disabled = true; b.dataset.label = b.innerHTML; b.innerHTML = `<span class="spin">◌</span> ${busyLabel}`; }
    try { await fn(); }
    catch (e) {
      // the honest network failure deserves separable wording from a refusal,
      // and a console with no backend configured at all deserves its own line
      if (e.status) showError(paneName, e.body?.detail || e.message);
      else if (!base()) showError(paneName,
        'No CITADEL API is configured for this console. Ask the operator to set '
        + 'CITADEL_API_URL, or continue in prototype mode.');
      else showError(paneName,
        'Cannot reach the CITADEL API at ' + base() + '. Check the address in '
        + 'the LIVE badge configuration, or continue in prototype mode.');
    }
    finally { if (b) { b.disabled = false; b.innerHTML = b.dataset.label; } }
  }

  function completeLogin(payload) {
    setToken(payload.token);
    if (payload.tenant_id) { try { localStorage.setItem('citadel.tenant', payload.tenant_id); } catch {} }
    setIdentity({
      upn: payload.upn, display_name: payload.display_name,
      tenant_id: payload.tenant_id, roles: payload.roles || [],
      is_admin: !!payload.is_admin, totp_enrolled: !!payload.totp_enrolled,
      must_rotate: !!payload.must_rotate, auth_kind: 'session'
    });
    const gate = $('login');
    if (gate) { gate.classList.remove('on'); document.title = 'CITADEL — Unified Access Fabric'; }
    if (lastFocus && document.contains(lastFocus)) { try { lastFocus = null; } catch {} }
    onEntry?.();
  }

  async function submitSignin() {
    const upn = $('liUpn')?.value.trim(), pw = $('liPw')?.value || '';
    if (!upn || !pw) return showError('signin', 'Enter your username and password.');
    await post(async () => {
      const r = await api('/v1/auth/login', { method: 'POST', body: { upn, password: pw } });
      if (r.requires_2fa) { mfaChallenge = r.challenge; pane('2fa'); return; }
      completeLogin(r);
    }, 'signin', 'liGo', 'Verifying…');
  }

  async function submit2fa() {
    const code = $('liCode')?.value.trim();
    if (!/^\d{6}$/.test(code || '')) return showError('2fa', 'Enter the 6-digit code from your authenticator.');
    await post(async () => {
      const r = await api('/v1/auth/login/2fa', { method: 'POST', body: { challenge: mfaChallenge, code } });
      completeLogin(r);
    }, '2fa', 'liGo2', 'Verifying…');
  }

  async function submitRegister() {
    const upn = $('lrUpn')?.value.trim(), name = $('lrName')?.value.trim();
    const pw = $('lrPw')?.value || '', pw2 = $('lrPw2')?.value || '';
    if (!upn || !name || !pw) return showError('register', 'Every field is required.');
    if (pw !== pw2) return showError('register', 'The passwords do not match.');
    if (pw.length < 10 || !/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw))
      return showError('register', 'Password needs 10+ characters with upper, lower case and a digit.');
    await post(async () => {
      const r = await api('/v1/auth/register', { method: 'POST',
        body: { upn, display_name: name, password: pw } });
      showOk('register', r.detail || 'Account requested. An administrator will activate it.');
      ['lrUpn', 'lrName', 'lrPw', 'lrPw2'].forEach(id => { const i = $(id); if (i) i.value = ''; });
    }, 'register', 'liGo3', 'Creating…');
  }

  async function submitForgot() {
    const upn = $('lfUpn')?.value.trim();
    if (!upn) return showError('forgot', 'Enter your username.');
    await post(async () => {
      const r = await api('/v1/auth/password/forgot', { method: 'POST', body: { upn } });
      if (r.dev_reset_token) {
        // non-production convenience flag from the API — carry it to reset
        pane('reset');
        const t = $('lxTok'); if (t) t.value = r.dev_reset_token;
        showOk('reset', 'Development build: the reset code was filled in for you.');
        $('lxPw')?.focus();
      } else {
        showOk('forgot', r.detail || 'If the account exists, reset instructions are on their way.');
      }
    }, 'forgot', 'liGo4', 'Sending…');
  }

  async function submitReset() {
    const tok = $('lxTok')?.value.trim(), pw = $('lxPw')?.value || '', pw2 = $('lxPw2')?.value || '';
    if (!tok || !pw) return showError('reset', 'The reset code and a new password are required.');
    if (pw !== pw2) return showError('reset', 'The passwords do not match.');
    if (pw.length < 10 || !/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw))
      return showError('reset', 'Password needs 10+ characters with upper, lower case and a digit.');
    await post(async () => {
      const r = await api('/v1/auth/password/reset', { method: 'POST', body: { token: tok, password: pw } });
      showOk('reset', r.detail || 'Password updated. Sign in with the new password.');
      setTimeout(() => pane('signin'), 1800);
    }, 'reset', 'liGo5', 'Resetting…');
  }

  /** Show the gate; call `cb` when the operator is let through. */
  function showLogin(cb) {
    onEntry = cb || onEntry;
    const gate = $('login');
    if (!gate) { cb?.(); return; }          // markup missing: never soft-lock
    lastFocus = document.activeElement;
    gate.classList.add('on');
    document.title = 'Sign in — CITADEL';
    // the default-credential hint only makes sense on a local install
    const hint = $('loginHint');
    if (hint) hint.hidden = !/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])[:/]/.test(base());
    pane('signin');
  }

  /** Sign out of the API (best-effort), clear every stored credential, reload. */
  async function signOut() {
    try { await api('/v1/auth/logout', { method: 'POST' }); } catch {}
    try {
      localStorage.removeItem('citadel.token');
      localStorage.removeItem('citadel.who');
      sessionStorage.removeItem('citadel.prototype');
      // citadel.booted is no longer used to suppress boot — the boot animation
      // runs on every visit, including right after sign-out. The clear is left
      // as a no-op so any older cache that still has the key is cleaned up.
      try { sessionStorage.removeItem('citadel.booted'); } catch {}
    } catch {}
    location.reload();
  }

  /** Change the signed-in password against the live API. */
  async function changePassword(current, next) {
    return api('/v1/auth/password', { method: 'POST',
      body: { current_password: current, new_password: next } });
  }

  /* ─────────────────────────────────────────────── wiring ── */

  function wire() {
    // pane-switch links (Forgot password?, Create new user, back to sign in…)
    document.querySelectorAll('[data-lgo]').forEach(b =>
      b.addEventListener('click', () => pane(b.dataset.lgo === 'reset' ? 'reset' : b.dataset.lgo)));

    $('lpSignin')?.addEventListener('submit', (e) => { e.preventDefault(); submitSignin(); });
    $('lp2fa')?.addEventListener('submit', (e) => { e.preventDefault(); submit2fa(); });
    $('lpRegister')?.addEventListener('submit', (e) => { e.preventDefault(); submitRegister(); });
    $('lpForgot')?.addEventListener('submit', (e) => { e.preventDefault(); submitForgot(); });
    $('lpReset')?.addEventListener('submit', (e) => { e.preventDefault(); submitReset(); });

    // 2FA codes: digits only, verify on the sixth keystroke
    $('liCode')?.addEventListener('input', (e) => {
      e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
      if (e.target.value.length === 6) submit2fa();
    });

    $('lproto')?.addEventListener('click', () => {
      try { sessionStorage.setItem('citadel.prototype', '1'); } catch {}
      $('login')?.classList.remove('on');
      document.title = 'CITADEL — Unified Access Fabric';
      onEntry?.();
    });

    // Escape does nothing here: a gate you can dismiss is not a gate.
  }

  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', wire);
  else wire();

  window.CitadelAuth = {
    hasSession, who, setIdentity, showLogin, signOut, changePassword,
    api, token, base
  };
})();
