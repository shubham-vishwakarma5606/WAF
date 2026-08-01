/**
 * CITADEL Console — live API binding.
 *
 * The prototype portal ships with in-memory state so it can be demonstrated
 * standalone. This module replaces the seeded arrays with real API data when a
 * backend is reachable, and leaves the prototype untouched when it is not.
 *
 * Load AFTER the portal's inline script:
 *   <script src="./live.js"></script>
 */
(function () {
  'use strict';

  /* Configuration precedence, most specific first:
       1. localStorage        — what the user set via the LIVE badge
       2. window.CITADEL_ENV  — written by config.js at deploy time
       3. localhost defaults  — the dev machine

     The middle one is why deploying to Netlify works: `netlify.toml` writes
     config.js from environment variables at build time, so the same static
     bundle points at whichever API the site was built for. Hardcoding
     127.0.0.1 would have made every deployed console arrive broken.

     The default token is gone entirely: the portal ships with no implied
     identity. Consoles authenticate through the login card (which writes
     citadel.token on success); tests and local tooling set a dev: token
     deliberately. Because login can complete AFTER this file loads, the
     token is re-read from localStorage at connect time, not captured once. */
  const ENV = (typeof window !== 'undefined' && window.CITADEL_ENV) || {};

  /* The localhost default only makes sense when the console is itself served
     from localhost (local dev). On a deployed origin with no CITADEL_API_URL we
     resolve the base to '' — "prototype only" — so a production visitor's
     browser is never pointed at their own machine, and connect() short-circuits
     into prototype mode instead of fetching 127.0.0.1 and timing out. */
  const LOCALHOST = 'http://127.0.0.1:8787';
  function onLocalhost() {
    try { return /^(127\.0\.0\.1|localhost|\[::1\])$/.test(location.hostname); }
    catch { return false; }
  }
  function resolveApi() {
    try { const s = localStorage.getItem('citadel.api'); if (s) return s; } catch {}
    if (ENV.api) return ENV.api;
    return onLocalhost() ? LOCALHOST : '';
  }

  const CFG = {
    api: resolveApi(),
    token: localStorage.getItem('citadel.token') || ENV.token || '',
    tenant: localStorage.getItem('citadel.tenant') || ENV.tenant || '',
    pollMs: Number(ENV.pollMs) || 10000
  };

  /* Login completes after load: pick up whatever the gate wrote. */
  function reReadCredentials() {
    CFG.api = resolveApi();
    CFG.token = localStorage.getItem('citadel.token') || ENV.token || CFG.token;
    CFG.tenant = localStorage.getItem('citadel.tenant') || ENV.tenant || CFG.tenant;
  }

  let online = false;
  let timer = null;

  /* ─────────────────────────────────────────────────────────── transport ── */

  async function api(path, { method = 'GET', body } = {}) {
    const res = await fetch(CFG.api + path, {
      method,
      headers: {
        authorization: 'Bearer ' + CFG.token,
        'x-tenant-id': CFG.tenant,
        'content-type': 'application/json',
        ...(method !== 'GET' ? { 'idempotency-key': crypto.randomUUID() } : {})
      },
      body: body ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let json; try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
    if (!res.ok) {
      const err = new Error(json?.detail || `${res.status} ${path}`);
      err.status = res.status; err.body = json;
      throw err;
    }
    return json;
  }

  /* ───────────────────────────────────────────────────────── connection ── */

  async function connect() {
    reReadCredentials();
    /* A deployed console with no CITADEL_API_URL resolves to an empty base.
       There is nothing to reach, so do not try: stay in prototype mode and say
       so plainly. Fetching an empty URL would hit the console's own origin and
       parse the HTML as JSON — a confusing failure for no benefit. */
    if (!CFG.api) {
      online = false;
      banner(false, 'no API configured — prototype mode');
      return false;
    }
    try {
      const h = await fetch(CFG.api + '/health').then(r => r.json());
      if (h.status !== 'ok') throw new Error('unhealthy');

      // resolve a tenant if none configured
      if (!CFG.tenant) {
        // /v1/me/permissions works without a tenant header on the dev token path
        const t = await fetch(CFG.api + '/v1/tenants', {
          headers: { authorization: 'Bearer ' + CFG.token }
        }).then(r => r.ok ? r.json() : null).catch(() => null);
        if (t?.data?.length) {
          CFG.tenant = t.data[0].id;
          localStorage.setItem('citadel.tenant', CFG.tenant);
        }
      }

      const me = await api('/v1/me/permissions');
      online = true;
      banner(true, `${h.engine} · ${me.permissions.filter(p => p.granted).length} permissions`);

      /* The header identity comes from the login card when there is one; a
         raw dev:/service token never passed through login, so teach the
         header who the API says is calling. Never clobber the 2FA/rotation
         facts a real login already learned. */
      try {
        const auth = window.CitadelAuth;
        if (auth) {
          const prev = auth.who() || {};
          auth.setIdentity({
            ...prev,
            upn: me.upn || prev.upn,
            display_name: me.display_name || prev.display_name,
            roles: me.roles || prev.roles || [],
            is_admin: Boolean(me.is_admin ?? prev.is_admin),
            auth_kind: prev.auth_kind || (me.service_role ? 'service' : 'dev')
          });
        }
      } catch { /* identity paint is best-effort */ }
      return true;
    } catch (e) {
      online = false;
      banner(false, e.message);
      return false;
    }
  }

  function banner(ok, detail) {
    let el = document.getElementById('liveBanner');
    if (!el) {
      el = document.createElement('div');
      el.id = 'liveBanner';
      el.style.cssText =
        'position:fixed;bottom:14px;left:14px;z-index:400;padding:7px 13px;' +
        'border-radius:8px;font:11px ui-monospace,monospace;letter-spacing:.4px;' +
        'border:1px solid;backdrop-filter:blur(6px);cursor:pointer';
      el.onclick = configure;
      document.body.appendChild(el);
    }
    el.style.background = ok ? 'rgba(63,185,80,.10)' : 'rgba(210,153,34,.10)';
    el.style.borderColor = ok ? 'rgba(63,185,80,.45)' : 'rgba(210,153,34,.45)';
    el.style.color = ok ? '#3fb950' : '#d29922';
    el.textContent = ok ? `◉ LIVE — ${detail}` : `◌ PROTOTYPE — ${detail}`;
  }

  async function configure() {
    /* Three chained prompt() calls meant three blocking dialogs and no way to
       see what you had already typed. One form, one submit. */
    const ask = window.CitadelScreens?.ask;
    if (!ask) return;                      // registry not loaded yet
    const api_ = await ask.text('API base URL',
      { title: 'Connect to a CITADEL API', ok: 'Continue', value: CFG.api,
        placeholder: 'http://127.0.0.1:8787', required: true });
    if (api_ === null) return;
    const tok = await ask.text('Bearer token',
      { title: 'Connect to a CITADEL API', ok: 'Continue', value: CFG.token,
        placeholder: 'dev:you@example.com', required: true,
        help: 'In development this is dev:<your UPN>.' });
    if (tok === null) return;
    const ten = await ask.text('Tenant UUID',
      { title: 'Connect to a CITADEL API', ok: 'Connect', value: CFG.tenant,
        placeholder: 'blank to auto-detect' });
    if (ten === null) return;
    localStorage.setItem('citadel.api', api_);
    localStorage.setItem('citadel.token', tok);
    localStorage.setItem('citadel.tenant', ten);
    location.reload();
  }

  /* ────────────────────────────────────────────────────── data adapters ── */
  /* Map API shapes onto the structures the prototype's renderers expect.    */

  const initials = n => (n || '?').split(/[\s.@_-]+/).filter(Boolean)
    .slice(0, 2).map(w => w[0].toUpperCase()).join('');
  const PALETTE = ['#a371f7', '#4f9cf9', '#3fb950', '#d29922', '#f85149', '#39d0d8'];
  const colour = s => PALETTE[[...(s || '')].reduce((a, c) => a + c.charCodeAt(0), 0) % PALETTE.length];

  async function loadSessions(ST) {
    const r = await api('/v1/sessions?state=active');
    ST.sessions = (r.data || []).map(s => ({
      id: s.session_id,
      ini: initials(s.user_name),
      n: s.user_name,
      role: (s.roles || []).filter(Boolean)[0] || '—',
      c: colour(s.user_name),
      ip: s.source_ip,
      geo: [s.geo_city, s.geo_country].filter(Boolean).join(', ') || 'Internal',
      dev: s.device_name || '—',
      trust: s.trust_state || 'n/a',
      cl: (s.client_kind || '').toUpperCase(),
      host: s.host || '—',
      pool: s.pool || '—',
      dur: s.duration_s > 3600
        ? `${Math.floor(s.duration_s / 3600)}h ${Math.floor((s.duration_s % 3600) / 60)}m`
        : `${Math.floor((s.duration_s || 0) / 60)}m`,
      rtt: 0, fps: 0, cpu: 0, bw: '—',
      app: s.foreground_app || '—',
      risk: s.risk_score ?? 0,
      state: s.state
    }));
  }

  async function loadHosts(ST) {
    const r = await api('/v1/endpoints');
    ST.hosts = (r.data || []).map(h => ({
      id: h.host_id,
      n: h.hostname,
      pool: h.pool || '—',
      os: h.os_version || h.os_family,
      state: h.effective_state === 'protected' ? 'healthy'
        : h.effective_state === 'at_risk' ? 'degraded' : h.effective_state,
      health: h.effective_state === 'protected' ? 96
        : h.effective_state === 'degraded' ? 70 : 45,
      ses: '—',
      cpu: 0,
      ram: '—',
      agent: h.model_version || '—',
      _posture: h
    }));
  }

  async function loadLocalUsers(ST) {
    const r = await api('/v1/local-users');
    ST.lusers = (r.data || []).map(u => ({
      id: u.id, u: u.username, full: u.full_name || u.username,
      host: u.hostname || '—', grp: u.primary_group,
      state: u.state, pwage: u.password_age_days ?? 0,
      exp: u.expires_on || '—', role: u.access_role_name || '—',
      mfa: !!u.mfa_required,
      last: u.last_logon_at ? new Date(u.last_logon_at).toLocaleDateString() : 'never'
    }));
  }

  async function loadThreats(ST) {
    const [dets, verdicts] = await Promise.all([
      api('/v1/threat/detections?limit=25').catch(() => ({ data: [] })),
      api('/v1/ai/verdicts?limit=25').catch(() => ({ data: [] }))
    ]);
    const a = (dets.data || []).map(d => ({
      id: d.id, ts: new Date(d.detected_at).toTimeString().slice(0, 8),
      eng: d.engine, sev: d.severity, name: d.name,
      sub: d.subject || d.principal_name || d.source_ip || '—',
      conf: d.confidence, act: d.auto_action || '—', state: d.state
    }));
    const b = (verdicts.data || []).filter(v => v.verdict !== 'clean').map(v => ({
      id: v.id, ts: new Date(v.created_at).toTimeString().slice(0, 8),
      eng: v.engine === 'static_ml' ? 'signature' : v.engine,
      sev: v.verdict === 'malicious' ? 'critical' : v.verdict === 'pup' ? 'low' : 'medium',
      name: v.threat_name || v.verdict, sub: `${v.hostname || '—'} · ${v.file_name || ''}`,
      conf: v.confidence, act: v.action_taken || '—',
      state: v.shadow_mode ? 'monitoring' : 'contained'
    }));
    ST.threats = [...a, ...b].sort((x, y) => y.ts.localeCompare(x.ts)).slice(0, 30);
  }

  async function loadLicenses(ST) {
    const r = await api('/v1/licenses');
    ST.licenses = (r.data || []).map(l => ({
      id: l.id, key: l.license_key, ed: l.edition, model: l.model,
      seats: l.seats, used: Number(l.activations || 0), mods: l.modules || [],
      from: l.valid_from, to: l.valid_until, sup: l.support_until,
      state: l.state, tenant: l.tenant_name || '—'
    }));
  }

  async function loadTenants(ST) {
    const r = await api('/v1/tenants');
    ST.tenants = (r.data || []).map(t => ({
      id: t.id, n: t.display_name, plan: t.plan || '—',
      seats: t.seats || 0, used: t.seats_used || 0, hosts: Number(t.hosts || 0),
      sess: Number(t.live_sessions || 0),
      risk: Number(t.open_threats || 0) > 0 ? 'elevated' : 'low',
      mrr: Number(t.mrr_usd || 0), state: t.status,
      renew: t.renews_on || '—', owner: t.owner || '—'
    }));
  }

  async function loadApprovals(ST) {
    const r = await api('/v1/approvals?state=pending');
    ST.approvals = (r.data || []).map(a => ({
      id: a.id, ts: new Date(a.created_at).toTimeString().slice(0, 5),
      by: a.requester_name || '—', ch: a.permission_key,
      det: JSON.stringify(a.payload || {}).slice(0, 60),
      why: a.justification, imp: '—',
      exp: new Date(a.expires_at).toLocaleDateString(),
      self: false
    }));
  }

  async function loadAudit(ST) {
    const r = await api('/v1/audit/events?limit=40');
    const cls = { security: 'r', policy: 'b', provisioning: 'g', billing: 'p',
                  admin: 'y', audit: 'b', endpoint: 'c', ai: 'p', session: 'g' };
    ST.audit = (r.data || []).map(e => ({
      seq: Number(e.seq), ts: new Date(e.ts).toTimeString().slice(0, 8),
      act: e.action, cls: cls[e.category] || 'n',
      actor: e.actor?.display_name || e.actor?.kind || 'system',
      tgt: e.target?.name || e.target?.kind || '—',
      out: e.outcome,
      on: e.outcome === 'success' ? 'g' : e.outcome === 'pending' ? 'n' : 'r',
      src: e.source?.ip || '—', h: (e.hash || '').slice(0, 4) + '…'
    }));
  }

  /* Agent Jobs: the scan/report/uninstall queue this console dispatches. */
  async function loadAgentJobs(ST) {
    const r = await api('/v1/agent/jobs/queue?limit=50');
    ST.agentJobs = (r.data || []).map(j => ({
      id: j.id, kind: j.kind, hostname: j.hostname, state: j.state,
      payload: j.payload || {}, approval_id: j.approval_id || null,
      requested_by_name: j.requested_by_name || '—',
      created_at: j.created_at, finished_at: j.finished_at || null,
      attempts: j.attempts ?? 0
    }));
    ST.agentJobsByState = r.by_state || {};
  }

  /* Agent Reports: what the scans and inventories uploaded. */
  async function loadAgentReports(ST) {
    const r = await api('/v1/agent/reports?limit=50');
    ST.agentReports = (r.data || []).map(x => ({
      id: x.id, hostname: x.hostname, kind: x.kind, engine: x.engine,
      status: x.status, summary: x.summary, findings: x.findings ?? 0,
      job_id: x.job_id, created_at: x.created_at
    }));
  }

  /* Directory: every principal in the tenant with their enabled state and
     admin roles — the Users screen's activation/assignment buttons act on it. */
  async function loadPrincipals(ST) {
    const r = await api('/v1/principals?limit=200');
    const rows = r.data || [];
    // roles come per principal from the identity graph — batched join
    const roleRows = await api('/v1/admin-roles').catch(() => ({ data: [] }));
    let assign = [];
    try { assign = (await api('/v1/admin-roles/assignments').catch(() => ({ data: [] }))).data || []; }
    catch { assign = []; }
    const byId = Object.fromEntries(assign.map(a => [a.principal_id, a.roles]));
    ST.principals = rows.map(p => ({
      id: p.id, upn: p.upn, display_name: p.display_name,
      enabled: p.enabled !== false, roles: byId[p.id] || []
    }));
  }

  async function refresh(ST, render) {
    if (!online) return;
    const jobs = [
      ['sessions', loadSessions], ['hosts', loadHosts], ['lusers', loadLocalUsers],
      ['threats', loadThreats], ['licenses', loadLicenses], ['tenants', loadTenants],
      ['approvals', loadApprovals], ['audit', loadAudit],
      ['agentJobs', loadAgentJobs], ['agentReports', loadAgentReports],
      ['principals', loadPrincipals]
    ];
    const failed = [];
    await Promise.all(jobs.map(async ([name, fn]) => {
      try { await fn(ST); } catch (e) { failed.push(`${name}: ${e.message}`); }
    }));
    if (failed.length) console.warn('[live] partial load', failed);
    try { render(); } catch (e) { console.warn('[live] render', e.message); }
  }

  /* ──────────────────────────────────────────────── write-path overrides ── */
  /* Replace the prototype's local mutations with real API calls.            */

  function bindActions(A, ST, render, toast, closeModal) {
    const wrap = (name, fn) => {
      const original = A[name];
      A[name] = async function (el) {
        if (!online) return original ? original.call(this, el) : undefined;
        try { await fn(el); } catch (e) {
          toast('Request failed', e.body?.detail || e.message, 'err');
          if (e.status === 202) toast('Queued for approval', 'A second approver is required', 'warn');
        }
      };
    };

    wrap('killSession', async el => {
      const id = el.dataset.id;
      await api(`/v1/sessions/${id}/disconnect`, {
        method: 'POST', body: { reason: 'terminated from console' } });
      toast('Session terminated', 'Audited', 'warn');
      await refresh(ST, render);
    });

    wrap('runSweep', async () => {
      const r = await api('/v1/ai/models/check-regression', { method: 'POST' });
      toast('Regression check complete',
        r.rolled_back ? `${r.rolled_back} model(s) rolled back` : 'No regressions', 
        r.rolled_back ? 'warn' : 'ok');
      await refresh(ST, render);
    });

    wrap('blockIP', async () => {
      const ask = window.CitadelScreens?.ask;
      const cidr = await ask.text('IP address or CIDR', { title: 'Block an IP',
        ok: 'Block', danger: true, required: true,
        placeholder: '185.220.101.44 or 103.94.11.0/24',
        help: 'Propagated to every managed tenant.' });
      if (!cidr) return;
      const r = await api('/v1/threat/blocklist', {
        method: 'POST',
        body: { cidr, reason: 'blocked from console', propagate_all_tenants: true } });
      toast('IP blocked', `Propagated to ${r.tenants} tenant(s)`, 'ok');
      await refresh(ST, render);
    });

    wrap('verifyChain', async () => {
      const r = await api('/v1/audit/verify');
      toast(r.ok ? 'Chain verified' : 'CHAIN BROKEN',
        `${r.checked.toLocaleString()} events checked`, r.ok ? 'ok' : 'err');
    });

    wrap('approve', async el => {
      await api(`/v1/approvals/${el.dataset.id}/approve`, {
        method: 'POST', body: { note: 'approved from console' } });
      toast('Approved', 'Change applied and audited', 'ok');
      await refresh(ST, render);
    });

    wrap('reject', async el => {
      await api(`/v1/approvals/${el.dataset.id}/reject`, {
        method: 'POST', body: { note: 'rejected from console' } });
      toast('Rejected', '', 'warn');
      await refresh(ST, render);
    });

    wrap('toggleLU', async el => {
      const u = ST.lusers.find(x => x.id === el.dataset.id);
      const want = u.state === 'enabled' ? 'disabled' : 'enabled';
      await api(`/v1/local-users/${u.id}/state`, { method: 'POST', body: { state: want } });
      toast('Account ' + want, u.u, 'ok');
      await refresh(ST, render);
    });

    wrap('resetPw', async el => {
      const u = ST.lusers.find(x => x.id === el.dataset.id);
      await api(`/v1/local-users/${u.id}/reset-password`, { method: 'POST', body: {} });
      toast('Password rotated', `${u.u} · vaulted, never displayed`, 'ok');
      await refresh(ST, render);
    });

    wrap('delLU', async el => {
      const u = ST.lusers.find(x => x.id === el.dataset.id);
      const ask = window.CitadelScreens?.ask;
      if (!await ask.confirm(`Delete local account ${u.u} on ${u.host}?`,
        { title: 'Delete local account', ok: 'Delete', danger: true,
          help: 'The account is removed on the host at next agent check-in.' })) return;
      await api(`/v1/local-users/${u.id}`, { method: 'DELETE' });
      toast('Account deleted', u.u, 'warn');
      await refresh(ST, render);
    });

    wrap('issueLicense', async () => {
      const ask = window.CitadelScreens?.ask;
      const raw = await ask.text('Seats', { title: 'Issue a licence',
        ok: 'Issue', type: 'number', value: '50', required: true });
      const seats = Number(raw);
      if (!seats) return;
      const l = await api('/v1/licenses', {
        method: 'POST',
        body: { edition: 'enterprise', model: 'subscription', seats,
                valid_until: '2027-07-28' } });
      toast('Licence issued', l.license_key, 'ok');
      await refresh(ST, render);
    });

    wrap('enterTenant', async el => {
      const t = ST.tenants.find(x => x.id === el.dataset.id);
      if (!t) return;
      CFG.tenant = t.id;
      localStorage.setItem('citadel.tenant', t.id);
      document.getElementById('curTenant').textContent = t.n;
      document.getElementById('curTenantSub').textContent =
        `${t.state} · ${t.seats} seats · ${t.plan}`;
      closeModal();
      toast('Switched tenant', t.n, 'ok');
      await refresh(ST, render);
    });

    wrap('syncFeeds', async () => {
      const r = await api('/v1/threat/blocklist');
      toast('Blocklist synced', `${r.data.length} entries`, 'ok');
    });

    /* ── agent operations against the live queue ── */

    wrap('agentScan', async el => {
      const ask = window.CitadelScreens?.ask;
      const hostname = el.dataset.host;
      const kind = await ask.text('Scan kind', { title: 'Scan host — ' + hostname,
        ok: 'Queue scan', options: ['quick', 'full', 'custom'], value: 'quick',
        help: 'Queued, not executed yet: the agent picks the job up on its next poll.' });
      if (!kind) return;
      let path;
      if (kind === 'custom') {
        path = await ask.text('Path to scan', { title: 'Custom scan', ok: 'Queue scan',
          required: true, placeholder: 'C:\\Users\\Public\\Downloads' });
        if (!path) return;
      }
      await api('/v1/agent/scan', { method: 'POST', body: { hostname, kind, path } });
      toast('Scan queued', `${hostname} · ${kind} · agent picks it up on next poll`, 'ok');
      await refresh(ST, render);
    });

    wrap('refreshAgentJobs', async () => {
      await Promise.all([loadAgentJobs(ST), loadAgentReports(ST)]);
      render();
    });

    wrap('agentUninstall', async el => {
      const ask = window.CitadelScreens?.ask;
      const hostname = el.dataset.host;
      const why = await ask.text(
        'Justification (required — this is a four-eyes action)',
        { title: 'Remote uninstall — ' + hostname, ok: 'Request approval',
          danger: true, required: true,
          help: 'agent.uninstall is critical. Nothing is dispatched until a different '
              + 'administrator approves, then the requester re-issues with approval_id.' });
      if (!why) return;
      const r = await api('/v1/agent/uninstall', { method: 'POST',
        body: { hostname, justification: why } });
      if (r.queued === 'approval') {
        toast('Approval queued', 'A second administrator must approve before the job exists', 'warn');
      } else {
        toast('Uninstall dispatched', r.id ? `job ${r.id.slice(0, 8)}…` : hostname, 'err');
      }
      await refresh(ST, render);
    });
    /* ── connect-my-server + directory administration (gap closures) ── */

    wrap('hostConnect', async el => {
      const hostname = el.dataset.host;
      const r = await api('/v1/sessions', { method: 'POST',
        body: { host: hostname, client_kind: 'html5' } }).catch(e => e);
      if (r?.type?.includes('license_denied'))
        return toast('No access licence', 'Issue one on the Licenses screen, then retry', 'warn');
      if (r?.type)
        return toast('Broker refused', r.detail || r.message, 'err');
      toast('Session brokered',
        `${hostname} · ${r.client_kind || 'html5'} · risk ${r.risk_score ?? 0} · id ${String(r.id).slice(0, 8)}…`, 'ok');
      await refresh(ST, render);
    });

    wrap('luActivate', async el => {
      await api(`/v1/principals/${el.dataset.id}/activate`, { method: 'POST' });
      toast('Principal activated', el.dataset.upn, 'ok');
      await refresh(ST, render);
    });

    wrap('luDeactivate', async el => {
      const ask = window.CitadelScreens?.ask;
      const why = await ask.text('Reason (audited)', {
        title: 'Deactivate ' + el.dataset.upn, ok: 'Deactivate', danger: true,
        help: 'Sign-in is refused immediately and existing sessions are revoked.' });
      if (why === null || why === undefined) return;
      await api(`/v1/principals/${el.dataset.id}/deactivate`, { method: 'POST',
        body: { reason: why } });
      toast('Principal deactivated', el.dataset.upn, 'err');
      await refresh(ST, render);
    });

    wrap('luAssignRole', async el => {
      const ask = window.CitadelScreens?.ask;
      const role = await ask.text('Admin role', {
        title: 'Assign role — ' + el.dataset.upn, ok: 'Assign',
        options: ['Security Officer', 'Helpdesk L1', 'Auditor', 'Super Admin'],
        help: 'Roles decide what an administrator may do; deny-wins. Super Admin grants everything.' });
      if (!role) return;
      await api(`/v1/admin-roles/${encodeURIComponent(role)}/assign`, { method: 'POST',
        body: { principal: el.dataset.id } });
      toast('Role assigned', `${el.dataset.upn} → ${role}`, 'ok');
      await refresh(ST, render);
    });

    wrap('inviteUser', async () => {
      const ask = window.CitadelScreens?.ask;
      const upn = await ask.text('UPN or email', { title: 'Create user request',
        ok: 'Create', required: true, placeholder: 'vinod@company.com' });
      if (!upn) return;
      const name = await ask.text('Display name', { title: 'Create user request',
        ok: 'Create', value: upn.split('@')[0] });
      const r = await api('/v1/principals/invite', { method: 'POST',
        body: { upn, display_name: name || upn } }).catch(e => e);
      if (r?.type) return toast('Invite refused', r.detail || r.message, 'err');
      await refresh(ST, render);
      toast('Invitation created', `${upn} · pending activation`, 'ok');
    });

    wrap('refreshDirs', async () => { await loadPrincipals(ST); render(); });
  }

  /* ─────────────────────────────────────────────────────────── bootstrap ── */

  let started = false;

  async function boot() {
    if (started) return;
    started = true;
    // The portal exposes ST/render/A on window only if we ask it to; grab via
    // the module scope it created. It assigns them as top-level consts inside an
    // IIFE-free script, so they are on window in non-module scripts.
    const ST = window.ST, render = window.render, A = window.A,
          toast = window.toast, closeModal = window.closeModal;

    if (!ST || !render || !A) {
      console.warn('[live] portal globals not found; staying in prototype mode');
      started = false;
      banner(false, 'prototype globals unavailable');
      return;
    }

    const ok = await connect();
    if (!ok) return;

    bindActions(A, ST, render, toast, closeModal);
    await refresh(ST, render);
    timer = setInterval(() => refresh(ST, render), CFG.pollMs);

    // pause polling when the tab is hidden
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) { clearInterval(timer); timer = null; }
      else if (!timer) timer = setInterval(() => refresh(ST, render), CFG.pollMs);
    });
  }

  /* Boot with the animation: citadel:ready fires the moment the sequence (or
     its skip) completes. A timer covers the path where the gate opened the
     console without playing the animation, and a second, longer timer covers
     a login that lingered — credentials are re-read at connect time, so
     connecting after a slow sign-in still works. */
  const kick = () => setTimeout(boot, 400);
  document.addEventListener('citadel:ready', kick, { once: true });
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', () => setTimeout(boot, 2600));
  else setTimeout(boot, 2600);
  setTimeout(boot, 9000);

  window.CitadelLive = { api, refresh, connect, config: CFG, reReadCredentials };
})();
