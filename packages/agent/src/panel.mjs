/**
 * CITADEL Agent local control panel — Bitdefender BEST-style, on the endpoint.
 *
 * Served by the agent on http://127.0.0.1:8890 (loopback only — management of
 * this machine is a decision made ON this machine). It shows the installed
 * modules as cards with live state, lets a privileged local operator toggle
 * them, and greys out anything the server has locked — with the reason, not
 * just a dead switch.
 *
 * Honesty note: when the API is unreachable the panel changes the LOCAL
 * store and says so ("will sync on next contact"). It never claims a change
 * reached the console until the server acknowledged it.
 */
import http from 'node:http';
import os from 'node:os';
import { ModuleState } from './module-state.mjs';
import { AGENT_MODULE_CATALOGUE, defaultStateFile } from './cli.mjs';

const PANEL_PORT = Number(process.env.CITADEL_PANEL_PORT || 8890);

export function renderPanel({ hostname, rows, apiReachable }) {
  const card = (r) => `
    <div class="mod ${r.state}${r.locked ? ' locked' : ''}">
      <div class="mod-head">
        <span class="dot ${r.state === 'enabled' ? 'on' : 'off'}"></span>
        <b>${r.label}</b>
        ${r.locked ? '<span class="lock" title="Locked by server policy — flip it from the console">🔒 policy</span>' : ''}
      </div>
      <div class="mod-key">${r.key}</div>
      <button data-key="${r.key}" ${r.locked || r.key === 'core' ? 'disabled' : ''}>
        ${r.state === 'enabled' ? 'Disable' : 'Enable'}
      </button>
    </div>`;

  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>CITADEL Agent — ${hostname}</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  :root { --bg:#0d1117; --panel:#151b24; --line:#262f3d; --txt:#dfe6f0;
          --dim:#8494a8; --ok:#3fd68f; --warn:#f0b429; --bad:#f05f5f; --acc:#5b9dff; }
  * { box-sizing:border-box; margin:0; }
  body { background:var(--bg); color:var(--txt); font:14px/1.5 'Segoe UI',system-ui,sans-serif; }
  header { display:flex; align-items:center; gap:12px; padding:16px 24px; border-bottom:1px solid var(--line); }
  header img { width:28px;height:28px; }
  h1 { font-size:16px; letter-spacing:.4px; }
  .sub { color:var(--dim); font-size:12px; }
  .banner { padding:10px 24px; font-size:12.5px; border-bottom:1px solid var(--line); }
  .banner.ok { color:var(--ok); } .banner.warn { color:var(--warn); }
  main { padding:20px 24px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(230px,1fr)); gap:14px; margin-top:16px; }
  .mod { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; }
  .mod.disabled { opacity:.72; }
  .mod.locked { border-color:#3b3222; }
  .mod-head { display:flex; align-items:center; gap:8px; margin-bottom:4px; }
  .dot { width:9px;height:9px;border-radius:50%; } .dot.on{background:var(--ok);} .dot.off{background:var(--dim);}
  .mod-key { color:var(--dim); font-size:11px; font-family:ui-monospace,monospace; margin-bottom:10px; }
  .lock { font-size:10.5px; color:var(--warn); border:1px solid var(--warn); border-radius:99px; padding:1px 7px; margin-left:auto; }
  button { background:transparent; color:var(--acc); border:1px solid var(--acc); border-radius:6px;
           padding:5px 12px; font-size:12.5px; cursor:pointer; }
  button:disabled { color:var(--dim); border-color:var(--line); cursor:not-allowed; }
  .bulk { display:flex; gap:10px; align-items:center; margin-top:6px; }
  .bulk button { padding:7px 16px; }
  .danger { color:var(--bad); border-color:var(--bad); }
  #msg { margin-top:14px; font-size:12.5px; color:var(--dim); min-height:18px; }
</style></head><body>
<header>
  <h1>CITADEL <span style="color:var(--dim)">Agent</span></h1>
  <div class="sub">${hostname} · like the BEST client: this machine's protection, managed on this machine</div>
</header>
<div class="banner ${apiReachable ? 'ok' : 'warn'}">
  ${apiReachable
    ? '● Connected to the CITADEL console — changes report instantly.'
    : '◌ Console unreachable — changes apply locally and sync on next contact.'}
</div>
<main>
  <div class="bulk">
    <button id="enableAll">Enable all modules</button>
    <button id="disableAll" class="danger">Disable all modules</button>
    <span class="sub">locked modules and Agent Core are skipped either way</span>
  </div>
  <div class="grid" id="mods">${rows.map(card).join('')}</div>
  <div id="msg" role="status" aria-live="polite"></div>
</main>
<script>
  const msg = (t) => document.getElementById('msg').textContent = t;
  async function flip(module, state) {
    const r = await fetch('/api/toggle', { method:'POST',
      headers:{'content-type':'application/json'},
      body: JSON.stringify({ module, state }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.ok === false) return msg('✗ ' + (j.reason || 'refused'));
    msg('✓ ' + module + ' → ' + state + (j.synced ? ' · reported to console' : ' · local only, syncs later'));
    setTimeout(() => location.reload(), 650);
  }
  document.getElementById('mods').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-key]');
    if (!b) return;
    const st = b.textContent.trim() === 'Disable' ? 'disabled' : 'enabled';
    flip(b.dataset.key, st);
  });
  document.getElementById('enableAll').onclick = () => flip('all', 'enabled');
  document.getElementById('disableAll').onclick = () => flip('all', 'disabled');
</script>
</body></html>`;
}

export function startPanel({ port = PANEL_PORT,
                             state = new ModuleState(defaultStateFile()),
                             catalogue = AGENT_MODULE_CATALOGUE,
                             sync = null } = {}) {
  const hostname = process.env.CITADEL_HOSTNAME || os.hostname();

  const server = http.createServer(async (req, res) => {
    // loopback only by construction: the listener below binds 127.0.0.1
    if (req.method === 'GET' && req.url === '/') {
      const rows = state.snapshot(catalogue);
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(renderPanel({ hostname, rows, apiReachable: Boolean(sync) }));
    }
    if (req.method === 'GET' && req.url === '/api/state') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ hostname, modules: state.snapshot(catalogue) }));
    }
    if (req.method === 'POST' && req.url === '/api/toggle') {
      let body = '';
      for await (const c of req) body += c;
      const { module, state: want } = JSON.parse(body || '{}');
      if (!['enabled', 'disabled'].includes(want)) {
        res.writeHead(400, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, reason: 'state must be enabled | disabled' }));
      }
      const result = module === 'all' ? state.setAll(want) : state.set(module, want);
      if (result.ok === false) {
        res.writeHead(403, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(result));
      }
      let synced = false;
      if (sync) { try { await sync(result); synced = true; } catch { synced = false; } }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, synced, ...result }));
    }
    res.writeHead(404); res.end('not found');
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      console.log(`[panel] CITADEL control panel on http://127.0.0.1:${port} (loopback only)`);
      resolve(server);
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) startPanel();
