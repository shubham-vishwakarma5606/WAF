/**
 * Agent Installer — Bitdefender-BEST-style package builder.
 *
 * The administrator composes the protection stack per OS (which modules),
 * names the package, and gets a ready installer script. Two things are said
 * out loud rather than implied:
 *
 *   · the download token works ONCE-shown, is hashed at rest, expires in 30
 *     days and can be revoked — a leaked URL is a call to IT, not an incident
 *   · production MSI / PKG / DEB wrappers are a packaging-pipeline concern —
 *     what ships from here is the payload-configured bootstrapper; the
 *     enrolment behaviour is final, only the file container differs
 *
 * Below the builder, every enrolled host reports what actually runs on it,
 * and policy holders can enable/disable/lock modules — the console side of
 * the endpoint's own panel.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, ago, tbl, card } = S.ui;

  const osMeta = {
    windows: { icon: '⊞', file: 'ps1', note: 'PowerShell bootstrapper · production wrapping=MSI' },
    linux:   { icon: '🐧', file: 'sh', note: 'POSIX bootstrapper + systemd unit · production wrapping=DEB/RPM' },
    macos:   { icon: '', file: 'sh', note: 'POSIX bootstrapper + LaunchDaemon · production wrapping=PKG' }
  };

  S.register({
    id: 'deploy',
    group: 'Defend',
    icon: '⬇',
    label: 'Agent Installer',
    title: ['Agent Installer', 'defend / deployment'],
    permission: 'agent.deploy',

    async load(api) {
      const [mods, pkgs, hosts] = await Promise.all([
        api('/v1/agent/modules').catch(e => { throw e; }),
        api('/v1/agent/packages').catch(() => ({ data: [] })),
        api('/v1/hosts').catch(() => ({ data: [] }))
      ]);
      const hostModuleStates = [];
      for (const h of (hosts.data || hosts || []).slice(0, 12)) {
        const rows = await api(`/v1/hosts/${h.id}/modules`).catch(() => null);
        hostModuleStates.push({ host: h, modules: rows?.data || [] });
      }
      return { catalogue: mods.data || [], packages: pkgs.data || [],
               hosts: hostModuleStates };
    },

    render(st) {
      /* ── builder ── */
      const checks = st.catalogue.map(m => `
        <label class="f" style="display:flex;gap:9px;align-items:flex-start;padding:6px 0;border-bottom:1px solid var(--line)">
          <input type="checkbox" class="dm" value="${esc(m.key)}" ${m.default_on ? 'checked' : ''}
                 ${m.key === 'core' ? 'checked disabled title="Agent Core is mandatory"' : ''}
                 style="margin-top:3px;accent-color:var(--acc)">
          <span><b>${esc(m.label)}</b> <span class="mono dim" style="font-size:10.5px">${esc(m.key)}</span><br>
          <span class="dim" style="font-size:11.5px">${esc(m.description)}</span></span>
        </label>`).join('');

      const builder = card('Build an installer package', 'choose the modules — the host enforces this manifest from first boot',
        `<div class="note">The package stamps the module manifest in; the MSI/PKG/DEB container is a
          packaging-pipeline step — payload and enrolment behaviour are final.
          The download token is shown <b>once</b>, hashed at rest, expires in 30 days.</div>
        <label class="f">Package name</label>
        <input class="f" id="pkName" placeholder="finance-linux-baseline">
        <label class="f">Target OS</label>
        <select class="f" id="pkOs">
          <option value="windows">Windows — PowerShell service install</option>
          <option value="linux">Linux — systemd unit</option>
          <option value="macos">macOS — LaunchDaemon</option></select>
        ${checks}
        <div class="row" style="margin-top:12px">
          <button class="btn" data-act="dpBuild">⬇ Build package</button></div>
        <div id="pkResult" style="margin-top:12px"></div>`);

      /* ── packages ── */
      const packages = card('Built packages', 'revokable, expiring, hashed download tokens',
        tbl(['Name', 'OS', 'Modules', 'Created', 'Downloads', 'State', ''],
          st.packages.map(p => {
            const state = p.revoked_at ? ['r', 'revoked']
              : new Date(p.expires_at) < new Date() ? ['y', 'expired'] : ['g', 'active'];
            return `<tr>
              <td><b>${esc(p.name)}</b></td>
              <td>${osMeta[p.os_family]?.icon || ''} ${esc(p.os_family)} <span class="dim mono" style="font-size:10px">.${osMeta[p.os_family]?.file}</span></td>
              <td class="mono dim" style="font-size:10.5px">${esc((p.modules || []).join(' · '))}</td>
              <td class="dim">${ago(p.created_at)}</td>
              <td class="mono">${p.downloads}</td>
              <td><span class="pill ${state[0]}">${state[1]}</span></td>
              <td><div class="row" style="gap:4px;flex-wrap:nowrap">
                ${state[1] === 'active' ? `<button class="btn sm" data-act="dpDownload" data-id="${p.id}" data-name="${esc(p.name)}" data-os="${esc(p.os_family)}">Download</button>
                <button class="btn sm d" data-act="dpRevoke" data-id="${p.id}" data-name="${esc(p.name)}">Revoke</button>` : ''}
              </div></td></tr>`;
          }),
          'No packages built yet. Compose the module set above and build the first installer.'));

      /* ── hosts and their modules ── */
      const hosts = card('Modules on hosts', 'what actually runs where — the console twin of the endpoint panel',
        tbl(['Host', 'Protection modules', '',
          ],
          st.hosts.map(({ host, modules }) => {
            const on = modules.filter(m => m.effective === 'enabled');
            const locked = modules.filter(m => m.locked);
            return `<tr>
              <td><b>${esc(host.hostname)}</b><br><span class="dim mono" style="font-size:10.5px">${esc(host.os_family || '')}</span></td>
              <td>${on.map(m =>
                `<span class="pill g" style="margin:1px" title="${m.locked ? '🔒 locked by policy' : 'enabled'}">${m.locked ? '🔒' : ''}${esc(m.key)}</span>`).join('')}
                ${modules.filter(m => m.effective !== 'enabled').map(m =>
                  `<span class="pill n" style="margin:1px;opacity:.7" title="disabled">${esc(m.key)}</span>`).join('')}
                ${locked.length ? `<div class="dim" style="font-size:10.5px;margin-top:3px">🔒 ${locked.map(m => esc(m.key)).join(', ')} locked by server policy</div>` : ''}
              </td>
              <td><button class="btn sm" data-act="dpHostModules" data-id="${host.id}" data-host="${esc(host.hostname)}">Manage</button></td>
            </tr>`;
          }),
          'No agents enrolled yet — build a package and run the installer on a server.'));

      return builder + packages + hosts;
    },

    actions: {
      dpBuild: async (el, { api, toast, ask }) => {
        const name = document.getElementById('pkName')?.value.trim();
        const os = document.getElementById('pkOs')?.value;
        if (!name) return toast('Name the package', 'e.g. finance-linux-baseline', 'warn');
        const mods = [...document.querySelectorAll('input.dm:checked')].map(x => x.value);
        if (!mods.includes('core')) mods.unshift('core');
        const r = await api('/v1/agent/packages', { method: 'POST',
          body: { name, os_family: os, modules: mods } });
        const box = document.getElementById('pkResult');
        if (box) box.innerHTML = `
          <div class="card" style="border-color:var(--acc)"><div class="cb">
            <b>✓ Package built</b> — <b>${esc(r.name)}</b> (${esc(r.os_family)}, ${r.modules.length} modules)<br>
            <div class="note" style="margin-top:8px">Download token — <b>shown once, copy it now</b>:</div>
            <code class="mono" style="font-size:11px;display:block;padding:8px;background:rgba(0,0,0,.25);border-radius:6px;overflow-wrap:anywhere">${esc(r.download.token)}</code>
            <div class="row" style="margin-top:10px">
              <button class="btn sm" data-act="dpDownloadFresh" data-id="${r.id}"
                data-name="${esc(r.name)}" data-os="${esc(r.os_family)}">Download installer (.${os === 'windows' ? 'ps1' : 'sh'})</button>
            </div>
            <div class="dim" style="font-size:11px;margin-top:8px">${esc(r.download.note)};<br>
              bootstrap-only install: <code class="mono">GET ${esc(r.download.url)}?token=…</code></div>
          </div></div>`;
        toast('Package built', `${r.name} · ${r.os_family} · ${r.modules.length} modules`, 'ok');
      },

      dpDownload: async (el, { api, toast }) => downloadInstallation(el, api, toast),
      dpDownloadFresh: async (el, { api, toast }) => downloadInstallation(el, api, toast),

      dpRevoke: async (el, { api, toast, ask, refresh }) => {
        const ok = await ask.text(`Revoke package "${el.dataset.name}"? Type REVOKE to confirm`, {
          title: 'Revoke installer package', ok: 'Revoke', danger: true, required: true,
          match: 'REVOKE',
          help: 'Download links (including the bootstrap token) stop working immediately.' });
        if (ok !== 'REVOKE') return;
        await api(`/v1/agent/packages/${el.dataset.id}/revoke`, { method: 'POST' });
        toast('Package revoked', el.dataset.name, 'ok');
        refresh();
      },

      dpHostModules: async (el, ctx) => {
        const { api, toast, drawer, refresh } = ctx;
        const hostId = el.dataset.id, hostName = el.dataset.host;
        const renderDrawer = () => api(`/v1/hosts/${hostId}/modules`).then(r => {
          const body = `<div class="note">Toggle modules on <b>${esc(hostName)}</b>.
            A 🔒 module is locked by server policy: only a holder of <code>agent.deploy</code>
            may change or unlock it — the endpoint itself cannot.</div>
            ${(r.data || []).map(m => `
              <div class="row" style="padding:9px 0;border-bottom:1px solid var(--line);align-items:center">
                <div style="flex:1"><b>${esc(m.label ?? m.key)}</b>
                  <span class="mono dim" style="font-size:10.5px"> ${esc(m.key)}</span><br>
                  <span class="dim" style="font-size:11px">${m.locked ? '🔒 locked by policy' : (m.recorded ? `set by ${esc(m.source)}` : 'catalogue default')}</span></div>
                <span class="pill ${m.effective === 'enabled' ? 'g' : 'n'}">${m.effective}</span>
                <button class="btn sm ${m.effective === 'enabled' ? 'd' : ''}" style="margin-left:8px"
                  data-act="dpToggle" data-id="${hostId}" data-key="${esc(m.key)}"
                  data-state="${m.effective === 'enabled' ? 'disabled' : 'enabled'}"
                  ${m.key === 'core' ? 'disabled title="Agent Core cannot be disabled"' : ''}>
                  ${m.effective === 'enabled' ? 'Disable' : 'Enable'}</button>
                <button class="btn sm" data-act="dpLock" data-id="${hostId}" data-key="${esc(m.key)}"
                  data-lock="${m.locked ? 'false' : 'true'}"
                  ${m.key === 'core' ? 'disabled title="Core is always on"' : ''}>
                  ${m.locked ? '🔓 Unlock' : '🔒 Lock'}</button>
              </div>`).join('')}
            <div class="row" style="margin-top:12px;gap:8px">
              <button class="btn sm" data-act="dpAll" data-id="${hostId}" data-state="enabled">Enable all</button>
              <button class="btn sm d" data-act="dpAll" data-id="${hostId}" data-state="disabled">Disable all</button>
              <span class="dim" style="font-size:11px">core and locked modules are skipped either way</span>
            </div>`;
          drawer(`Modules — ${hostName}`, 'policy · client wishes · effective state', [['Modules', body]]);
        }).catch(e => toast('Cannot load modules', e.body?.detail || e.message, 'err'));
        await renderDrawer();
      },

      dpToggle: async (el, { api, toast }) => {
        const r = await api(`/v1/agent/hosts/${el.dataset.id}/modules`, { method: 'POST',
          body: { module: el.dataset.key, state: el.dataset.state, principal: 'server',
                  lock: undefined } }).catch(e => e);
        if (r?.error) return toast('Refused', r.body?.detail || r.message, 'err');
        toast(`Module ${el.dataset.state}`, el.dataset.key, 'ok');
        document.querySelector('[data-act="dpHostModules"][data-id="' + el.dataset.id + '"]')?.click?.();
      },

      dpLock: async (el, { api, toast }) => {
        const r = await api(`/v1/agent/hosts/${el.dataset.id}/modules`, { method: 'POST',
          body: { module: el.dataset.key, state: el.dataset.lock === 'true' ? undefined : undefined,
                  lock: el.dataset.lock === 'true', principal: 'server' } }).catch(e => e);
        if (r?.error) return toast('Refused', r.body?.detail || r.message, 'err');
        toast(el.dataset.lock === 'true' ? 'Module locked by policy' : 'Module unlocked', el.dataset.key, 'ok');
        document.querySelector('[data-act="dpHostModules"][data-id="' + el.dataset.id + '"]')?.click?.();
      },

      dpAll: async (el, { api, toast }) => {
        const state = el.dataset.state;
        const r = await api(`/v1/agent/hosts/${el.dataset.id}/modules`, { method: 'POST',
          body: { all: true, state, principal: 'server' } }).catch(e => e);
        if (r?.error) return toast('Refused', r.body?.detail || r.message, 'err');
        toast(state === 'enabled' ? 'All modules enabled' : 'All modules disabled',
          'core and locked modules preserved', 'ok');
        document.querySelector('[data-act="dpHostModules"][data-id="' + el.dataset.id + '"]')?.click?.();
      }
    }
  });

  /* Download: the API returns the installer script; we hand it to the
     browser as a file with the right name. */
  async function downloadInstallation(el, api, toast) {
    const r = await api(`/v1/agent/packages/${el.dataset.id}/download`);
    const blob = new Blob([r.script], { type: r.content_type || 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = r.filename || `citadel-agent.${r.filename ?? 'sh'}`;
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(a.href);
    toast('Installer downloaded', r.filename, 'ok');
  }
})();
