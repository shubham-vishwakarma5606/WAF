/**
 * Device Control — removable media policy and activity.
 *
 * The screen leads with the resolver rather than the policy table, because the
 * question an administrator actually has is "what happens when Priya plugs in
 * *this* stick on *that* machine" — and the answer runs through a five-level
 * precedence chain (HID exemption, exception, allow-list, policy, default deny)
 * that nobody can evaluate in their head from a list of rules.
 *
 * DVC-BR-03 is worth surfacing explicitly: a keyboard is never blocked by a
 * mass-storage rule. It sounds like a footnote until someone blocks the HID
 * class and locks every user out of their own machine, at which point the
 * control gets removed entirely and the organisation has no device policy.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, statePill, ago, num, kpis, card, tbl } = S.ui;

  S.register({
    id: 'devctl',
    group: 'Defend',
    icon: '⊘',
    label: 'Device Control',
    title: ['Device Control', 'defend / removable media'],
    permission: 'devctl.view',

    async load(api) {
      const [activity, policies, allowlist, exceptions] = await Promise.all([
        api('/v1/device-control/activity'),
        api('/v1/device-control/policies').catch(() => ({ data: [] })),
        api('/v1/device-control/allowlist').catch(() => ({ data: [] })),
        api('/v1/device-control/exceptions').catch(() => ({ data: [] }))
      ]);
      return { activity, policies: policies.data || [],
               allowlist: allowlist.data || [], exceptions: exceptions.data || [] };
    },

    render(st) {
      const a = st.activity.data || [];
      const blocked = a.filter(x => x.action === 'blocked');
      const writes = a.filter(x => x.action === 'write');
      const bytes = Number(st.activity.last_30_days?.bytes || 0);
      const expiringSoon = st.exceptions.filter(e =>
        e.days_remaining != null && Number(e.days_remaining) <= 7);

      const head = kpis([
        { label: 'Blocked insertions', value: blocked.length,
          detail: 'default deny for mass storage' },
        { label: 'Files written', value: writes.length,
          tone: bytes > 100e6 ? 'warn' : '',
          detail: bytes ? `${(bytes / 1e6).toFixed(0)} MB in 30 days` : 'none' },
        { label: 'Active exceptions', value: st.exceptions.length,
          tone: expiringSoon.length ? 'warn' : '',
          detail: expiringSoon.length ? `${expiringSoon.length} expiring within 7 days`
                                      : 'all time-bounded' },
        { label: 'Allow-listed devices', value: st.allowlist.length,
          detail: 'by serial, product or vendor' }
      ]);

      const actRows = a.slice(0, 60).map(x => `<tr>
        <td><span class="pill ${x.action === 'blocked' ? 'r'
          : x.action === 'write' ? 'y' : 'g'}">${esc(x.action)}</span></td>
        <td>${esc(x.hostname || '—')}</td>
        <td class="mono" style="font-size:10.5px">${esc(x.class)}</td>
        <td class="mono" style="font-size:10.5px">${
          esc(x.serial || x.vendor_id || '—')}</td>
        <td style="font-size:11px">${esc(x.file_name || x.reason || '')}</td>
        <td class="mono dim">${x.file_size ? (Number(x.file_size) / 1e6).toFixed(1) + ' MB' : ''}</td>
        <td class="mono dim">${ago(x.occurred_at)}</td>
      </tr>`);

      const excRows = st.exceptions.map(e => `<tr>
        <td>${esc(e.hostname || 'any host')}</td>
        <td class="mono">${esc(e.class)}</td>
        <td><span class="pill ${e.access === 'full' ? 'r' : 'y'}">${esc(e.access)}</span></td>
        <td>${esc(e.owner_name || '—')}</td>
        <td style="font-size:11px">${esc(String(e.justification).slice(0, 60))}</td>
        <td class="mono ${Number(e.days_remaining) <= 7 ? '' : 'dim'}">${
          e.expired ? 'expired' : `${e.days_remaining}d left`}</td>
      </tr>`);

      const allowRows = st.allowlist.map(x => `<tr>
        <td>${esc(x.label || '—')}</td>
        <td class="mono" style="font-size:10.5px">${esc(x.serial || x.product_id || x.vendor_id)}</td>
        <td class="mono">${esc(x.class)}</td>
        <td><span class="pill ${x.access === 'full' ? 'r' : 'y'}">${esc(x.access)}</span></td>
      </tr>`);

      return `
      <div class="note"><b>Default deny for mass storage, and a keyboard is
      never blocked by a storage rule.</b> That second half matters: a policy
      that can lock a user out of their own keyboard gets switched off entirely,
      and then there is no device policy at all.</div>
      ${head}
      ${card('What happens if…', 'resolve the five-level precedence chain',
        `<div class="row" style="gap:8px;align-items:center">
          <input id="dcHost" class="srch" style="width:180px" placeholder="hostname"
                 aria-label="Hostname to evaluate">
          <select id="dcClass" class="srch" style="width:150px" aria-label="Device class">
            ${['mass_storage', 'hid', 'optical', 'printer', 'bluetooth', 'phone']
              .map(c => `<option>${c}</option>`).join('')}
          </select>
          <input id="dcSerial" class="srch" style="width:170px" placeholder="serial (optional)">
          <button class="btn sm p" data-act="dcResolve">Resolve</button>
        </div>
        <div id="dcResult" style="margin-top:10px"></div>`)}
      ${card('Activity', 'every write to removable media is logged',
        tbl(['Action', 'Host', 'Class', 'Device', 'Detail', 'Size', 'When'],
            actRows, 'No device activity recorded.'))}
      ${excRows.length ? card('Exceptions', 'owner, justification and expiry are mandatory',
        tbl(['Host', 'Class', 'Access', 'Owner', 'Justification', 'Expires'],
            excRows, '')) : ''}
      ${allowRows.length ? card('Allow-list', 'most specific match wins',
        tbl(['Label', 'Identifier', 'Class', 'Access'], allowRows, '')) : ''}`;
    },

    actions: {
      /**
       * Shows not just the verdict but which rule produced it. "Blocked" alone
       * sends an administrator hunting through four tables.
       */
      async dcResolve(el, { api, esc }) {
        const host = document.getElementById('dcHost')?.value?.trim();
        const cls = document.getElementById('dcClass')?.value;
        const serial = document.getElementById('dcSerial')?.value?.trim();
        const box = document.getElementById('dcResult');
        if (!host) { box.innerHTML = '<div class="note warn">Enter a hostname.</div>'; return; }

        try {
          const qs = new URLSearchParams({ host, class: cls });
          if (serial) qs.set('serial', serial);
          const r = await api(`/v1/device-control/resolve?${qs}`);

          const tone = r.access === 'block' ? 'crit' : r.access === 'full' ? 'warn' : '';
          box.innerHTML = `
            <div class="note ${tone}">
              <b>${esc(r.access)}</b> — decided by <b>${esc(r.matched)}</b><br>
              ${esc(r.detail || '')}
              ${r.matched === 'hid_exempt'
                ? '<br><span class="dim">DVC-BR-03: human interface devices are structurally exempt from storage policy.</span>'
                : ''}
            </div>`;
        } catch (e) {
          box.innerHTML = `<div class="note crit">${esc(e.message)}</div>`;
        }
      }
    }
  });
})();
