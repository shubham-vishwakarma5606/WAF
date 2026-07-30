/**
 * MDM — device inventory and compliance.
 *
 * The wipe dialog is the reason this screen needed care rather than a table.
 *
 * MDM-BR-01 says a personally owned device may only ever receive a selective
 * wipe. The database enforces it with a CHECK constraint, so the UI cannot
 * cause the wrong thing to happen — but it can still cause the wrong thing to
 * be *attempted*, and an administrator who clicks "wipe" on an employee's own
 * phone expecting a full wipe has already made a decision they would regret.
 *
 * So the screen fetches the scope from the API and shows exactly what will be
 * destroyed and what will be preserved, before offering the button.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, statePill, ago, num, arr, kpis, card, tbl } = S.ui;

  S.register({
    id: 'mdm',
    group: 'Operate',
    icon: '▣',
    label: 'Managed Devices',
    title: ['Managed Devices', 'operate / mobile estate'],
    permission: 'mdm.view',

    async load(api) {
      const [devices, compliance] = await Promise.all([
        api('/v1/mdm/devices'),
        api('/v1/mdm/compliance').catch(() => null)
      ]);
      return { devices, compliance };
    },

    render(st) {
      const d = st.devices.data || [];
      const c = st.compliance;
      const enc = c?.encryption || {};
      const unknown = Number(c?.posture_unknown ?? 0);

      const head = kpis([
        { label: 'Devices', value: st.devices.count ?? d.length,
          detail: `${st.devices.personal ?? 0} personally owned` },
        { label: 'Compliant', value: st.devices.compliant ?? 0,
          tone: (st.devices.non_compliant ?? 0) > 0 ? 'warn' : 'ok',
          detail: `${st.devices.non_compliant ?? 0} non-compliant` },
        { label: 'Access revoked', value: st.devices.access_revoked ?? 0,
          tone: (st.devices.access_revoked ?? 0) > 0 ? 'crit' : '',
          detail: 'revoked before remediation, not after' },
        { label: 'Posture unknown', value: unknown,
          tone: unknown > 0 ? 'warn' : 'ok',
          detail: unknown > 0 ? 'treated as non-compliant' : 'every device reports' }
      ]);

      // MDM-E-005: not knowing is not the same as being fine.
      const unknownNote = unknown > 0 ? `
        <div class="note warn"><b>${unknown} device(s) have not reported their
        posture.</b> They are treated as non-compliant. "We do not know whether
        this phone is encrypted" is not a reason to let it reach corporate
        data.</div>` : '';

      const rows = d.map(x => `<tr class="clk" data-act="mdmOpen" data-id="${x.id}">
        <td><b>${esc(x.model || x.udid)}</b><br>
          <span class="dim mono" style="font-size:10.5px">${esc(x.platform)} ${esc(x.os_version || '')}</span></td>
        <td><span class="pill ${x.ownership === 'personal' ? 'p' : 'n'}">${esc(x.ownership)}</span></td>
        <td>${esc(x.owner_name || '—')}</td>
        <td><span class="pill ${statePill(x.state)}">${esc(String(x.state).replace('_', ' '))}</span></td>
        <td>${x.access_revoked ? '<span class="pill r">revoked</span>' : '<span class="pill g">allowed</span>'}</td>
        <td style="font-size:10.5px">${(arr(x.last_reasons) || []).slice(0, 2).join('; ') || '—'}</td>
        <td class="mono dim">${x.last_checkin_at ? ago(x.last_checkin_at) : 'never'}</td>
      </tr>`);

      return `
      <div class="note"><b>On a personally owned device, only the work profile
      is ever touched.</b> A full wipe of a personal device is refused by the
      database, not merely discouraged by the interface — the constraint exists
      because an employee enrols on that promise.</div>
      ${head}
      ${unknownNote}
      ${card('Devices', 'compliance evaluated at every check-in',
        tbl(['Device', 'Ownership', 'Owner', 'State', 'Access', 'Issues', 'Last seen'],
            rows, 'No devices enrolled.'))}
      ${enc.total ? card('Encryption coverage', 'regulatory baseline',
        `<div class="row"><span class="pill ${enc.enc === enc.total ? 'g' : 'y'}">
          ${num(enc.enc)}/${num(enc.total)} encrypted</span>
         ${Number(enc.unknown) ? `<span class="pill y">${num(enc.unknown)} unknown</span>` : ''}
         </div>`) : ''}`;
    },

    actions: {
      async mdmOpen(el, { api, drawer, esc }) {
        const d = await api(`/v1/mdm/devices/${el.dataset.id}`);
        const sel = d.wipe_scopes?.selective || {};
        const full = d.wipe_scopes?.full || {};

        const profiles = (d.profiles || []).map(p => `<tr>
          <td>${esc(p.name)}</td><td class="mono">${esc(p.kind)}</td>
          <td><span class="pill ${p.state === 'applied' ? 'g' : p.state === 'rejected' ? 'r' : 'y'}">${esc(p.state)}</span></td>
          <td style="font-size:10.5px">${esc(p.os_reason || '')}</td>
        </tr>`).join('');

        const compliance = (d.compliance_history || []).slice(0, 6).map(h => `<tr>
          <td class="mono dim">${esc(String(h.evaluated_at).slice(0, 16))}</td>
          <td><span class="pill ${h.compliant ? 'g' : 'r'}">${h.compliant ? 'compliant' : 'failed'}</span></td>
          <td style="font-size:10.5px">${esc((h.reasons || []).join('; ') || '—')}</td>
        </tr>`).join('');

        // The wipe boundary, stated before any button is offered.
        const wipePanel = `
          <div class="note ${d.ownership === 'personal' ? 'warn' : ''}">
            <b>${d.ownership === 'personal'
              ? 'Personally owned device.'
              : 'Corporate device.'}</b>
            ${esc(sel.reason || '')}</div>
          <div class="sec">A selective wipe destroys</div>
          <div class="row">${(sel.destroys || []).map(c =>
            `<span class="pill r">${esc(c)}</span>`).join(' ')}</div>
          <div class="sec">and preserves</div>
          <div class="row">${(sel.preserves || []).map(c =>
            `<span class="pill g">${esc(c)}</span>`).join(' ') || '<span class="dim">nothing — this is a corporate device</span>'}</div>
          ${full.allowed
            ? `<div class="sec">A full wipe</div><div class="note crit">Destroys
               <b>everything</b> on the device. Four-eyes: a second approver must
               authorise it before anything happens.</div>`
            : `<div class="sec">A full wipe</div><div class="note">Not available.
               ${esc(full.reason || '')}</div>`}`;

        const tabs = [
          ['Device', `<div class="kv">
            <div class="k">Platform</div><div>${esc(d.platform)} ${esc(d.os_version || '')}</div>
            <div class="k">Ownership</div><div><span class="pill ${
              d.ownership === 'personal' ? 'p' : 'n'}">${esc(d.ownership)}</span></div>
            <div class="k">Owner</div><div>${esc(d.owner_name || 'unassigned')}</div>
            <div class="k">Enrolment</div><div>${esc(d.enrol_kind)} ${
              d.attested ? '<span class="pill g">attested</span>' : '<span class="pill y">not attested</span>'}</div>
            <div class="k">Encrypted</div><div>${d.encrypted === null
              ? '<span class="pill y">unknown</span>'
              : d.encrypted ? '<span class="pill g">yes</span>' : '<span class="pill r">no</span>'}</div>
            <div class="k">Passcode</div><div>${d.passcode_set === null
              ? '<span class="pill y">unknown</span>'
              : d.passcode_set ? '<span class="pill g">set</span>' : '<span class="pill r">none</span>'}</div>
            <div class="k">Jailbroken</div><div>${d.jailbroken
              ? '<span class="pill r">yes</span>' : '<span class="pill g">no</span>'}</div>
            <div class="k">Access</div><div>${d.access_revoked
              ? '<span class="pill r">revoked</span>' : '<span class="pill g">allowed</span>'}</div>
           </div>`],
          ['Wipe scope', wipePanel],
          ['Profiles', profiles
            ? `<table><thead><tr><th>Profile</th><th>Kind</th><th>State</th>
               <th>OS reason</th></tr></thead><tbody>${profiles}</tbody></table>`
            : '<div class="dim" style="font-size:11.5px">No profiles assigned.</div>'],
          ['Compliance history', compliance
            ? `<table><thead><tr><th>When</th><th>Result</th><th>Reasons</th></tr></thead>
               <tbody>${compliance}</tbody></table>`
            : '<div class="dim" style="font-size:11.5px">Never evaluated.</div>']
        ];

        const btns = [
          { label: 'Selective wipe', cls: '', act: 'mdmWipe',
            data: { id: d.id, kind: 'selective', own: d.ownership } }
        ];
        if (full.allowed)
          btns.push({ label: 'Full wipe', cls: 'd', act: 'mdmWipe',
                      data: { id: d.id, kind: 'full', own: d.ownership } });

        drawer(d.model || d.udid,
          `${d.platform} · ${d.ownership} · ${d.state}`, tabs, btns);
      },

      /**
       * The confirmation names the data classes explicitly. "Are you sure?" is
       * not informed consent when someone's personal phone is involved.
       */
      async mdmWipe(el, { api, toast, refresh, closeModal }) {
        const kind = el.dataset.kind;
        const personal = el.dataset.own === 'personal';

        const scope = await api(`/v1/mdm/devices/${el.dataset.id}`);
        const s = scope.wipe_scopes?.[kind] || {};

        const msg = kind === 'full'
          ? 'FULL WIPE — this destroys everything on the device.\n\n'
            + 'It requires a second approver, so nothing happens immediately.\n\nProceed?'
          : `Selective wipe.\n\nDestroys: ${(s.destroys || []).join(', ')}\n`
            + `Preserves: ${(s.preserves || []).join(', ') || 'nothing'}\n\n`
            + (personal ? 'This is a personally owned device — personal data is untouched.\n\n' : '')
            + 'Proceed?';
        if (!await ask.confirm(msg, {
          title: kind === 'full' ? 'Full device wipe' : 'Selective wipe',
          ok: kind === 'full' ? 'Request full wipe' : 'Wipe', danger: true })) return;

        const reason = await ask.text('Reason', {
          title: kind === 'full' ? 'Full device wipe' : 'Selective wipe',
          ok: 'Confirm', danger: true, required: true,
          help: 'Recorded on the wipe record, which is immutable.' });
        if (!reason) return;

        try {
          const r = await api(`/v1/mdm/devices/${el.dataset.id}/wipe`, {
            method: 'POST',
            body: { kind, reason, justification: reason },
            allow202: true
          });
          if (r.__status === 202 || r.queued_for_approval) {
            toast('Queued for approval — the device is untouched',
              'A second approver must authorise a full wipe.', 'warn');
          } else {
            toast('Wipe issued — not yet confirmed',
              'The device stays in wipe_pending until it acknowledges. '
              + 'An unconfirmed wipe is never treated as complete.', 'ok');
          }
        } catch (e) {
          if (e.status === 403) {
            toast('Refused', e.message, 'warn');   // MDM-BR-01 in action
          } else throw e;
        }
        closeModal();
        await refresh();
      }
    }
  });
})();
