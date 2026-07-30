/**
 * Browser Security — extensions, credential reuse and blocked activity.
 *
 * BRW-BR-01 is the rule the screen has to make legible: credential-reuse
 * detection compares salted hashes computed on the endpoint, and no plaintext
 * ever reaches the platform. That is a genuine privacy property and an
 * administrator looking at "corporate password entered on a phishing site"
 * will reasonably wonder how the platform knows. The screen answers it in
 * place rather than leaving the reader to trust a claim in the documentation.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, statePill, ago, num, arr, kpis, card, tbl } = S.ui;

  const extTone = s => ({ approved: 'g', blocked: 'r', pending: 'y' }[s] || 'n');

  S.register({
    id: 'browser',
    group: 'Defend',
    icon: '◍',
    label: 'Browser Security',
    title: ['Browser Security', 'defend / browser'],
    permission: 'browser.view',

    async load(api) {
      const [extensions, activity, policy] = await Promise.all([
        api('/v1/browser/extensions'),
        api('/v1/browser/activity').catch(() => ({ data: [], by_kind: [] })),
        api('/v1/browser/policy').catch(() => null)
      ]);
      return { extensions, activity, policy };
    },

    render(st) {
      const ext = st.extensions.data || [];
      const act = st.activity.data || [];
      const reuse = act.filter(x => x.kind === 'credential_reuse');
      const blocked = act.filter(x => x.kind === 'page_blocked'
                                   || x.kind === 'download_blocked');

      const head = kpis([
        { label: 'Credential reuse', value: reuse.length,
          tone: reuse.length ? 'crit' : 'ok',
          detail: reuse.length ? 'corporate password on an external site' : 'none detected' },
        { label: 'Blocked', value: blocked.length,
          detail: 'phishing pages and malicious downloads' },
        { label: 'Extensions', value: st.extensions.count ?? ext.length,
          tone: (st.extensions.pending ?? 0) > 0 ? 'warn' : '',
          detail: `${st.extensions.approved ?? 0} approved · ${st.extensions.pending ?? 0} pending` },
        { label: 'Blocked extensions', value: st.extensions.blocked ?? 0,
          detail: 'allow-list mode: unapproved are blocked' }
      ]);

      // The privacy property, stated where the evidence is shown.
      const reuseNote = reuse.length ? `
        <div class="note crit"><b>${reuse.length} credential-reuse event(s).</b>
        Detected by comparing a salted SHA-256 digest computed on the endpoint —
        the password itself never left the device, and the platform stores only
        the digest. The affected users should rotate their credentials.</div>` : '';

      const extRows = [...ext].sort((a, b) => b.risk_score - a.risk_score)
        .map(x => `<tr>
        <td><b>${esc(x.name)}</b><br>
          <span class="dim mono" style="font-size:10px">${esc(x.extension_id).slice(0, 24)}…</span></td>
        <td class="mono">${esc(x.browser)}</td>
        <td><span class="pill ${x.risk_score >= 70 ? 'r' : x.risk_score >= 40 ? 'y' : 'n'}">${
          x.risk_score}</span></td>
        <td style="font-size:10px">${arr(x.permissions).slice(0, 3).join(', ')}</td>
        <td><span class="pill ${extTone(x.state)}">${esc(x.state)}</span></td>
        <td class="mono">${num(x.installs)}</td>
        <td>${x.state !== 'approved'
          ? `<button class="btn sm g" data-act="brwApprove" data-id="${x.id}" data-ok="1">Approve</button>`
          : `<button class="btn sm d" data-act="brwApprove" data-id="${x.id}" data-ok="0">Block</button>`}</td>
      </tr>`);

      const actRows = act.slice(0, 50).map(x => `<tr>
        <td><span class="pill ${x.kind === 'credential_reuse' ? 'r'
          : x.kind.includes('blocked') ? 'y' : 'n'}">${esc(x.kind.replace(/_/g, ' '))}</span></td>
        <td>${esc(x.user_display || x.user_name || '—')}</td>
        <td class="mono" style="font-size:10.5px">${esc(x.domain || '—')}</td>
        <td style="font-size:11px">${esc(x.reason)}</td>
        <td class="mono dim">${ago(x.occurred_at)}</td>
      </tr>`);

      return `
      <div class="note"><b>Extensions are allow-listed, not deny-listed.</b>
      Anything unreviewed is blocked by default — the browser extension supply
      chain is too fast-moving for a block-list to keep up.</div>
      ${head}
      ${reuseNote}
      ${card('Extensions', 'highest risk first',
        tbl(['Extension', 'Browser', 'Risk', 'Permissions', 'State', 'Installs', ''],
            extRows, 'No extensions inventoried.'))}
      ${card('Activity', 'security-relevant events only',
        tbl(['Event', 'User', 'Domain', 'Reason', 'When'],
            actRows, 'No browser events recorded.'),
        st.policy ? `<span class="dim" style="font-size:10.5px">Collected: ${
          esc((st.policy.data_collected || []).join(', '))}</span>` : '')}`;
    },

    actions: {
      async brwApprove(el, { api, toast, refresh, ask }) {
        const ok = el.dataset.ok === '1';
        const note = await ask.text(
          ok ? 'What did you check?' : 'Why are you blocking this extension?',
          { title: ok ? 'Approve extension' : 'Block extension',
            ok: ok ? 'Approve' : 'Block', danger: !ok, required: true,
            help: 'Recorded in the audit against your name.' });
        if (!note) return;
        await api(`/v1/browser/extensions/${el.dataset.id}/approve`,
          { method: 'POST', body: { approve: ok, note } });
        toast(ok ? 'Extension approved' : 'Extension blocked',
          ok ? 'Users may now install it.' : 'Existing installs will be removed.',
          ok ? 'ok' : 'warn');
        await refresh();
      }
    }
  });
})();
