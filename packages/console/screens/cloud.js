/**
 * Cloud Posture — second reference screen.
 *
 * Chosen because its shape differs from XDR: a benchmark rollup with a
 * per-finding drill-down, and a remediation path that is gated twice. Between
 * them these two screens exercise most of what the remaining eleven need.
 *
 * The remediation button is the interesting part. CSP-BR-01 and CSP-BR-02 mean
 * a finding can be un-remediable for two quite different reasons, and the
 * screen has to say which — an operator who is told only "denied" will file a
 * bug against the wrong system.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, sevPill, statePill, ago, num, kpis, card, tbl } = S.ui;

  S.register({
    id: 'cloud',
    group: 'Defend',
    icon: '☁',
    label: 'Cloud Posture',
    title: ['Cloud Posture', 'defend / cloud configuration'],
    permission: 'cloud.view',

    async load(api) {
      const [findings, accounts, posture, cis] = await Promise.all([
        api('/v1/cloud/findings?limit=100'),
        api('/v1/cloud/accounts'),
        api('/v1/cloud/posture').catch(() => null),
        api('/v1/cloud/benchmarks/CIS').catch(() => null)
      ]);
      return { findings: findings.data || [], accounts, posture, cis };
    },

    render(st) {
      const f = st.findings;
      const open = f.filter(x => ['open', 'reopened'].includes(x.state));
      const acc = st.accounts.data || [];
      const cis = st.cis;

      const head = kpis([
        { label: 'Open findings', value: open.length,
          tone: open.some(x => x.severity === 'critical') ? 'crit' : '',
          detail: `${open.filter(x => x.severity === 'critical').length} critical` },
        { label: 'CIS compliance', value: cis ? `${cis.compliance_pct}%` : '—',
          tone: cis && cis.compliance_pct >= 90 ? 'ok' : 'warn',
          detail: cis ? `${cis.passing}/${cis.total} controls` : '' },
        { label: 'Accounts', value: acc.length,
          tone: acc.some(a => a.state === 'degraded') ? 'warn' : '',
          detail: `${acc.filter(a => a.access === 'read_only').length} read-only` },
        { label: 'Auto-remediable', value: st.findings.filter(x => x.auto_remediable).length,
          detail: 'capability, not permission' }
      ]);

      // CSP-E-002: partial coverage must be visible, never implied away
      const degraded = acc.filter(a => a.state === 'degraded');
      const coverageNote = degraded.length ? `
        <div class="note warn"><b>Assessment is incomplete.</b>
        ${degraded.map(a => `${esc(a.display_name)}: ${esc(a.coverage_note || 'partial coverage')}`).join('; ')}.
        Controls for unassessed services are not failing — they are unknown.</div>` : '';

      const rows = f.map(x => `<tr class="clk" data-act="cloudOpen" data-id="${x.id}">
        <td><span class="pill ${sevPill(x.severity)}">${esc(x.severity)}</span></td>
        <td style="font-size:11.5px"><b>${esc(x.title)}</b><br>
          <span class="dim mono" style="font-size:10.5px">${esc(x.resource_ref || '')}</span></td>
        <td class="mono" style="font-size:11px">${esc(x.framework)} ${esc(x.control_id)}</td>
        <td>${esc(x.account_name)}</td>
        <td><span class="pill ${statePill(x.state)}">${esc(x.state)}</span></td>
        <td class="mono dim">${ago(x.first_seen)}</td>
      </tr>`);

      const accRows = acc.map(a => `<tr>
        <td><b>${esc(a.display_name)}</b></td>
        <td class="mono">${esc(a.provider)}</td>
        <td><span class="pill ${a.access === 'remediate' ? 'y' : 'g'}">${esc(a.access)}</span></td>
        <td><span class="pill ${statePill(a.state)}">${esc(a.state)}</span></td>
        <td class="mono">${num(a.open_findings)}</td>
        <td class="mono dim">${a.coverage_pct != null ? a.coverage_pct + '%' : '—'}</td>
      </tr>`);

      return `
      <div class="note"><b>Every finding cites the control it violates.</b>
      A finding that cannot name a benchmark control cannot be raised — the
      citation is not decoration, it is what makes the finding actionable.</div>
      ${head}
      ${coverageNote}
      ${card('Findings', 'critical first',
        tbl(['Severity', 'Finding', 'Control', 'Account', 'State', 'Age'],
            rows, 'No findings. Either the posture is clean or nothing has been assessed.'))}
      ${card('Connected accounts', 'read-only unless explicitly opted in',
        tbl(['Account', 'Provider', 'Access', 'State', 'Open', 'Coverage'],
            accRows, 'No cloud accounts connected.'))}`;
    },

    actions: {
      async cloudOpen(el, { api, drawer, esc }) {
        const d = await api(`/v1/cloud/findings/${el.dataset.id}`);

        // The two gates fail for different reasons and the operator needs to
        // know which, or they raise a ticket against the wrong team.
        const gate = d.remediation_permitted
          ? `<div class="note"><b>Remediation is permitted.</b> This rule is
             allow-listed for this account. It is still a critical permission,
             so the first attempt queues for a second approver.</div>`
          : `<div class="note warn"><b>Remediation is blocked.</b>
             ${esc(d.remediation_blocked_reason || 'not permitted')}.
             ${d.auto_remediable
               ? 'The platform can fix this, but nobody has allow-listed it for this account.'
               : 'This rule has no automated fix; follow the manual steps below.'}</div>`;

        drawer(d.title, `${d.severity} · ${d.framework} ${d.control_id}`, [
          ['Finding', `${gate}<div class="kv">
            <div class="k">Control</div><div>${esc(d.framework)} ${esc(d.control_id)} — ${esc(d.control_title)}</div>
            <div class="k">Resource</div><div class="mono">${esc(d.resource_ref || '—')}</div>
            <div class="k">Region</div><div>${esc(d.region || '—')}</div>
            <div class="k">Account</div><div>${esc(d.account_name)}</div>
            <div class="k">State</div><div><span class="pill ${d.state === 'open' ? 'r' : 'y'}">${esc(d.state)}</span></div>
            <div class="k">First seen</div><div class="mono">${esc(String(d.first_seen).slice(0, 16))}</div>
           </div>`],
          ['Why it matters', `<div style="font-size:11.5px">${esc(d.rationale || '—')}</div>`],
          ['Remediation', `<div style="font-size:11.5px">${esc(d.remediation || '—')}</div>
            ${(d.remediation_history || []).length ? `<div class="sec">History</div>
            <table><thead><tr><th>When</th><th>Mode</th><th>Outcome</th><th>Reason</th></tr></thead><tbody>
            ${d.remediation_history.map(h => `<tr>
              <td class="mono">${esc(String(h.executed_at).slice(0, 16))}</td>
              <td>${esc(h.mode)}</td>
              <td><span class="pill ${h.outcome === 'succeeded' ? 'g' : h.outcome === 'denied' ? 'r' : 'y'}">${esc(h.outcome)}</span></td>
              <td style="font-size:11px">${esc(h.denied_reason || '')}</td>
            </tr>`).join('')}</tbody></table>` : ''}`],
          ['Suppressions', (d.suppressions || []).length
            ? `<table><thead><tr><th>Owner</th><th>Expires</th><th>Justification</th></tr></thead><tbody>
               ${d.suppressions.map(s => `<tr><td>${esc(s.owner_name || '—')}</td>
                 <td class="mono">${esc(s.expires_on)}</td>
                 <td style="font-size:11px">${esc(s.justification)}</td></tr>`).join('')}
               </tbody></table>`
            : '<div class="dim" style="font-size:11.5px">Not suppressed.</div>']
        ], [
          ...(d.remediation_permitted
            ? [{ label: 'Dry run', cls: '', act: 'cloudDryRun', data: { id: d.id } },
               { label: 'Remediate', cls: 'd', act: 'cloudRemediate', data: { id: d.id } }]
            : []),
          { label: 'Suppress', cls: '', act: 'cloudSuppress', data: { id: d.id } }
        ]);
      },

      /** A dry run writes nothing, so it is not gated behind four-eyes. */
      async cloudDryRun(el, { api, toast }) {
        const r = await api(`/v1/cloud/findings/${el.dataset.id}/remediate`,
          { method: 'POST', body: { dry_run: true }, allow202: true });
        toast('Dry run — nothing was changed',
          JSON.stringify(r.would_apply || {}), 'ok');
      },

      async cloudRemediate(el, { api, toast, refresh, closeModal, ask }) {
        const why = await ask.text('Justification', { title: 'Remediate finding',
          ok: 'Remediate', danger: true, required: true,
          help: 'This writes to a live cloud account and is recorded against you.' });
        if (!why) return;
        const r = await api(`/v1/cloud/findings/${el.dataset.id}/remediate`,
          { method: 'POST', body: { justification: why }, allow202: true });

        if (r.__status === 202 || r.queued_for_approval) {
          toast('Queued for approval — the cloud account is unchanged',
            'A second approver must authorise this before it runs.', 'warn');
        } else if (r.denied) {
          toast('Refused', r.reason, 'warn');
        } else {
          toast(r.verified_by_reassessment ? 'Remediated and verified' : 'Remediated',
            r.verified_by_reassessment
              ? 'Re-assessment confirms the finding is resolved.'
              : 'Applied, but re-assessment has not yet confirmed it.', 'ok');
        }
        closeModal();
        await refresh();
      },

      async cloudSuppress(el, { api, toast, refresh, closeModal, ask }) {
        const why = await ask.text('Justification', { title: 'Suppress finding',
          ok: 'Continue', required: true });
        if (!why) return;
        const until = await ask.text('Expires on', { title: 'Suppress finding',
          ok: 'Suppress', type: 'date', required: true,
          help: 'Suppressions are always time-bounded — the finding returns on this date.' });
        if (!until) return;
        await api(`/v1/cloud/findings/${el.dataset.id}/suppress`,
          { method: 'POST', body: { justification: why, expires_on: until } });
        toast('Suppressed', `returns automatically on ${until}`, 'ok');
        closeModal();
        await refresh();
      }
    }
  });
})();
