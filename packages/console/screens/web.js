/**
 * Web Control — policy, activity, appeals and shadow IT.
 *
 * Two properties this screen has to make visible, because both are invisible
 * in a plain rule table and both are the reason the module is trustworthy:
 *
 *   WEB-BR-02 — one policy, on network and off. The enforcement summary states
 *   it explicitly rather than leaving an administrator to infer it from the
 *   absence of a "location" column.
 *
 *   WEB-BR-01 — TLS inspection excludes finance, health, government and legal.
 *   That is a privacy commitment with legal weight, so the excluded set is
 *   shown as a first-class fact and not buried in a settings dialog.
 *
 * Appeals get their own card because WEB-BR-04 puts a one-business-day clock on
 * them. An appeal queue nobody looks at turns a working control into a
 * permanent obstruction, which is how web filtering gets switched off.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, statePill, ago, num, arr, kpis, card, tbl } = S.ui;

  const decisionTone = d => ({
    block: 'r', warn: 'y', isolate: 'p', allow: 'g', inspect_bypass: 'n'
  }[d] || 'n');

  S.register({
    id: 'web',
    group: 'Defend',
    icon: '⊕',
    label: 'Web Control',
    title: ['Web Control', 'defend / web filtering'],
    permission: 'web.view',

    async load(api) {
      const [policy, activity, appeals, shadow, coverage] = await Promise.all([
        api('/v1/web/policy'),
        api('/v1/web/activity').catch(() => ({ data: [], by_decision: [] })),
        api('/v1/web/appeals').catch(() => ({ data: [], sla: {} })),
        api('/v1/web/shadow-it').catch(() => ({ data: [] })),
        api('/v1/web/coverage').catch(() => null)
      ]);
      return { policy, activity, appeals, shadow, coverage };
    },

    render(st) {
      const p = st.policy.policy;
      const rules = st.policy.rules || [];
      const enf = st.policy.enforcement || {};
      const tls = st.policy.tls || {};
      const act = st.activity.data || [];
      const appeals = st.appeals.data || [];
      const openAppeals = appeals.filter(a => a.state === 'open');
      const overdue = openAppeals.filter(a => a.overdue);
      const cov = st.coverage;

      if (!p) {
        return `<div class="note warn"><b>No web policy configured.</b>
          Without a default policy every request is allowed. Create one before
          relying on this module.</div>`;
      }

      const head = kpis([
        { label: 'Blocked requests', value: act.filter(x => x.decision === 'block').length,
          detail: 'last 100 requests shown' },
        { label: 'Categorisation', value: cov?.coverage_pct != null
            ? `${Number(cov.coverage_pct).toFixed(0)}%` : '—',
          tone: Number(cov?.coverage_pct) >= 95 ? 'ok' : 'warn',
          detail: cov ? `${num(cov.queued_unknown)} awaiting classification` : '' },
        { label: 'Open appeals', value: openAppeals.length,
          tone: overdue.length ? 'crit' : openAppeals.length ? 'warn' : 'ok',
          detail: overdue.length ? `${overdue.length} past the one-day deadline`
                                 : 'within the one-day SLA' },
        { label: 'Shadow IT', value: (st.shadow.data || []).length,
          tone: (st.shadow.high_risk ?? 0) > 0 ? 'warn' : '',
          detail: `${st.shadow.unsanctioned ?? 0} unsanctioned` }
      ]);

      // WEB-BR-02, stated rather than implied.
      const enforcement = `
        <div class="note"><b>One policy, everywhere.</b>
        On the corporate network it is enforced by ${esc(enf.on_network || 'gateway')};
        off it, by ${esc(enf.off_network || 'the endpoint agent')}. The rules are
        ${enf.identical
          ? '<b>identical</b> — a rule cannot be made on-network-only, the column that would allow it is constrained against it'
          : '<b class="mono">NOT identical — investigate</b>'}.
        If the endpoint cannot reach policy it enforces
        <b>${esc(String(enf.offline_behaviour || '').replace(/_/g, ' '))}</b>.</div>`;

      // WEB-BR-01, as a visible commitment.
      const tlsPanel = tls.enabled
        ? `<div class="note"><b>TLS inspection is on</b>, and never applies to
           ${arr(tls.excluded_categories).map(c =>
             `<span class="pill g">${esc(c)}</span>`).join(' ')}.
           These exclusions cannot be removed — the platform refuses a
           configuration that would decrypt them.</div>`
        : '<div class="note">TLS inspection is off. Requests are categorised by domain only.</div>';

      const ruleRows = rules.map(r => `<tr>
        <td class="mono dim">${r.sequence}</td>
        <td>${r.domain
          ? `<span class="mono">${esc(r.domain)}</span>`
          : `<span class="pill n">${esc(r.category_key)}</span>`}</td>
        <td><span class="pill ${decisionTone(r.decision)}">${esc(r.decision)}</span></td>
        <td style="font-size:10.5px">${r.days || r.start_time
          ? `${arr(r.days).length ? 'days ' + arr(r.days).join(',') + ' ' : ''}${
              r.start_time ? esc(String(r.start_time).slice(0, 5)) + '–'
                             + esc(String(r.end_time || '').slice(0, 5)) : ''}`
          : '<span class="dim">always</span>'}</td>
        <td style="font-size:11px">${esc(r.reason || '')}</td>
      </tr>`);

      const actRows = act.slice(0, 40).map(x => `<tr>
        <td><span class="pill ${decisionTone(x.decision)}">${esc(x.decision)}</span></td>
        <td class="mono" style="font-size:10.5px">${esc(x.domain)}</td>
        <td>${esc(x.category_name || x.category_key || 'uncategorised')}</td>
        <td>${esc(x.user_name || '—')}</td>
        <td>${x.off_network ? '<span class="pill n">off-network</span>' : ''}
            ${x.tls_inspected ? '<span class="pill n">inspected</span>' : ''}</td>
        <td class="mono dim">${ago(x.occurred_at)}</td>
      </tr>`);

      const appealRows = appeals.map(a => `<tr>
        <td class="mono">${esc(a.domain)}</td>
        <td>${esc(a.current_category || '—')} → ${esc(a.requested_category || '?')}</td>
        <td>${esc(a.requested_by_name || '—')}</td>
        <td style="font-size:11px">${esc(String(a.justification).slice(0, 60))}</td>
        <td><span class="pill ${a.state === 'open' ? (a.overdue ? 'r' : 'y')
          : a.state === 'approved' ? 'g' : 'n'}">${esc(a.state)}</span></td>
        <td class="mono ${a.overdue ? '' : 'dim'}">${
          a.state === 'open'
            ? (a.overdue ? 'overdue' : `${Math.round(a.hours_left)}h left`)
            : '—'}</td>
        <td>${a.state === 'open'
          ? `<div class="row" style="gap:5px;flex-wrap:nowrap">
             <button class="btn sm g" data-act="webAppeal" data-id="${a.id}" data-ok="1">Approve</button>
             <button class="btn sm d" data-act="webAppeal" data-id="${a.id}" data-ok="0">Reject</button></div>`
          : ''}</td>
      </tr>`);

      const shadowRows = (st.shadow.data || []).map(x => `<tr>
        <td><b>${esc(x.application)}</b></td>
        <td class="mono" style="font-size:10.5px">${esc(x.domain)}</td>
        <td>${esc(x.category_name || x.category_key || '')}</td>
        <td class="mono">${num(x.users)}</td>
        <td class="mono">${(Number(x.bytes) / 1e6).toFixed(0)} MB</td>
        <td><span class="pill ${x.risk_score >= 70 ? 'r' : x.risk_score >= 40 ? 'y' : 'n'}">${
          x.risk_score}</span></td>
        <td>${x.sanctioned ? '<span class="pill g">sanctioned</span>'
                           : '<span class="pill y">unsanctioned</span>'}</td>
      </tr>`);

      return `
      ${enforcement}
      ${head}
      ${tlsPanel}
      ${overdue.length ? `<div class="note crit"><b>${overdue.length} appeal(s)
        past the one-business-day deadline.</b> An appeal queue nobody works
        turns a legitimate control into a permanent obstruction — which is how
        web filtering ends up switched off entirely.</div>` : ''}
      ${card('What would happen?', 'resolve a domain against the live policy',
        `<div class="row" style="gap:8px;align-items:center">
          <input id="webDomain" class="srch" style="width:240px" placeholder="example.com">
          <label class="dim" style="font-size:11px">
            <input type="checkbox" id="webOff"> off-network</label>
          <button class="btn sm p" data-act="webResolve">Resolve</button>
        </div><div id="webResult" style="margin-top:10px"></div>`)}
      ${appealRows.length ? card('Appeals', 'one business day to decide',
        tbl(['Domain', 'Change', 'Requested by', 'Justification', 'State', 'Deadline', ''],
            appealRows, '')) : ''}
      ${card('Policy rules', 'first match wins; a named domain beats a category',
        tbl(['#', 'Applies to', 'Decision', 'When', 'Reason'], ruleRows, 'No rules.'))}
      ${card('Recent requests', 'allowed and blocked',
        tbl(['Decision', 'Domain', 'Category', 'User', '', 'When'],
            actRows, 'No web activity recorded.'))}
      ${shadowRows.length ? card('Shadow IT', 'discovered, unsanctioned applications',
        tbl(['Application', 'Domain', 'Category', 'Users', 'Volume', 'Risk', 'Status'],
            shadowRows, '')) : ''}`;
    },

    actions: {
      /** Shows the decision, the category, and whether it would be decrypted. */
      async webResolve(el, { api, esc }) {
        const dom = document.getElementById('webDomain')?.value?.trim();
        const off = document.getElementById('webOff')?.checked;
        const box = document.getElementById('webResult');
        if (!dom) { box.innerHTML = '<div class="note warn">Enter a domain.</div>'; return; }

        try {
          const r = await api(
            `/v1/web/resolve?domain=${encodeURIComponent(dom)}&off_network=${off ? 'true' : 'false'}`);
          const tone = r.decision === 'block' ? 'crit'
            : r.decision === 'warn' || r.decision === 'isolate' ? 'warn' : '';
          box.innerHTML = `
            <div class="note ${tone}">
              <b>${esc(r.decision)}</b> — ${esc(r.category || 'uncategorised')}<br>
              ${esc(r.reason || '')}<br>
              <span class="dim">TLS inspected: ${r.tls_inspected ? 'yes' : 'no'}
              ${!r.tls_inspected && r.category
                ? '— this category is excluded from decryption' : ''}</span>
              ${r.block_page ? `<br><span class="dim">Block page offers an appeal at
                <span class="mono">${esc(r.block_page.appeal_url)}</span></span>` : ''}
            </div>`;
        } catch (e) {
          box.innerHTML = `<div class="note crit">${esc(e.message)}</div>`;
        }
      },

      async webAppeal(el, { api, toast, refresh, ask }) {
        const ok = el.dataset.ok === '1';
        let cat = null;
        if (ok) {
          cat = await ask.text('Re-categorise the domain as',
            { title: 'Approve appeal', ok: 'Continue',
              placeholder: 'leave blank to accept the request as-is' });
          if (cat === null) return;
        }
        const note = await ask.text(
          ok ? 'Decision note' : 'Why is this rejected?',
          { title: ok ? 'Approve appeal' : 'Reject appeal',
            ok: ok ? 'Approve' : 'Reject', danger: !ok, required: !ok,
            placeholder: ok ? 'optional' : '' });
        if (note === null) return;
        if (!ok && !note) return;

        const r = await api(`/v1/web/appeals/${el.dataset.id}/decide`, {
          method: 'POST',
          body: { approve: ok, category: cat || undefined, note: note || undefined }
        });
        toast(ok ? 'Appeal approved — category changed' : 'Appeal rejected',
          `Turnaround ${r.turnaround_hours}h · ${r.within_sla ? 'within' : 'outside'} SLA`,
          r.within_sla ? 'ok' : 'warn');
        await refresh();
      }
    }
  });
})();
