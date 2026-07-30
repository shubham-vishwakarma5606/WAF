/**
 * Reports — templates, generation and history.
 *
 * A small screen, but the integrity property is worth surfacing. Reports are
 * derived from the hash-chained audit ledger, and each run records the chain
 * range it covered. That means a generated report can be re-verified against
 * the ledger months later — which is the entire reason an auditor should accept
 * one. A report that cannot be tied back to immutable evidence is a PDF.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, ago, num, arr, kpis, card, tbl } = S.ui;

  S.register({
    id: 'reports',
    group: 'Govern',
    icon: '▦',
    label: 'Reports',
    title: ['Reports', 'govern / evidence'],
    permission: 'report.view',

    async load(api) {
      const [templates, history] = await Promise.all([
        api('/v1/reports/templates'),
        api('/v1/reports/history').catch(() => ({ data: [] }))
      ]);
      return { templates: templates.data || [], history: history.data || [] };
    },

    render(st) {
      const t = st.templates;
      const h = st.history;
      const byAudience = {};
      for (const x of t) (byAudience[x.audience || 'general'] ??= []).push(x);

      const head = kpis([
        { label: 'Templates', value: t.length,
          detail: `${Object.keys(byAudience).length} audiences` },
        { label: 'Generated', value: h.length, detail: 'in history' },
        { label: 'Compliance packs', value: t.filter(x => x.category === 'compliance').length,
          detail: 'framework-aligned' },
        { label: 'Verifiable', value: h.filter(x => x.chain_from != null).length,
          tone: 'ok', detail: 'tied to an audit chain range' }
      ]);

      const tplRows = t.map(x => `<tr>
        <td><b>${esc(x.name)}</b><br>
          <span class="dim" style="font-size:10.5px">${esc(String(x.description || '').slice(0, 74))}</span></td>
        <td>${esc(x.framework || '—')}</td>
        <td><span class="pill n">${esc(x.audience || 'general')}</span></td>
        <td class="mono dim">${arr(x.sections).length} sections</td>
        <td><button class="btn sm" data-act="rptRun" data-key="${esc(x.key)}"
             data-name="${esc(x.name)}">Generate</button></td>
      </tr>`);

      const histRows = h.map(x => `<tr>
        <td>${esc(x.template_name || x.template_key)}</td>
        <td class="mono dim">${esc(String(x.period_start || '').slice(0, 10))} →
          ${esc(String(x.period_end || '').slice(0, 10))}</td>
        <td class="mono">${x.chain_from != null
          ? `seq ${num(x.chain_from)}–${num(x.chain_to)}`
          : '<span class="dim">not chain-bound</span>'}</td>
        <td class="mono dim" style="font-size:10px">${
          x.content_hash ? esc(String(x.content_hash).slice(0, 16)) + '…' : '—'}</td>
        <td class="mono dim">${ago(x.generated_at)}</td>
      </tr>`);

      return `
      <div class="note"><b>Reports are derived from the audit ledger, and say
      which part of it they cover.</b> Each run records the chain sequence range
      and a content hash, so the report can be re-verified against immutable
      evidence long after it was produced. Without that, a compliance report is
      just a document someone typed.</div>
      ${head}
      ${card('Templates', 'grouped by who reads them',
        tbl(['Report', 'Framework', 'Audience', 'Contents', ''],
            tplRows, 'No templates defined.'))}
      ${card('History', 'each run is independently verifiable',
        tbl(['Report', 'Period', 'Audit chain', 'Content hash', 'Generated'],
            histRows, 'Nothing generated yet.'))}`;
    },

    actions: {
      async rptRun(el, { api, toast, refresh, ask }) {
        // type=date gives a real date picker and rejects malformed input,
        // which a free-text prompt could not.
        const from = await ask.text('Period start', { title: 'Generate report',
          ok: 'Continue', type: 'date', required: true,
          value: new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10) });
        if (!from) return;
        const to = await ask.text('Period end', { title: 'Generate report',
          ok: 'Generate', type: 'date', required: true,
          value: new Date().toISOString().slice(0, 10) });
        if (!to) return;

        const r = await api('/v1/reports/generate', {
          method: 'POST',
          body: { template_key: el.dataset.key, period_start: from, period_end: to }
        });
        toast(`Generated ${el.dataset.name}`,
          r.chain_from != null
            ? `Covers audit sequence ${r.chain_from}–${r.chain_to}, hash recorded.`
            : 'Generated.',
          'ok');
        await refresh();
      }
    }
  });
})();
