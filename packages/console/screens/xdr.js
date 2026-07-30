/**
 * XDR Incidents — reference screen.
 *
 * Built as the proof that the registry pattern works against a real module.
 * It deliberately exercises the awkward parts rather than the easy ones:
 *
 *   - a list plus a drill-down detail (attack chain, entities, notes)
 *   - a four-eyes action, which must show 202 as "queued", not "done"
 *   - the alert-reduction metric, which is the module's whole justification
 *
 * Everything rendered here comes from the API. There is no seeded fallback.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, sevPill, statePill, ago, num, arr, kpis, card, tbl } = S.ui;

  S.register({
    id: 'xdr',
    group: 'Defend',
    icon: '◎',
    label: 'XDR Incidents',
    title: ['XDR Incidents', 'defend / cross-domain correlation'],
    permission: 'xdr.view',

    async load(api) {
      const [incidents, metrics] = await Promise.all([
        api('/v1/xdr/incidents?limit=100'),
        api('/v1/xdr/metrics?days=7').catch(() => null)
      ]);
      return { incidents: incidents.data || [], metrics };
    },

    render(st) {
      const inc = st.incidents;
      const m = st.metrics;
      const open = inc.filter(i => i.state !== 'closed');

      const head = kpis([
        { label: 'Open incidents', value: open.length,
          tone: open.some(i => i.severity === 'critical') ? 'crit' : '',
          detail: `${open.filter(i => i.severity === 'critical').length} critical` },
        { label: 'Signals correlated', value: m ? num(m.signals) : '—',
          detail: 'last 7 days' },
        { label: 'Alert reduction', value: m?.reduction_pct != null
            ? `${Number(m.reduction_pct).toFixed(1)}%` : '—',
          tone: 'ok', detail: 'signals collapsed into incidents' },
        { label: 'Uncorrelated', value: m ? num(m.uncorrelated_signals) : '—',
          tone: Number(m?.uncorrelated_signals) > 0 ? 'warn' : '',
          detail: 'awaiting the next correlation pass' }
      ]);

      const rows = inc.map(i => `<tr class="clk" data-act="xdrOpen" data-id="${i.id}">
        <td><span class="pill ${sevPill(i.severity)}">${esc(i.severity)}</span></td>
        <td style="font-size:11.5px"><b>${esc(i.title)}</b></td>
        <td><span class="pill ${statePill(i.state)}">${esc(i.state)}</span></td>
        <td class="mono">${num(i.signal_count)}</td>
        <td style="font-size:11px">${arr(i.domains).map(d =>
          `<span class="pill n">${esc(d)}</span>`).join(' ')}</td>
        <td class="mono dim">${ago(i.last_seen)}</td>
      </tr>`);

      return `
      <div class="note"><b>One incident, many domains.</b> Endpoint, identity,
      network and cloud signals that share an entity are one story. The
      originals are never discarded — every signal still points back at the
      record that raised it.</div>
      ${head}
      ${card('Incidents', 'newest first, critical at the top',
        tbl(['Severity', 'Title', 'State', 'Signals', 'Domains', 'Last seen'],
            rows, 'No incidents. Either nothing correlated, or nothing happened.'),
        '<button class="btn sm" data-act="xdrCorrelate">Run correlation</button>')}`;
    },

    actions: {
      /** Drill-down: attack chain, entities, notes. */
      async xdrOpen(el, { api, drawer, esc }) {
        const d = await api(`/v1/xdr/incidents/${el.dataset.id}`);
        const chain = (d.attack_chain || []).map((s, n) => `
          <div class="cr ${n === 0 ? 'win' : ''}">
            <span class="sc">${n + 1}. ${esc(s.domain)}</span>
            <span class="vl">${esc(s.title)}</span>
            <span class="nt">${esc(s.severity)}</span></div>`).join('');

        const ents = (d.entities || []).map(e =>
          `<div class="k">${esc(e.kind)}</div><div class="mono">${esc(e.value)}
           <span class="dim">· seen ${e.signal_count}×</span></div>`).join('');

        const notes = (d.notes || []).length
          ? d.notes.map(n => `<div style="font-size:11.5px;margin-bottom:6px">
              <b>${esc(n.author || 'system')}</b>
              <span class="dim mono">${esc(String(n.created_at).slice(0, 16))}</span><br>
              ${esc(n.body)}</div>`).join('')
          : '<div class="dim" style="font-size:11.5px">No notes yet.</div>';

        drawer(d.title, `${d.severity} · ${d.state} · ${d.signal_count} signals`, [
          ['Attack chain', `<div class="note">Ordered by time. Each step names the
             domain that saw it.</div><div class="chain">${chain}</div>`],
          ['Entities', `<div class="note">The shared entities that made these
             separate alerts one incident.</div><div class="kv">${ents}</div>`],
          ['Provenance', `<div class="note">XDR-BR-02: correlation never discards
             the originals.</div><table><thead><tr><th>Domain</th><th>Source table</th>
             <th>Source id</th></tr></thead><tbody>
             ${(d.member_signals || []).map(s => `<tr>
               <td>${esc(s.domain)}</td><td class="mono">${esc(s.source_table)}</td>
               <td class="mono dim">${esc(String(s.source_id || '—').slice(0, 8))}</td>
             </tr>`).join('')}</tbody></table>`],
          ['Notes', notes]
        ], [
          { label: 'Contain across domains', cls: 'd',
            act: 'xdrRespond', data: { id: d.id } },
          { label: 'Close', cls: '', act: 'xdrClose', data: { id: d.id } }
        ]);
      },

      async xdrCorrelate(el, { api, toast, refresh }) {
        const r = await api('/v1/xdr/correlate', { method: 'POST', body: {} });
        toast('Correlation complete',
          `${r.created} created · ${r.extended} extended`, 'ok');
        await refresh();
      },

      /**
       * Cross-domain containment is a critical permission. A 202 means the
       * action was NOT performed — showing it as success would be a lie the
       * operator acts on.
       */
      async xdrRespond(el, { api, toast, refresh, closeModal, ask }) {
        const why = await ask.text('Justification', { title: 'Contain across domains',
          ok: 'Request containment', danger: true, required: true,
          help: 'This is a four-eyes action: it will be queued for a second approver.' });
        if (!why) return;
        const r = await api(`/v1/xdr/incidents/${el.dataset.id}/respond`,
          { method: 'POST', body: { justification: why }, allow202: true });

        if (r.__status === 202 || r.queued_for_approval) {
          toast('Queued for approval — nothing has been contained yet',
            'A second approver must authorise this before it runs.', 'warn');
        } else {
          const failed = (r.outcomes || []).filter(o => !o.ok);
          toast(r.partial ? 'Contained, with failures' : 'Contained',
            `${r.succeeded} succeeded · ${failed.length} failed`,
            r.partial ? 'warn' : 'ok');
        }
        closeModal();
        await refresh();
      },

      async xdrClose(el, { api, toast, refresh, closeModal, ask }) {
        const disp = await ask.text('Disposition', { title: 'Close incident',
          ok: 'Close incident', value: 'true_positive',
          options: ['true_positive', 'false_positive', 'benign', 'duplicate'] });
        if (!disp) return;
        await api(`/v1/xdr/incidents/${el.dataset.id}/close`,
          { method: 'POST', body: { disposition: disp } });
        toast('Incident closed', disp, 'ok');
        closeModal();
        await refresh();
      }
    }
  });
})();
