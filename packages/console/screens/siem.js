/**
 * SIEM — sources, health and search.
 *
 * The screen leads with ingestion health rather than with search, deliberately.
 * A SIEM that silently stopped receiving from a source looks identical to a
 * quiet estate, and the second-worst outcome in security operations is
 * searching a dataset you believe is complete and is not.
 *
 * SIM-BR-03 says parse failures are counted and inspectable. The dead-letter
 * count therefore sits next to the source that produced it, not on a separate
 * page nobody visits.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, sevPill, statePill, ago, num, kpis, card, tbl } = S.ui;

  S.register({
    id: 'siem',
    group: 'Defend',
    icon: '▤',
    label: 'SIEM',
    title: ['SIEM', 'defend / log analytics'],
    permission: 'siem.search',

    async load(api) {
      const [health, alerts, dlq] = await Promise.all([
        api('/v1/siem/health'),
        api('/v1/siem/alerts').catch(() => ({ data: [] })),
        api('/v1/siem/dead-letters').catch(() => ({ data: [], count: 0 }))
      ]);
      return { health, alerts: alerts.data || [], dlq };
    },

    render(st) {
      const sources = st.health.data || [];
      const silent = sources.filter(s => s.silent);
      const degraded = sources.filter(s =>
        s.parse_rate !== null && Number(s.parse_rate) < 99.5);
      const totalEvents = sources.reduce((a, s) => a + Number(s.events_total || 0), 0);

      const head = kpis([
        { label: 'Sources', value: sources.length,
          tone: silent.length ? 'crit' : degraded.length ? 'warn' : 'ok',
          detail: `${silent.length} silent · ${degraded.length} degraded` },
        { label: 'Events ingested', value: num(totalEvents), detail: 'all sources' },
        { label: 'Dead letters', value: num(st.dlq.count ?? (st.dlq.data || []).length),
          tone: (st.dlq.count ?? 0) > 0 ? 'warn' : '',
          detail: 'unparsed — preserved, not dropped' },
        { label: 'Open alerts', value: st.alerts.length,
          tone: st.alerts.some(a => a.severity === 'critical') ? 'crit' : '' }
      ]);

      // A silent source is the failure mode that hides every other failure.
      const silentNote = silent.length ? `
        <div class="note crit"><b>${silent.length} source(s) have stopped sending.</b>
        ${silent.map(s => esc(s.name)).join(', ')}. Searches over this period are
        incomplete. A silent feed is a failure, not a quiet success.</div>` : '';

      const srcRows = sources.map(s => {
        const rate = s.parse_rate === null ? null : Number(s.parse_rate);
        return `<tr>
          <td><b>${esc(s.name)}</b><br><span class="dim mono" style="font-size:10.5px">${esc(s.kind)}</span></td>
          <td><span class="pill ${s.silent ? 'r' : statePill(s.state)}">${
            s.silent ? 'silent' : esc(s.state)}</span></td>
          <td class="mono">${num(s.events_total)}</td>
          <td class="mono ${rate !== null && rate < 99.5 ? '' : 'dim'}">${
            rate === null ? '—' : rate.toFixed(2) + '%'}</td>
          <td class="mono ${Number(s.dead_letters) > 0 ? '' : 'dim'}">${num(s.dead_letters)}</td>
          <td class="mono dim">${s.last_event_at ? ago(s.last_event_at) : 'never'}</td>
        </tr>`;
      });

      const alertRows = st.alerts.map(a => `<tr>
        <td><span class="pill ${sevPill(a.severity)}">${esc(a.severity)}</span></td>
        <td style="font-size:11.5px">${esc(a.title)}</td>
        <td class="mono">${esc(a.group_value || '—')}</td>
        <td class="mono">${num(a.match_count)}</td>
        <td class="mono dim">${ago(a.created_at)}</td>
      </tr>`);

      return `
      <div class="note"><b>Ingestion health first, search second.</b>
      A search is only as trustworthy as the data underneath it, so this screen
      shows what is arriving before it shows what was found.</div>
      ${head}
      ${silentNote}
      ${card('Sources', 'parse rate below 99.5% is degraded',
        tbl(['Source', 'State', 'Events', 'Parse rate', 'Dead letters', 'Last event'],
            srcRows, 'No sources onboarded.'),
        '<button class="btn sm" data-act="siemSearch">Search</button>'
        + ' <button class="btn sm" data-act="siemDlq">Dead letters</button>')}
      ${card('Correlation alerts', 'rules that fired',
        tbl(['Severity', 'Alert', 'Grouped by', 'Matches', 'Age'],
            alertRows, 'No alerts. Either nothing matched, or no rules are enabled.'))}`;
    },

    actions: {
      async siemSearch(el, { api, drawer, esc, ask }) {
        const q = await ask.text('Search', { title: 'Search events', ok: 'Search',
          placeholder: 'free text across normalised events',
          help: 'Searches the last 7 days. Leave blank to list recent events.' });
        if (q === null) return;
        const r = await api('/v1/siem/search', {
          method: 'POST', body: { text: q || undefined, days: 7, limit: 100 } });

        const rows = (r.data || []).map(e => `<tr>
          <td class="mono dim">${esc(String(e.occurred_at || '').slice(11, 19))}</td>
          <td class="mono" style="font-size:10.5px">${esc(e.source_name || '')}</td>
          <td style="font-size:11px">${esc(e.event_action || '')}</td>
          <td class="mono" style="font-size:10.5px">${esc(e.src_user || e.src_ip || '')}</td>
          <td class="mono dim" style="font-size:10px;word-break:break-all">${
            esc(String(e.raw || '').slice(0, 90))}</td>
        </tr>`).join('');

        drawer(`Search: ${q || 'all'}`, `${r.count ?? 0} events · last 7 days`, [
          ['Results', rows
            ? `<table><thead><tr><th>Time</th><th>Source</th><th>Action</th>
               <th>Actor</th><th>Raw</th></tr></thead><tbody>${rows}</tbody></table>`
            : '<div class="empty">No matching events in the last 7 days.</div>'],
          ['About this result', `<div class="note">SIM-BR-01: the raw payload is
             preserved verbatim alongside the normalised fields. What you see in
             the Raw column is exactly what arrived — enrichment adds fields, it
             never edits the original.</div>`]
        ]);
      },

      /** SIM-BR-03: unparsed events are kept and inspectable, never dropped. */
      async siemDlq(el, { api, drawer, esc }) {
        const r = await api('/v1/siem/dead-letters');
        const rows = (r.data || []).map(d => `<tr>
          <td class="mono dim">${esc(String(d.received_at || '').slice(0, 16))}</td>
          <td style="font-size:11px">${esc(d.reason)}</td>
          <td class="mono dim" style="font-size:10px;word-break:break-all">${
            esc(String(d.raw || '').slice(0, 110))}</td>
        </tr>`).join('');

        drawer('Dead letters', `${r.count ?? 0} unparsed events`, [
          ['Unparsed', `<div class="note"><b>Kept deliberately.</b> An event that
             could not be parsed is preserved with the reason, because a parser
             bug must not become silent data loss. Fix the parser and reprocess.</div>
             ${rows ? `<table><thead><tr><th>Received</th><th>Reason</th>
             <th>Raw</th></tr></thead><tbody>${rows}</tbody></table>`
             : '<div class="empty">Nothing failed to parse.</div>'}`]
        ]);
      }
    }
  });
})();
