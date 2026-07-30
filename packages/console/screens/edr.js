/**
 * EDR Detections.
 *
 * The analyst's first screen of the day. Two things it must get right:
 *
 *   - A detection is not an incident. Triage state is the point, so it is a
 *     column rather than something buried in a drawer.
 *   - EDR-BR-04: containment preserves the management channel. Isolating a host
 *     is destructive but reversible, and the screen has to say which — an
 *     operator who thinks isolation is irreversible will hesitate when speed
 *     matters, and one who thinks it is harmless will use it carelessly.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, sevPill, statePill, ago, num, arr, kpis, card, tbl } = S.ui;

  S.register({
    id: 'edr',
    group: 'Defend',
    icon: '◈',
    label: 'EDR Detections',
    title: ['EDR Detections', 'defend / endpoint behaviour'],
    permission: 'edr.view',

    async load(api) {
      const [detections, metrics, coverage] = await Promise.all([
        api('/v1/edr/detections?limit=100'),
        api('/v1/edr/metrics?days=30').catch(() => null),
        api('/v1/edr/coverage').catch(() => null)
      ]);
      return { detections: detections.data || [], metrics, coverage };
    },

    render(st) {
      const d = st.detections;
      const m = st.metrics;
      const open = d.filter(x => !['resolved', 'false_positive'].includes(x.state));
      const cov = m?.coverage || st.coverage || {};

      // Reporting gaps matter more than the detection count. A quiet host is
      // not a clean host — it may simply not be sending telemetry.
      const gaps = Number(cov.gaps ?? 0);

      const head = kpis([
        { label: 'Open detections', value: open.length,
          tone: open.some(x => x.severity === 'critical') ? 'crit' : '',
          detail: `${open.filter(x => x.severity === 'critical').length} critical` },
        { label: 'Hosts reporting', value: `${num(cov.reporting)}/${num(cov.hosts)}`,
          tone: gaps > 0 ? 'warn' : 'ok',
          detail: gaps > 0 ? `${gaps} silent — not necessarily clean` : 'full coverage' },
        { label: 'Techniques seen', value: (m?.by_technique || []).length,
          detail: 'distinct MITRE IDs, 30 days' },
        { label: 'False positives', value: num(m?.false_positives ?? 0),
          detail: m?.total ? `of ${num(m.total)} total` : '' }
      ]);

      const gapNote = gaps > 0 ? `
        <div class="note warn"><b>${gaps} host(s) are not reporting telemetry.</b>
        Detections cannot fire on a host that is silent. Absence of findings
        here is not evidence of safety on those machines.</div>` : '';

      const rows = d.map(x => `<tr class="clk" data-act="edrOpen" data-id="${x.id}">
        <td><span class="pill ${sevPill(x.severity)}">${esc(x.severity)}</span></td>
        <td style="font-size:11.5px"><b>${esc(x.title)}</b><br>
          <span class="dim mono" style="font-size:10.5px">${esc(x.process_name || '')}${
            x.process_pid ? ' · pid ' + x.process_pid : ''}</span></td>
        <td class="mono" style="font-size:11px">${arr(x.mitre).join(', ') ||
          '<span class="dim">unmapped</span>'}</td>
        <td>${esc(x.hostname || '—')}</td>
        <td><span class="pill ${statePill(x.state)}">${esc(x.state)}</span></td>
        <td class="mono dim">${ago(x.detected_at)}</td>
      </tr>`);

      const tech = (m?.by_technique || []).slice(0, 8).map(t =>
        `<span class="pill n">${esc(t.technique)} · ${t.n}</span>`).join(' ');

      return `
      <div class="note"><b>Behavioural detection, not signature matching.</b>
      Rules evaluate process ancestry, command lines and network behaviour.
      Every detection names the MITRE technique it maps to, or says it is
      unmapped rather than inventing one.</div>
      ${head}
      ${gapNote}
      ${card('Detections', 'newest first',
        tbl(['Severity', 'Detection', 'MITRE', 'Host', 'State', 'Age'],
            rows, 'No detections. On a fully reporting estate, that is good news.'),
        '<button class="btn sm" data-act="edrHunt">Threat hunt</button>')}
      ${tech ? card('Techniques observed', 'last 30 days',
        `<div class="row">${tech}</div>`) : ''}`;
    },

    actions: {
      async edrOpen(el, { api, drawer, esc }) {
        const d = await api(`/v1/edr/detections/${el.dataset.id}`);

        const tree = (d.process_tree || []).map(p =>
          `<div class="cr ${p.pid === d.process_pid ? 'win' : ''}">
             <span class="sc">${'  '.repeat(Math.min(p.depth || 0, 5))}pid ${p.pid}</span>
             <span class="vl mono">${esc(p.name || p.process_name || '?')}</span>
             <span class="nt" style="font-size:10px">${esc((p.cmdline || '').slice(0, 60))}</span>
           </div>`).join('');

        const ev = (d.evidence || []).map(e =>
          `<tr><td class="mono">${esc(e.kind)}</td>
               <td style="font-size:11px">${esc(e.summary || e.path || '')}</td>
               <td class="mono dim">${esc(String(e.collected_at || '').slice(0, 16))}</td></tr>`
        ).join('');

        drawer(d.title, `${d.severity} · ${d.state} · ${d.hostname || 'unknown host'}`, [
          ['Detection', `<div class="kv">
            <div class="k">Rule</div><div>${esc(d.rule_name || '—')}
              <span class="dim">v${d.rule_version ?? '?'}</span></div>
            <div class="k">MITRE</div><div class="mono">${
              (Array.isArray(d.mitre) ? d.mitre : []).join(', ') ||
              `<span class="dim">unmapped — ${esc(d.unmapped_reason || 'no technique assigned')}</span>`}</div>
            <div class="k">Process</div><div class="mono">${esc(d.process_name || '—')}
              ${d.process_pid ? '· pid ' + d.process_pid : ''}</div>
            <div class="k">Command</div><div class="mono" style="font-size:10.5px;word-break:break-all">${
              esc(d.command_line || '—')}</div>
            <div class="k">Host</div><div>${esc(d.hostname || '—')}</div>
            <div class="k">Detected</div><div class="mono">${esc(String(d.detected_at).slice(0, 19))}</div>
          </div>`],
          ['Process tree', tree
            ? `<div class="note">Ancestry at the moment of detection.</div><div class="chain">${tree}</div>`
            : '<div class="dim" style="font-size:11.5px">No process tree captured for this detection.</div>'],
          ['Evidence', ev
            ? `<table><thead><tr><th>Kind</th><th>Detail</th><th>Collected</th></tr></thead><tbody>${ev}</tbody></table>`
            : '<div class="dim" style="font-size:11.5px">No evidence collected yet.</div>']
        ], [
          { label: 'Isolate host', cls: 'd', act: 'edrIsolate',
            data: { host: d.host_id, name: d.hostname || '' } },
          { label: 'Collect evidence', cls: '', act: 'edrCollect',
            data: { host: d.host_id, id: d.id } },
          { label: 'Mark false positive', cls: '', act: 'edrTriage',
            data: { id: d.id, state: 'false_positive' } },
          { label: 'Resolve', cls: 'g', act: 'edrTriage',
            data: { id: d.id, state: 'resolved' } }
        ]);
      },

      /**
       * EDR-BR-04. Isolation is destructive but reversible, and the management
       * channel survives it. Saying so in the confirmation is the difference
       * between an operator who acts decisively and one who hesitates.
       */
      async edrIsolate(el, { api, toast, refresh, closeModal, ask }) {
        if (!await ask.confirm(
          `Isolate ${el.dataset.name || 'this host'}?`,
          { title: 'Isolate host', ok: 'Isolate', danger: true,
            help: 'The host loses all network access except the CITADEL management '
                + 'channel, so you can still investigate and release it. '
                + 'This is reversible.' })) return;
        const r = await api('/v1/edr/respond', {
          method: 'POST',
          body: { action: 'isolate_host', host_id: el.dataset.host },
          allow202: true
        });
        if (r.__status === 202 || r.queued_for_approval) {
          toast('Queued for approval — the host is NOT yet isolated',
            'A second approver must authorise this.', 'warn');
        } else {
          toast('Host isolated', 'Management channel preserved — you can still reach it.', 'ok');
        }
        closeModal();
        await refresh();
      },

      async edrCollect(el, { api, toast }) {
        await api('/v1/edr/respond', {
          method: 'POST',
          body: { action: 'collect_artifact', host_id: el.dataset.host,
                  detection_id: el.dataset.id, target: 'triage' }
        });
        toast('Collection queued', 'The agent will upload on next check-in.', 'ok');
      },

      async edrTriage(el, { api, toast, refresh, closeModal, ask }) {
        const state = el.dataset.state;
        const body = { state };
        if (state === 'false_positive') {
          const why = await ask.text('Why is this a false positive?',
            { title: 'Triage detection', ok: 'Mark false positive', required: true,
              help: 'Feeds rule tuning.' });
          if (!why) return;
          body.disposition = why;
        }
        await api(`/v1/edr/detections/${el.dataset.id}/triage`,
          { method: 'POST', body });
        toast('Detection updated', state.replace('_', ' '), 'ok');
        closeModal();
        await refresh();
      },

      async edrHunt(el, { api, toast, ask }) {
        const q = await ask.text('Hunt query', { title: 'Threat hunt', ok: 'Hunt',
          required: true, placeholder: 'process name, hash or command-line fragment',
          help: 'Searches the last 7 days of telemetry.' });
        if (!q) return;
        const r = await api('/v1/edr/hunt', {
          method: 'POST', body: { query: { contains: q }, days: 7 } });
        toast('Hunt complete',
          `${r.count ?? (r.data || []).length} matching events in 7 days`, 'ok');
      }
    }
  });
})();
