/**
 * SOC Operations — case queue, SLA and handover.
 *
 * This is the screen an analyst lives in, so it opens on *their* queue ordered
 * by SLA risk rather than on a global list ordered by time.
 *
 * SOC-BR-02 is the rule that shapes the display: the clock starts at case
 * creation, not at first human touch. So the queue shows consumed budget as a
 * percentage rather than elapsed time — a case at 93% is urgent regardless of
 * whether that took twenty minutes or twenty hours.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, sevPill, statePill, ago, num, arr, kpis, card, tbl } = S.ui;

  const riskTone = r => ({ breached: 'r', at_risk: 'y', on_track: 'g' }[r] || 'n');

  S.register({
    id: 'soc',
    group: 'Defend',
    icon: '⛨',
    label: 'SOC Cases',
    title: ['SOC Cases', 'defend / case management'],
    permission: 'soc.case.view',

    async load(api) {
      const [cases, sla, team, handover] = await Promise.all([
        api('/v1/soc/cases?limit=100'),
        api('/v1/soc/sla').catch(() => null),
        api('/v1/soc/team').catch(() => null),
        api('/v1/soc/handover').catch(() => ({ data: [], pending: 0 }))
      ]);
      return { cases: cases.data || [], sla, team, handover };
    },

    render(st) {
      const c = st.cases;
      const sla = st.sla;
      const open = c.filter(x => !['closed', 'resolved'].includes(x.state));
      const atRisk = sla?.at_risk || [];
      const breached = sla?.breached || [];
      const unowned = open.filter(x => !x.owner_id);

      const head = kpis([
        { label: 'Open cases', value: open.length,
          tone: open.some(x => x.severity === 'critical') ? 'crit' : '',
          detail: `${open.filter(x => x.severity === 'critical').length} critical` },
        { label: 'SLA breached', value: breached.length,
          tone: breached.length ? 'crit' : 'ok',
          detail: breached.length ? 'past the resolution deadline' : 'none' },
        { label: 'At risk', value: atRisk.length,
          tone: atRisk.length ? 'warn' : '',
          detail: 'warned before breaching, not after' },
        { label: 'Unowned', value: unowned.length,
          tone: unowned.length ? 'warn' : 'ok',
          detail: unowned.length ? 'no accountable owner' : 'every case has an owner' }
      ]);

      // SOC-BR-01: a case with no owner is the failure this module exists to prevent.
      const unownedNote = unowned.length ? `
        <div class="note warn"><b>${unowned.length} case(s) have no owner.</b>
        The escalation matrix should have assigned one at creation. Until an
        owner exists, nobody is accountable and the SLA clock is still running.</div>` : '';

      const riskRows = [...breached, ...atRisk].map(r => `<tr class="clk"
          data-act="socOpen" data-id="${r.case_id}">
        <td class="mono">${esc(r.reference)}</td>
        <td style="font-size:11.5px">${esc(r.title)}</td>
        <td><span class="pill ${sevPill(r.severity)}">${esc(r.severity)}</span></td>
        <td><span class="pill ${riskTone(r.risk)}">${esc(String(r.risk).replace('_', ' '))}</span></td>
        <td class="mono">${r.resolve_pct != null ? Number(r.resolve_pct).toFixed(0) + '%' : '—'}</td>
        <td class="mono ${Number(r.minutes_remaining) < 0 ? '' : 'dim'}">${
          r.minutes_remaining != null
            ? (Number(r.minutes_remaining) < 0
                ? Math.abs(Math.round(r.minutes_remaining)) + 'm over'
                : Math.round(r.minutes_remaining) + 'm left')
            : '—'}</td>
      </tr>`);

      const caseRows = c.map(x => `<tr class="clk" data-act="socOpen" data-id="${x.id}">
        <td class="mono">${esc(x.reference)}</td>
        <td style="font-size:11.5px"><b>${esc(x.title)}</b></td>
        <td><span class="pill ${sevPill(x.severity)}">${esc(x.severity)}</span></td>
        <td><span class="pill ${statePill(x.state)}">${esc(x.state.replace('_', ' '))}</span></td>
        <td>${esc(x.owner_name || '<span class="dim">unowned</span>')}</td>
        <td><span class="pill ${riskTone(x.sla_status)}">${
          esc(String(x.sla_status || '—').replace('_', ' '))}</span></td>
        <td class="mono dim">${ago(x.created_at)}</td>
      </tr>`);

      const workload = (st.team?.workload || []).map(w => `<tr>
        <td>${esc(w.display_name || '—')}</td>
        <td class="mono">${num(w.open_cases)}</td>
        <td class="mono">${num(w.critical_cases)}</td>
        <td class="mono ${Number(w.at_risk) > 0 ? '' : 'dim'}">${num(w.at_risk)}</td>
        <td class="mono dim">${w.oldest_hours != null ? w.oldest_hours + 'h' : '—'}</td>
      </tr>`);

      const pending = st.handover.pending || 0;

      return `
      <div class="note"><b>The clock starts when the alert does.</b>
      SLA is measured from case creation, not from the first human touch — a
      case nobody looked at for six hours has already spent six hours of its
      budget, and this screen says so.</div>
      ${head}
      ${unownedNote}
      ${pending ? `<div class="note warn"><b>${pending} handover(s) awaiting
        acceptance.</b> Until the incoming shift accepts, the outgoing owner
        remains accountable.
        <button class="btn sm ml" data-act="socHandover">Review</button></div>` : ''}
      ${riskRows.length ? card('Needs attention now', 'breached first, then at risk',
        tbl(['Ref', 'Title', 'Severity', 'Risk', 'Budget used', 'Remaining'],
            riskRows, '')) : ''}
      ${card('All cases', 'newest first',
        tbl(['Ref', 'Title', 'Severity', 'State', 'Owner', 'SLA', 'Age'],
            caseRows, 'No cases.'),
        '<button class="btn sm" data-act="socNew">New case</button>'
        + ' <button class="btn sm" data-act="socSweep">Run SLA sweep</button>')}
      ${workload.length ? card('Team workload', 'open cases per analyst',
        tbl(['Analyst', 'Open', 'Critical', 'At risk', 'Oldest'], workload, '')) : ''}`;
    },

    actions: {
      async socOpen(el, { api, drawer, esc }) {
        const c = await api(`/v1/soc/cases/${el.dataset.id}`);

        // SOC-BR-05: notes append. A correction sits beside the original,
        // never over it, so the drawer shows both in sequence.
        const notes = (c.notes || []).length
          ? c.notes.map(n => `<div style="font-size:11.5px;margin-bottom:8px;
              ${n.kind === 'correction' ? 'border-left:2px solid var(--warn);padding-left:8px' : ''}">
              <b>${esc(n.author || 'system')}</b>
              <span class="pill n" style="font-size:9.5px">${esc(n.kind)}</span>
              <span class="dim mono" style="font-size:10px">${esc(String(n.created_at).slice(0, 16))}</span>
              ${n.corrects_id ? '<span class="dim" style="font-size:10px"> · corrects an earlier note</span>' : ''}
              <br>${esc(n.body)}</div>`).join('')
          : '<div class="dim" style="font-size:11.5px">No notes yet.</div>';

        const timeline = (c.timeline || []).map(t => `<tr>
          <td class="mono dim">${esc(String(t.at).slice(0, 16))}</td>
          <td class="mono">${esc(t.kind)}</td>
          <td style="font-size:11px">${esc(t.from_value || '—')} → ${esc(t.to_value || '—')}</td>
          <td>${esc(t.actor || 'system')}</td>
        </tr>`).join('');

        const s = c.sla || {};
        drawer(`${c.reference} — ${c.title}`,
          `${c.severity} · ${c.state} · ${c.owner_name || 'unowned'}`, [
          ['Case', `<div class="kv">
            <div class="k">Owner</div><div>${esc(c.owner_name || 'unowned')}</div>
            <div class="k">Source</div><div>${esc(c.source)}</div>
            <div class="k">Created</div><div class="mono">${esc(String(c.created_at).slice(0, 19))}</div>
            <div class="k">Ack due</div><div class="mono">${esc(String(c.ack_due_at || '—').slice(0, 19))}</div>
            <div class="k">Resolve due</div><div class="mono">${esc(String(c.resolve_due_at || '—').slice(0, 19))}</div>
            <div class="k">Budget used</div><div><span class="pill ${riskTone(s.risk)}">${
              s.resolve_pct != null ? Number(s.resolve_pct).toFixed(0) + '%' : '—'}</span></div>
            <div class="k">Escalation tier</div><div>${c.escalation_tier ?? 0}</div>
            ${c.incident_title ? `<div class="k">From incident</div><div>${esc(c.incident_title)}</div>` : ''}
           </div>
           ${c.breach_resolve ? `<div class="note crit"><b>SLA breached.</b>
             ${esc(c.breach_cause || '')}</div>` : ''}`],
          ['Notes', notes],
          ['Timeline', timeline
            ? `<table><thead><tr><th>When</th><th>Event</th><th>Change</th>
               <th>By</th></tr></thead><tbody>${timeline}</tbody></table>`
            : '<div class="dim" style="font-size:11.5px">No recorded events.</div>']
        ], [
          { label: 'Take ownership', cls: '', act: 'socTake', data: { id: c.id } },
          { label: 'Add note', cls: '', act: 'socNote', data: { id: c.id } },
          { label: 'Escalate', cls: 'd', act: 'socEscalate', data: { id: c.id } },
          { label: 'Close', cls: 'g', act: 'socClose', data: { id: c.id } }
        ]);
      },

      async socTake(el, { api, toast, refresh, closeModal }) {
        await api(`/v1/soc/cases/${el.dataset.id}/assign`,
          { method: 'POST', body: { take: true } });
        toast('You own this case', 'Accountability has moved to you.', 'ok');
        closeModal();
        await refresh();
      },

      async socNote(el, { api, toast, refresh, closeModal, ask }) {
        const body = await ask.text('Note', { title: 'Append a case note', ok: 'Append',
          required: true,
          help: 'Append-only — corrections are added, never overwritten.' });
        if (!body) return;
        await api(`/v1/soc/cases/${el.dataset.id}/notes`,
          { method: 'POST', body: { body } });
        toast('Note appended', 'The record is immutable once written.', 'ok');
        closeModal();
        await refresh();
      },

      /** SOC-BR-04: a tier is never one person, and the UI names who was paged. */
      async socEscalate(el, { api, toast, refresh, closeModal, ask }) {
        const reason = await ask.text('Why are you escalating?',
          { title: 'Escalate case', ok: 'Escalate', required: true });
        if (!reason) return;
        try {
          const r = await api(`/v1/soc/cases/${el.dataset.id}/escalate`,
            { method: 'POST', body: { reason } });
          toast(`Escalated to tier ${r.tier}`,
            `Paged: ${(r.notified || []).length} people via ${r.channel} · `
            + `ack expected in ${r.ack_deadline_minutes}m`, 'warn');
        } catch (e) {
          if (e.status === 409) {
            toast('Already at the top tier',
              'No higher tier is defined for this severity.', 'warn');
          } else throw e;
        }
        closeModal();
        await refresh();
      },

      async socClose(el, { api, toast, refresh, closeModal, ask }) {
        // A free-text disposition was a typo waiting to 400. It is an enum.
        const d = await ask.text('Disposition', { title: 'Close case', ok: 'Close case',
          options: ['true_positive', 'false_positive', 'benign', 'duplicate', 'no_action'],
          value: 'true_positive' });
        if (!d) return;
        const note = await ask.text('Closing note', { title: 'Close case',
          ok: 'Close case', placeholder: 'optional' });
        try {
          const r = await api(`/v1/soc/cases/${el.dataset.id}/close`,
            { method: 'POST', body: { disposition: d, note: note || undefined } });
          toast('Case closed',
            r.sla_breached ? 'Closed outside SLA — the breach is recorded.' : 'Within SLA.',
            r.sla_breached ? 'warn' : 'ok');
        } catch (e) {
          if (e.status === 400) {
            toast('Disposition required', e.message, 'warn');
          } else throw e;
        }
        closeModal();
        await refresh();
      },

      async socNew(el, { api, toast, refresh, ask }) {
        const title = await ask.text('Case title', { title: 'Open a case',
          ok: 'Continue', required: true });
        if (!title) return;
        const sev = await ask.text('Severity', { title: 'Open a case', ok: 'Open case',
          options: ['low', 'medium', 'high', 'critical'], value: 'medium' });
        if (!sev) return;
        const r = await api('/v1/soc/cases', { method: 'POST', body: { title, severity: sev } });
        toast(`Opened ${r.reference}`,
          r.auto_assigned
            ? 'Auto-assigned from the escalation matrix. SLA clock started.'
            : 'SLA clock started at creation.', 'ok');
        await refresh();
      },

      async socSweep(el, { api, toast, refresh }) {
        const r = await api('/v1/soc/sla/sweep', { method: 'POST', body: {} });
        toast('SLA sweep complete',
          `${r.warned} at risk · ${r.breached} breached`,
          r.breached ? 'warn' : 'ok');
        await refresh();
      },

      /** SOC-BR-03: accountability moves only on explicit acceptance. */
      async socHandover(el, { api, drawer, esc }) {
        const h = await api('/v1/soc/handover');
        const rows = (h.data || []).map(x => `<tr>
          <td>${esc(x.from_user || '—')} → ${esc(x.to_user || x.to_shift || '—')}</td>
          <td style="font-size:11px">${esc(x.summary)}</td>
          <td class="mono">${(x.case_ids || []).length}</td>
          <td><span class="pill ${x.state === 'accepted' ? 'g'
            : x.state === 'offered' ? (x.overdue ? 'r' : 'y') : 'n'}">${esc(x.state)}</span></td>
          <td>${x.state === 'offered'
            ? `<button class="btn sm g" data-act="socAccept" data-id="${x.id}">Accept</button>`
            : ''}</td>
        </tr>`).join('');

        drawer('Shift handover', `${h.pending || 0} awaiting acceptance`, [
          ['Handovers', `<div class="note">Until the incoming shift accepts, the
             outgoing owner still owns every case in the handover. An expired
             handover changes nothing — it does not silently transfer.</div>
             <table><thead><tr><th>From → to</th><th>Summary</th><th>Cases</th>
             <th>State</th><th></th></tr></thead><tbody>${rows}</tbody></table>`]
        ]);
      },

      async socAccept(el, { api, toast, refresh, closeModal }) {
        try {
          const r = await api(`/v1/soc/handover/${el.dataset.id}/accept`,
            { method: 'POST', body: {} });
          toast('Handover accepted',
            `${r.cases_transferred} case(s) are now yours.`, 'ok');
        } catch (e) {
          if (e.status === 403) {
            toast('You cannot accept this',
              'A handover cannot be accepted by the person who offered it.', 'warn');
          } else if (e.status === 409) {
            toast('Handover expired',
              'Accountability stayed with the outgoing owner.', 'warn');
          } else throw e;
        }
        closeModal();
        await refresh();
      }
    }
  });
})();
