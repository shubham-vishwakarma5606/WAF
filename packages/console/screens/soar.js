/**
 * SOAR — playbooks, executions and approvals.
 *
 * The largest single screen in the platform (24 operations). Three things carry
 * their weight here:
 *
 *   - SOR-BR-02: an execution runs the version it launched with. The run list
 *     therefore shows the pinned version, not the playbook's current one.
 *   - SOR-BR-03: dry-run is the safe default in the UI. The live button is the
 *     one you have to reach for.
 *   - A paused execution is not a failed one. `waiting_approval` gets its own
 *     visual treatment, because an operator scanning a list of runs must see
 *     instantly which ones are blocked on a human.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, statePill, ago, num, kpis, card, tbl } = S.ui;

  const execTone = s => ({
    succeeded: 'g', failed: 'r', halted: 'r',
    waiting_approval: 'y', running: 'y', queued: 'n', cancelled: 'n'
  }[s] || 'n');

  S.register({
    id: 'soar',
    group: 'Defend',
    icon: '⚡',
    label: 'SOAR Playbooks',
    title: ['SOAR Playbooks', 'defend / automation'],
    permission: 'soar.view',

    async load(api) {
      const [playbooks, executions, approvals, metrics] = await Promise.all([
        api('/v1/soar/playbooks'),
        api('/v1/soar/executions?limit=50'),
        api('/v1/soar/approvals?state=pending').catch(() => ({ data: [] })),
        api('/v1/soar/metrics?days=30').catch(() => null)
      ]);
      return { playbooks: playbooks.data || [], executions: executions.data || [],
               approvals: approvals.data || [], metrics };
    },

    render(st) {
      const pb = st.playbooks;
      const ex = st.executions;
      const ap = st.approvals;
      const m = st.metrics;
      const waiting = ex.filter(e => e.state === 'waiting_approval');

      const head = kpis([
        { label: 'Playbooks', value: pb.length,
          detail: `${pb.filter(p => p.state === 'enabled').length} enabled` },
        { label: 'Awaiting approval', value: ap.length,
          tone: ap.length ? 'warn' : '',
          detail: ap.length ? 'executions paused on a human' : 'nothing blocked' },
        { label: 'Success rate', value: m?.success_rate != null
            ? `${Number(m.success_rate).toFixed(1)}%` : '—',
          tone: m?.success_rate >= 95 ? 'ok' : m?.success_rate != null ? 'warn' : '',
          detail: 'live runs, 30 days' },
        { label: 'Time saved', value: m?.manual_minutes_saved
            ? `${Math.round(Number(m.manual_minutes_saved) / 60)}h` : '—',
          detail: 'estimated against manual baseline' }
      ]);

      // Approvals block real work. They come first.
      const apRows = ap.map(a => `<tr>
        <td style="font-size:11.5px"><b>${esc(a.playbook_name)}</b><br>
          <span class="dim mono" style="font-size:10.5px">step ${esc(a.step_id)} · ${esc(a.action_key)}</span></td>
        <td style="font-size:11px">${esc(a.prompt)}</td>
        <td class="mono ${a.overdue ? '' : 'dim'}">${
          a.overdue ? 'overdue' : (a.minutes_left != null ? a.minutes_left + 'm left' : '—')}</td>
        <td><div class="row" style="gap:5px;flex-wrap:nowrap">
          <button class="btn sm g" data-act="soarApprove" data-id="${a.id}" data-ok="1">Approve</button>
          <button class="btn sm d" data-act="soarApprove" data-id="${a.id}" data-ok="0">Reject</button>
        </div></td>
      </tr>`);

      const pbRows = pb.map(p => `<tr class="clk" data-act="soarOpen" data-id="${p.id}">
        <td><b>${esc(p.name)}</b><br>
          <span class="dim" style="font-size:10.5px">${esc((p.description || '').slice(0, 70))}</span></td>
        <td><span class="pill ${p.state === 'enabled' ? 'g' : p.state === 'testing' ? 'y' : 'n'}">${
          esc(p.state)}</span></td>
        <td class="mono">v${p.current_version}</td>
        <td class="mono">${num(p.steps)}</td>
        <td class="mono">${esc(p.trigger_on)}</td>
        <td class="mono dim">${p.last_run_at ? ago(p.last_run_at) : 'never'}</td>
      </tr>`);

      const exRows = ex.slice(0, 25).map(e => `<tr class="clk" data-act="soarExec" data-id="${e.id}">
        <td style="font-size:11.5px">${esc(e.playbook_name)}</td>
        <td class="mono dim">v${e.version}</td>
        <td><span class="pill ${execTone(e.state)}">${esc(e.state.replace('_', ' '))}</span></td>
        <td>${e.dry_run ? '<span class="pill n">dry run</span>' : '<span class="pill y">live</span>'}</td>
        <td class="mono">${e.steps_done ?? 0}/${e.steps_total ?? 0}</td>
        <td class="mono dim">${e.duration_ms != null ? e.duration_ms + 'ms' : '—'}</td>
        <td class="mono dim">${ago(e.started_at)}</td>
      </tr>`);

      return `
      <div class="note"><b>Automation carries the same accountability as a person.</b>
      Every automated action is audited with the playbook as actor and the
      triggering human attached. Destructive, irreversible steps pause for a
      second pair of eyes — a paused run has not failed, it is waiting.</div>
      ${head}
      ${ap.length ? card('Awaiting your approval',
        'these executions are paused and will expire if not actioned',
        tbl(['Playbook / step', 'Prompt', 'Deadline', 'Decision'], apRows, '')) : ''}
      ${waiting.length && !ap.length ? `<div class="note warn">
        ${waiting.length} execution(s) are paused awaiting approval, but none are
        assigned to you — you cannot approve a step you triggered yourself.</div>` : ''}
      ${card('Playbooks', 'a new version returns a playbook to testing',
        tbl(['Playbook', 'State', 'Version', 'Steps', 'Trigger', 'Last run'],
            pbRows, 'No playbooks defined.'))}
      ${card('Recent executions', 'version shown is the one the run is pinned to',
        tbl(['Playbook', 'Ran on', 'State', 'Mode', 'Steps', 'Duration', 'When'],
            exRows, 'Nothing has run yet.'))}`;
    },

    actions: {
      async soarOpen(el, { api, drawer, esc }) {
        const p = await api(`/v1/soar/playbooks/${el.dataset.id}`);

        const steps = (p.definition || []).map((s, i) => `
          <div class="cr ${s.approval?.required ? 'win' : ''}">
            <span class="sc">${i + 1}. ${esc(s.id)}</span>
            <span class="vl mono">${esc(s.action)}</span>
            <span class="nt">${s.approval?.required
              ? `⚖ approval · ${s.approval.timeout_minutes}m`
              : ''}</span></div>`).join('');

        const vers = (p.versions || []).map(v => `<tr>
          <td class="mono">v${v.version}</td>
          <td class="mono">${num(v.steps)}</td>
          <td style="font-size:11px">${esc(v.notes || '')}</td>
          <td class="mono dim">${esc(String(v.published_at).slice(0, 16))}</td>
        </tr>`).join('');

        drawer(p.name, `${p.state} · v${p.current_version} · ${p.trigger_on}`, [
          ['Steps', `<div class="note">Steps marked ⚖ pause for a second approver.
             A destructive, irreversible action cannot be saved without one.</div>
             <div class="chain">${steps}</div>`],
          ['Versions', `<div class="note">SOR-BR-02: a running execution stays on
             the version it started with, even if a new one is published
             mid-run.</div><table><thead><tr><th>Version</th><th>Steps</th>
             <th>Notes</th><th>Published</th></tr></thead><tbody>${vers}</tbody></table>`],
          ['Runs', (p.executions || []).length
            ? `<table><thead><tr><th>Version</th><th>State</th><th>Mode</th>
               <th>When</th></tr></thead><tbody>${p.executions.map(e => `<tr>
                 <td class="mono">v${e.version}</td>
                 <td><span class="pill ${e.state === 'succeeded' ? 'g' : e.state === 'failed' ? 'r' : 'y'}">${esc(e.state)}</span></td>
                 <td>${e.dry_run ? 'dry run' : 'live'}</td>
                 <td class="mono dim">${esc(String(e.started_at).slice(0, 16))}</td>
               </tr>`).join('')}</tbody></table>`
            : '<div class="dim" style="font-size:11.5px">Never executed.</div>']
        ], [
          { label: 'Dry run', cls: 'g', act: 'soarRun', data: { id: p.id, dry: '1' } },
          { label: 'Run live', cls: 'd', act: 'soarRun', data: { id: p.id, dry: '0' } }
        ]);
      },

      /**
       * SOR-BR-03. A dry run resolves every step and calls no handler. The
       * planned-action list is the whole point, so it is shown rather than
       * summarised into a count.
       */
      async soarRun(el, { api, toast, refresh, closeModal, ask }) {
        const dry = el.dataset.dry === '1';
        if (!dry && !await ask.confirm('Run this playbook for real?',
          { title: 'Execute playbook', ok: 'Run for real', danger: true,
            help: 'Steps will take effect immediately. Destructive steps will pause '
                + 'for approval, but everything before them will already have run.' })) return;

        const r = await api(`/v1/soar/playbooks/${el.dataset.id}/execute`, {
          method: 'POST', body: { dry_run: dry }, allow202: true });

        if (r.state === 'waiting_approval') {
          toast('Paused for approval',
            `Stopped at step "${r.awaiting_approval?.step_id}" — nothing further has run.`, 'warn');
        } else if (r.state === 'failed' || r.failure) {
          toast('Execution failed',
            `${r.failure?.code}: ${r.failure?.message ?? ''}`, 'warn');
        } else if (dry) {
          toast('Dry run complete — nothing changed',
            `${(r.planned || []).length} steps planned, no side effects.`, 'ok');
        } else {
          toast('Execution complete', `${(r.steps || []).length} steps applied.`, 'ok');
        }
        closeModal();
        await refresh();
      },

      async soarExec(el, { api, drawer, esc }) {
        const e = await api(`/v1/soar/executions/${el.dataset.id}`);

        const steps = (e.steps || []).map(s => `<tr>
          <td class="mono">${s.step_index + 1}</td>
          <td class="mono">${esc(s.step_id)}</td>
          <td class="mono" style="font-size:10.5px">${esc(s.action_key)}</td>
          <td><span class="pill ${s.state === 'succeeded' ? 'g'
            : s.state === 'failed' || s.state === 'timed_out' ? 'r'
            : s.state === 'awaiting_approval' ? 'y' : 'n'}">${esc(s.state.replace('_', ' '))}</span></td>
          <td class="mono dim">${s.duration_ms != null ? s.duration_ms + 'ms' : '—'}</td>
          <td style="font-size:10.5px;word-break:break-all">${
            esc(s.error || JSON.stringify(s.output || {}).slice(0, 70))}</td>
        </tr>`).join('');

        const tabs = [
          ['Timeline', `<div class="note">Ran on <b>version ${e.ran_on_version}</b>${
            e.dry_run ? ' as a <b>dry run</b> — no handler was called' : ''}.</div>
            <table><thead><tr><th>#</th><th>Step</th><th>Action</th><th>State</th>
            <th>Took</th><th>Result</th></tr></thead><tbody>${steps}</tbody></table>`]
        ];

        // SOR-BR-05: a failure has to say where it stopped and what to do.
        if (e.state === 'failed' || e.state === 'halted') {
          tabs.push(['Failure', `<div class="note crit"><b>${esc(e.halt_reason || 'failed')}</b><br>
            ${esc(e.error || '')}</div>
            <div class="sec">Remediation</div>
            <div style="font-size:11.5px">${esc(e.remediation || 'None recorded.')}</div>`]);
        }
        if ((e.approvals || []).length) {
          tabs.push(['Approvals', `<table><thead><tr><th>Step</th><th>State</th>
            <th>Decided by</th><th>Note</th></tr></thead><tbody>
            ${e.approvals.map(a => `<tr><td class="mono">${esc(a.step_id)}</td>
              <td><span class="pill ${a.state === 'approved' ? 'g' : a.state === 'expired' ? 'r' : 'y'}">${esc(a.state)}</span></td>
              <td>${esc(a.decided_by_name || '—')}</td>
              <td style="font-size:11px">${esc(a.note || '')}</td></tr>`).join('')}
            </tbody></table>`]);
        }

        drawer(e.playbook_name, `${e.state.replace('_', ' ')} · v${e.ran_on_version}${
          e.dry_run ? ' · dry run' : ''}`, tabs);
      },

      /** Separation of duties: the trigger-er cannot approve their own step. */
      async soarApprove(el, { api, toast, refresh, ask }) {
        const ok = el.dataset.ok === '1';
        const note = await ask.text(
          ok ? 'Approval note' : 'Why are you rejecting this?',
          { title: ok ? 'Approve step' : 'Reject step', ok: ok ? 'Approve' : 'Reject',
            danger: !ok, required: !ok,
            placeholder: ok ? 'optional' : '',
            help: ok ? 'Execution resumes from this step.'
                     : 'Remaining steps will not run.' });
        if (!ok && !note) return;
        if (note === null) return;
        try {
          const r = await api(`/v1/soar/approvals/${el.dataset.id}/approve`,
            { method: 'POST', body: { approve: ok, note: note || undefined } });
          toast(ok ? 'Approved — execution resumed' : 'Rejected — execution halted',
            ok ? `now ${r.execution_state}` : 'Remaining steps were not run.',
            ok ? 'ok' : 'warn');
        } catch (e) {
          if (e.status === 403) {
            toast('You cannot approve this',
              'The principal who triggered an execution may not approve its own step.', 'warn');
          } else throw e;
        }
        await refresh();
      }
    }
  });
})();
