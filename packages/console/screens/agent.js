/**
 * Agent Jobs.
 *
 * The bridge between "I clicked Scan" and "something happened on the host".
 * Nothing on this screen claims an action ran: a job moves queued →
 * dispatched → running → succeeded/failed only when the agent on the host
 * reports it, and the queue view says that plainly (AGT-BR-01).
 *
 * Remote uninstall is never a one-click action (AGT-BR-02). The button here
 * submits a justified request; the API answers 202 and parks it in
 * four-eyes approval until a different administrator agrees.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, statePill, ago, num, kpis, card, tbl } = S.ui;

  const jobPill = s => ({ queued: 'y', dispatched: 'b', running: 'b',
    succeeded: 'g', failed: 'r', cancelled: 'n' }[s] || 'n');
  const repPill = s => ({ clean: 'g', threats_found: 'r', partial: 'y',
    error: 'r' }[s] || 'n');

  S.register({
    id: 'agents',
    group: 'Operate',
    icon: '✚',
    label: 'Agent Jobs',
    title: ['Agent Jobs', 'operate / endpoint agent'],
    permission: 'agent.reports',

    async load(api) {
      const [jobs, reports, endpoints] = await Promise.all([
        api('/v1/agent/jobs/queue?limit=100').catch(e => {
          // a role with agent.reports sees this screen; the queue is that
          // permission's payload, so a 403 here belongs in the error panel
          throw e;
        }),
        api('/v1/agent/reports?limit=100').catch(() => ({ data: [] })),
        api('/v1/endpoints').catch(() => ({ data: [] }))
      ]);
      return { jobs: jobs.data || [], byState: jobs.by_state || {},
               reports: reports.data || [], endpoints: endpoints.data || [] };
    },

    render(st) {
      const j = st.jobs, r = st.reports, bs = st.byState;
      const active = j.filter(x => ['queued', 'dispatched', 'running'].includes(x.state));
      const failed = j.filter(x => x.state === 'failed');

      const head = kpis([
        { label: 'Active jobs', value: active.length,
          tone: active.length ? 'warn' : '',
          detail: `queued ${num(bs.queued)} · running ${num(bs.running)}` },
        { label: 'Failed jobs', value: failed.length,
          tone: failed.length ? 'crit' : 'ok',
          detail: failed.length ? 'inspect and re-queue' : 'nothing failing' },
        { label: 'Reports uploaded', value: r.length,
          detail: `${r.filter(x => x.status === 'threats_found').length} with findings` },
        { label: 'Hosts managed', value: st.endpoints.length,
          detail: 'agents enrolled in this tenant' }
      ]);

      const queue = card('Job queue', 'queued → dispatched → running → succeeded / failed',
        tbl(['When', 'Job', 'Host', 'State', 'Requested by', 'Attempts', ''],
          j.map(x => `<tr>
            <td class="mono dim">${ago(x.created_at)}</td>
            <td><span class="pill b">${esc(x.kind)}</span></td>
            <td><b>${esc(x.hostname || '—')}</b></td>
            <td><span class="pill ${jobPill(x.state)}">${esc(x.state)}</span></td>
            <td class="dim">${esc(x.requested_by_name || '—')}</td>
            <td class="mono dim">${x.attempts ?? 0}</td>
            <td>${x.state === 'failed'
                 ? `<button class="btn sm" data-act="ajRescan" data-host="${esc(x.hostname)}">Re-queue</button>` : ''}</td>
          </tr>`),
          'No agent jobs. Use “Scan host” below to queue the first one — an uninstall request also lands here, but only after four-eyes approval.'),
        `<button class="btn sm" data-act="ajRefresh">↻ Refresh</button>`);

      const reports = card('Agent reports', 'scan and inventory output uploaded by hosts',
        tbl(['When', 'Host', 'Kind', 'Status', 'Findings', 'Summary', ''],
          r.map(x => `<tr>
            <td class="mono dim">${ago(x.created_at)}</td>
            <td><b>${esc(x.hostname || '—')}</b></td>
            <td class="mono" style="font-size:10.5px">${esc(x.kind)}</td>
            <td><span class="pill ${repPill(x.status)}">${esc(x.status)}</span></td>
            <td class="mono">${num(x.findings)}</td>
            <td class="dim" style="font-size:11px">${esc((x.summary || '').slice(0, 60))}${(x.summary || '').length > 60 ? '…' : ''}</td>
            <td><button class="btn sm" data-act="ajReport" data-id="${esc(x.id)}">Open</button></td>
          </tr>`),
          'No reports yet. A completed scan or inventory job uploads its report here.'));

      const hostRows = st.endpoints.map(h => `<tr>
        <td><b>${esc(h.hostname)}</b></td>
        <td class="dim">${esc(h.os_version || h.os_family || '—')}</td>
        <td><span class="pill ${statePill(h.effective_state)}">${esc(h.effective_state || '—')}</span></td>
        <td class="mono dim">${(() => { const lj = j.find(x => x.hostname === h.hostname);
          return lj ? `${lj.kind} · ${lj.state} · ${ago(lj.created_at)}` : 'never'; })()}</td>
        <td><div class="row" style="gap:4px;flex-wrap:nowrap">
          <button class="btn sm" data-act="ajScan" data-host="${esc(h.hostname)}">Scan</button>
          <button class="btn sm d" data-act="ajUninstall" data-host="${esc(h.hostname)}">Uninstall…</button>
        </div></td>
      </tr>`);

      const hosts = card('Per-host operations', 'agent.scan · agent.uninstall (four-eyes)',
        tbl(['Host', 'OS', 'State', 'Last job', 'Actions'],
          hostRows,
          'No hosts enrolled. Enroll an agent before dispatching work.'));

      return `
      <div class="note"><b>Jobs are orders, not outcomes.</b> This screen never
      says a host was scanned because you asked — it says the job was queued,
      and separately that the agent reported back. Uninstall is a critical
      permission: the request goes to four-eyes approval first, and the
      requester cannot be the approver.</div>
      ${head}
      ${queue}
      ${reports}
      ${hosts}`;
    },

    actions: {
      ajRefresh: async (el, ctx) => { await ctx.refresh(); },

      ajScan: async (el, ctx) => {
        const hostname = el.dataset.host;
        const kind = await ctx.ask.text('Scan kind', {
          title: 'Scan host — ' + hostname, ok: 'Queue scan',
          options: ['quick', 'full', 'custom'], value: 'quick',
          help: 'Queued, not executed yet: the agent picks the job up on its next poll.'
        });
        if (!kind) return;
        let path;
        if (kind === 'custom') {
          path = await ctx.ask.text('Path to scan', { title: 'Custom scan',
            ok: 'Queue scan', required: true,
            placeholder: 'C:\\Users\\Public\\Downloads' });
          if (!path) return;
        }
        await ctx.api('/v1/agent/scan', { method: 'POST', body: { hostname, kind, path } });
        ctx.toast('Scan queued', `${hostname} · ${kind}`, 'ok');
        await ctx.refresh();
      },

      ajRescan: async (el, ctx) => {
        const hostname = el.dataset.host;
        await ctx.api('/v1/agent/scan', { method: 'POST', body: { hostname, kind: 'quick' } });
        ctx.toast('Scan re-queued', hostname, 'ok');
        await ctx.refresh();
      },

      ajUninstall: async (el, ctx) => {
        const hostname = el.dataset.host;
        const why = await ctx.ask.text(
          'Justification (required — this is a four-eyes action)', {
            title: 'Remote uninstall — ' + hostname, ok: 'Request approval',
            danger: true, required: true,
            help: 'agent.uninstall is critical: the API answers 202 and a different '
                + 'administrator must approve before the job is dispatched.'
          });
        if (!why) return;
        const r = await ctx.api('/v1/agent/uninstall', { method: 'POST',
          body: { hostname, justification: why } });
        if (r.queued === 'approval')
          ctx.toast('Approval queued', 'Nothing is dispatched until a second administrator approves', 'warn');
        else
          ctx.toast('Uninstall dispatched', hostname, 'err');
        await ctx.refresh();
      },

      ajReport: async (el, ctx) => {
        const id = el.dataset.id;
        const rep = await ctx.api('/v1/agent/reports/' + encodeURIComponent(id));
        const findings = Array.isArray(rep.findings) ? rep.findings : [];
        ctx.drawer(
          'Agent report — ' + (rep.hostname || '—'),
          `${rep.kind} · ${rep.status} · ${findings.length} finding(s)`, [
          ['Summary', `<div class="kv">
            <div class="k">Host</div><div>${esc(rep.hostname || '—')}</div>
            <div class="k">Kind</div><div><span class="pill b">${esc(rep.kind)}</span></div>
            <div class="k">Engine</div><div class="mono">${esc(rep.engine || '—')}</div>
            <div class="k">Status</div><div><span class="pill ${repPill(rep.status)}">${esc(rep.status)}</span></div>
            <div class="k">Findings</div><div class="mono">${findings.length}</div>
            <div class="k">Job</div><div class="mono dim">${esc(rep.job_id || '—')}</div>
            <div class="k">Summary</div><div>${esc(rep.summary || '—')}</div></div>`],
          ['Findings', findings.length
            ? `<table><thead><tr><th>Path</th><th>Detection</th><th>Severity</th></tr></thead><tbody>
               ${findings.map(f => `<tr>
                 <td class="mono" style="font-size:10.5px">${esc(f.path || '—')}</td>
                 <td>${esc(f.rule || f.detection || f.name || '—')}</td>
                 <td><span class="pill ${esc(f.severity) === 'high' || f.severity === 'critical' ? 'r' : f.severity === 'medium' ? 'y' : 'n'}">${esc(f.severity || '—')}</span></td>
               </tr>`).join('')}</tbody></table>`
            : '<div class="empty">Clean — no findings recorded.</div>']
        ]);
      }
    }
  });
})();
