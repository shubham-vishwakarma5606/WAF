/**
 * Agent Fleet — every machine with the CITADEL agent installed.
 *
 * ── Why this screen exists ────────────────────────────────────────────────
 *
 * There was no answer to "which machines have we actually deployed to?".
 * Endpoint Security answered "are they protected?", which is a different
 * question and, worse, one that quietly excluded the machines that had not yet
 * reported. An agent could enrol successfully and never appear anywhere in the
 * product. See migration 20260729002600_fleet.sql for the defect and the fix.
 *
 * ── What this screen refuses to do ────────────────────────────────────────
 *
 * It will not show a machine as healthy because a column says so. Connectivity
 * is derived from heartbeat age. A host recorded as 'healthy' that last spoke
 * two days ago is unreachable, and the difference matters: one needs
 * investigating, the other needs someone to walk to a desk.
 *
 * The four states worth naming, in the order the list sorts them:
 *
 *   never_reported   enrolled, never sent a heartbeat — a broken install
 *   unreachable      was reporting, now silent >24h — the agent or the box died
 *   awaiting_report  heartbeating but no protection state yet — mid-rollout
 *   stale            overdue but <24h — usually a laptop that is asleep
 *
 * "Healthy" sorts last, because a healthy machine is the one thing on this
 * screen nobody needs to look at.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, ago, num, arr, kpis, card, tbl } = S.ui;

  /* Monochrome marks rather than emoji: the macOS entry was empty, and a
     colour emoji penguin next to a line-drawn window is visually incoherent. */
  const OS_ICON = { windows: '⊞', linux: '△', macos: '◉', unknown: '·' };

  /* Status pill styling AND a glyph, because colour alone is not a channel
     (see ACCESSIBILITY.md). `.pill.noglyph` opts out of the severity glyphs
     the stylesheet adds, since these are states rather than severities. */
  const STATUS = {
    never_reported:  ['r', 'never reported'],
    unreachable:     ['r', 'unreachable'],
    at_risk:         ['r', 'at risk'],
    isolated:        ['p', 'isolated'],
    awaiting_report: ['y', 'awaiting report'],
    disabled:        ['n', 'retired'],
    stale:           ['y', 'stale'],
    degraded:        ['y', 'degraded'],
    healthy:         ['g', 'healthy']
  };
  const statusPill = (s) => {
    const [tone, label] = STATUS[s] || ['n', s || 'unknown'];
    return `<span class="pill ${tone}">${esc(label)}</span>`;
  };

  const CONN = {
    online:         ['g', 'online'],
    stale:          ['y', 'stale'],
    offline:        ['r', 'offline'],
    never_reported: ['r', 'never']
  };
  const connPill = (c) => {
    const [tone, label] = CONN[c] || ['n', c || '—'];
    return `<span class="pill ${tone}">${esc(label)}</span>`;
  };

  /** A capability the agent reported, or an honest blank. */
  const cap = (on, label) => on
    ? `<span class="pill g">${esc(label)}</span>`
    : `<span class="pill n">${esc(label)} off</span>`;

  S.register({
    id: 'fleet',
    group: 'Operate',
    icon: '⌗',
    label: 'Agent Fleet',
    title: ['Agent Fleet', 'operate / deployed agents'],
    permission: 'fleet.view',

    async load(api) {
      const [fleet, summary, versions] = await Promise.all([
        api('/v1/fleet'),
        api('/v1/fleet/summary').catch(() => null),
        api('/v1/fleet/versions').catch(() => null)
      ]);
      return { fleet, summary, versions };
    },

    render(st) {
      const rows = st.fleet.data || [];
      const s = st.summary || {};
      const vers = st.versions?.data || [];

      const needsAttention = rows.filter(r =>
        ['never_reported', 'unreachable', 'at_risk', 'awaiting_report'].includes(r.fleet_status));

      const head = kpis([
        { label: 'Agents deployed', value: num(s.total ?? rows.length),
          detail: `${num(s.windows ?? 0)} Windows · ${num(s.linux ?? 0)} Linux · ${num(s.macos ?? 0)} macOS` },
        { label: 'Online now', value: num(s.online ?? 0),
          tone: Number(s.online) === Number(s.total) ? 'ok' : '',
          detail: 'heartbeat within 15 minutes' },
        { label: 'Not reporting', value: num((s.offline ?? 0) + (s.never_reported ?? 0)),
          tone: ((s.offline ?? 0) + (s.never_reported ?? 0)) > 0 ? 'crit' : 'ok',
          detail: `${num(s.never_reported ?? 0)} never spoke · ${num(s.offline ?? 0)} went silent` },
        { label: 'Agent versions', value: num(s.agent_versions ?? 0),
          tone: Number(s.agent_versions) > 1 ? 'warn' : 'ok',
          detail: Number(s.agent_versions) > 1
            ? `oldest ${esc(s.oldest_agent || '—')} — upgrade backlog`
            : 'the whole fleet is on one build' }
      ]);

      /* An agent that enrolled and never reported is a failed install that
         looks like a success. It is the single most useful thing this screen
         surfaces, so it gets said in words rather than left in a table. */
      const never = rows.filter(r => r.fleet_status === 'never_reported');
      const silent = rows.filter(r => r.fleet_status === 'unreachable');
      const waiting = rows.filter(r => r.fleet_status === 'awaiting_report');

      const alerts = [
        never.length ? `<div class="note crit"><b>${never.length} agent(s) enrolled but
          never sent a heartbeat.</b> The installer completed and the agent
          registered, then nothing. That is a broken deployment, not a quiet
          machine: ${never.map(r => `<span class="mono">${esc(r.hostname)}</span>`).join(', ')}.</div>` : '',
        silent.length ? `<div class="note crit"><b>${silent.length} agent(s) stopped
          reporting more than 24 hours ago.</b> They were healthy and now are
          not answering — the box is off, the network changed, or the agent was
          stopped: ${silent.map(r => `<span class="mono">${esc(r.hostname)}</span>`).join(', ')}.</div>` : '',
        waiting.length ? `<div class="note warn"><b>${waiting.length} agent(s) are
          heartbeating but have not reported protection state yet.</b> Normal
          for a few minutes after install; investigate if it persists.</div>` : ''
      ].filter(Boolean).join('');

      const body = rows.map(r => `<tr class="clk" data-act="fleetOpen" data-id="${esc(r.host_id)}">
        <td><b>${esc(r.hostname)}</b><br>
          <span class="dim mono" style="font-size:10.5px">${
            esc(OS_ICON[r.os_family] || '')} ${esc(r.os_family)} ${esc(r.os_version || '')}${
            r.distro ? ' · ' + esc(r.distro) : ''}</span></td>
        <td>${statusPill(r.fleet_status)}</td>
        <td>${connPill(r.connectivity)}</td>
        <td class="mono dim" style="font-size:10.5px">${
          r.last_heartbeat ? esc(ago(r.last_heartbeat)) : '<span class="pill r">never</span>'}</td>
        <td class="mono">${esc(r.agent_version || '—')}</td>
        <td>${esc(r.pool || '—')}</td>
        <td class="mono">${esc(r.arch || '—')}</td>
        <td>${r.detections_7d > 0
          ? `<span class="pill y">${num(r.detections_7d)}</span>`
          : '<span class="dim">0</span>'}</td>
      </tr>`);

      const verRows = vers.map(v => `<tr>
        <td class="mono"><b>${esc(v.agent_version)}</b></td>
        <td>${num(v.hosts)}</td>
        <td>${num(v.online)}</td>
        <td style="font-size:10.5px">${esc((arr(v.platforms) || []).join(', '))}</td>
      </tr>`);

      return `
      <div class="note"><b>Every machine with the agent installed appears here
      the moment it enrols</b> — before it reports protection state, and
      whether or not it is currently reachable. Endpoint Security answers
      "are these protected?"; this answers "what have we actually got?".
      Connectivity is derived from the last heartbeat, never read from a
      status column.</div>
      ${head}
      ${alerts}
      ${card(`Deployed agents${needsAttention.length
          ? ` — ${needsAttention.length} need attention` : ''}`,
        'sorted by what needs looking at, not alphabetically',
        tbl(['Host', 'Status', 'Link', 'Last heartbeat', 'Agent', 'Pool', 'Arch', 'Det 7d'],
            body, 'No agents enrolled. Install one and it will appear here.'))}
      ${verRows.length ? card('Agent versions', 'an upgrade backlog is invisible in a flat list',
        tbl(['Version', 'Hosts', 'Online', 'Platforms'], verRows, '')) : ''}`;
    },

    actions: {
      async fleetOpen(el, { api, drawer, esc }) {
        const d = await api(`/v1/fleet/${el.dataset.id}`);

        const jobs = (d.recent_jobs || []).map(j => `<tr>
          <td class="mono">${esc(j.operation)}</td>
          <td><span class="pill ${j.state === 'succeeded' ? 'g'
            : j.state === 'failed' ? 'r' : 'y'}">${esc(j.state)}</span></td>
          <td class="mono dim" style="font-size:10.5px">${esc(String(j.created_at).slice(0, 16))}</td>
          <td style="font-size:10.5px">${esc(j.last_error || '')}</td>
        </tr>`).join('');

        const scans = (d.recent_scans || []).map(x => `<tr>
          <td>${esc(x.kind)}</td>
          <td><span class="pill ${x.state === 'completed' ? 'g' : 'y'}">${esc(x.state)}</span></td>
          <td class="mono">${x.files_scanned == null ? '—' : num(x.files_scanned)}</td>
          <td>${x.threats_found > 0
            ? `<span class="pill r">${num(x.threats_found)}</span>` : '0'}</td>
          <td class="mono dim" style="font-size:10.5px">${
            x.started_at ? esc(String(x.started_at).slice(0, 16)) : '—'}</td>
        </tr>`).join('');

        const events = (d.recent_events || []).map(e => `<tr>
          <td class="mono" style="font-size:10.5px">${esc(e.action)}</td>
          <td><span class="pill ${e.outcome === 'success' ? 'g' : 'r'}">${esc(e.outcome)}</span></td>
          <td class="mono dim" style="font-size:10.5px">${esc(String(e.occurred_at).slice(0, 16))}</td>
        </tr>`).join('');

        /* Say plainly what the machine's silence means, rather than leaving an
           operator to work out what "offline" implies for their next step. */
        const verdict = {
          never_reported: ['crit', 'This agent enrolled and has never sent a heartbeat. '
            + 'The install registered but the service is not running, or it cannot '
            + 'reach the API. Check the agent service and outbound connectivity.'],
          unreachable: ['crit', 'This agent was reporting and stopped more than 24 hours '
            + 'ago. Nothing here is current — treat the protection state below as '
            + 'the last known good, not as the truth.'],
          awaiting_report: ['warn', 'Heartbeating, but it has not reported protection '
            + 'state yet. Normal in the minutes after an install.'],
          stale: ['warn', 'Overdue for a heartbeat but seen within the last day. '
            + 'Usually a laptop that is asleep.'],
          isolated: ['warn', 'Network-isolated by a responder. The management channel '
            + 'still works, so this machine can be investigated and released.'],
          at_risk: ['crit', 'Reporting, and reporting that it is not protected.']
        }[d.fleet_status];

        const tabs = [
          ['Machine', `
            ${verdict ? `<div class="note ${verdict[0]}">${esc(verdict[1])}</div>` : ''}
            <div class="kv">
              <div class="k">Hostname</div><div><b>${esc(d.hostname)}</b></div>
              <div class="k">FQDN</div><div class="mono">${esc(d.fqdn || '—')}</div>
              <div class="k">Platform</div><div>${esc(d.os_family)} ${esc(d.os_version || '')}${
                d.distro ? ' · ' + esc(d.distro) : ''}</div>
              <div class="k">Kernel</div><div class="mono">${esc(d.kernel || '—')}</div>
              <div class="k">Architecture</div><div class="mono">${esc(d.arch || '—')}</div>
              <div class="k">Agent version</div><div class="mono">${esc(d.agent_version || '—')}</div>
              <div class="k">Pool</div><div>${esc(d.pool || 'unassigned')}</div>
              <div class="k">Enrolled</div><div>${esc(String(d.enrolled_at).slice(0, 16))}</div>
              <div class="k">Last heartbeat</div><div>${d.last_heartbeat
                ? `${esc(ago(d.last_heartbeat))} <span class="dim">(${
                    num(d.minutes_since_heartbeat)} min)</span>`
                : '<span class="pill r">never</span>'}</div>
              <div class="k">Connectivity</div><div>${connPill(d.connectivity)}</div>
              <div class="k">Status</div><div>${statusPill(d.fleet_status)}</div>
            </div>`],

          ['Protection', `
            ${d.has_reported ? '' : `<div class="note warn">This agent has not reported
              protection state. Everything below is the default, not a measurement.</div>`}
            <div class="sec">Engines the agent reports running</div>
            <div class="row">
              ${cap(d.realtime_active, 'real-time')}
              ${cap(d.behavioral_active, 'behavioural')}
              ${cap(d.ml_active, 'ML')}
              ${cap(d.selfprotect_active, 'self-protection')}
            </div>
            <div class="kv" style="margin-top:12px">
              <div class="k">Policy</div><div>${esc(d.policy_name || 'none assigned')}</div>
              <div class="k">Signatures</div><div class="mono">${esc(d.signature_version || '—')}</div>
              <div class="k">Model</div><div class="mono">${esc(d.model_version || '—')}</div>
              <div class="k">Engine</div><div class="mono">${esc(d.engine_version || '—')}</div>
              <div class="k">Detections 7d</div><div>${num(d.detections_7d)}</div>
              <div class="k">Quarantined</div><div>${num(d.quarantine_count)}</div>
              <div class="k">Tamper attempts</div><div>${d.tamper_attempts > 0
                ? `<span class="pill r">${num(d.tamper_attempts)}</span>` : '0'}</div>
              <div class="k">Isolated</div><div>${d.isolated
                ? '<span class="pill p">yes</span>' : 'no'}</div>
              <div class="k">Last scan</div><div>${d.last_scan_at
                ? esc(String(d.last_scan_at).slice(0, 16)) : 'never'}</div>
            </div>`],

          ['Activity', `
            <div class="sec">Provisioning jobs</div>
            ${jobs ? `<table><thead><tr><th>Operation</th><th>State</th><th>Created</th>
              <th>Error</th></tr></thead><tbody>${jobs}</tbody></table>`
              : '<div class="dim">No jobs dispatched to this host.</div>'}
            <div class="sec">Scans</div>
            ${scans ? `<table><thead><tr><th>Kind</th><th>State</th><th>Files</th>
              <th>Threats</th><th>Started</th></tr></thead><tbody>${scans}</tbody></table>`
              : '<div class="dim">No scans recorded.</div>'}
            <div class="sec">Audit trail</div>
            ${events ? `<table><thead><tr><th>Action</th><th>Outcome</th>
              <th>When</th></tr></thead><tbody>${events}</tbody></table>`
              : '<div class="dim">No audit events reference this host.</div>'}`],

          ['Retire', `
            <div class="note crit"><b>Retiring a host revokes its agent.</b>
            It is a four-eyes action: a second approver must authorise it before
            anything happens. The host record and its full audit history are
            preserved — a machine that was compromised and then decommissioned
            is exactly the one an investigator comes back for.</div>
            <div class="row" style="margin-top:12px">
              <button class="btn d" data-act="fleetRetire"
                      data-id="${esc(d.host_id)}" data-name="${esc(d.hostname)}">
                Retire ${esc(d.hostname)}</button>
            </div>`]
        ];

        drawer(d.hostname,
          `${d.os_family} ${d.os_version || ''} · agent ${d.agent_version || '—'} · ${d.connectivity}`,
          tabs);
      },

      async fleetRetire(el, { api, toast, refresh, closeModal, ask }) {
        const why = await ask.text('Justification', {
          title: `Retire ${el.dataset.name}`, ok: 'Request retirement',
          danger: true, required: true,
          help: 'Revokes the agent. Requires a second approver. '
              + 'The host record and audit history are preserved.'
        });
        if (!why) return;

        const r = await api(`/v1/fleet/${el.dataset.id}/retire`, {
          method: 'POST', body: { justification: why }, allow202: true
        });

        // A 202 means nothing happened yet. Reporting it as success would be a
        // lie the operator acts on.
        if (r.queued_for_approval) {
          toast('Queued for approval',
            'Nothing has been retired yet — a second approver must authorise it.', 'warn');
        } else {
          toast('Host retired', `${el.dataset.name} · agent revoked`, 'warn');
        }
        closeModal();
        await refresh();
      }
    }
  });
})();
