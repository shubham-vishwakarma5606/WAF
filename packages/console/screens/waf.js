/**
 * Web Application Firewall.
 *
 * The screen leads with the detect/enforce split, because that ratio is the
 * single most important fact about a WAF deployment and it is invisible in an
 * event list. An operator looking at "0 blocks today" needs to know instantly
 * whether that means the traffic was clean or the WAF is still learning.
 *
 * Would-blocks get equal billing with blocks for the same reason: in detect
 * mode they ARE the signal, and burying them makes the tuning period look like
 * an idle period.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, sevPill, ago, num, kpis, card, tbl } = S.ui;

  const modeTone = m => ({ enforce: 'r', detect: 'y', off: 'n' }[m] || 'n');

  S.register({
    id: 'waf',
    group: 'Defend',
    icon: '▧',
    label: 'WAF',
    title: ['Web Application Firewall', 'defend / application layer'],
    permission: 'waf.view',

    async load(api) {
      const [apps, events, rules, patches, health] = await Promise.all([
        api('/v1/waf/applications'),
        api('/v1/waf/events?limit=60').catch(() => ({ data: [], top_rules: [] })),
        api('/v1/waf/rules').catch(() => ({ data: [], detect: 0, enforcing: 0 })),
        api('/v1/waf/virtual-patches').catch(() => ({ data: [] })),
        api('/v1/waf/rule-health').catch(() => ({ data: [], unsafe_to_enforce: [] }))
      ]);
      return { apps, events, rules, patches, health };
    },

    render(st) {
      const apps = st.apps.data || [];
      const ev = st.events.data || [];
      const patches = st.patches.data || [];
      const blocks = ev.filter(e => e.action === 'block');
      const wouldBlocks = ev.filter(e => e.would_block);
      const expiring = st.patches.expiring_within_7_days ?? 0;

      const head = kpis([
        { label: 'Applications', value: apps.length,
          tone: st.apps.learning > 0 ? 'warn' : '',
          detail: `${st.apps.enforcing} enforcing · ${st.apps.learning} learning` },
        { label: 'Blocked', value: blocks.length,
          tone: blocks.length ? 'crit' : '',
          detail: 'requests actually stopped' },
        { label: 'Would have blocked', value: wouldBlocks.length,
          tone: wouldBlocks.length ? 'warn' : '',
          detail: 'detect mode — these went through' },
        { label: 'Virtual patches', value: patches.filter(p => !p.expired_at).length,
          tone: expiring ? 'warn' : '',
          detail: expiring ? `${expiring} expiring within 7 days` : 'all time-bounded' }
      ]);

      // The distinction that decides how to read every other number here.
      const modeNote = st.apps.learning > 0 ? `
        <div class="note warn"><b>${st.apps.learning} application(s) are in detect
        mode.</b> Their rules match and log but do not block. A low block count
        on those applications means the WAF is still learning, not that the
        traffic is clean — promote only once the would-block list looks right.</div>`
        : `<div class="note"><b>All applications are enforcing.</b> Blocked
        requests below were genuinely stopped.</div>`;

      const unsafe = st.health.unsafe_to_enforce || [];
      const tuningNote = unsafe.length ? `
        <div class="note warn"><b>${unsafe.length} rule(s) have a false-positive
        rate above 5%:</b> <span class="mono">${unsafe.map(esc).join(', ')}</span>.
        Tune or except these before promoting them to enforce.</div>` : '';

      const appRows = apps.map(a => `<tr>
        <td><b>${esc(a.name)}</b><br>
          <span class="dim mono" style="font-size:10.5px">${esc(a.hostname)}</span></td>
        <td><span class="pill ${modeTone(a.mode)}">${esc(a.mode)}</span></td>
        <td class="mono">${num(a.requests_total)}</td>
        <td class="mono ${Number(a.blocked_total) ? '' : 'dim'}">${num(a.blocked_total)}</td>
        <td class="mono ${Number(a.would_block_total) ? '' : 'dim'}">${num(a.would_block_total)}</td>
        <td class="mono ${Number(a.latency_p95_ms) >= 10 ? '' : 'dim'}">${
          a.latency_p95_ms != null ? Number(a.latency_p95_ms).toFixed(1) + ' ms' : '—'}</td>
        <td class="mono dim">${num(a.active_patches)}</td>
      </tr>`);

      const evRows = ev.slice(0, 40).map(e => `<tr>
        <td>${e.action === 'block'
          ? '<span class="pill r">blocked</span>'
          : e.would_block ? '<span class="pill y">would block</span>'
          : '<span class="pill g">allowed</span>'}</td>
        <td class="mono" style="font-size:10.5px">${esc(e.rule_ref || '—')}</td>
        <td style="font-size:11px">${esc(e.rule_name || '')}</td>
        <td class="mono" style="font-size:10px;word-break:break-all">${
          esc(String(e.uri).slice(0, 52))}</td>
        <td>${e.severity ? `<span class="pill ${sevPill(e.severity)}">${esc(e.severity)}</span>` : ''}</td>
        <td class="mono dim">${esc(e.owasp || '')}</td>
        <td class="mono dim">${ago(e.occurred_at)}</td>
      </tr>`);

      const patchRows = patches.map(p => `<tr>
        <td style="font-size:11.5px">${esc(String(p.description).slice(0, 54))}</td>
        <td class="mono">${esc(p.cve_id || '—')}</td>
        <td>${esc(p.owner_name || '—')}</td>
        <td style="font-size:10.5px">${esc(p.fix_reference)}</td>
        <td class="mono ${Number(p.days_remaining) <= 7 ? '' : 'dim'}">${
          p.expired_at ? 'expired' : `${p.days_remaining}d`}</td>
      </tr>`);

      const topRules = (st.events.top_rules || []).map(r =>
        `<span class="pill n">${esc(r.rule_ref)} · ${r.n}</span>`).join(' ');

      return `
      <div class="note"><b>Detect before enforce, always.</b> A WAF switched
      straight to enforce blocks something legitimate in its first week and gets
      turned off permanently. Rules ship in detect, prove themselves against
      real traffic, and are promoted deliberately — promotion is a four-eyes
      action.</div>
      ${head}
      ${modeNote}
      ${tuningNote}
      ${card('Protected applications', 'latency budget is 10 ms at p95',
        tbl(['Application', 'Mode', 'Requests', 'Blocked', 'Would block',
             'p95', 'Patches'], appRows, 'No applications protected.'))}
      ${card('Events', 'every block names the rule that made it',
        tbl(['Outcome', 'Rule', 'Name', 'Request', 'Severity', 'OWASP', 'When'],
            evRows, 'No requests inspected yet.'),
        `<span class="dim" style="font-size:10.5px">${
          st.rules.enforcing} enforcing · ${st.rules.detect} detecting</span>`)}
      ${topRules ? card('Most active rules', 'tuning starts here',
        `<div class="row">${topRules}</div>`) : ''}
      ${patchRows.length ? card('Virtual patches', 'each expires with the real fix',
        tbl(['What it blocks', 'CVE', 'Owner', 'Real fix', 'Expires'],
            patchRows, '')) : ''}`;
    },

    actions: {}
  });
})();
