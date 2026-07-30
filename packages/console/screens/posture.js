/**
 * Patch and Vulnerability posture — two screens sharing one file.
 *
 * They are separate screens because they answer different questions, but they
 * share enough helpers that splitting the file would duplicate more than it
 * clarifies.
 *
 * The judgement that shapes the vulnerability screen: CVSS is not risk. The
 * platform's own risk score already fuses exploit availability, CISA KEV
 * listing and asset criticality — and the Phase 2 seed proves the point, with
 * a CVSS 8.8 exploited-in-the-wild CVE outranking a CVSS 9.8 that nobody is
 * using. The screen therefore sorts and leads on risk score, and shows CVSS as
 * a secondary column, because an analyst who patches by CVSS descending is
 * working the wrong queue.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, sevPill, statePill, ago, num, arr, kpis, card, tbl } = S.ui;

  const riskTone = n => Number(n) >= 80 ? 'r' : Number(n) >= 50 ? 'y' : 'n';

  /* ══════════════════════════════════════════════════════════════ PATCH ══ */

  S.register({
    id: 'patches',
    group: 'Operate',
    icon: '⊞',
    label: 'Patch Management',
    title: ['Patch Management', 'operate / patch posture'],
    permission: 'patch.view',

    async load(api) {
      const [compliance, rings, sla] = await Promise.all([
        api('/v1/patches/compliance'),
        api('/v1/patches/rings').catch(() => ({ data: [] })),
        api('/v1/patches/sla').catch(() => null)
      ]);
      return { compliance, rings: rings.data || [], sla };
    },

    render(st) {
      const rows0 = st.compliance.data || [];
      const missing = rows0.filter(r => r.state !== 'installed');
      const critical = missing.filter(r => r.severity === 'critical');

      const head = kpis([
        { label: 'Missing patches', value: missing.length,
          tone: critical.length ? 'crit' : missing.length ? 'warn' : 'ok',
          detail: `${critical.length} critical` },
        { label: 'Deployment rings', value: st.rings.length,
          detail: 'test → pilot → broad' },
        { label: 'SLA attainment', value: st.sla?.attainment_pct != null
            ? `${st.sla.attainment_pct}%` : '—',
          tone: st.sla?.attainment_pct >= 95 ? 'ok' : 'warn',
          detail: 'critical patched inside window' },
        { label: 'Reboots pending', value: rows0.filter(r => r.reboot_pending).length,
          detail: 'patched but not yet effective' }
      ]);

      // A patch installed but awaiting reboot is not yet protecting anything.
      const rebootNote = rows0.some(r => r.reboot_pending) ? `
        <div class="note warn"><b>Some hosts are patched but awaiting reboot.</b>
        Until they restart, the vulnerability is still exploitable. These count
        as installed for compliance and as exposed for risk.</div>` : '';

      const rows = rows0.slice(0, 80).map(r => `<tr>
        <td><span class="pill ${sevPill(r.severity)}">${esc(r.severity)}</span></td>
        <td class="mono">${esc(r.vendor_id)}</td>
        <td style="font-size:11.5px">${esc(String(r.title).slice(0, 54))}</td>
        <td>${esc(r.hostname)}</td>
        <td><span class="pill ${r.state === 'installed' ? 'g'
          : r.state === 'failed' ? 'r' : 'y'}">${esc(r.state)}</span></td>
        <td>${r.reboot_pending ? '<span class="pill y">reboot</span>' : ''}</td>
        <td class="mono dim">${r.released_on ? ago(r.released_on) : '—'}</td>
      </tr>`);

      const ringRows = st.rings.map(r => `<tr>
        <td><b>${esc(r.name)}</b></td>
        <td class="mono">${r.sequence}</td>
        <td class="mono">${num(r.members ?? r.host_count ?? 0)}</td>
        <td class="mono">${r.soak_hours}h</td>
        <td class="mono">${r.halt_failure_pct}%</td>
        <td>${r.auto_promote ? '<span class="pill g">auto</span>'
                             : '<span class="pill n">manual</span>'}</td>
      </tr>`);

      return `
      <div class="note"><b>Rings exist so a bad patch stops at the test group.</b>
      Deployment halts automatically when the failure rate in a ring crosses its
      threshold — the halt is the feature, not an error.</div>
      ${head}
      ${rebootNote}
      ${card('Patch status', 'missing and recently installed',
        tbl(['Severity', 'KB / ID', 'Title', 'Host', 'State', '', 'Released'],
            rows, 'No patch data. Either fully patched, or nothing has been assessed.'))}
      ${ringRows.length ? card('Deployment rings', 'halt threshold per ring',
        tbl(['Ring', 'Order', 'Hosts', 'Soak', 'Halt at', 'Promotion'], ringRows, '')) : ''}`;
    },

    actions: {}
  });

  /* ══════════════════════════════════════════════════════ VULNERABILITY ══ */

  S.register({
    id: 'vulns',
    group: 'Operate',
    icon: '◬',
    label: 'Vulnerabilities',
    title: ['Vulnerabilities', 'operate / exposure'],
    permission: 'vuln.view',

    async load(api) {
      const findings = await api('/v1/vulnerabilities?limit=100');
      return { findings: findings.data || [], count: findings.count };
    },

    render(st) {
      const f = st.findings;
      const open = f.filter(x => x.state === 'open');
      const exploited = open.filter(x => x.exploit_in_wild || x.cisa_kev);
      const highRisk = open.filter(x => Number(x.risk_score) >= 80);

      const head = kpis([
        { label: 'Open findings', value: open.length,
          tone: highRisk.length ? 'crit' : '', detail: `${highRisk.length} scoring 80+` },
        { label: 'Exploited in the wild', value: exploited.length,
          tone: exploited.length ? 'crit' : 'ok',
          detail: 'patch these first, whatever CVSS says' },
        { label: 'Risk-accepted', value: f.filter(x => x.state === 'accepted').length,
          detail: 'time-bounded, owner recorded' },
        { label: 'Resolved', value: f.filter(x => x.state === 'resolved').length,
          detail: 'closure required evidence' }
      ]);

      // The central claim of the module, made visible.
      const topByRisk = [...open].sort((a, b) => b.risk_score - a.risk_score)[0];
      const topByCvss = [...open].sort((a, b) => (b.cvss_score || 0) - (a.cvss_score || 0))[0];
      const divergent = topByRisk && topByCvss && topByRisk.id !== topByCvss.id;

      const riskNote = divergent ? `
        <div class="note"><b>Risk is not CVSS.</b>
        <span class="mono">${esc(topByRisk.cve_id)}</span> (CVSS
        ${topByRisk.cvss_score}) outranks
        <span class="mono">${esc(topByCvss.cve_id)}</span> (CVSS
        ${topByCvss.cvss_score}) because it is being exploited and sits on a
        more critical asset. Working the CVSS column top-down would patch the
        wrong one first.</div>` : '';

      const rows = [...f].sort((a, b) => b.risk_score - a.risk_score)
        .map(x => `<tr>
        <td><span class="pill ${riskTone(x.risk_score)}">${x.risk_score}</span></td>
        <td class="mono">${esc(x.cve_id)}</td>
        <td class="mono dim">${x.cvss_score ?? '—'}</td>
        <td>${x.exploit_in_wild ? '<span class="pill r">in the wild</span>' : ''}
            ${x.cisa_kev ? '<span class="pill r">KEV</span>' : ''}</td>
        <td>${esc(x.hostname || '—')}</td>
        <td class="mono" style="font-size:10.5px">${esc(x.package_name || '')}</td>
        <td><span class="pill ${statePill(x.state)}">${esc(x.state)}</span></td>
      </tr>`);

      return `
      <div class="note"><b>Sorted by fused risk, not by CVSS.</b>
      The score combines severity, whether an exploit exists and is being used,
      whether CISA lists it as known-exploited, and how critical the affected
      asset is.</div>
      ${head}
      ${riskNote}
      ${card('Findings', 'highest risk first',
        tbl(['Risk', 'CVE', 'CVSS', 'Exploit', 'Host', 'Package', 'State'],
            rows, 'No vulnerability findings.'))}`;
    },

    actions: {}
  });
})();
