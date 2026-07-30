/**
 * AI Copilot — conversational surface with inline citations.
 *
 * ── Why this screen is different ──────────────────────────────────────────
 * Every other screen is a table. This one is a conversation, and that changes
 * what "honest" means.
 *
 * A fluent answer feels authoritative whether or not it is grounded. The whole
 * safety argument for pointing a language model at a security platform rests on
 * three properties, and all three are invisible unless the interface shows them:
 *
 *   CPL-BR-02  every claim cites a record  → citations render INLINE, as
 *              clickable markers in the answer text, not as a footnote list
 *              underneath that nobody reads.
 *   CPL-BR-04  the Copilot sees only what you see  → the scopes searched and
 *              the scopes DENIED are shown on every answer. An answer that
 *              looks complete but silently skipped three data sources is worse
 *              than no answer.
 *   CPL-BR-06  low confidence is stated  → rendered as a banner on the answer
 *              itself, not a subtle colour.
 *
 * ── The extractive limitation ─────────────────────────────────────────────
 * This deployment has no language model. The engine retrieves and composes from
 * real records; it cannot paraphrase. The screen says so in the composer, every
 * time, rather than letting a user assume they are talking to something cleverer
 * than they are.
 */
(function () {
  const S = window.CitadelScreens;
  const { esc, ago, num, kpis, card, tbl } = S.ui;

  // conversation lives in memory for the session; the audit trail is the record
  let turns = [];
  let sessionId = null;
  let pending = false;

  const confTone = c => ({ high: 'g', medium: 'y', low: 'r', none: 'n' }[c] || 'n');

  /**
   * Render the answer with inline citation markers.
   *
   * The engine emits "[1]", "[2]" inside the answer text and returns a parallel
   * citations array. Turning those markers into clickable chips is the single
   * highest-value thing this screen does: it converts a claim into a claim you
   * can check, in one gesture, without leaving the sentence.
   */
  function withInlineCitations(text, citations) {
    /* Order matters here, and getting it wrong was a real defect.
       The newline-to-<br> pass used to run LAST, after the citation spans had
       been inserted. The span was written across two source lines for
       readability, so the literal newline sat *inside the open tag* — and the
       later replace turned it into `<br>`, splitting the tag mid-attribute.
       Chromium recovered by parsing the remainder as text, so the console
       displayed
           title="cloud_finding — click to inspect">[1] S3 bucket is public…
       to the user, in an answer whose whole purpose is to be trustworthy.

       Nothing caught it: the DOM still contained a `.cite` element and the
       click handler still worked, so every assertion about citations passed
       while the sentence around them was visibly broken.

       Two changes: line breaks are converted BEFORE any markup is inserted,
       and the tag is built on one line so it cannot happen again. */
    const safe = esc(text).replace(/\n/g, '<br>');
    return safe.replace(/\[(\d+)\]/g, (m, n) => {
      const c = citations[Number(n) - 1];
      if (!c) return m;
      const title = esc(c.source_table);
      return `<span class="cite" data-act="cpCite" data-n="${n}" tabindex="0" role="button" title="${title} — click to inspect" aria-label="Citation ${n}, source ${title}. Activate to inspect.">[${n}]</span>`;
    });
  }

  S.register({
    id: 'copilot',
    group: 'Operate',
    icon: '✦',
    label: 'Copilot',
    title: ['Copilot', 'operate / ask the estate'],
    permission: 'copilot.use',

    async load(api) {
      const [settings, history] = await Promise.all([
        api('/v1/copilot/settings'),
        api('/v1/copilot/history?limit=20').catch(() => ({ data: [], stats: {} }))
      ]);
      return { settings, history };
    },

    render(st) {
      const cfg = st.settings.config || {};
      const dh = st.settings.data_handling || {};
      const budget = st.settings.budget || {};
      const stats = st.history.stats || {};
      const extractive = cfg.provider === 'extractive';

      const head = kpis([
        { label: 'Grounding rate', value: st.history.grounding_rate != null
            ? `${st.history.grounding_rate}%` : '—',
          tone: st.history.grounding_rate === 100 ? 'ok' : 'warn',
          detail: 'answers backed by records' },
        { label: 'Questions asked', value: num(stats.turns ?? 0),
          detail: `${num(stats.refused ?? 0)} refused by guardrails` },
        { label: 'Injection attempts', value: num(stats.injections ?? 0),
          tone: (stats.injections ?? 0) > 0 ? 'warn' : 'ok',
          detail: 'found in retrieved content, neutralised' },
        { label: 'Token budget', value: budget.pct != null ? `${budget.pct}%` : '—',
          tone: Number(budget.pct) > 80 ? 'warn' : '',
          detail: `${num(budget.used)} of ${num(budget.budget)}` }
      ]);

      // The data-handling commitments, where a CISO will actually look.
      const provenance = `
        <div class="note"><b>What happens to your data.</b>
        Provider <span class="mono">${esc(cfg.provider)}</span>${
          cfg.model ? ` · model <span class="mono">${esc(cfg.model)}</span>` : ''}.
        Tenant data is ${dh.training_on_tenant_data ? '<b class="mono">USED</b> for' : '<b>never used for</b>'}
        model training. Cross-tenant retrieval is
        ${dh.cross_tenant_retrieval ? '<b class="mono">ENABLED</b>' : '<b>disabled</b>'}.
        Retrieval runs ${dh.retrieval_respects_caller_permissions
          ? '<b>as you</b> — the Copilot cannot see records you cannot'
          : '<b class="mono">WITHOUT your permission scope — investigate</b>'}.
        ${cfg.data_residency_required
          ? `Inference is pinned to <b>${esc(cfg.residency_region || 'a private endpoint')}</b>.` : ''}</div>`;

      const limitation = extractive ? `
        <div class="note warn"><b>Extractive engine, not a language model.</b>
        This deployment has no LLM configured. Answers are assembled from
        retrieved records and will read like structured summaries — the Copilot
        will not paraphrase, infer or speculate. Everything it states, it found.</div>` : '';

      const convo = turns.length ? turns.map((t, i) => {
        if (t.role === 'user')
          return `<div class="cpq"><span class="cpwho">you</span>${esc(t.text)}</div>`;

        const r = t.res;
        if (r.refused) {
          return `<div class="cpa refused">
            <span class="cpwho">copilot</span>
            <span class="pill r">refused · ${esc(r.category || 'guardrail')}</span><br>
            ${esc(r.answer)}</div>`;
        }

        const cites = (r.citations || []).map(c => `
          <div class="citerow" id="cite-${i}-${c.n}">
            <span class="pill n">${c.n}</span>
            <span class="mono" style="font-size:10px">${esc(c.source_table)}</span>
            <span style="font-size:11px">${esc(c.label)}</span>
            ${c.excerpt ? `<span class="dim" style="font-size:10.5px"> — ${esc(c.excerpt)}</span>` : ''}
          </div>`).join('');

        return `<div class="cpa">
          <span class="cpwho">copilot</span>
          <span class="pill ${confTone(r.confidence)}">${esc(r.confidence)} confidence</span>
          ${r.grounded ? '' : '<span class="pill n">not grounded</span>'}
          ${r.injection_detected ? '<span class="pill r">injection neutralised</span>' : ''}
          <div class="cpbody">${withInlineCitations(r.answer || '', r.citations || [])}</div>
          ${cites ? `<div class="sec">Sources</div>${cites}` : ''}
          ${(r.scopes_denied || []).length ? `
            <div class="note warn" style="margin-top:8px">
              <b>Incomplete.</b> ${r.scopes_denied.length} data scope(s) were not
              searched because your role does not permit reading them:
              ${r.scopes_denied.map(s => `<span class="pill n">${esc(s)}</span>`).join(' ')}.
              Another user may get a fuller answer.</div>` : ''}
          ${r.confidence === 'low' ? `
            <div class="note warn" style="margin-top:8px">
              <b>Low confidence.</b> The matches are weak. Treat this as a
              starting point and verify each cited record.</div>` : ''}
        </div>`;
      }).join('') : `<div class="empty" style="padding:26px">
        Ask about incidents, cases, detections, vulnerabilities, cloud findings
        or devices. Every answer cites the records it came from.</div>`;

      const examples = [
        'S3 bucket publicly accessible',
        'brute force administrator',
        'which devices are non compliant',
        'CVE exploited in the wild'
      ].map(q => `<span class="chip" data-act="cpAsk" data-q="${esc(q)}">${esc(q)}</span>`).join('');

      return `
      ${provenance}
      ${limitation}
      ${head}
      <style>
        .cpq{margin:10px 0;padding:9px 12px;background:var(--panel2);border-radius:8px;font-size:12px}
        .cpa{margin:10px 0;padding:11px 13px;border:1px solid var(--line);border-radius:8px}
        .cpa.refused{border-color:rgba(248,81,73,.4)}
        .cpwho{display:inline-block;font:9.5px ui-monospace,monospace;letter-spacing:.6px;
               text-transform:uppercase;color:var(--tx3);margin-right:8px}
        .cpbody{margin-top:7px;font-size:12px;line-height:1.65;white-space:pre-wrap}
        .cite{display:inline-block;min-width:15px;text-align:center;padding:0 3px;
              border-radius:4px;background:rgba(79,156,249,.18);color:#4f9cf9;
              font:10px ui-monospace,monospace;cursor:pointer;vertical-align:baseline}
        .cite:hover{background:rgba(79,156,249,.34)}
        .citerow{display:flex;gap:7px;align-items:baseline;padding:3px 0;
                 border-bottom:1px solid var(--line)}
        .citerow.flash{background:rgba(79,156,249,.13)}
      </style>
      ${card('Ask', extractive ? 'extractive — retrieves and composes, never invents'
                               : `${esc(cfg.provider)} · ${esc(cfg.model || '')}`,
        `<div class="row" style="gap:8px;align-items:center">
          <input id="cpInput" class="srch" style="flex:1;min-width:280px"
                 placeholder="Ask about your estate…"
                 ${pending ? 'disabled' : ''}>
          <button class="btn p" data-act="cpSend" ${pending ? 'disabled' : ''}>
            ${pending ? 'Thinking…' : 'Ask'}</button>
         </div>
         <div class="flt" style="margin-top:9px">${examples}</div>
         <div id="cpConvo">${convo}</div>`)}`;
    },

    actions: {
      async cpAsk(el, ctx) {
        await submit(el.dataset.q, ctx);
      },

      async cpSend(el, ctx) {
        const box = document.getElementById('cpInput');
        const q = box?.value?.trim();
        if (!q) return;
        box.value = '';
        await submit(q, ctx);
      },

      /**
       * Clicking an inline marker scrolls to the source and flashes it.
       * A citation you have to hunt for is a citation nobody checks.
       */
      cpCite(el) {
        const n = el.dataset.n;
        const rows = [...document.querySelectorAll('.citerow')];
        const target = rows.reverse().find(r => r.id.endsWith(`-${n}`));
        if (!target) return;
        target.scrollIntoView({ behavior: 'smooth', block: 'center' });
        target.classList.add('flash');
        setTimeout(() => target.classList.remove('flash'), 1400);
      }
    }
  });

  async function submit(question, { api, toast, refresh }) {
    turns.push({ role: 'user', text: question });
    pending = true;
    window.render?.();

    try {
      const res = await api('/v1/copilot/query', {
        method: 'POST',
        body: { question, session_id: sessionId || undefined }
      });
      sessionId = res.session_id || sessionId;
      turns.push({ role: 'copilot', res });

      if (res.injection_detected) {
        toast('Prompt injection neutralised',
          'An instruction was planted in a record the Copilot read. '
          + 'It has been defanged and logged as a security event.', 'warn');
      }
    } catch (e) {
      // CPL-E-002: a configured-but-unreachable model fails closed. Say so
      // plainly rather than showing an empty answer bubble.
      turns.push({ role: 'copilot', res: {
        refused: true,
        category: e.status === 503 ? 'model unavailable' : 'error',
        answer: e.status === 503
          ? `${e.message} The Copilot fails closed rather than quietly using a `
            + 'different provider — your data has not been sent anywhere else.'
          : e.message
      } });
    } finally {
      pending = false;
      window.render?.();
    }
  }
})();
