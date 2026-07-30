/**
 * CITADEL Console — screen registry.
 *
 * ── Why this exists ───────────────────────────────────────────────────────
 * index.html is a single 1,780-line file with every screen inline. That was
 * fine for sixteen screens. Adding thirteen more inline would take it past
 * 6,000 lines and make every screen a merge conflict.
 *
 * This lets a screen live in its own file and register itself, without
 * rewriting the prototype. The existing sixteen screens are untouched.
 *
 * ── Contract ──────────────────────────────────────────────────────────────
 * A screen registers with:
 *
 *   Screens.register({
 *     id:      'xdr',                     // nav key, must be unique
 *     group:   'Defend',                  // sidebar heading to sit under
 *     icon:    '◎',
 *     label:   'XDR Incidents',
 *     title:   ['XDR Incidents', 'defend / correlation'],
 *     load:    async (api) => ({ ... }),  // fetch; returns this screen's state
 *     render:  (state) => `<html>`,       // pure; no fetching here
 *     actions: { actName: async (el, ctx) => {} }
 *   });
 *
 * `load` runs on navigation and on the refresh tick. `render` is pure so it can
 * be re-run cheaply. Actions are bound into the portal's existing `A` map, so
 * `data-act` works exactly as it does on the original screens.
 *
 * ── Offline behaviour ─────────────────────────────────────────────────────
 * These screens have no prototype fallback data, deliberately. A screen for a
 * module that only exists on the server should say the server is unreachable,
 * not invent plausible incidents. Fabricated security data in a demo is how
 * people end up trusting a number that was never real.
 */
(function () {
  'use strict';

  const registry = new Map();
  const cache = new Map();          // id -> last loaded state
  const errors = new Map();         // id -> last load error

  const Screens = {
    register(def) {
      if (!def.id || !def.render) throw new Error('screen needs id and render');
      registry.set(def.id, def);
    },
    all() { return [...registry.values()]; },
    get(id) { return registry.get(id); },
    has(id) { return registry.has(id); },
    state(id) { return cache.get(id); },
    error(id) { return errors.get(id); },
    setState(id, s) { cache.set(id, s); errors.delete(id); },
    setError(id, e) { errors.set(id, e); }
  };

  window.CitadelScreens = Screens;

  /* ────────────────────────────────────────────────── shared render bits ── */
  /* Reuse the portal's CSS vocabulary so new screens are indistinguishable
     from the originals — .card .ch .cb .kpi .pill .btn .flt .chip .empty      */

  const esc = s => String(s ?? '').replace(/[&<>"]/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  const sevPill = s => ({ critical: 'r', high: 'r', medium: 'y', low: 'n',
                          info: 'n' }[String(s).toLowerCase()] ?? 'n');

  const statePill = s => {
    const k = String(s).toLowerCase();
    if (['resolved', 'closed', 'compliant', 'succeeded', 'shipped', 'allow',
         'approved', 'confirmed', 'pass'].includes(k)) return 'g';
    if (['open', 'new', 'failed', 'non_compliant', 'block', 'blocked',
         'critical', 'reopened', 'breached'].includes(k)) return 'r';
    if (['triaging', 'investigating', 'pending', 'warn', 'at_risk',
         'suppressed', 'waiting_approval', 'partial'].includes(k)) return 'y';
    return 'n';
  };

  const ago = ts => {
    if (!ts) return '—';
    const s = (Date.now() - new Date(ts).getTime()) / 1000;
    if (s < 60) return `${Math.floor(s)}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m`;
    if (s < 86400) return `${Math.floor(s / 3600)}h`;
    return `${Math.floor(s / 86400)}d`;
  };

  const num = n => (n === null || n === undefined || n === '')
    ? '—' : Number(n).toLocaleString();

  /**
   * PostgreSQL text[] arrives over JSON as the literal string '{a,b,c}' on the
   * postgres driver and as a real array on PGlite. A screen that assumes one
   * shape breaks on the other — and it breaks at render time, in the browser,
   * where nobody sees the stack trace. Normalise once, here.
   */
  const arr = v => {
    if (Array.isArray(v)) return v;
    if (typeof v !== 'string') return [];
    const inner = v.replace(/^\{|\}$/g, '');
    return inner ? inner.split(',').map(x => x.replace(/^"|"$/g, '')) : [];
  };

  /** KPI strip. */
  const kpis = items => `<div class="kpis">${items.map(k =>
    `<div class="kpi ${k.tone || ''}"><div class="l">${esc(k.label)}</div>` +
    `<div class="v">${esc(k.value)}</div>` +
    `<div class="d">${esc(k.detail || '')}</div></div>`).join('')}</div>`;

  /** Card wrapper. */
  const card = (title, sub, body, tools) =>
    `<div class="card"><div class="ch"><h3>${esc(title)}</h3>` +
    (sub ? `<span class="sub">${esc(sub)}</span>` : '') +
    (tools ? `<div class="ml row">${tools}</div>` : '') +
    `</div><div class="cb ${body.startsWith('<table') ? 'flush scrollx' : ''}">${body}</div></div>`;

  /** Table with an honest empty state. */
  const tbl = (cols, rows, emptyMsg) => rows.length
    ? `<table><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead>` +
      `<tbody>${rows.join('')}</tbody></table>`
    : `<table><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead>` +
      `<tbody><tr><td colspan="${cols.length}" class="empty">${esc(emptyMsg)}</td></tr></tbody></table>`;

  /**
   * The panel shown when a screen's data could not be loaded.
   * States the endpoint and the reason. No invented data.
   */
  const errorPanel = (err) => `
    <div class="note crit"><b>This screen could not load.</b>
    ${esc(err.message || String(err))}
    ${err.status === 403
      ? ' — your role does not grant the permission this screen needs. Another user may see it.'
      : err.status ? ` (HTTP ${err.status})`
      : ' — the API is unreachable. These screens have no prototype data: a security console that invents findings is worse than one that admits it is offline.'}
    </div>`;

  /* ── ask() — an accessible replacement for prompt() and confirm() ────────
   *
   * Every write action in these screens used the browser's own prompt() or
   * confirm(). Three problems, in ascending order of seriousness:
   *
   *   1. They block the tab. Nothing renders, no timer fires, the live
   *      refresh stalls, and on some platforms the whole window is frozen
   *      until the dialog is dismissed.
   *   2. They cannot be styled or labelled. A prompt() asking "Justification
   *      (required — this is a four-eyes action)" gives a screen-reader user
   *      no context about what is being authorised, and gives everyone a
   *      Chrome-grey box in the middle of a security console.
   *   3. They cannot be tested and they cannot be made accessible. There is
   *      no ARIA, no focus management, no way to mark a field required.
   *
   * The portal already has a modal with a focus trap, Escape handling, focus
   * restoration and role="dialog". This routes everything through it and
   * returns a promise, so call sites read almost identically:
   *
   *     const why = await ask.text('Justification', { required: true });
   *     if (why === null) return;              // cancelled
   *
   *     if (!await ask.confirm('Wipe this device?', { danger: true })) return;
   *
   * Returns null on cancel, matching prompt(), so existing guard clauses of
   * the form `if (!x) return;` keep working unchanged.
   */
  let askSeq = 0;
  const ask = {
    /** Free-text or select input. Resolves to the string, or null if cancelled. */
    text(label, opts = {}) {
      const { value = '', placeholder = '', required = false, title = 'Confirm',
              ok = 'Confirm', danger = false, help = '', options = null,
              type = 'text' } = opts;
      const id = 'ask' + (++askSeq);
      const field = options
        ? `<select class="f" id="${id}">${options.map(o =>
            `<option${o === value ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>`
        : `<input class="f" id="${id}" type="${esc(type)}" value="${esc(value)}"
             placeholder="${esc(placeholder)}"${required ? ' required aria-required="true"' : ''}>`;
      return new Promise(resolve => {
        let settled = false;
        const finish = (v) => { if (!settled) { settled = true; resolve(v); } };
        window.modal({
          title, ok, okClass: danger ? 'd' : 'p',
          body: `<label class="f" for="${id}">${esc(label)}</label>
                 ${field}
                 ${help ? `<div class="dim" style="font-size:11px;margin-top:6px">${esc(help)}</div>` : ''}
                 <div class="note crit" id="${id}err" style="display:none;margin-top:9px"
                      role="alert">A value is required.</div>`,
          onOk: () => {
            const el = document.getElementById(id);
            const v = el ? el.value.trim() : '';
            if (required && !v) {
              const e = document.getElementById(id + 'err');
              if (e) e.style.display = '';
              el?.focus();
              return false;                    // keep the dialog open
            }
            finish(v);
          }
        });
        // Cancel, Escape and the close button all route through closeModal.
        watchClose(() => finish(null));
        setTimeout(() => document.getElementById(id)?.focus(), 30);
      });
    },

    /** Yes/no. Resolves true or false. */
    confirm(message, opts = {}) {
      const { title = 'Confirm', ok = 'Confirm', danger = false, help = '' } = opts;
      return new Promise(resolve => {
        let settled = false;
        const finish = (v) => { if (!settled) { settled = true; resolve(v); } };
        window.modal({
          title, ok, okClass: danger ? 'd' : 'p',
          body: `<div style="font-size:12.5px;line-height:1.65">${esc(message).replace(/\n/g, '<br>')}</div>
                 ${help ? `<div class="dim" style="font-size:11px;margin-top:8px">${esc(help)}</div>` : ''}`,
          onOk: () => finish(true)
        });
        watchClose(() => finish(false));
      });
    }
  };

  /* The portal's modal has no close callback, so observe the class instead.
     Cheaper and less invasive than threading a callback through index.html. */
  function watchClose(cb) {
    const m = document.getElementById('mdl');
    if (!m) { cb(); return; }
    const obs = new MutationObserver(() => {
      if (!m.classList.contains('on')) { obs.disconnect(); cb(); }
    });
    obs.observe(m, { attributes: true, attributeFilter: ['class'] });
  }

  Screens.ask = ask;
  Screens.ui = { esc, sevPill, statePill, ago, num, arr, kpis, card, tbl, errorPanel, ask };
})();
