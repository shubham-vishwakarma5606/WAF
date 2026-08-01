/**
 * Mounts registered screens into the existing portal.
 *
 * The prototype keeps its page renderers in a const map `P`, its nav in the
 * sidebar DOM, and its actions in `A`. All three are on `window`. This file
 * extends each without editing index.html, so the original sixteen screens are
 * untouched and a bad screen cannot break them.
 *
 * Load order: index.html inline script → screens.js → screens/*.js → mount.js
 */
(function () {
  'use strict';

  const S = window.CitadelScreens;
  if (!S) { console.warn('[mount] screens.js not loaded'); return; }

  let mounted = false;

  const boot = () => {
    if (mounted) return;
    const { P, A, TITLES, render, go, toast, closeModal, drawer } = window;
    if (!P || !A || !TITLES) {
      console.warn('[mount] portal globals unavailable; screens not mounted');
      return;
    }
    mounted = true;

    const live = window.CitadelLive;
    const ui = S.ui;

    /**
     * Transport for screens.
     *
     * `allow202` matters: a four-eyes endpoint returns 202 with a body that
     * says the action was queued, not performed. Treating that as an error
     * would hide it; treating it as success would be a lie. It is returned
     * with `__status` attached so the screen can say which happened.
     */
    async function api(path, opts = {}) {
      if (!live) throw new Error('API binding not initialised');
      try {
        return await live.api(path, opts);
      } catch (e) {
        if (opts.allow202 && e.status === 202) return { ...e.body, __status: 202 };
        throw e;
      }
    }

    /* ─────────────────────────────────────────────────────── sidebar ───── */

    const aside = document.querySelector('aside.side');
    if (aside) {
      const groups = {};
      for (const s of S.all()) (groups[s.group || 'Modules'] ??= []).push(s);

      for (const [group, screens] of Object.entries(groups)) {
        // find the existing group heading, or create one
        let heading = [...aside.querySelectorAll('.ng')]
          .find(n => n.textContent.trim() === group);
        if (!heading) {
          heading = document.createElement('div');
          heading.className = 'ng';
          heading.textContent = group;
          aside.appendChild(heading);
        }
        // insert after the last nav item already in this group
        let anchor = heading;
        let n = heading.nextElementSibling;
        while (n && n.classList.contains('nav')) { anchor = n; n = n.nextElementSibling; }

        for (const s of screens) {
          if (aside.querySelector(`.nav[data-p="${s.id}"]`)) continue;
          // A real <button>, not a clickable div: keyboard users get it for
          // free, and screen readers announce it as actionable.
          const el = document.createElement('button');
          el.type = 'button';
          el.className = 'nav';
          el.dataset.p = s.id;
          el.innerHTML = `<span class="ic" aria-hidden="true">${s.icon || '◇'}</span> ${s.label}`;
          el.onclick = () => go(s.id);
          anchor.insertAdjacentElement('afterend', el);
          anchor = el;
        }
      }
    }

    /* ──────────────────────────────────────────────── page renderers ───── */

    for (const s of S.all()) {
      TITLES[s.id] = s.title;

      P[s.id] = () => {
        const err = S.error(s.id);
        if (err) return ui.errorPanel(err);
        const st = S.state(s.id);
        if (!st) return `<div class="note">Loading ${ui.esc(s.label)}…</div>`;
        try {
          return s.render(st);
        } catch (e) {
          console.error(`[mount] ${s.id} render failed`, e);
          return ui.errorPanel(new Error(`render failed: ${e.message}`));
        }
      };
    }

    /* ───────────────────────────────────────────────────── actions ─────── */

    const ctx = {
      api, toast, closeModal, drawer, esc: ui.esc, ask: S.ask,
      refresh: async () => {
        const id = currentScreen();
        if (id) await loadScreen(id);
        render();
      }
    };

    for (const s of S.all()) {
      for (const [name, fn] of Object.entries(s.actions || {})) {
        A[name] = async (el) => {
          try {
            await fn(el, ctx);
          } catch (e) {
            // A failed action must say so. Silent failure in a security console
            // means an operator believes a host is isolated when it is not.
            console.error(`[mount] action ${name} failed`, e);
            toast('Action failed', e.message || String(e), 'warn');
          }
        };
      }
    }

    /* ─────────────────────────────────────────────────────── loading ───── */

    function currentScreen() {
      const on = document.querySelector('.nav.on');
      const id = on?.dataset?.p;
      return S.has(id) ? id : null;
    }

    async function loadScreen(id) {
      const s = S.get(id);
      if (!s) return;
      try {
        S.setState(id, await s.load(api));
      } catch (e) {
        S.setError(id, e);
      }
    }

    // load on navigation
    const origGo = window.go;
    window.go = function (p) {
      origGo(p);
      if (S.has(p)) {
        loadScreen(p).then(() => { if (currentScreen() === p) render(); });
      }
    };
    document.querySelectorAll('.nav').forEach(n => {
      n.onclick = () => window.go(n.dataset.p);
    });

    // refresh the visible screen on the polling tick
    setInterval(() => {
      const id = currentScreen();
      if (id && !document.hidden) loadScreen(id).then(() => {
        if (currentScreen() === id) render();
      });
    }, 15000);

    console.log(`[mount] ${S.all().length} screens mounted:`,
      S.all().map(s => s.id).join(', '));
  };

  /* Mount right after the boot sequence signals completion (citadel:ready),
     with a timer as the fallback for sessions that skipped the animation.
     Mounting does not depend on the live connection — screens that need the
     API show their error panel until it arrives. */
  document.addEventListener('citadel:ready', () => setTimeout(boot, 300), { once: true });
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', () => setTimeout(boot, 2800));
  else setTimeout(boot, 2800);
})();
