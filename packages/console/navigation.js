/**
 * Navigation: permission awareness, search, and boot suppression.
 *
 * Three problems that only appeared once the sidebar passed twenty entries.
 *
 * ── 1. Permission-aware navigation ────────────────────────────────────────
 * Every registered screen declares the permission it needs, and
 * /v1/me/permissions already tells us what the caller holds. Without joining
 * those two facts, a Helpdesk L1 user sees fourteen menu items that all 403.
 *
 * The decision here is to *disable and explain*, not to hide. Hiding is
 * tempting and wrong: an operator who cannot see a screen assumes the platform
 * lacks the feature and files a support ticket, or worse, concludes the control
 * does not exist. A greyed entry that says "requires cloud.view" tells them
 * exactly what to ask their administrator for.
 *
 * ── 2. Search ─────────────────────────────────────────────────────────────
 * Twenty-two entries across five groups is past the point of scanning. The
 * existing header search box was decorative; it now filters the nav.
 *
 * ── 3. Boot animation ─────────────────────────────────────────────────────
 * 6.2 seconds is charming once and irritating by the tenth reload. It now runs
 * once per browser session. The replay button still works, because the
 * animation is genuinely good and people demo with it.
 */
(function () {
  'use strict';

  const KEY = 'citadel.booted';

  /* ───────────────────────────────────────────── boot: once per session ── */
  /* Must run before the inline script calls boot(), so it patches the flag
     the inline script reads. Loaded in <head> order ahead of everything else. */

  window.CitadelNav = {
    /** True when the boot animation has already played this session. */
    bootAlreadyPlayed() {
      try { return sessionStorage.getItem(KEY) === '1'; } catch { return false; }
    },
    markBooted() {
      try { sessionStorage.setItem(KEY, '1'); } catch { /* private mode */ }
    }
  };

  /* ─────────────────────────────────────────────── permissions and search ── */

  let granted = null;      // Set of permission keys the caller holds
  let filterText = '';

  /**
   * Apply permission state to the sidebar.
   *
   * A screen with no declared permission is always enabled — that covers the
   * original sixteen, which predate the convention and mostly read data the
   * session already implies access to.
   */
  function applyPermissions() {
    if (!granted) return;
    const S = window.CitadelScreens;
    if (!S) return;

    for (const screen of S.all()) {
      const el = document.querySelector(`.nav[data-p="${screen.id}"]`);
      if (!el) continue;
      const need = screen.permission;
      const ok = !need || granted.has(need);

      el.classList.toggle('locked', !ok);
      if (!ok) {
        el.title = `Requires ${need} — your role does not grant it`;
        el.dataset.locked = need;
        // aria-disabled rather than the disabled attribute: the entry stays
        // focusable on purpose, because "you cannot use this and here is the
        // permission you need" is information a keyboard user should reach.
        el.setAttribute('aria-disabled', 'true');
        el.setAttribute('aria-describedby', 'navLockHint');
      } else {
        el.removeAttribute('title');
        el.removeAttribute('aria-disabled');
        el.removeAttribute('aria-describedby');
        delete el.dataset.locked;
      }
    }
  }

  /* ─────────────────────────────────────────────── collapsible groups ── */
  /**
   * Thirty entries do not fit a 900px viewport even at tight spacing —
   * measured at 171px of overflow with five items below the fold. Density
   * alone cannot solve it, so groups collapse.
   *
   * The group containing the current screen always stays open, and collapse
   * state persists per browser. Nothing is hidden permanently: a collapsed
   * group shows its count, so an operator can see there is more rather than
   * inferring the platform lacks it.
   */
  const COLLAPSE_KEY = 'citadel.navCollapsed';

  function collapsed() {
    try { return new Set(JSON.parse(localStorage.getItem(COLLAPSE_KEY) || '[]')); }
    catch { return new Set(); }
  }
  function setCollapsed(set) {
    try { localStorage.setItem(COLLAPSE_KEY, JSON.stringify([...set])); } catch {}
  }

  function applyCollapse() {
    const hidden = collapsed();
    const current = document.querySelector('.nav.on')?.dataset?.p;

    for (const heading of document.querySelectorAll('.ng')) {
      const name = heading.dataset.group ?? heading.textContent.replace(/\s*\(\d+\)$/, '').trim();
      heading.dataset.group = name;

      const kids = [];
      let n = heading.nextElementSibling;
      while (n && n.classList.contains('nav')) { kids.push(n); n = n.nextElementSibling; }

      // never collapse away the screen the user is looking at
      const holdsCurrent = kids.some(k => k.dataset.p === current);
      const isHidden = hidden.has(name) && !holdsCurrent;

      heading.classList.toggle('collapsed', isHidden);
      heading.style.cursor = 'pointer';
      // A control that opens and closes a section is a button with an expanded
      // state, whatever element it happens to be made of.
      heading.setAttribute('role', 'button');
      heading.setAttribute('aria-expanded', String(!isHidden));
      heading.setAttribute('aria-label', `${name} — ${kids.length} screens`);
      if (heading.tabIndex < 0) heading.tabIndex = 0;
      if (!heading.dataset.wired) {
        heading.dataset.wired = '1';
        const toggle = () => {
          const h = collapsed();
          h.has(name) ? h.delete(name) : h.add(name);
          setCollapsed(h);
          applyCollapse();
        };
        heading.addEventListener('click', toggle);
        heading.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
        });
      }
      heading.textContent = isHidden ? `${name} (${kids.length})` : name;
      for (const k of kids) {
        k.dataset.groupHidden = isHidden ? '1' : '';
        // display:none already removes it from the tab order, but a collapsed
        // group that only dimmed would leave invisible tab stops behind.
        if (isHidden) k.setAttribute('aria-hidden', 'true');
        else k.removeAttribute('aria-hidden');
      }
    }
    applyFilter();
  }

  /** Filter the sidebar. Group headings hide when every child is filtered out. */
  function applyFilter() {
    const q = filterText.trim().toLowerCase();
    const items = [...document.querySelectorAll('.nav')];

    for (const el of items) {
      const label = el.textContent.trim().toLowerCase();
      const matches = !q || label.includes(q);
      // searching looks past a collapsed group: hiding a match the user
      // explicitly searched for would be perverse
      const hiddenByGroup = !q && el.dataset.groupHidden === '1';
      el.style.display = (matches && !hiddenByGroup) ? '' : 'none';
    }

    for (const heading of document.querySelectorAll('.ng')) {
      let n = heading.nextElementSibling;
      let anyVisible = false;
      while (n && n.classList.contains('nav')) {
        if (n.style.display !== 'none') anyVisible = true;
        n = n.nextElementSibling;
      }
      heading.style.display = anyVisible ? '' : 'none';
    }
  }

  /** Intercept clicks on locked entries before the portal navigates. */
  function guardLockedNav() {
    document.addEventListener('click', (e) => {
      const nav = e.target.closest?.('.nav');
      if (!nav || !nav.dataset.locked) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      window.toast?.(
        'You do not have access to this screen',
        `It requires the ${nav.dataset.locked} permission. Ask an administrator `
        + 'to grant it — the screen exists, your role simply does not include it.',
        'warn');
    }, true);   // capture phase, so it runs before the portal's own handler
  }

  async function loadPermissions() {
    const live = window.CitadelLive;
    if (!live) return;
    try {
      const me = await live.api('/v1/me/permissions');
      granted = new Set((me.permissions || [])
        .filter(p => p.granted).map(p => p.key));
      // a service token holds everything
      if (me.service_role) granted = null;
      applyPermissions();
    } catch {
      // If we cannot determine permissions, leave everything enabled. Guessing
      // "denied" would hide working screens; the API will refuse anyway, and
      // the screen's own error panel explains it properly.
      granted = null;
    }
  }

  function wireSearch() {
    const box = document.getElementById('srch');
    if (!box) return;
    box.placeholder = 'Filter screens…';
    box.setAttribute('aria-label', 'Filter screens. Press slash to focus.');
    if (!document.getElementById('navLockHint')) {
      const h = document.createElement('span');
      h.id = 'navLockHint'; h.className = 'sr';
      h.textContent = 'Unavailable — your role does not grant the required permission.';
      document.body.appendChild(h);
    }
    box.addEventListener('input', () => { filterText = box.value; applyFilter(); });
    box.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { box.value = ''; filterText = ''; applyFilter(); box.blur(); }
      if (e.key === 'Enter') {
        const first = [...document.querySelectorAll('.nav')]
          .find(n => n.style.display !== 'none' && !n.dataset.locked);
        if (first) window.go?.(first.dataset.p);
      }
    });
    // "/" focuses search, the convention everywhere else
    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && document.activeElement !== box
          && !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)) {
        e.preventDefault(); box.focus();
      }
    });
  }

  function injectStyles() {
    if (document.getElementById('navStyles')) return;
    const s = document.createElement('style');
    s.id = 'navStyles';
    /* Density. Measured in a real browser at 1440x900: thirty entries
       overflowed the sidebar by 336px and pushed EIGHT below the fold. The
       sidebar scrolls, so nothing was unreachable — but an item you have to
       scroll to find in a list you cannot see the end of is an item nobody
       uses. Tightening the row and group spacing brings the whole set back
       into view at a standard laptop height. Re-tightened when the WAF screen
       took the count to thirty-one. */
    s.textContent = `
      .nav.locked{opacity:.55;cursor:not-allowed}
      .nav.locked:hover{background:transparent;color:var(--tx3)}
      .nav.locked::after{content:'🔒';margin-left:auto;font-size:9px;opacity:.6}
      .nav{display:flex;align-items:center;padding-top:4px;padding-bottom:4px}
      .ng{padding-top:6px;padding-bottom:2px;user-select:none}
      .ng:hover{color:var(--tx2)}
      .ng::before{content:'▾ ';opacity:.5;font-size:8px}
      .ng.collapsed::before{content:'▸ '}
      .side{padding-bottom:14px}
      .brand{padding-bottom:10px;margin-bottom:5px}
    `;
    document.head.appendChild(s);
  }

  Object.assign(window.CitadelNav, {
    refresh: () => { applyPermissions(); applyCollapse(); },
    permissions: () => granted,
    applyCollapse
  });

  function init() {
    injectStyles();
    wireSearch();
    guardLockedNav();
    loadPermissions();
    // screens mount at ~6.4s; re-apply once they exist
    setTimeout(() => { applyPermissions(); applyCollapse(); }, 7000);
  }

  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', init);
  else init();
})();
