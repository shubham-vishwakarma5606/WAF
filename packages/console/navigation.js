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
 * The decision depends on the kind of screen. The add-on module screens
 * (XDR, EDR, SOAR, …) are disabled and explained, never hidden. Hiding is
 * tempting and wrong there: an operator who cannot see a screen assumes the
 * platform lacks the feature and files a support ticket, or worse, concludes
 * the control does not exist. A greyed entry that says "requires cloud.view"
 * tells them exactly what to ask their administrator for.
 *
 * The original sixteen admin-console screens follow the stricter rule the
 * access model now demands: they carry data-perm, and for a NON-admin
 * operator an entry whose permission they lack is hidden outright —
 * restricted navigation, not dead affordances. Those screens are
 * administrative plumbing (roles, licensing, tenants); an operator without
 * the permission has no legitimate question to ask about them. Super Admins
 * (is_admin) see the full console; the four-eyes rules still restrain what
 * they can do.
 *
 * ── 2. Search ─────────────────────────────────────────────────────────────
 * Twenty-two entries across five groups is past the point of scanning. The
 * existing header search box was decorative; it now filters the nav.
 *
 * ── 3. Boot animation ─────────────────────────────────────────────────────
 * ~2 seconds is charming once and irritating by the tenth reload. It now runs
 * once per browser session. The replay button still works, because the
 * animation is genuinely good and people demo with it.
 */
(function () {
  'use strict';

  /* ─────────────────────────────────────────────────────── boot: always ── */
  /* The boot animation is the console's identity. It must run before login on
     every visit, and again after every sign-in. Operators asked for it to
     never be skipped — the marquee infrastructure diagram, the
     "INFRASTRUCTURE SECURED" lock-in, and the title card are the first thing
     a fresh visitor sees, and the first thing a returning operator sees after
     they re-authenticate. The replay button is still there for manual use.

     The legacy sessionStorage flag (`citadel.booted`) and the helpers below
     are kept as no-ops so the inline script's `bootAlreadyPlayed?.()` /
     `markBooted?.()` calls stay valid — the suppression itself is gone. */

  window.CitadelNav = {
    /** Always false now: the boot animation runs on every entry. Kept as a
        no-op so existing callers do not have to change. */
    bootAlreadyPlayed() { return false; },
    /** No-op now: nothing to persist. Kept so existing callers stay valid. */
    markBooted() { /* boot is no longer suppressed */ }
  };

  /* ─────────────────────────────────────────────── permissions and search ── */

  let granted = null;      // Set of permission keys the caller holds
  let isAdmin = true;      // Super Admin sees the whole console
  let filterText = '';

  /**
   * Apply permission state to the sidebar.
   *
   * A registered module screen with no declared permission is always enabled.
   * An inline admin screen declares one with data-perm: for a non-admin the
   * entry leaves the sidebar entirely (restricted navigation); for an admin
   * it stays — admins hold every permission anyway, so in practice nothing
   * is hidden and nothing locks for them.
   */
  function applyPermissions() {
    if (!granted) return;
    const S = window.CitadelScreens;

    // ── inline admin screens: hidden from non-admins, present for admins ──
    for (const el of document.querySelectorAll('.nav[data-perm]')) {
      const need = el.dataset.perm;
      const ok = granted.has(need);
      const restricted = !ok && !isAdmin;
      el.dataset.restricted = restricted ? need : '';
      el.style.display = restricted ? 'none' : '';
      if (restricted) el.setAttribute('aria-hidden', 'true');
      else el.removeAttribute('aria-hidden');
      // an admin missing a permission still gets the explanation treatment
      el.classList.toggle('locked', !ok && isAdmin);
      if (!ok && isAdmin) {
        el.title = `Requires ${need}`;
        el.dataset.locked = need;
        el.setAttribute('aria-disabled', 'true');
      } else if (!el.dataset.lockedByModule) {
        el.removeAttribute('title');
        el.removeAttribute('aria-disabled');
        delete el.dataset.locked;
      }
    }

    if (!S) return;

    // ── module screens: disable and explain, for everyone ──
    for (const screen of S.all()) {
      const el = document.querySelector(`.nav[data-p="${screen.id}"]`);
      if (!el) continue;
      const need = screen.permission;
      const ok = !need || granted.has(need);

      el.classList.toggle('locked', !ok);
      if (!ok) {
        el.title = `Requires ${need} — your role does not grant it`;
        el.dataset.locked = need;
        el.dataset.lockedByModule = '1';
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
        delete el.dataset.lockedByModule;
      }
    }
    applyFilter();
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
      // explicitly searched for would be perverse. A permission-restricted
      // entry is the opposite: never re-shown, whatever the search says.
      const hiddenByGroup = !q && el.dataset.groupHidden === '1';
      const restricted = Boolean(el.dataset.restricted);
      el.style.display = (!restricted && matches && !hiddenByGroup) ? '' : 'none';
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
      // Super Admin / service token: the unrestricted view (no hidden nav)
      isAdmin = Boolean(me.service_role || me.is_admin
        || (me.roles || []).includes('Super Admin'));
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
    // screens mount shortly after the compressed boot; re-apply once they exist
    setTimeout(() => { applyPermissions(); applyCollapse(); }, 3200);
    document.addEventListener('citadel:ready',
      () => setTimeout(() => { applyPermissions(); applyCollapse(); }, 500),
      { once: true });
  }

  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', init);
  else init();
})();
