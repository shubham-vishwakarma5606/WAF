---
title: "Accessibility, Responsive & Theming"
volume: "Volume 4 — UI/UX Design System"
status: Approved
version: 1.0
owner: Design
updated: 2026-07-29
classification: Internal
---

# Accessibility, Responsive & Theming

| | |
|---|---|
| **Volume** | Volume 4 — UI/UX Design System |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Design |
| **Last updated** | 2026-07-29 |

---


## Accessibility commitment

**WCAG 2.2 Level AA on every screen.** This is a release gate, not an aspiration. A new
screen that fails automated or manual accessibility checks does not ship.

## Requirements

| Area | Requirement | Verification |
| --- | --- | --- |
| Contrast | Text 4.5:1, large text 3:1, UI components 3:1 | Automated in CI |
| Keyboard | Every action reachable and operable by keyboard | Manual test per screen |
| Focus | Visible focus indicator, 3:1 contrast, never removed | Automated |
| Screen reader | Semantic HTML; ARIA only where semantics are insufficient | Manual with NVDA and VoiceOver |
| Motion | `prefers-reduced-motion` honoured | Automated |
| Colour independence | No information conveyed by colour alone | Design review |
| Targets | Minimum 24×24px, 44×44px on touch | Automated |
| Zoom | Usable at 200% without horizontal scroll | Manual |
| Timeouts | Warned and extendable | Manual |
| Errors | Identified in text, associated with the field | Automated |

## Keyboard shortcuts

| Key | Action | Scope |
| --- | --- | --- |
| `Cmd/Ctrl+K` | Command palette | Global |
| `/` | Focus search | Global |
| `g` then `d` | Go to dashboard | Global |
| `g` then `s` | Go to sessions | Global |
| `g` then `a` | Go to alerts | Global |
| `Escape` | Close dialog or drawer | Contextual |
| `j` / `k` | Next / previous row | Tables |
| `Enter` | Open focused row | Tables |
| `x` | Toggle row selection | Tables |
| `?` | Show shortcut reference | Global |

## Responsive strategy

Not every screen belongs on every device. We are explicit about which do.

| Screen | Mobile | Tablet | Desktop |
| --- | --- | --- | --- |
| Dashboard | Summary cards only | Full, single column | Full grid |
| Live sessions | Card list | Reduced columns | Full table |
| Session detail | Full | Full | Full drawer |
| Alert triage | Full | Full | Full |
| Approvals | Full — this matters on mobile | Full | Full |
| Policy editor | View only | Limited edit | Full |
| Threat hunt | Not available | Limited | Full |
| Report builder | Not available | Not available | Full |
| Playbook designer | Not available | View only | Full |

Where a screen is unavailable on a device we say so plainly and offer the nearest useful
alternative, rather than rendering something unusable.

## Mobile-specific behaviour

- Bottom navigation bar replaces the sidebar
- Tables become card lists with the two most important fields prominent
- Swipe gestures for common row actions
- Push notifications for approvals and critical alerts
- Biometric unlock for the mobile application
- Offline read of recently viewed data

## Theming

| Theme | Default for | Notes |
| --- | --- | --- |
| Dark | All users | Optimised for long low-light shifts |
| Light | User preference | Full parity, not a degraded variant |
| System | Follows OS preference | Default behaviour on first login |
| High contrast | Accessibility preference | Exceeds AAA contrast |

Theme is a user preference stored server-side, so it follows the user across devices.
Partner branding overrides accent colours but **may not override semantic colours** —
a partner cannot make "critical" green.

## Internationalisation

| Aspect | Support |
| --- | --- |
| Languages at launch | English (India, UK, US) |
| Planned | Hindi, Arabic, French, German, Spanish, Portuguese |
| Text direction | LTR at launch; RTL layout ready for Arabic |
| Dates | Locale-aware; ISO 8601 in all exports and API responses |
| Numbers | Locale-aware separators |
| Timezone | User-selected; UTC stored, always shown with the zone |
| Pluralisation | ICU MessageFormat |

