---
title: "Design System Foundations"
volume: "Volume 4 — UI/UX Design System"
status: Approved
version: 1.0
owner: Design
updated: 2026-07-29
classification: Internal
---

# Design System Foundations

| | |
|---|---|
| **Volume** | Volume 4 — UI/UX Design System |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Design |
| **Last updated** | 2026-07-29 |

---


## Design philosophy

CITADEL is used by people making consequential decisions under time pressure, often at
three in the morning. The interface must therefore be **legible before it is beautiful**,
and **honest before it is reassuring**.

Three rules follow from that:

1. **Never show a green tick you cannot justify.** Unknown state is shown as unknown, not as healthy.
2. **Distinguish zero from empty from loading.** These are three different facts and conflating them causes real mistakes.
3. **Destructive actions look destructive.** Colour, confirmation and audit disclosure are proportional to consequence.

## Colour palette

Dark mode is the default because security operations run in low-light environments for
long shifts. Light mode is fully supported, not an afterthought.

### Semantic colours

| Token | Dark | Light | Meaning |
| --- | --- | --- | --- |
| `--critical` | #f85149 | #c81e1e | Requires immediate action |
| `--warning` | #d29922 | #b45309 | Requires attention |
| `--success` | #3fb950 | #15803d | Verified good state |
| `--info` | #4f9cf9 | #1d4ed8 | Neutral information |
| `--accent` | #a371f7 | #7c3aed | Interactive emphasis |
| `--unknown` | #5b6878 | #94a3b8 | State cannot be determined — never green |

### Surface colours

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `--bg` | #0b0f14 | #f8fafc | Page background |
| `--panel` | #121821 | #ffffff | Card and panel |
| `--panel-2` | #19212c | #f1f5f9 | Nested panel, table header |
| `--panel-3` | #212b38 | #e2e8f0 | Active and hover |
| `--line` | #28323f | #cbd5e1 | Borders and dividers |

### Text colours

| Token | Dark | Light | Use | Min contrast |
| --- | --- | --- | --- | --- |
| `--tx` | #e8eff7 | #0f172a | Primary text | 14.2:1 |
| `--tx-2` | #8d9bad | #475569 | Secondary text | 5.8:1 |
| `--tx-3` | #5b6878 | #64748b | Tertiary, labels | 4.6:1 |

All combinations meet **WCAG 2.2 AA**; primary text meets AAA.

## Typography

| Role | Family | Size | Weight | Line height |
| --- | --- | --- | --- | --- |
| Display | System sans | 32px | 700 | 1.15 |
| H1 | System sans | 22px | 650 | 1.25 |
| H2 | System sans | 17px | 640 | 1.3 |
| H3 | System sans | 14px | 640 | 1.35 |
| Body | System sans | 13px | 400 | 1.55 |
| Small | System sans | 11.5px | 400 | 1.5 |
| Label | Monospace | 10px | 600 | 1.4 |
| Data | Monospace | 11px | 400 | 1.5 |
| Code | Monospace | 12px | 400 | 1.6 |

**Numeric and identifier data is always monospace.** IP addresses, hashes, sequence
numbers and timestamps must align vertically for scanning.

## Spacing scale

A 4-pixel base grid. Permitted values only:

| Token | Value | Typical use |
| --- | --- | --- |
| `--sp-1` | 4px | Icon-to-label gap |
| `--sp-2` | 8px | Inline element gap |
| `--sp-3` | 12px | Component internal padding |
| `--sp-4` | 16px | Card padding |
| `--sp-5` | 20px | Section gap |
| `--sp-6` | 24px | Major section gap |
| `--sp-8` | 32px | Page-level separation |
| `--sp-12` | 48px | Hero spacing |

## Grid and layout

| Breakpoint | Width | Columns | Gutter | Sidebar |
| --- | --- | --- | --- | --- |
| Mobile | < 640px | 4 | 16px | Overlay drawer |
| Tablet | 640–1024px | 8 | 20px | Collapsible, icon-only |
| Desktop | 1024–1440px | 12 | 24px | Fixed 224px |
| Wide | > 1440px | 12 | 24px | Fixed 224px, content max 1600px |

## Design tokens

Tokens are the contract between design and engineering. Components consume tokens; they
never hard-code values.

```css
:root {
  /* colour */
  --bg:#0b0f14; --panel:#121821; --panel-2:#19212c; --panel-3:#212b38;
  --line:#28323f; --tx:#e8eff7; --tx-2:#8d9bad; --tx-3:#5b6878;
  --critical:#f85149; --warning:#d29922; --success:#3fb950;
  --info:#4f9cf9; --accent:#a371f7; --unknown:#5b6878;

  /* spacing */
  --sp-1:4px; --sp-2:8px; --sp-3:12px; --sp-4:16px;
  --sp-5:20px; --sp-6:24px; --sp-8:32px; --sp-12:48px;

  /* radius */
  --r-sm:4px; --r-md:6px; --r-lg:10px; --r-xl:14px; --r-full:9999px;

  /* elevation */
  --sh-1:0 1px 2px rgba(0,0,0,.28);
  --sh-2:0 4px 12px rgba(0,0,0,.34);
  --sh-3:0 12px 32px rgba(0,0,0,.44);

  /* motion */
  --t-fast:120ms; --t-base:180ms; --t-slow:280ms;
  --ease:cubic-bezier(.2,.8,.3,1);

  /* typography */
  --f-sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  --f-mono:ui-monospace,SFMono-Regular,Menlo,monospace;
}
```

## Motion

| Interaction | Duration | Easing | Rule |
| --- | --- | --- | --- |
| Hover | 120ms | ease-out | Colour only, never layout |
| Panel open | 180ms | custom ease | Transform and opacity only |
| Drawer slide | 200ms | custom ease | Transform only |
| Page transition | 180ms | ease-out | Opacity and small translate |
| Loading shimmer | 1200ms | linear, infinite | Only after 300ms of waiting |
| Boot sequence | 5000ms | staged | Skippable by any key or click |

`prefers-reduced-motion` disables all non-essential animation, including the boot
sequence, which falls back to an immediate static render.

