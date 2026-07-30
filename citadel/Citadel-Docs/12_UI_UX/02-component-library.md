---
title: "Component Library Specification"
volume: "Volume 4 — UI/UX Design System"
status: Approved
version: 1.0
owner: Design
updated: 2026-07-29
classification: Internal
---

# Component Library Specification

| | |
|---|---|
| **Volume** | Volume 4 — UI/UX Design System |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Design |
| **Last updated** | 2026-07-29 |

---


## Buttons

| Variant | Use | Visual | Confirmation |
| --- | --- | --- | --- |
| Primary | The main action on a screen — one per view | Filled accent | None |
| Secondary | Alternative actions | Outlined | None |
| Ghost | Tertiary, in-table actions | Text only until hover | None |
| Destructive | Deletes or disconnects | Red outline, red text | Modal with typed confirmation for irreversible actions |
| Critical | Requires four-eyes approval | Red outline with a lock glyph | Modal stating a second approver is required |

States: default, hover, active, focus-visible, disabled, loading. **Loading state must
preserve button width** to prevent layout shift.

## Tables

The most important component in the product; most screens are tables.

| Requirement | Specification |
| --- | --- |
| Row height | 38px default, 30px compact |
| Header | Sticky, monospace uppercase label at 10px |
| Sorting | Click to sort, shift-click for multi-column |
| Selection | Checkbox column when bulk actions exist |
| Row actions | Right-aligned ghost buttons, revealed on hover, always present for keyboard |
| Empty state | Explanatory text plus a primary action — never a bare "no data" |
| Loading | Skeleton rows matching final layout, after 300ms |
| Error | Inline banner above the table; the table retains any prior data |
| Pagination | Cursor-based; "load more" rather than page numbers |
| Density | User-toggleable, persisted per user |
| Column config | Show, hide and reorder; persisted per user per table |

## Forms

| Rule | Rationale |
| --- | --- |
| Labels above fields, never placeholder-as-label | Placeholders vanish on focus and fail accessibility |
| Validate on blur, not on keystroke | Keystroke validation is hostile while typing |
| Errors appear below the field with an icon | Colour alone fails colour-blind users |
| Required fields marked, not optional ones | Fewer marks in the common case |
| Destructive forms require typed confirmation | Prevents muscle-memory mistakes |
| Show the effect before the save | Policy forms display blast radius inline |

## Cards, dialogs and drawers

| Component | Use | Dismissal | Max width |
| --- | --- | --- | --- |
| Card | Grouping related content | n/a | Container width |
| Dialog | Focused decision or short form | Escape, backdrop click, explicit cancel | 620px |
| Wide dialog | Multi-field form | Explicit cancel only | 900px |
| Drawer | Detail inspection without losing context | Escape, backdrop click, close button | 580px |
| Sheet (mobile) | Any of the above on small screens | Swipe down, close button | 100vw |

A dialog that performs a destructive action **cannot** be dismissed by backdrop click.

## Charts and graphs

| Type | Use | Requirements |
| --- | --- | --- |
| Time series | Trends over time | Always show the axis; never truncate the y-axis to exaggerate |
| Distribution | Severity or category breakdown | Order by severity, not alphabetically |
| Sparkline | Inline trend in a table cell | No axis; tooltip on hover |
| Gauge | Value against a threshold | Show the threshold explicitly |
| Heatmap | Activity by time and entity | Colourblind-safe scale |
| Sankey | Attack chain flow | Interactive; nodes expand to detail |

Every chart supports **drill-through**. A chart that cannot be clicked to reach its
underlying records is a decoration, not a tool.

## Navigation

| Element | Behaviour |
| --- | --- |
| Sidebar | Grouped by pillar; badges show actionable counts only |
| Badge semantics | Red = requires action, amber = pending, blue = informational |
| Breadcrumb | Monospace, lowercase, path-style: `operate / sessions` |
| Tenant switcher | Always visible for MSP users; shows the current tenant unambiguously |
| Search | Global, keyboard-accessible with `/`, searches across entity types |
| Command palette | `Cmd+K` — navigation plus actions |

## Wizards

Used for multi-step processes: tenant onboarding, policy creation, agent deployment.

- Progress indicator showing all steps and the current position
- Back is always available; forward is blocked until the step is valid
- State is preserved on navigate-away and restored on return
- A summary step precedes any commit
- Cancellation confirms if data would be lost

## Notifications

| Type | Position | Duration | Use |
| --- | --- | --- | --- |
| Toast | Bottom right | 3.6 s | Action confirmation |
| Persistent toast | Bottom right | Until dismissed | Errors requiring acknowledgement |
| Inline banner | Above content | Until resolved | Contextual warnings |
| Modal alert | Centre | Until acknowledged | Critical, blocking |
| Badge | On navigation | Until cleared | Pending counts |

## Status indicators

The most consequential component. Getting this wrong makes the product lie.

| State | Colour | Icon | When |
| --- | --- | --- | --- |
| Healthy | Green | Filled circle | Verified good within the freshness window |
| Degraded | Amber | Half circle | Working with reduced capability |
| Failed | Red | Cross circle | Verified bad |
| Unknown | Grey | Hollow circle | Cannot determine — **never green** |
| Stale | Grey with age | Clock | Last known state, with the age shown |

