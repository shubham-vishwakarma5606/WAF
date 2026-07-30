---
title: "Dashboard — Command Center"
volume: "Volume 5 — Wireframes"
status: Approved
version: 1.0
owner: Design
updated: 2026-07-29
classification: Internal
---

# Dashboard — Command Center

> Fleet posture, KPI strip, latest detections, quick actions

| | |
|---|---|
| **Volume** | Volume 5 — Wireframes |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Design |
| **Last updated** | 2026-07-29 |

---


## Purpose

Fleet posture, KPI strip, latest detections, quick actions.

## Layout regions

| Region | Content | Behaviour |
| --- | --- | --- |
| Header | Screen title, breadcrumb, global search, user menu | Sticky |
| Sidebar | Primary navigation with badges | Fixed on desktop, drawer on mobile |
| Toolbar | Filters, view controls, primary action | Sticky below header |
| Content | Primary data presentation | Scrollable |
| Detail | Drawer or panel for selected item | Overlay, dismissible |
| Footer | Pagination, result count, bulk action bar | Appears when relevant |

## Key components

- KPI cards with drill-through
- Fabric health panel
- Quick action grid
- Latest detections feed

## States

| State | Presentation |
| --- | --- |
| Loading | Skeleton matching the final layout; appears only after 300 ms |
| Empty | Explanatory text and a primary action to create the first item |
| Populated | Standard rendering |
| Error | Inline banner with cause and retry; prior data retained if any |
| Partial | Loaded content shown; failed regions flagged individually |
| Permission-limited | Banner stating the view is filtered by permission |

## Interactions

| Trigger | Result |
| --- | --- |
| Row click | Opens the detail drawer without losing list context |
| Filter change | Re-queries; URL updates so the view is shareable |
| Bulk select | Reveals the bulk action bar with the selected count |
| Primary action | Opens a dialog or wizard |
| Keyboard `j`/`k` | Moves row focus |
| Keyboard `Enter` | Opens the focused row |
| Escape | Closes the drawer or dialog |

## Responsive behaviour

| Breakpoint | Adaptation |
| --- | --- |
| Desktop (> 1024px) | Full layout with fixed sidebar and side drawer |
| Tablet (640–1024px) | Collapsible sidebar, reduced columns, full-width drawer |
| Mobile (< 640px) | Bottom navigation, card list instead of table, full-screen sheet |

## Accessibility notes

- All interactive elements reachable by keyboard in logical order
- Table has a caption and column scope attributes
- Live regions announce data updates without stealing focus
- Status conveyed by icon and text, never colour alone
- Focus returns to the trigger element when a drawer closes

