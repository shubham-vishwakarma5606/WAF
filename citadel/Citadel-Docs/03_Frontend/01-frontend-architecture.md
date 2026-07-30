---
title: "Frontend Architecture"
volume: "Volume 4 — UI/UX Design System"
status: Approved
version: 1.0
owner: Frontend Engineering
updated: 2026-07-29
classification: Internal
---

# Frontend Architecture

| | |
|---|---|
| **Volume** | Volume 4 — UI/UX Design System |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Frontend Engineering |
| **Last updated** | 2026-07-29 |

---


## Stack

| Concern | Choice | Rationale |
| --- | --- | --- |
| Framework | React 18 with TypeScript | Team familiarity, ecosystem, concurrent rendering |
| Build | Vite | Fast HMR; no webpack configuration to maintain |
| Routing | TanStack Router | Type-safe routes, search-param state |
| Server state | TanStack Query | Caching, invalidation and background refetch solved |
| Client state | Zustand | Minimal; most state is server state |
| Styling | CSS custom properties + CSS modules | Design tokens map directly; no runtime cost |
| Charts | visx | Composable; we control accessibility |
| Tables | TanStack Table | Headless; we own the markup and its semantics |
| Forms | React Hook Form + Zod | Schema shared with the API contract |
| Testing | Vitest + Testing Library + Playwright | Unit, component and end-to-end |

## State management doctrine

Most application state is **server state**, not client state. Treating it as client state
is the primary cause of stale-data bugs.

| State kind | Owner | Example |
| --- | --- | --- |
| Server state | TanStack Query | Sessions, detections, policy, licences |
| URL state | Router search params | Filters, pagination cursor, selected tab |
| Ephemeral UI state | Component local | Dialog open, hover, focus |
| Cross-cutting client state | Zustand | Theme, sidebar collapse, tenant context |
| Form state | React Hook Form | In-progress edits |

Anything that can be derived is derived. Anything shareable lives in the URL, so a view
can be sent to a colleague.

## Data fetching rules

1. Every query declares a staleness appropriate to its data — live sessions 5 seconds, licence data 5 minutes
2. Mutations invalidate precisely; never invalidate the whole cache
3. Optimistic updates only where rollback is safe and visible
4. Every list uses cursor pagination through infinite query
5. Live views use server-sent events, not polling
6. Loading state appears only after 300 ms to avoid flicker

## Component structure

```
src/
├── app/                    routes, layouts, providers
├── features/               one directory per module
│   └── sessions/
│       ├── api/            query and mutation hooks
│       ├── components/     feature-specific components
│       ├── hooks/
│       └── types.ts
├── shared/
│   ├── ui/                 design system primitives
│   ├── hooks/
│   └── lib/
└── styles/
    └── tokens.css          generated from design tokens
```

Features do not import from one another. Shared behaviour moves to `shared/`.

## Performance budgets

| Metric | Budget |
| --- | --- |
| Initial JS bundle (gzipped) | < 180 KB |
| Route chunk (gzipped) | < 60 KB |
| Largest Contentful Paint | < 1.8 s |
| Interaction to Next Paint | < 200 ms |
| Cumulative Layout Shift | < 0.05 |
| Time to Interactive | < 2.5 s |

Enforced in CI. A pull request exceeding a budget by more than 3% fails.

## Accessibility in code

- Semantic HTML first; ARIA only where semantics are insufficient
- Every interactive element is a real button or link, never a div with onClick
- Focus management on route change and dialog open or close
- Live regions for async updates that must be announced
- axe-core runs in component tests; violations fail the build

## Error boundaries

Three levels, so a single failure never blanks the application:

1. **Widget level** — a failed widget shows its own error; the dashboard still renders
2. **Route level** — a failed route shows a retry; navigation still works
3. **Application level** — last resort with a reload option and a correlation id to quote

