---
title: "Figma Library Structure"
volume: "Volume 4 — UI/UX Design System"
status: Approved
version: 1.0
owner: Design
updated: 2026-07-29
classification: Internal
---

# Figma Library Structure

| | |
|---|---|
| **Volume** | Volume 4 — UI/UX Design System |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Design |
| **Last updated** | 2026-07-29 |

---


## Library organisation

| File | Contents | Consumers |
| --- | --- | --- |
| CITADEL — Foundations | Colour, type, spacing, elevation, motion tokens | All other files |
| CITADEL — Components | Buttons, tables, forms, cards, dialogs, charts | Product files |
| CITADEL — Patterns | Composed patterns: filter bar, detail drawer, wizard | Product files |
| CITADEL — Product | Every screen at three breakpoints | Engineering |
| CITADEL — Prototypes | Interactive flows for testing | Research |
| CITADEL — Brand | Logo, partner white-label templates | Marketing, Channel |

## Token synchronisation

Figma variables map one-to-one to the CSS custom properties in Volume 4. Tokens are
exported to `design-tokens.json` and consumed by the build, so a colour change in Figma
propagates to code without manual transcription.

## Component naming

```
Component/Variant/State
Button/Primary/Default
Button/Primary/Hover
Button/Destructive/Loading
Table/Row/Selected
Status/Unknown/Default        ← note: never green
```

## Handoff expectations

- Every screen shows all six states: loading, empty, populated, error, partial, permission-limited
- Every interactive element annotates its keyboard behaviour
- Every colour references a token, never a raw hex value
- Responsive behaviour shown at all three breakpoints
- Accessibility notes on any non-obvious interaction

