---
title: "Wireframe Index"
volume: "Volume 5 — Wireframes"
status: Approved
version: 1.0
owner: Design
updated: 2026-07-29
classification: Internal
---

# Wireframe Index

> 41 screens specified. The shipped console is the normative reference: `citadel/packages/console/index.html`.

| | |
|---|---|
| **Volume** | Volume 5 — Wireframes |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Design |
| **Last updated** | 2026-07-29 |

---


## Where the design actually lives

There are no separate mockups, and that is deliberate rather than an omission.

Earlier phases referenced standalone prototype files — `citadel-portal.html`,
`console-wireframe.html`. They no longer exist: the prototype *became* the
product. Keeping a parallel mockup would have meant maintaining two designs and
letting them drift, and a wireframe that disagrees with the shipped screen is
worse than no wireframe, because someone will build from it.

So the running console is the design artefact. It is a single dependency-free
file you can open in a browser:

| Artefact | Location | Coverage |
| --- | --- | --- |
| **Shipped console** | `citadel/packages/console/index.html` | 32 screens, every action wired, boot sequence |
| New-screen modules | `citadel/packages/console/screens/*.js` | 15 screens added post-prototype |
| Design tokens | `index.html` `:root` block | colour, spacing and type scale, WCAG AA verified |
| Run it | `cd citadel && npm start` | seeded data on http://127.0.0.1:3000 |

The wireframes below describe *intent* — purpose, layout regions, states,
responsive behaviour. Where they and the console disagree, the console is
correct and the wireframe is stale.

## Visual design system

Volume 4 (`12_UI_UX/`) documents the tokens, and `citadel/ACCESSIBILITY.md`
records the measured contrast ratios: every foreground token clears 4.5:1 on
every background it is used on, verified in a real browser by axe-core rather
than asserted.

## Screen index

| # | Screen | Purpose | Key components |
| --- | --- | --- | --- |
| 1 | [Dashboard — Command Center](./screens/dashboard.md) | Fleet posture, KPI strip, latest detections, quick actions | 4 |
| 2 | [Live Sessions](./screens/live-sessions.md) | Real-time connected users with telemetry and risk | 4 |
| 3 | [Session Detail Drawer](./screens/session-detail.md) | Full session context including effective config provenance | 5 |
| 4 | [Users & Timeline](./screens/user-timeline.md) | Unified chronological history for one identity | 4 |
| 5 | [Local Server Users](./screens/local-users.md) | Cross-platform account provisioning | 4 |
| 6 | [Devices & Endpoints](./screens/devices.md) | Managed endpoint inventory and posture | 4 |
| 7 | [Hosts & Pools](./screens/hosts.md) | Infrastructure health and capacity | 3 |
| 8 | [Policies — Roles & Config](./screens/policies.md) | Role hierarchy with provenance inspection | 4 |
| 9 | [Policy Simulation](./screens/policy-simulate.md) | Blast radius before commit | 4 |
| 10 | [Permission Matrix](./screens/permission-matrix.md) | Admin roles against permissions | 4 |
| 11 | [Approvals Queue](./screens/approvals.md) | Four-eyes decisions | 4 |
| 12 | [Detections (EDR)](./screens/detections.md) | Triage queue with ATT&CK mapping | 4 |
| 13 | [Process Explorer](./screens/process-tree.md) | Ancestry reconstruction | 4 |
| 14 | [Threat Hunting](./screens/threat-hunt.md) | Telemetry search | 4 |
| 15 | [SIEM Search](./screens/siem-search.md) | Cross-source log query | 4 |
| 16 | [SIEM Sources](./screens/siem-sources.md) | Ingestion health | 4 |
| 17 | [XDR Incidents](./screens/incidents.md) | Correlated incident queue | 3 |
| 18 | [Incident Detail](./screens/incident-detail.md) | Attack chain and blast radius | 4 |
| 19 | [SOAR Playbooks](./screens/playbooks.md) | Automation library | 3 |
| 20 | [Playbook Designer](./screens/playbook-designer.md) | Visual authoring | 4 |
| 21 | [SOC Case Queue](./screens/soc-cases.md) | Analyst work queue with SLA | 4 |
| 22 | [AI Threat Engine](./screens/ai-threat.md) | Three engines with fusion | 4 |
| 23 | [Threat Intelligence](./screens/threat-intel.md) | Indicator management | 4 |
| 24 | [Cloud Posture](./screens/cloud-posture.md) | CSPM findings | 4 |
| 25 | [Vulnerabilities](./screens/vulnerabilities.md) | Risk-ranked findings | 4 |
| 26 | [Patch Management](./screens/patch.md) | Ring-based rollout | 4 |
| 27 | [Applications](./screens/applications.md) | Published application catalogue | 3 |
| 28 | [Remote Support](./screens/remote-support.md) | Attended and unattended | 3 |
| 29 | [Compliance](./screens/compliance.md) | Framework status | 3 |
| 30 | [Reports](./screens/reports.md) | Template library and scheduling | 3 |
| 31 | [Audit Log](./screens/audit-log.md) | Hash-chained event ledger | 4 |
| 32 | [Licensing](./screens/licensing.md) | Entitlement management | 4 |
| 33 | [MSP Portal](./screens/msp-portal.md) | Multi-tenant estate | 4 |
| 34 | [Partner Portal](./screens/partner-portal.md) | Channel management | 4 |
| 35 | [Customer Portal](./screens/customer-portal.md) | Client read-only view | 3 |
| 36 | [License Portal](./screens/license-portal.md) | Self-service licensing | 4 |
| 37 | [Marketplace](./screens/marketplace.md) | Integrations and content | 3 |
| 38 | [Settings & API](./screens/settings.md) | Platform configuration | 4 |
| 39 | [Mobile — Dashboard](./screens/mobile-dashboard.md) | Summary on small screens | 3 |
| 40 | [Mobile — Approvals](./screens/mobile-approvals.md) | Approve on the move | 3 |
| 41 | [Tablet — Alert Triage](./screens/tablet-triage.md) | Split view | 3 |

## State coverage requirement

Every screen must specify all six states. A screen missing any of these is incomplete:

1. **Loading** — skeleton matching final layout, shown after 300 ms
2. **Empty** — no data exists yet, with an action to create some
3. **Populated** — the normal case
4. **Error** — the request failed, with a retry path
5. **Partial** — some data loaded, some failed, clearly distinguished
6. **Permission-limited** — the viewer may see only part, stated explicitly

