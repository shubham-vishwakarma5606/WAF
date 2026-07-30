import { MODULES, PILLARS, permissionCatalogue, eventCatalogue, apiCatalogue, counts } from './modules.mjs';
import { write, doc, table, bullets, numbered, slug } from './lib.mjs';

/* ══════════════════════ VOLUME 4 — UI/UX DESIGN SYSTEM ═════════════════ */
export function volume4() {

  write('12_UI_UX/01-design-system.md', doc({
    vol: 'Volume 4 — UI/UX Design System',
    title: 'Design System Foundations',
    owner: 'Design',
    body: `
## Design philosophy

CITADEL is used by people making consequential decisions under time pressure, often at
three in the morning. The interface must therefore be **legible before it is beautiful**,
and **honest before it is reassuring**.

Three rules follow from that:

${numbered([
'**Never show a green tick you cannot justify.** Unknown state is shown as unknown, not as healthy.',
'**Distinguish zero from empty from loading.** These are three different facts and conflating them causes real mistakes.',
'**Destructive actions look destructive.** Colour, confirmation and audit disclosure are proportional to consequence.'
])}

## Colour palette

Dark mode is the default because security operations run in low-light environments for
long shifts. Light mode is fully supported, not an afterthought.

### Semantic colours

${table(['Token', 'Dark', 'Light', 'Meaning'], [
['`--critical`', '#f85149', '#c81e1e', 'Requires immediate action'],
['`--warning`', '#d29922', '#b45309', 'Requires attention'],
['`--success`', '#3fb950', '#15803d', 'Verified good state'],
['`--info`', '#4f9cf9', '#1d4ed8', 'Neutral information'],
['`--accent`', '#a371f7', '#7c3aed', 'Interactive emphasis'],
['`--unknown`', '#5b6878', '#94a3b8', 'State cannot be determined — never green']
])}

### Surface colours

${table(['Token', 'Dark', 'Light', 'Use'], [
['`--bg`', '#0b0f14', '#f8fafc', 'Page background'],
['`--panel`', '#121821', '#ffffff', 'Card and panel'],
['`--panel-2`', '#19212c', '#f1f5f9', 'Nested panel, table header'],
['`--panel-3`', '#212b38', '#e2e8f0', 'Active and hover'],
['`--line`', '#28323f', '#cbd5e1', 'Borders and dividers']
])}

### Text colours

${table(['Token', 'Dark', 'Light', 'Use', 'Min contrast'], [
['`--tx`', '#e8eff7', '#0f172a', 'Primary text', '14.2:1'],
['`--tx-2`', '#8d9bad', '#475569', 'Secondary text', '5.8:1'],
['`--tx-3`', '#5b6878', '#64748b', 'Tertiary, labels', '4.6:1']
])}

All combinations meet **WCAG 2.2 AA**; primary text meets AAA.

## Typography

${table(['Role', 'Family', 'Size', 'Weight', 'Line height'], [
['Display', 'System sans', '32px', '700', '1.15'],
['H1', 'System sans', '22px', '650', '1.25'],
['H2', 'System sans', '17px', '640', '1.3'],
['H3', 'System sans', '14px', '640', '1.35'],
['Body', 'System sans', '13px', '400', '1.55'],
['Small', 'System sans', '11.5px', '400', '1.5'],
['Label', 'Monospace', '10px', '600', '1.4'],
['Data', 'Monospace', '11px', '400', '1.5'],
['Code', 'Monospace', '12px', '400', '1.6']
])}

**Numeric and identifier data is always monospace.** IP addresses, hashes, sequence
numbers and timestamps must align vertically for scanning.

## Spacing scale

A 4-pixel base grid. Permitted values only:

${table(['Token', 'Value', 'Typical use'], [
['`--sp-1`', '4px', 'Icon-to-label gap'],
['`--sp-2`', '8px', 'Inline element gap'],
['`--sp-3`', '12px', 'Component internal padding'],
['`--sp-4`', '16px', 'Card padding'],
['`--sp-5`', '20px', 'Section gap'],
['`--sp-6`', '24px', 'Major section gap'],
['`--sp-8`', '32px', 'Page-level separation'],
['`--sp-12`', '48px', 'Hero spacing']
])}

## Grid and layout

${table(['Breakpoint', 'Width', 'Columns', 'Gutter', 'Sidebar'], [
['Mobile', '< 640px', '4', '16px', 'Overlay drawer'],
['Tablet', '640–1024px', '8', '20px', 'Collapsible, icon-only'],
['Desktop', '1024–1440px', '12', '24px', 'Fixed 224px'],
['Wide', '> 1440px', '12', '24px', 'Fixed 224px, content max 1600px']
])}

## Design tokens

Tokens are the contract between design and engineering. Components consume tokens; they
never hard-code values.

\`\`\`css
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
\`\`\`

## Motion

${table(['Interaction', 'Duration', 'Easing', 'Rule'], [
['Hover', '120ms', 'ease-out', 'Colour only, never layout'],
['Panel open', '180ms', 'custom ease', 'Transform and opacity only'],
['Drawer slide', '200ms', 'custom ease', 'Transform only'],
['Page transition', '180ms', 'ease-out', 'Opacity and small translate'],
['Loading shimmer', '1200ms', 'linear, infinite', 'Only after 300ms of waiting'],
['Boot sequence', '5000ms', 'staged', 'Skippable by any key or click']
])}

\`prefers-reduced-motion\` disables all non-essential animation, including the boot
sequence, which falls back to an immediate static render.
`}));

  write('12_UI_UX/02-component-library.md', doc({
    vol: 'Volume 4 — UI/UX Design System',
    title: 'Component Library Specification',
    owner: 'Design',
    body: `
## Buttons

${table(['Variant', 'Use', 'Visual', 'Confirmation'], [
['Primary', 'The main action on a screen — one per view', 'Filled accent', 'None'],
['Secondary', 'Alternative actions', 'Outlined', 'None'],
['Ghost', 'Tertiary, in-table actions', 'Text only until hover', 'None'],
['Destructive', 'Deletes or disconnects', 'Red outline, red text', 'Modal with typed confirmation for irreversible actions'],
['Critical', 'Requires four-eyes approval', 'Red outline with a lock glyph', 'Modal stating a second approver is required']
])}

States: default, hover, active, focus-visible, disabled, loading. **Loading state must
preserve button width** to prevent layout shift.

## Tables

The most important component in the product; most screens are tables.

${table(['Requirement', 'Specification'], [
['Row height', '38px default, 30px compact'],
['Header', 'Sticky, monospace uppercase label at 10px'],
['Sorting', 'Click to sort, shift-click for multi-column'],
['Selection', 'Checkbox column when bulk actions exist'],
['Row actions', 'Right-aligned ghost buttons, revealed on hover, always present for keyboard'],
['Empty state', 'Explanatory text plus a primary action — never a bare "no data"'],
['Loading', 'Skeleton rows matching final layout, after 300ms'],
['Error', 'Inline banner above the table; the table retains any prior data'],
['Pagination', 'Cursor-based; "load more" rather than page numbers'],
['Density', 'User-toggleable, persisted per user'],
['Column config', 'Show, hide and reorder; persisted per user per table']
])}

## Forms

${table(['Rule', 'Rationale'], [
['Labels above fields, never placeholder-as-label', 'Placeholders vanish on focus and fail accessibility'],
['Validate on blur, not on keystroke', 'Keystroke validation is hostile while typing'],
['Errors appear below the field with an icon', 'Colour alone fails colour-blind users'],
['Required fields marked, not optional ones', 'Fewer marks in the common case'],
['Destructive forms require typed confirmation', 'Prevents muscle-memory mistakes'],
['Show the effect before the save', 'Policy forms display blast radius inline']
])}

## Cards, dialogs and drawers

${table(['Component', 'Use', 'Dismissal', 'Max width'], [
['Card', 'Grouping related content', 'n/a', 'Container width'],
['Dialog', 'Focused decision or short form', 'Escape, backdrop click, explicit cancel', '620px'],
['Wide dialog', 'Multi-field form', 'Explicit cancel only', '900px'],
['Drawer', 'Detail inspection without losing context', 'Escape, backdrop click, close button', '580px'],
['Sheet (mobile)', 'Any of the above on small screens', 'Swipe down, close button', '100vw']
])}

A dialog that performs a destructive action **cannot** be dismissed by backdrop click.

## Charts and graphs

${table(['Type', 'Use', 'Requirements'], [
['Time series', 'Trends over time', 'Always show the axis; never truncate the y-axis to exaggerate'],
['Distribution', 'Severity or category breakdown', 'Order by severity, not alphabetically'],
['Sparkline', 'Inline trend in a table cell', 'No axis; tooltip on hover'],
['Gauge', 'Value against a threshold', 'Show the threshold explicitly'],
['Heatmap', 'Activity by time and entity', 'Colourblind-safe scale'],
['Sankey', 'Attack chain flow', 'Interactive; nodes expand to detail']
])}

Every chart supports **drill-through**. A chart that cannot be clicked to reach its
underlying records is a decoration, not a tool.

## Navigation

${table(['Element', 'Behaviour'], [
['Sidebar', 'Grouped by pillar; badges show actionable counts only'],
['Badge semantics', 'Red = requires action, amber = pending, blue = informational'],
['Breadcrumb', 'Monospace, lowercase, path-style: `operate / sessions`'],
['Tenant switcher', 'Always visible for MSP users; shows the current tenant unambiguously'],
['Search', 'Global, keyboard-accessible with `/`, searches across entity types'],
['Command palette', '`Cmd+K` — navigation plus actions']
])}

## Wizards

Used for multi-step processes: tenant onboarding, policy creation, agent deployment.

${bullets([
'Progress indicator showing all steps and the current position',
'Back is always available; forward is blocked until the step is valid',
'State is preserved on navigate-away and restored on return',
'A summary step precedes any commit',
'Cancellation confirms if data would be lost'
])}

## Notifications

${table(['Type', 'Position', 'Duration', 'Use'], [
['Toast', 'Bottom right', '3.6 s', 'Action confirmation'],
['Persistent toast', 'Bottom right', 'Until dismissed', 'Errors requiring acknowledgement'],
['Inline banner', 'Above content', 'Until resolved', 'Contextual warnings'],
['Modal alert', 'Centre', 'Until acknowledged', 'Critical, blocking'],
['Badge', 'On navigation', 'Until cleared', 'Pending counts']
])}

## Status indicators

The most consequential component. Getting this wrong makes the product lie.

${table(['State', 'Colour', 'Icon', 'When'], [
['Healthy', 'Green', 'Filled circle', 'Verified good within the freshness window'],
['Degraded', 'Amber', 'Half circle', 'Working with reduced capability'],
['Failed', 'Red', 'Cross circle', 'Verified bad'],
['Unknown', 'Grey', 'Hollow circle', 'Cannot determine — **never green**'],
['Stale', 'Grey with age', 'Clock', 'Last known state, with the age shown']
])}
`}));

  write('12_UI_UX/03-accessibility-responsive.md', doc({
    vol: 'Volume 4 — UI/UX Design System',
    title: 'Accessibility, Responsive & Theming',
    owner: 'Design',
    body: `
## Accessibility commitment

**WCAG 2.2 Level AA on every screen.** This is a release gate, not an aspiration. A new
screen that fails automated or manual accessibility checks does not ship.

## Requirements

${table(['Area', 'Requirement', 'Verification'], [
['Contrast', 'Text 4.5:1, large text 3:1, UI components 3:1', 'Automated in CI'],
['Keyboard', 'Every action reachable and operable by keyboard', 'Manual test per screen'],
['Focus', 'Visible focus indicator, 3:1 contrast, never removed', 'Automated'],
['Screen reader', 'Semantic HTML; ARIA only where semantics are insufficient', 'Manual with NVDA and VoiceOver'],
['Motion', '`prefers-reduced-motion` honoured', 'Automated'],
['Colour independence', 'No information conveyed by colour alone', 'Design review'],
['Targets', 'Minimum 24×24px, 44×44px on touch', 'Automated'],
['Zoom', 'Usable at 200% without horizontal scroll', 'Manual'],
['Timeouts', 'Warned and extendable', 'Manual'],
['Errors', 'Identified in text, associated with the field', 'Automated']
])}

## Keyboard shortcuts

${table(['Key', 'Action', 'Scope'], [
['`Cmd/Ctrl+K`', 'Command palette', 'Global'],
['`/`', 'Focus search', 'Global'],
['`g` then `d`', 'Go to dashboard', 'Global'],
['`g` then `s`', 'Go to sessions', 'Global'],
['`g` then `a`', 'Go to alerts', 'Global'],
['`Escape`', 'Close dialog or drawer', 'Contextual'],
['`j` / `k`', 'Next / previous row', 'Tables'],
['`Enter`', 'Open focused row', 'Tables'],
['`x`', 'Toggle row selection', 'Tables'],
['`?`', 'Show shortcut reference', 'Global']
])}

## Responsive strategy

Not every screen belongs on every device. We are explicit about which do.

${table(['Screen', 'Mobile', 'Tablet', 'Desktop'], [
['Dashboard', 'Summary cards only', 'Full, single column', 'Full grid'],
['Live sessions', 'Card list', 'Reduced columns', 'Full table'],
['Session detail', 'Full', 'Full', 'Full drawer'],
['Alert triage', 'Full', 'Full', 'Full'],
['Approvals', 'Full — this matters on mobile', 'Full', 'Full'],
['Policy editor', 'View only', 'Limited edit', 'Full'],
['Threat hunt', 'Not available', 'Limited', 'Full'],
['Report builder', 'Not available', 'Not available', 'Full'],
['Playbook designer', 'Not available', 'View only', 'Full']
])}

Where a screen is unavailable on a device we say so plainly and offer the nearest useful
alternative, rather than rendering something unusable.

## Mobile-specific behaviour

${bullets([
'Bottom navigation bar replaces the sidebar',
'Tables become card lists with the two most important fields prominent',
'Swipe gestures for common row actions',
'Push notifications for approvals and critical alerts',
'Biometric unlock for the mobile application',
'Offline read of recently viewed data'
])}

## Theming

${table(['Theme', 'Default for', 'Notes'], [
['Dark', 'All users', 'Optimised for long low-light shifts'],
['Light', 'User preference', 'Full parity, not a degraded variant'],
['System', 'Follows OS preference', 'Default behaviour on first login'],
['High contrast', 'Accessibility preference', 'Exceeds AAA contrast']
])}

Theme is a user preference stored server-side, so it follows the user across devices.
Partner branding overrides accent colours but **may not override semantic colours** —
a partner cannot make "critical" green.

## Internationalisation

${table(['Aspect', 'Support'], [
['Languages at launch', 'English (India, UK, US)'],
['Planned', 'Hindi, Arabic, French, German, Spanish, Portuguese'],
['Text direction', 'LTR at launch; RTL layout ready for Arabic'],
['Dates', 'Locale-aware; ISO 8601 in all exports and API responses'],
['Numbers', 'Locale-aware separators'],
['Timezone', 'User-selected; UTC stored, always shown with the zone'],
['Pluralisation', 'ICU MessageFormat']
])}
`}));

  console.log('  Volume 4 written');
}

/* ═══════════════════════ VOLUME 5 — WIREFRAMES ═════════════════════════ */
export function volume5() {
  const screens = [
    ['Dashboard — Command Center', 'dashboard', 'Fleet posture, KPI strip, latest detections, quick actions',
     ['KPI cards with drill-through', 'Fabric health panel', 'Quick action grid', 'Latest detections feed']],
    ['Live Sessions', 'live-sessions', 'Real-time connected users with telemetry and risk',
     ['Filter chips with counts', 'Streaming table', 'Risk bar per row', 'Row drawer with 5 tabs']],
    ['Session Detail Drawer', 'session-detail', 'Full session context including effective config provenance',
     ['Overview tab', 'Effective config with chains', 'Event timeline', 'Metrics', 'Actions']],
    ['Users & Timeline', 'user-timeline', 'Unified chronological history for one identity',
     ['Identity summary', 'Risk indicator', 'Cross-module timeline', 'Action bar']],
    ['Local Server Users', 'local-users', 'Cross-platform account provisioning',
     ['Platform-mixed inventory', 'Password age warnings', 'Create wizard', 'Provisioning log']],
    ['Devices & Endpoints', 'devices', 'Managed endpoint inventory and posture',
     ['Compliance grid', 'OS distribution', 'Protection coverage', 'Bulk actions']],
    ['Hosts & Pools', 'hosts', 'Infrastructure health and capacity',
     ['Health scores', 'Capacity forecast banner', 'Drain and patch actions']],
    ['Policies — Roles & Config', 'policies', 'Role hierarchy with provenance inspection',
     ['Role tree', 'Effective config panel', 'Provenance chains', 'Simulate control']],
    ['Policy Simulation', 'policy-simulate', 'Blast radius before commit',
     ['Proposed change form', 'Verdict banner', 'Diff table', 'Impact counts']],
    ['Permission Matrix', 'permission-matrix', 'Admin roles against permissions',
     ['Sticky first column', 'Risk badges', 'Four-eyes indicators', 'Scope row']],
    ['Approvals Queue', 'approvals', 'Four-eyes decisions',
     ['Pending list', 'Impact column', 'Approve and reject', 'Self-request lockout']],
    ['Detections (EDR)', 'detections', 'Triage queue with ATT&CK mapping',
     ['Severity ordering', 'ATT&CK badges', 'Bulk triage', 'Process tree link']],
    ['Process Explorer', 'process-tree', 'Ancestry reconstruction',
     ['Interactive tree', 'Command lines', 'Timeline scrubber', 'Response actions']],
    ['Threat Hunting', 'threat-hunt', 'Telemetry search',
     ['Query editor with autocomplete', 'Result grid', 'Saved queries', 'Export']],
    ['SIEM Search', 'siem-search', 'Cross-source log query',
     ['Query bar', 'Field sidebar', 'Histogram', 'Result stream']],
    ['SIEM Sources', 'siem-sources', 'Ingestion health',
     ['Source list', 'Parse failure rates', 'Volume sparklines', 'Dead-letter access']],
    ['XDR Incidents', 'incidents', 'Correlated incident queue',
     ['Incident list', 'Member signal count', 'Attack chain preview']],
    ['Incident Detail', 'incident-detail', 'Attack chain and blast radius',
     ['Chain visualisation', 'Entity graph', 'Cross-domain response', 'Member signals']],
    ['SOAR Playbooks', 'playbooks', 'Automation library',
     ['Playbook list with versions', 'Enablement state', 'Execution history']],
    ['Playbook Designer', 'playbook-designer', 'Visual authoring',
     ['Canvas with nodes', 'Action palette', 'Validation panel', 'Dry-run control']],
    ['SOC Case Queue', 'soc-cases', 'Analyst work queue with SLA',
     ['My queue ordering', 'SLA risk indicators', 'Assignment', 'Handover board']],
    ['AI Threat Engine', 'ai-threat', 'Three engines with fusion',
     ['Engine tiles with toggles', 'Detection table', 'Confidence bars', 'Blocklist panel']],
    ['Threat Intelligence', 'threat-intel', 'Indicator management',
     ['Indicator search', 'Source health', 'Retro-hunt', 'Allow-list']],
    ['Cloud Posture', 'cloud-posture', 'CSPM findings',
     ['Findings by benchmark', 'Account coverage', 'Remediation controls', 'Suppressions']],
    ['Vulnerabilities', 'vulnerabilities', 'Risk-ranked findings',
     ['Priority ranking', 'Exploit indicators', 'Patch reconciliation', 'Acceptance register']],
    ['Patch Management', 'patch', 'Ring-based rollout',
     ['Compliance posture', 'Ring progress', 'Halt indicators', 'Rollback']],
    ['Applications', 'applications', 'Published application catalogue',
     ['Application list', 'Grant management', 'Rollout state']],
    ['Remote Support', 'remote-support', 'Attended and unattended',
     ['Computer list', 'Wake-on-LAN', 'Session controls']],
    ['Compliance', 'compliance', 'Framework status',
     ['Framework cards', 'Control coverage', 'Evidence export']],
    ['Reports', 'reports', 'Template library and scheduling',
     ['Template grid', 'Schedule manager', 'Generation history']],
    ['Audit Log', 'audit-log', 'Hash-chained event ledger',
     ['Chain verification banner', 'Category filters', 'Event table', 'Detail modal with JSON']],
    ['Licensing', 'licensing', 'Entitlement management',
     ['Licence table', 'Utilisation bars', 'Edition matrix', 'Seat optimiser']],
    ['MSP Portal', 'msp-portal', 'Multi-tenant estate',
     ['Tenant grid', 'MRR summary', 'Cross-tenant threats', 'Delegation']],
    ['Partner Portal', 'partner-portal', 'Channel management',
     ['Tier status', 'Deal registration', 'Enablement', 'Marketing assets']],
    ['Customer Portal', 'customer-portal', 'Client read-only view',
     ['Posture summary', 'Case status', 'Partner branding']],
    ['License Portal', 'license-portal', 'Self-service licensing',
     ['Key management', 'Activation list', 'Renewal', 'Invoice history']],
    ['Marketplace', 'marketplace', 'Integrations and content',
     ['Integration catalogue', 'Playbook content', 'Install flow']],
    ['Settings & API', 'settings', 'Platform configuration',
     ['API tokens', 'Webhooks', 'Policy versions', 'Branding']],
    ['Mobile — Dashboard', 'mobile-dashboard', 'Summary on small screens',
     ['Stacked KPI cards', 'Bottom navigation', 'Pull to refresh']],
    ['Mobile — Approvals', 'mobile-approvals', 'Approve on the move',
     ['Card list', 'Swipe actions', 'Biometric confirm']],
    ['Tablet — Alert Triage', 'tablet-triage', 'Split view',
     ['List and detail split', 'Touch targets', 'Landscape optimised']]
  ];

  write('Wireframes/README.md', doc({
    vol: 'Volume 5 — Wireframes',
    title: 'Wireframe Index',
    subtitle: `${screens.length} screens specified. The shipped console is the normative reference: \`citadel/packages/console/index.html\`.`,
    owner: 'Design',
    body: `
## Where the design actually lives

There are no separate mockups, and that is deliberate rather than an omission.

Earlier phases referenced standalone prototype files — \`citadel-portal.html\`,
\`console-wireframe.html\`. They no longer exist: the prototype *became* the
product. Keeping a parallel mockup would have meant maintaining two designs and
letting them drift, and a wireframe that disagrees with the shipped screen is
worse than no wireframe, because someone will build from it.

So the running console is the design artefact. It is a single dependency-free
file you can open in a browser:

${table(['Artefact', 'Location', 'Coverage'], [
['**Shipped console**', '\`citadel/packages/console/index.html\`', '32 screens, every action wired, boot sequence'],
['New-screen modules', '\`citadel/packages/console/screens/*.js\`', '15 screens added post-prototype'],
['Design tokens', '\`index.html\` \`:root\` block', 'colour, spacing and type scale, WCAG AA verified'],
['Run it', '\`cd citadel && npm start\`', 'seeded data on http://127.0.0.1:3000'],
])}

The wireframes below describe *intent* — purpose, layout regions, states,
responsive behaviour. Where they and the console disagree, the console is
correct and the wireframe is stale.

## Visual design system

Volume 4 (\`12_UI_UX/\`) documents the tokens, and \`citadel/ACCESSIBILITY.md\`
records the measured contrast ratios: every foreground token clears 4.5:1 on
every background it is used on, verified in a real browser by axe-core rather
than asserted.

## Screen index

${table(['#', 'Screen', 'Purpose', 'Key components'],
  screens.map((s, i) => [i + 1, `[${s[0]}](./screens/${s[1]}.md)`, s[2], s[3].length]))}

## State coverage requirement

Every screen must specify all six states. A screen missing any of these is incomplete:

${numbered([
'**Loading** — skeleton matching final layout, shown after 300 ms',
'**Empty** — no data exists yet, with an action to create some',
'**Populated** — the normal case',
'**Error** — the request failed, with a retry path',
'**Partial** — some data loaded, some failed, clearly distinguished',
'**Permission-limited** — the viewer may see only part, stated explicitly'
])}
`}));

  for (const [name, id, purpose, components] of screens) {
    write(`Wireframes/screens/${id}.md`, doc({
      vol: 'Volume 5 — Wireframes',
      title: name,
      subtitle: purpose,
      owner: 'Design',
      body: `
## Purpose

${purpose}.

## Layout regions

${table(['Region', 'Content', 'Behaviour'], [
['Header', 'Screen title, breadcrumb, global search, user menu', 'Sticky'],
['Sidebar', 'Primary navigation with badges', 'Fixed on desktop, drawer on mobile'],
['Toolbar', 'Filters, view controls, primary action', 'Sticky below header'],
['Content', 'Primary data presentation', 'Scrollable'],
['Detail', 'Drawer or panel for selected item', 'Overlay, dismissible'],
['Footer', 'Pagination, result count, bulk action bar', 'Appears when relevant']
])}

## Key components

${bullets(components)}

## States

${table(['State', 'Presentation'], [
['Loading', 'Skeleton matching the final layout; appears only after 300 ms'],
['Empty', 'Explanatory text and a primary action to create the first item'],
['Populated', 'Standard rendering'],
['Error', 'Inline banner with cause and retry; prior data retained if any'],
['Partial', 'Loaded content shown; failed regions flagged individually'],
['Permission-limited', 'Banner stating the view is filtered by permission']
])}

## Interactions

${table(['Trigger', 'Result'], [
['Row click', 'Opens the detail drawer without losing list context'],
['Filter change', 'Re-queries; URL updates so the view is shareable'],
['Bulk select', 'Reveals the bulk action bar with the selected count'],
['Primary action', 'Opens a dialog or wizard'],
['Keyboard `j`/`k`', 'Moves row focus'],
['Keyboard `Enter`', 'Opens the focused row'],
['Escape', 'Closes the drawer or dialog']
])}

## Responsive behaviour

${table(['Breakpoint', 'Adaptation'], [
['Desktop (> 1024px)', 'Full layout with fixed sidebar and side drawer'],
['Tablet (640–1024px)', 'Collapsible sidebar, reduced columns, full-width drawer'],
['Mobile (< 640px)', 'Bottom navigation, card list instead of table, full-screen sheet']
])}

## Accessibility notes

${bullets([
'All interactive elements reachable by keyboard in logical order',
'Table has a caption and column scope attributes',
'Live regions announce data updates without stealing focus',
'Status conveyed by icon and text, never colour alone',
'Focus returns to the trigger element when a drawer closes'
])}
`}));
  }

  console.log(`  Volume 5 written (${screens.length} screens)`);
}

/* ═══════════════════════ VOLUME 9 — AI ARCHITECTURE ════════════════════ */
export function volume9() {
  write('08_AI/01-ai-architecture.md', doc({
    vol: 'Volume 9 — AI Architecture',
    title: 'AI Architecture',
    owner: 'AI Engineering',
    body: `
## Position on AI

AI in a security product is held to a higher standard than AI elsewhere, because a
confident wrong answer causes real harm. Our constraints:

${numbered([
'**Grounded or silent.** Every factual claim cites the records it came from. An answer we cannot ground is not given.',
'**Never autonomous on state.** The Copilot proposes; a human disposes. No AI component changes state without explicit confirmation.',
'**Permission-inheriting.** The AI sees exactly what the calling user sees — never more.',
'**No training on customer data.** Ever, without explicit and revocable opt-in.',
'**Explainable detection.** An ML block records its top contributing features.',
'**Private deployment available.** Regulated tenants can run entirely on their own infrastructure.'
])}

## Component architecture

\`\`\`
┌────────────────────────────────────────────────────────────┐
│  AI COPILOT (conversational)                               │
│  Intent → Retrieval → Grounding → Generation → Citation    │
└────────────────────────────────────────────────────────────┘
                            │
┌────────────────────────────────────────────────────────────┐
│  LLM GATEWAY                                               │
│  Routing · Guardrails · Injection defence · Budget · Audit │
└────────────────────────────────────────────────────────────┘
        │                │                  │
┌───────────────┐ ┌──────────────┐ ┌──────────────────┐
│ Cloud models  │ │ Private cloud│ │ On-premises      │
│ (default)     │ │ (dedicated)  │ │ (air-gap capable)│
└───────────────┘ └──────────────┘ └──────────────────┘

┌────────────────────────────────────────────────────────────┐
│  DETECTION MODELS (not conversational)                     │
│  Static classifier · Behavioural UEBA · Fusion engine      │
└────────────────────────────────────────────────────────────┘
\`\`\`

## LLM gateway

The gateway is the only path to any language model. No service calls a model directly.

${table(['Responsibility', 'Implementation'], [
['Provider routing', 'Per-tenant configuration selects cloud, private or on-premises'],
['Guardrails', 'Pre and post-generation policy checks with configurable refusal categories'],
['Injection defence', 'Ingested content is delimited, escaped and instruction-stripped'],
['Permission propagation', 'The calling principal context travels with every retrieval'],
['Budget enforcement', 'Token quotas per tenant with warning thresholds'],
['Audit', 'Every prompt, response and refusal recorded'],
['Fallback policy', 'Explicitly none — a model outage refuses rather than silently switching provider']
])}

That last row matters: silently falling back to a different provider could send data to a
jurisdiction the tenant has excluded. We fail the request instead.

## Retrieval and grounding

${numbered([
'**Intent classification** — determine which data domains are relevant',
'**Permission-scoped retrieval** — query only what the calling user may see',
'**Relevance ranking** — hybrid keyword and vector search',
'**Context assembly** — construct the grounding set with explicit record identifiers',
'**Generation** — the model receives grounding plus a citation instruction',
'**Citation validation** — every claim is checked against the grounding set; uncited claims are stripped',
'**Confidence assessment** — low retrieval confidence produces an explicit uncertainty statement'
])}

Step 6 is the one most implementations skip. Generating citations is easy; **validating
that the citations actually support the claim** is what prevents confident fabrication.

## Prompt templates

Templates are versioned artefacts, reviewed like code.

${table(['Template', 'Purpose', 'Grounding source'], [
['`incident.summarise`', 'Plain-language incident narrative', 'Incident, member signals, entity graph'],
['`detection.explain`', 'Why this detection fired', 'Detection record, rule, ATT&CK mapping'],
['`policy.explain`', 'Why this config value applies', 'Provenance chain from the resolver'],
['`query.translate`', 'Natural language to query language', 'Schema catalogue, saved query examples'],
['`playbook.draft`', 'Generate a playbook skeleton', 'Action library, similar playbooks'],
['`report.narrate`', 'Commentary on report data', 'Report dataset only'],
['`hunt.suggest`', 'Propose hunting hypotheses', 'Recent detections, threat intelligence'],
['`triage.recommend`', 'Suggest a triage disposition', 'Similar closed cases, detection detail']
])}

## Guardrails

${table(['Category', 'Behaviour', 'Configurable'], [
['Out-of-scope requests', 'Politely refuse and redirect', 'No'],
['Requests for data outside permission', 'State that no accessible data matches', 'No'],
['Destructive action requests', 'Propose, never execute; require confirmation', 'No'],
['Credential or secret disclosure', 'Refuse absolutely', 'No'],
['Speculation beyond evidence', 'State uncertainty explicitly', 'No'],
['Offensive security guidance', 'Refuse by default', 'Yes — enabled for red teams'],
['Legal or compliance advice', 'Refuse; direct to a professional', 'Yes'],
['Content generation unrelated to security', 'Refuse', 'Yes']
])}

## Prompt injection defence

Attack surface: any ingested content the model sees — file names, process command lines,
email subjects, web page titles, log messages. All of it is attacker-controllable.

${table(['Defence layer', 'Mechanism'], [
['Structural delimitation', 'Ingested content is wrapped in unambiguous delimiters and marked as data'],
['Instruction stripping', 'Imperative patterns in ingested content are neutralised'],
['Privilege separation', 'The model never holds credentials; all actions route through permission checks'],
['Output validation', 'Responses proposing actions are parsed structurally, never executed as text'],
['Detection', 'Injection attempts raise a security event and are logged with the source'],
['No self-modification', 'The model cannot alter its own system prompt or guardrails']
])}

## Detection models

Distinct from the Copilot. These are not language models and they run on the endpoint.

${table(['Model', 'Type', 'Location', 'Latency budget', 'Explainability'], [
['Static classifier', 'Gradient-boosted trees over PE/ELF/Mach-O features', 'On endpoint', '< 50 ms', 'Top-5 feature attribution'],
['Behavioural scorer', 'Sequence model over syscall patterns', 'On endpoint', '< 200 ms', 'Contributing behaviour list'],
['UEBA baseline', 'Per-user statistical model', 'Cloud', '< 1 s', 'Signal breakdown with weights'],
['Fusion', 'Weighted combination with decisive floors', 'Cloud and endpoint', '< 10 ms', 'Per-engine contribution']
])}

### Fusion logic

\`\`\`
fused = max(
    signature,                          // a definite IOC stands alone
    iprep if iprep >= 95,               // confirmed C2 needs no corroboration
    0.62·behavioural + 0.22·iprep + 0.16·signature
)
\`\`\`

The second floor was added after testing revealed that a maximum-reputation botnet C2
address scored only 59 under pure weighting — below the termination threshold. A confirmed
hostile infrastructure hit should not require behavioural corroboration to act.

## Model lifecycle

${table(['Stage', 'Gate', 'Rollback'], [
['Training', 'Reproducible pipeline, versioned dataset', 'n/a'],
['Validation', 'Precision, recall and FP rate against a held-out set', 'Rejected if below threshold'],
['Signing', 'Artefact signed with an HSM key', 'Unsigned models never load'],
['Shadow', 'Runs alongside production, decisions logged not enforced', 'Instant'],
['Canary (1%)', 'FP rate monitored continuously', 'Automatic on regression'],
['Ring 2 (10%)', 'Same gates', 'Automatic'],
['Fleet', 'Full deployment', 'Manual, one command']
])}

## Private and on-premises AI

Ultimate-edition tenants may run the entire AI stack on their own infrastructure.

${table(['Deployment', 'Model hosting', 'Data flow', 'Suitable for'], [
['Cloud (default)', 'CITADEL-managed provider', 'Prompts leave the tenant boundary', 'Most tenants'],
['Private cloud', 'Dedicated instance in the tenant cloud account', 'Stays in the tenant account', 'Data-residency requirements'],
['On-premises', 'Customer hardware, open-weight model', 'Never leaves the customer network', 'Air-gapped and highly regulated']
])}

On-premises deployment accepts lower model capability in exchange for absolute data
containment. We document that trade-off explicitly rather than pretending parity.

## Cost governance

${table(['Control', 'Mechanism'], [
['Per-tenant token budget', 'Hard cap with warning at 80%'],
['Response caching', 'Identical grounded queries within 5 minutes reuse the response'],
['Model tiering', 'Simple intents route to smaller, cheaper models'],
['Context trimming', 'Grounding sets capped by relevance score, not just token count'],
['Streaming', 'Responses stream so users can stop generation early']
])}
`}));

  console.log('  Volume 9 written');
}

/* ═══════════════════════ VOLUME 10 — DEVOPS ════════════════════════════ */
export function volume10() {
  write('10_DevOps/01-devops-architecture.md', doc({
    vol: 'Volume 10 — DevOps Architecture',
    title: 'DevOps Architecture',
    owner: 'Platform Engineering',
    body: `
## Principles

${numbered([
'**Everything is code.** Infrastructure, configuration, policy and pipelines are version-controlled and reviewed.',
'**The pipeline is the only path to production.** No manual deployment, no exceptions, including hotfixes.',
'**Roll forward by default, roll back when necessary.** Both must be one command and under five minutes.',
'**Observability precedes features.** A service without instrumentation is not production-ready.',
'**Cost is a first-class metric.** Per-tenant cost telemetry from day one.'
])}

## Container and orchestration

${table(['Layer', 'Technology', 'Rationale'], [
['Container runtime', 'containerd', 'Standard, lightweight'],
['Base images', 'Distroless', 'Minimal attack surface; no shell in production images'],
['Orchestration', 'Kubernetes 1.29+', 'Standard, portable across clouds'],
['Packaging', 'Helm 3', 'Templating with sensible release management'],
['Service mesh', 'Linkerd', 'mTLS and observability without Istio complexity'],
['Ingress', 'Envoy Gateway', 'Gateway API, performant'],
['Secrets', 'External Secrets Operator + Vault', 'No secrets in cluster manifests'],
['Policy', 'Kyverno', 'Admission control as code']
])}

## Repository strategy

${table(['Repository', 'Contents', 'Release cadence'], [
['`citadel-platform`', 'Core services, API, shared libraries', 'Continuous'],
['`citadel-agent`', 'Cross-platform agent', 'Fortnightly'],
['`citadel-console`', 'Web console', 'Continuous'],
['`citadel-infra`', 'Terraform, Helm charts, Kyverno policies', 'On change'],
['`citadel-docs`', 'This documentation portal', 'Continuous'],
['`citadel-sdk-*`', 'Language SDKs', 'On API change'],
['`terraform-provider-citadel`', 'Terraform provider', 'On API change']
])}

A modular monolith for the platform rather than a repository per service. At our team
size, cross-repository coordination costs more than it saves.

## CI/CD pipeline

\`\`\`
commit → lint → unit → build → SAST → dependency scan → container scan
       → integration → contract → e2e → sign → publish
       → deploy dev → smoke → deploy staging → full suite + load
       → manual gate → canary 5% → observe 30m → 25% → observe 30m → 100%
\`\`\`

${table(['Stage', 'Duration budget', 'Failure action'], [
['Lint and format', '30 s', 'Block'],
['Unit tests', '3 min', 'Block'],
['Build', '4 min', 'Block'],
['SAST', '2 min', 'Block on high or critical'],
['Dependency scan', '1 min', 'Block on critical'],
['Container scan', '2 min', 'Block on high or critical'],
['Integration tests', '8 min', 'Block'],
['Contract tests', '2 min', 'Block'],
['End-to-end', '12 min', 'Block'],
['Sign and publish', '2 min', 'Block'],
['Deploy dev + smoke', '4 min', 'Auto-rollback'],
['Deploy staging + full', '25 min', 'Block promotion'],
['Canary', '60 min observation', 'Auto-rollback on SLO breach']
])}

Total commit-to-production: approximately **2 hours 15 minutes** with no manual intervention
beyond the single production gate.

## Deployment strategies

${table(['Strategy', 'Used for', 'Rollback time'], [
['Rolling', 'Stateless services, routine changes', '< 2 min'],
['Canary', 'All production changes', '< 1 min (traffic shift)'],
['Blue-green', 'Database migrations, breaking changes', '< 30 s (DNS or router flip)'],
['Feature flag', 'Behaviour changes, gradual exposure', 'Instant'],
['Agent staged rings', 'Agent updates', 'Halt ring progression']
])}

### Agent rollout rings

${table(['Ring', 'Population', 'Soak', 'Halt trigger'], [
['Internal', 'CITADEL infrastructure', '48 h', 'Any crash'],
['Canary', '1% of fleet, opted-in tenants', '72 h', 'Crash rate > 0.1%'],
['Early', '10%', '72 h', 'Crash rate > 0.05%'],
['Broad', '50%', '48 h', 'Crash rate > 0.02%'],
['Fleet', '100%', '—', 'Manual halt available']
])}

## Observability

${table(['Signal', 'Stack', 'Retention'], [
['Metrics', 'Prometheus + Thanos', '15 months'],
['Logs', 'OpenSearch', '30 days hot, 1 year cold'],
['Traces', 'OpenTelemetry + Tempo', '7 days'],
['Profiles', 'Pyroscope', '7 days'],
['Dashboards', 'Grafana', 'Version-controlled'],
['Alerts', 'Alertmanager → PagerDuty', 'Indefinite']
])}

### Required instrumentation

Every service must expose, before it is considered production-ready:

${bullets([
'RED metrics: rate, errors, duration — per endpoint',
'Saturation: connection pools, queue depth, memory',
'Business metrics: per-tenant request volume and cost',
'Health endpoints: `/health/live` and `/health/ready` with distinct semantics',
'Structured logs with correlation and tenant identifiers on every line',
'Distributed traces with propagated context'
])}

## Alerting philosophy

${table(['Principle', 'Application'], [
['Alert on symptoms, not causes', 'Alert on "session admission failing", not "database CPU high"'],
['Every alert is actionable', 'An alert with no runbook is deleted'],
['Page only for user impact', 'Everything else is a ticket'],
['Error budgets govern paging', 'Burning budget fast pages; slow burn is a ticket'],
['No flapping', 'Minimum 5-minute sustained condition']
])}

## Infrastructure as code

${table(['Layer', 'Tool', 'State'], [
['Cloud infrastructure', 'Terraform', 'Remote state with locking'],
['Kubernetes resources', 'Helm + Argo CD', 'Git as source of truth'],
['Cluster policy', 'Kyverno', 'Git'],
['Database schema', 'Versioned SQL migrations', 'Tracked in a migrations table'],
['Platform policy', 'CITADEL Terraform provider', 'Git — policy as code, dogfooded']
])}

We manage our own platform configuration through our own Terraform provider. If it is not
good enough for us, it is not good enough to ship.

## Environments

${table(['Environment', 'Purpose', 'Data', 'Access'], [
['Local', 'Development', 'Synthetic (PGlite)', 'Developer'],
['Dev', 'Integration', 'Synthetic', 'Engineering'],
['Staging', 'Pre-production validation', 'Anonymised production-shaped', 'Engineering + QA'],
['Sandbox', 'Customer and partner evaluation', 'Synthetic', 'Public'],
['Production', 'Live', 'Customer', 'On-call only, JIT elevation, fully audited'],
['DR', 'Disaster recovery', 'Replicated', 'Break-glass only']
])}

Production access uses our own JIT elevation with four-eyes approval for anything
destructive. Engineers do not hold standing production credentials.

## Cost management

${table(['Control', 'Implementation'], [
['Per-tenant cost attribution', 'Resource tagging plus request-level accounting'],
['Right-sizing', 'Weekly automated recommendation from utilisation data'],
['Spot instances', 'Stateless workloads only, with graceful drain'],
['Storage tiering', 'Automatic hot → warm → cold by age'],
['Idle cleanup', 'Non-production environments suspend outside working hours'],
['Budget alerts', 'Per-service and per-tenant thresholds']
])}
`}));

  console.log('  Volume 10 written');
}

/* ═══════════════════════ VOLUME 11 — TESTING ═══════════════════════════ */
export function volume11() {
  const acCount = MODULES.reduce((a, m) => a + m.acceptance.length, 0);

  write('11_Testing/01-test-strategy.md', doc({
    vol: 'Volume 11 — Testing Documentation',
    title: 'Test Strategy',
    owner: 'Quality Engineering',
    body: `
## Testing philosophy

A security platform that claims to prove things must itself be proven. Our test suite is
not a quality gate bolted on at the end — it is the mechanism by which the product's
central claims are verified continuously.

Three claims must be re-verified on every build:

${numbered([
'**Tenant isolation holds.** A tenant cannot see another tenant\'s data at the query layer.',
'**The audit chain is unbreakable.** Update and delete are refused; verification detects tampering.',
'**Separation of duties is enforced.** Self-approval is impossible; deny beats allow.'
])}

If any of these fail, nothing else about the product matters.

## Current verified state

The working implementation carries **248 passing tests** across three suites:

${table(['Suite', 'Tests', 'Verifies'], [
['Database', '88', 'Role resolution, policy precedence and locking, OS scoping, deny-wins, self-approval constraint, hash chain, append-only triggers, 24 planner combinations, CIDR matching, fusion maths, licence gating, RLS isolation, config history'],
['API', '128', 'Authentication, permission gating with denial auditing, four-eyes interception, cross-platform provisioning, agent contract, threat endpoints, licensing, MSP, session brokering, audit self-auditing, tenant isolation over HTTP'],
['Agent', '32', 'Real platform detection, all three platform modules, real shell execution, dry-run safety, full enrol-poll-execute-report cycle against a live API']
])}

## Test pyramid

${table(['Level', 'Proportion', 'Runs on', 'Duration budget'], [
['Unit', '60%', 'Every commit', '< 3 min'],
['Integration', '25%', 'Every commit', '< 8 min'],
['Contract', '5%', 'Every commit', '< 2 min'],
['End-to-end', '8%', 'Every commit', '< 12 min'],
['Manual exploratory', '2%', 'Every release', '1 day']
])}

## Test types

${table(['Type', 'Scope', 'Frequency', 'Owner'], [
['Unit', 'Single function or class', 'Every commit', 'Developer'],
['Integration', 'Service plus real database', 'Every commit', 'Developer'],
['Contract', 'API schema compatibility', 'Every commit', 'Developer'],
['End-to-end', 'Full user journey', 'Every commit', 'QA'],
['Performance', 'Latency against budget', 'Every commit (regression gate)', 'Engineering'],
['Load', 'Sustained throughput', 'Weekly and pre-release', 'Engineering'],
['Soak', '72-hour stability', 'Pre-release', 'Engineering'],
['Chaos', 'Dependency failure injection', 'Weekly', 'SRE'],
['Security (SAST/DAST)', 'Code and running application', 'Every commit / every RC', 'Security'],
['Penetration', 'Full platform', 'Annual and major release', 'External'],
['Accessibility', 'WCAG 2.2 AA', 'Every UI commit', 'Design + QA'],
['Cross-platform', 'Windows, Linux, macOS parity', 'Every agent commit', 'Endpoint team'],
['Upgrade', 'Version N-1 to N migration', 'Every release', 'QA'],
['Disaster recovery', 'Restore from backup', 'Monthly', 'SRE']
])}

## Acceptance criteria as tests

Every acceptance criterion in Volume 2 maps to at least one automated test. There are
**${acCount} acceptance criteria** across ${MODULES.length} modules; coverage is tracked
and reported per module.

${table(['Module', 'Acceptance criteria', 'Required test type'],
  MODULES.slice(0, 21).map(m => [m.name, m.acceptance.length,
    m.pillar === 'endpoint' ? 'Integration + cross-platform' :
    m.pillar === 'platform' ? 'Integration + E2E' : 'Integration']))}

## Performance regression gates

A pull request that exceeds any budget fails CI. Budgets are in Volume 3.

${table(['Gate', 'Threshold', 'Action'], [
['Any p95 latency regression', '> 10% versus baseline', 'Block merge'],
['Memory growth', '> 5% versus baseline', 'Block merge'],
['Bundle size (console)', '> 3% versus baseline', 'Block merge'],
['Agent CPU (idle)', '> 1%', 'Block merge'],
['Database query count per request', 'Any increase', 'Review required']
])}

## Load testing profile

${table(['Scenario', 'Load', 'Duration', 'Success criteria'], [
['Steady state', '10K endpoints, 2K sessions, 20K EPS', '1 hour', 'All SLOs met'],
['Peak', '50K endpoints, 10K sessions, 100K EPS', '30 min', 'p99 within 2× budget'],
['Spike', '0 to peak in 60 s', '10 min', 'No errors, autoscale within 3 min'],
['Soak', '60% of peak', '72 hours', 'No memory growth, no connection leak'],
['Incident storm', '10K detections in 60 s', '5 min', 'No event loss, correlation lag < 5 min']
])}

## Chaos engineering

${table(['Experiment', 'Hypothesis', 'Frequency'], [
['Kill a service pod', 'Traffic reroutes with no user-visible error', 'Weekly'],
['Database failover', 'Reconnect within 30 s, no data loss', 'Monthly'],
['Kafka broker loss', 'Producers buffer, no event loss', 'Monthly'],
['Network partition', 'Circuit breakers open, degraded mode reported honestly', 'Monthly'],
['Cloud AZ loss', 'Full failover within 5 min', 'Quarterly'],
['Threat feed outage', 'Cached indicators continue, coverage marked degraded', 'Monthly'],
['LLM provider outage', 'Copilot refuses cleanly, no silent provider switch', 'Monthly']
])}

## Bug workflow

${table(['Severity', 'Definition', 'Response', 'Fix target'], [
['S1 Critical', 'Data loss, security breach, complete outage', 'Immediate page', '4 hours'],
['S2 High', 'Major feature broken, no workaround', 'Same business day', '3 days'],
['S3 Medium', 'Feature impaired, workaround exists', 'Next sprint', '2 sprints'],
['S4 Low', 'Cosmetic or minor inconvenience', 'Backlog', 'Best effort']
])}

### Bug lifecycle

\`\`\`
Reported → Triaged → Accepted → In progress → In review
        → Verified in staging → Released → Closed
                ↓ (at any point)
            Rejected / Duplicate / Cannot reproduce
\`\`\`

Every S1 and S2 requires a written post-incident review including a regression test that
would have caught it.

## Definition of Done

A change is done when **all** of the following are true:

${numbered([
'Code is written and peer-reviewed by at least one other engineer',
'Unit tests cover the new logic including failure paths',
'Integration tests cover the interaction with real dependencies',
'Any relevant acceptance criteria have automated tests',
'Performance budgets are met, verified by the regression gate',
'Security scans pass with no new high or critical findings',
'Audit events are emitted for every mutation, verified by test',
'Permissions are enforced and denials are audited, verified by test',
'Cross-platform behaviour verified on Windows, Linux and macOS where applicable',
'Accessibility verified for any UI change',
'Documentation updated: FRS, API reference, runbook as applicable',
'Feature flag configured if the change is behavioural',
'Rollback path documented and tested'
])}
`}));

  console.log('  Volume 11 written');
}

/* ═══════════════════ VOLUME 12 — OPERATIONS & RUNBOOKS ═════════════════ */
export function volume12() {
  const runbooks = [
    ['Agent mass disconnect', 'critical',
     'A large proportion of agents stop checking in simultaneously.',
     ['Confirm scope: one tenant, one region, or global',
      'Check control plane health and recent deploys',
      'Check certificate expiry on the agent endpoint',
      'Verify DNS resolution for the agent endpoint',
      'If a deploy correlates, roll back immediately',
      'If certificate-related, rotate and force renewal',
      'Confirm agents continue enforcing policy locally (they should)',
      'Communicate: agents are still protecting; only reporting is affected']],
    ['Audit chain verification failure', 'critical',
     'audit_verify() reports a broken sequence.',
     ['Do not modify anything — preserve the current state',
      'Record the broken sequence number and surrounding events',
      'Compare against the most recent signed anchor',
      'Determine whether the break is before or after the last good anchor',
      'Check database audit logs for direct connection attempts',
      'Escalate to the security lead immediately — this is a potential compromise',
      'Preserve a forensic copy before any remediation',
      'Notify affected tenants within the contractual window']],
    ['Tenant isolation concern', 'critical',
     'A report or observation suggests cross-tenant data visibility.',
     ['Treat as a confirmed breach until proven otherwise',
      'Capture the exact request, principal and tenant context',
      'Run the automated RLS boundary test suite immediately',
      'Review recent changes to policies, roles or the query layer',
      'If confirmed, disable the affected endpoint and notify',
      'Determine the scope of exposure from audit logs',
      'Notify affected tenants per regulatory obligation',
      'Post-incident: add a regression test before any fix ships']],
    ['SIEM ingestion backpressure', 'high',
     'Ingestion lag exceeds the SLA and continues rising.',
     ['Identify the highest-volume sources',
      'Confirm whether volume increased or capacity decreased',
      'Check ClickHouse disk, CPU and merge queue',
      'Scale ingestion workers horizontally',
      'If disk-bound, accelerate tiering to cold storage',
      'Shed lowest-priority sources only as a last resort, and log it',
      'Never drop events silently — buffer or reject explicitly']],
    ['Policy resolution incorrect', 'high',
     'A user reports the wrong configuration applying.',
     ['Retrieve the effective config with provenance for that principal',
      'Inspect the chain: which scope won, and why',
      'Check for a locked binding at a higher scope',
      'Check the merge strategy on the setting definition',
      'Verify effective roles and how each was derived',
      'Check for a recent policy change via the history table',
      'If the resolver is at fault, this is S1 — escalate',
      'Most commonly this is correct behaviour that was not understood; explain the chain']],
    ['Licence service outage', 'high',
     'The licence service is unreachable.',
     ['Confirm that licence checks are failing open, not closed',
      'Verify that no customer has lost access',
      'Check the licence database and cache',
      'Restore service',
      'Reconcile any sessions admitted during the outage',
      'Confirm no security control was disabled']],
    ['Model rollout regression', 'high',
     'A newly promoted detection model shows an elevated false-positive rate.',
     ['Confirm the automatic halt triggered',
      'If not, halt the rollout manually',
      'Revert to the previous model version',
      'Confirm reversion propagated to affected endpoints',
      'Identify the false-positive pattern',
      'Add the pattern to the validation set',
      'Do not re-promote until the validation set passes']],
    ['Ransomware detected on a customer endpoint', 'critical',
     'The ransomware engine reports active encryption.',
     ['Confirm the detection is not a false positive from a backup tool',
      'Verify the host was isolated automatically',
      'Identify the initial access vector from EDR telemetry',
      'Determine blast radius: which other hosts show the same indicators',
      'Trigger snapshot rollback if configured',
      'Preserve forensic evidence before remediation',
      'Guide the customer through their incident response',
      'Add observed indicators to the tenant blocklist and consider herd propagation']],
    ['Database failover', 'high',
     'The primary database becomes unavailable.',
     ['Confirm automatic failover initiated',
      'Verify the replica was promoted and is accepting writes',
      'Check application reconnection across all services',
      'Verify no data loss by comparing the audit sequence',
      'Confirm the audit chain still verifies',
      'Investigate the primary failure cause',
      'Rebuild the replica before considering the incident closed']],
    ['Certificate expiry', 'high',
     'A TLS or code-signing certificate is approaching or past expiry.',
     ['Identify all services using the certificate',
      'For agent certificates, confirm auto-renewal is functioning',
      'Issue and deploy the replacement',
      'Verify pinning configurations are updated',
      'For code signing, re-sign and re-publish affected artefacts',
      'Root cause: why did automated renewal not fire?']],
    ['Cost anomaly', 'medium',
     'Infrastructure cost rises sharply without a corresponding revenue change.',
     ['Identify the service and resource driving the increase',
      'Check for a runaway query or a retry storm',
      'Check for a tenant exceeding expected usage',
      'Verify storage tiering is functioning',
      'Check for orphaned resources from a failed deploy',
      'If tenant-driven, review their plan and contact commercially']],
    ['Onboard a new tenant', 'routine',
     'Standard tenant provisioning.',
     ['Create the tenant with the correct parent for MSP hierarchy',
      'Confirm the baseline policy template applied',
      'Verify all four threat engines are enabled',
      'Issue the licence with correct edition and seats',
      'Confirm branding if the partner is white-labelled',
      'Provide the agent installer and enrolment token',
      'Verify the first agent heartbeat and first audit event',
      'Confirm the tenant appears correctly in the MSP portal']],
    ['Restore from backup', 'critical',
     'Data recovery is required.',
     ['Identify the required recovery point',
      'Confirm the backup exists and passed its last verification',
      'Provision the restore target — never restore over production',
      'Restore and verify integrity, including audit chain verification',
      'Compare the audit sequence against the last known good',
      'Cut over with an explicit maintenance window',
      'Document any data loss precisely — never understate it']],
    ['Platform upgrade', 'routine',
     'Deploying a new platform version.',
     ['Confirm staging validation passed the full suite',
      'Verify database migrations are backward-compatible',
      'Confirm the rollback path is tested',
      'Deploy to canary at 5%',
      'Observe for 30 minutes against SLOs',
      'Progress to 25%, observe, then 100%',
      'Monitor for 24 hours before declaring complete',
      'Update the version in the documentation portal']]
  ];

  write('13_Runbooks/README.md', doc({
    vol: 'Volume 12 — Operations Guide',
    title: 'Operations Guide & Runbook Index',
    owner: 'SRE',
    body: `
## Purpose

Runbooks exist so that the person on call at 3am does not have to reason from first
principles. Every alert links to a runbook; **an alert without a runbook is deleted
rather than tolerated.**

## Runbook standards

${bullets([
'Written for someone who did not build the system',
'Numbered steps in the order they should be executed',
'Explicit about what NOT to do, where relevant',
'State the escalation point and when to use it',
'Reviewed after every incident that used them'
])}

## Index

${table(['#', 'Runbook', 'Severity', 'Trigger'],
  runbooks.map((r, i) => [i + 1, `[${r[0]}](./runbooks/${slug(r[0])}.md)`, r[1], r[2]]))}

## Severity definitions

${table(['Severity', 'Meaning', 'Response'], [
['critical', 'Data loss, security compromise or complete outage', 'Immediate page, all hands'],
['high', 'Significant degradation or a control not functioning', 'Page during hours, ticket after'],
['medium', 'Impaired but functioning', 'Next business day'],
['routine', 'Planned operational procedure', 'Scheduled']
])}

## Escalation path

${numbered([
'On-call engineer — first response, 15-minute acknowledgement',
'Service owner — if unresolved after 30 minutes',
'Engineering lead — if unresolved after 1 hour, or immediately for critical',
'CTO — security compromise, data loss, or outage beyond 2 hours',
'CEO — customer-notifiable incident or regulatory obligation triggered'
])}

## Health checks

${table(['Check', 'Endpoint or command', 'Healthy'], [
['API liveness', '`GET /health/live`', '200'],
['API readiness', '`GET /health/ready`', '200 with all dependencies up'],
['Audit chain', '`GET /v1/audit/verify`', '`ok: true`'],
['Agent connectivity', 'Agents reporting in the last 15 min', '> 98%'],
['Ingestion lag', 'Prometheus `siem_ingest_lag_seconds`', '< 30'],
['Policy resolution', 'Prometheus `policy_resolve_p95_ms`', '< 120'],
['Database replication lag', '`pg_stat_replication`', '< 5 s']
])}
`}));

  for (const [name, sev, trigger, steps] of runbooks) {
    write(`13_Runbooks/runbooks/${slug(name)}.md`, doc({
      vol: 'Volume 12 — Operations Guide',
      title: `Runbook: ${name}`,
      subtitle: `Severity: ${sev}`,
      owner: 'SRE',
      body: `
## Trigger

${trigger}

## Severity

**${sev}** — see the escalation path in the operations guide index.

## Before you start

${bullets([
'Acknowledge the alert so others know it is being handled',
'Open an incident channel if severity is high or critical',
'Note the start time — you will need it for the post-incident review'
])}

## Procedure

${numbered(steps)}

## Verification

Confirm resolution before closing:

${bullets([
'The triggering condition has cleared and remained clear for 15 minutes',
'No new alerts were caused by the remediation',
'Affected customers are notified if the impact was customer-visible',
'The audit chain still verifies if any data operation was involved'
])}

## Post-incident

${bullets([
'Record the timeline in the incident record',
'Identify the root cause, not just the trigger',
'Create a regression test if this was preventable in code',
'Update this runbook if any step was wrong or missing',
'Schedule the post-incident review within 5 business days for critical and high'
])}

## Escalate if

${bullets([
'The procedure above does not resolve the condition',
'The scope is wider than initially assessed',
'Customer data integrity may be affected',
'You are unsure — escalating early is always correct'
])}
`}));
  }

  console.log(`  Volume 12 written (${runbooks.length} runbooks)`);
}

/* ═════════════════════ VOLUME 13 — PARTNER DOCS ════════════════════════ */
export function volume13() {
  write('14_User_Guides/partner/01-partner-guide.md', doc({
    vol: 'Volume 13 — Partner Documentation',
    title: 'Partner Guide',
    owner: 'Channel',
    body: `
## Partner types

${table(['Type', 'Relationship', 'Branding', 'Support responsibility'], [
['Reseller', 'Sells CITADEL licences; customer contracts with CITADEL', 'CITADEL', 'CITADEL provides all tiers'],
['MSP', 'Manages the platform on behalf of clients', 'Optional white label', 'Partner tier 1–2, CITADEL tier 3'],
['MSSP', 'Provides security operations using the platform', 'Optional white label', 'Partner tier 1–2, CITADEL tier 3'],
['Distributor', 'Sells to resellers and MSPs in a territory', 'CITADEL', 'Distributor tier 1, CITADEL tier 2–3'],
['OEM', 'Embeds CITADEL in their own product', 'Full white label', 'Partner tier 1–2, CITADEL tier 3']
])}

## Getting started

${numbered([
'Sign the partner agreement and receive portal credentials',
'Complete technical certification (2 days, free)',
'Complete sales certification (1 day, free)',
'Receive your partner sandbox — Ultimate edition, 50 seats, unlimited duration',
'Register your first opportunity',
'Onboard your first client tenant'
])}

## The MSP portal

${table(['Capability', 'What it does'], [
['Tenant estate', 'Every managed client with seats, sessions, risk and commercial state'],
['One-click onboarding', 'Create a tenant with baseline policy and licence in under 2 minutes'],
['Cross-tenant threats', 'Correlate indicators across all your clients'],
['Herd immunity', 'Block once, propagate to every managed tenant'],
['Scoped delegation', 'Grant engineers access to specific clients only'],
['Consolidated billing', 'One invoice with per-client breakdown'],
['Bulk operations', 'Apply a policy change or generate reports across selected clients'],
['Branding', 'Your logo, colours and domain inherited by all client tenants']
])}

## Client onboarding checklist

${numbered([
'Create the tenant with the correct edition and seat count',
'Confirm the baseline policy template applied',
'Review and adjust the policy for the client context',
'Verify all threat engines are enabled',
'Deploy agents via your RMM',
'Confirm first heartbeat and first audit event',
'Configure notification routing to your service desk',
'Set up the client-facing portal if offered',
'Schedule the first monthly report',
'Document the client in your own CMDB'
])}

Target: **under 30 minutes** end to end.

## Deal registration

${table(['Aspect', 'Detail'], [
['Protection period', '90 days from approval, renewable once'],
['What it protects', 'The named account against direct sale and other partners'],
['Approval time', '1 business day'],
['Requirements', 'Named contact, opportunity size, expected close date'],
['Conflict resolution', 'First registered with demonstrated activity takes precedence']
])}

## Support model

${table(['Tier', 'Handled by', 'Scope'], [
['Tier 1', 'Partner', 'How-to questions, configuration, basic troubleshooting'],
['Tier 2', 'Partner', 'Complex configuration, policy design, integration'],
['Tier 3', 'CITADEL', 'Platform defects, architecture, escalations']
])}

When escalating to tier 3, include: tenant identifier, correlation id, exact reproduction
steps, expected versus actual behaviour, and what tier 1–2 already attempted.

## White labelling

Available at Gold tier and above. See Volume 1 for the full specification. Practical
steps:

${numbered([
'Upload your logo in SVG and PNG',
'Set your primary and accent colours',
'Configure your custom domain and verify DNS',
'We provision the TLS certificate automatically',
'Set your support contact details',
'Preview and publish'
])}

Semantic colours (critical, warning, success) cannot be overridden — a partner cannot
make "critical" appear green.

## Licence management

${table(['Task', 'How'], [
['Issue a licence to a client', 'MSP portal → Tenant → Issue licence, or `POST /v1/licenses`'],
['Add seats mid-term', 'Prorated automatically to the existing term end'],
['Transfer between clients', 'Releases all activations; requires confirmation'],
['Revoke', 'Immediate; disconnects sessions but does not disable endpoint protection'],
['Monitor utilisation', 'Seat optimiser reports right-size and upsell opportunities']
])}

## Commercial terms summary

${table(['Tier', 'Requirement', 'Discount', 'Payment'], [
['Registered', 'Signed agreement', '15%', 'Net 30'],
['Silver', '10 tenants or $25K', '25%', 'Net 30'],
['Gold', '40 tenants or $100K', '32%', 'Net 30'],
['Platinum', '150 tenants or $400K', '40%', 'Net 45']
])}

No minimum commitment at Registered tier. Tiers are performance-based and reviewed
quarterly; we notify before any demotion and allow a quarter to recover.
`}));

  console.log('  Volume 13 written');
}

/* ═══════════════════ VOLUME 14 — USER DOCUMENTATION ════════════════════ */
export function volume14() {
  write('14_User_Guides/01-administrator-guide.md', doc({
    vol: 'Volume 14 — User Documentation',
    title: 'Administrator Guide',
    owner: 'Documentation',
    body: `
## Who this is for

You administer CITADEL for your organisation. You configure policy, manage users and
roles, deploy agents and respond to what the platform reports.

## First 30 minutes

${numbered([
'**Sign in** with the credentials from your welcome email. Set up MFA immediately — you will not be able to proceed without it.',
'**Review the default roles.** Identity → Admin Roles. Note that Security Officer cannot delegate roles; this is intentional.',
'**Connect your directory.** Identity → Directory Sources. Active Directory, Entra ID, Okta and generic LDAP or SAML are supported.',
'**Create your first access role.** Identity → Roles. Start from Base-User and add restrictions rather than starting permissive.',
'**Deploy your first agent.** Devices → Add. Copy the enrolment command for your platform.',
'**Verify.** The endpoint should appear within 60 seconds and show its first audit event.'
])}

## Understanding policy resolution

This is the most important concept in the platform, and the one most likely to cause
confusion at first.

Configuration does not belong to a server. It belongs to a **person**, resolved at the
moment they connect, from a stack of scopes:

\`\`\`
system default  →  role  →  group  →  user  →  device  →  network
     (lowest)                                              (highest)
\`\`\`

Two things modify this:

**Locked bindings.** A value marked locked cannot be overridden by anything above it.
This is how you make an estate-wide prohibition stick even if someone creates a
permissive role later.

**Merge strategies.** Some settings do not simply override:

${table(['Strategy', 'Behaviour', 'Example'], [
['override', 'The highest scope wins outright', 'Default landing page'],
['most_restrictive', 'The tightest value wins regardless of scope', 'Idle timeout — a role can shorten it, never lengthen it'],
['intersection', 'List values narrow down the chain', 'Allowed countries — a role can remove countries, never add'],
['union', 'List values accumulate', 'Rarely used; permitted device classes']
])}

### Reading the provenance chain

When a value surprises you, open **Access → Policy → Effective config** for that user.
Every setting shows its full chain:

\`\`\`
session.idle_timeout_min = 15
  system default    30    (overridden)
  role Base-User    30    (overridden)
  role Finance      15    ✓ applied — most_restrictive
\`\`\`

This is the answer to "why is this happening?" and it is also the answer you give an
auditor.

## Before you change policy: simulate

Never save a policy change blind. Use **Simulate** first:

${bullets([
'It applies your change in a transaction, measures the effect, then rolls back',
'It tells you how many users are affected',
'It tells you how many active sessions would break',
'It shows the exact before-and-after diff'
])}

A change that would disconnect 3 people mid-afternoon is better discovered before you
click save.

## Managing local server accounts

You can create local operating system accounts on any host from one place, on any
platform. The platform generates the command sequence appropriate to the target:

${table(['Platform', 'What actually runs'], [
['Windows', '`New-LocalUser` and `Add-LocalGroupMember`'],
['Linux', '`useradd`, `chpasswd`, `chage`'],
['macOS', 'Six `dscl` calls, `createhomedir`, `dseditgroup`']
])}

You do not need to know this — you fill in the same form regardless. Use **Preview
commands** if you want to see exactly what will run before it runs.

**Passwords are never shown to you.** They are generated, stored as a vault reference,
and substituted on the host at execution. This is deliberate: a password you never see
is a password you cannot leak.

**Administrator group membership requires a second approver.** Requesting it returns
"pending approval" rather than creating the account. This is not a bug.

## Four-eyes approval

Certain actions cannot be performed by one person, regardless of their permissions:

${bullets([
'Adding a local user to an administrative group',
'Granting an MFA exemption',
'Opening a geographic allow-list',
'Disabling an AI detection engine',
'Deleting session recordings',
'Changing audit retention',
'Delegating administrative roles'
])}

Requesting one of these queues it for approval. **You cannot approve your own request** —
this is enforced by the database, not by a policy document.

## Reading the audit log

${table(['Question', 'Where to look'], [
['What did this user do?', 'Identity → Users → Timeline'],
['Who changed this policy?', 'Settings → Policy versions → Diff'],
['What applied on a past date?', 'Access → Policy → View as of date'],
['Has anything been tampered with?', 'Audit → Verify chain'],
['Who viewed this recording?', 'Audit log — `recording.view` events'],
['What was denied and why?', 'Audit log — filter by outcome `denied` or `blocked`']
])}

Note that **reading the audit log is itself logged.** This is intentional and is
frequently the control an auditor asks about.

## Common tasks

${table(['Task', 'Path'], [
['Add a user to a role', 'Identity → Roles → select → Members → Add'],
['Create a time-limited elevation', 'Identity → Elevation → Request, set an expiry'],
['Publish an application', 'Access → Applications → Publish'],
['Deploy a patch', 'Patch → Catalogue → Approve → Deploy to ring'],
['Investigate a detection', 'Detect → Detections → select → Investigate'],
['Isolate a compromised host', 'Devices → select → Isolate'],
['Generate a compliance report', 'Reports → Library → select framework → Generate'],
['Add an API token', 'Settings → API → New token'],
['Block an IP estate-wide', 'Defend → Blocklist → Add']
])}

## When something looks wrong

${numbered([
'**Check the provenance chain** before assuming a bug. Most "wrong" policy is correct behaviour that was not understood.',
'**Check the audit log** for a recent change.',
'**Check the freshness indicator** on any widget — you may be looking at stale data.',
'**Check whether your view is permission-limited** — the banner will tell you.',
'**Then** raise a support ticket, including the correlation id from the error.'
])}
`}));

  write('14_User_Guides/02-analyst-guide.md', doc({
    vol: 'Volume 14 — User Documentation',
    title: 'Analyst Guide',
    owner: 'Documentation',
    body: `
## Who this is for

You investigate and respond to security events. You live in the detection queue, the hunt
interface and the incident view.

## Your working day

${table(['Time', 'Activity', 'Where'], [
['Shift start', 'Accept handover, review open cases', 'SOC → Handover'],
['Continuous', 'Triage the detection queue by severity and SLA risk', 'SOC → My Queue'],
['As needed', 'Investigate detections and build incident context', 'Detect → Detections'],
['As needed', 'Hunt on hypotheses from intelligence', 'Detect → Hunt'],
['Shift end', 'Hand over with context, confirm acceptance', 'SOC → Handover']
])}

## Triage workflow

${numbered([
'**Read the detection**, including which engine fired and its confidence',
'**Check the fused score breakdown** — signature, reputation and behavioural contributions are shown separately',
'**Open the process tree** if it is an endpoint detection; the ancestry usually reveals the vector',
'**Check the entity across domains** — has this user, host or IP appeared elsewhere?',
'**Decide**: true positive, false positive, or benign true positive',
'**Act**: contain, monitor, or close with disposition',
'**Record why** — the next analyst needs your reasoning, not just your conclusion'
])}

## Understanding fused scores

A detection score combines three independent engines:

\`\`\`
fused = max(
    signature,                       // a definite IOC stands alone
    iprep if iprep >= 95,            // confirmed hostile infrastructure stands alone
    0.62·behavioural + 0.22·iprep + 0.16·signature
)
\`\`\`

Practical reading:

${table(['Pattern', 'Interpretation'], [
['High signature, low others', 'Known malware. High confidence. Act.'],
['High reputation, low others', 'Connection to known-bad infrastructure. Verify it is not a false attribution.'],
['High behavioural, low others', 'Something unusual for this user. Could be legitimate change. Investigate context.'],
['All three moderate', 'Corroborated. Treat seriously even though no single engine is decisive.'],
['High behavioural + moderate reputation', 'The classic compromised-account pattern.']
])}

## Response actions

${table(['Action', 'Effect', 'Reversible', 'Permission'], [
['Kill process', 'Terminates the process tree', 'No', '`edr.respond.kill`'],
['Quarantine file', 'Encrypts and isolates the file', 'Yes, 30 days', '`endpoint.quarantine.restore`'],
['Isolate host', 'Blocks all egress except management', 'Yes', '`edr.respond.isolate`'],
['Disable account', 'Revokes all sessions and blocks authentication', 'Yes', '`identity.assign`'],
['Block IP', 'Adds to the blocklist, optionally estate-wide', 'Yes', '`policy.write`'],
['Remote shell', 'Interactive shell on the host', 'n/a', '`edr.shell` (critical)'],
['Snapshot rollback', 'Restores files from before encryption', 'No', '`cloud.remediate`']
])}

**Every action you take is audited with your name.** Including opening a shell, including
watching a recording. This is not surveillance of you; it is what makes your actions
defensible.

## Hunting

Start from a hypothesis, not from data. Good hypotheses come from:

${bullets([
'New threat intelligence — "this group uses technique X; do we see it?"',
'An incident elsewhere — "this happened at another client; are we exposed?"',
'An anomaly you noticed — "why does this service account log on at night?"',
'A control gap — "what would we miss if an attacker did Y?"'
])}

Retro-hunt is your friend: when new intelligence arrives, match it against historical
telemetry rather than only watching forward.

## Working with the Copilot

The Copilot is grounded in your tenant's data and inherits **your** permissions — it
cannot see anything you cannot.

${table(['Good use', 'Poor use'], [
['"Summarise this incident"', '"Is this malicious?" — it cannot judge better than you'],
['"Who accessed the ERP from outside India last month?"', '"Write me a detection rule for everything bad"'],
['"Explain why this policy value applies"', '"Should I close this case?"'],
['"Draft a playbook for phishing response"', 'Anything where you would not verify the output']
])}

Every factual claim it makes is cited. **Click the citations.** If a claim has no
citation, it was withheld — the Copilot is designed to say "I do not have enough
information" rather than guess.

## Escalation

${table(['Situation', 'Escalate to', 'Timeframe'], [
['Confirmed compromise', 'Shift lead immediately', 'Immediate'],
['Suspected data exfiltration', 'Shift lead and security lead', 'Immediate'],
['Detection you cannot classify after 30 minutes', 'Shift lead', '30 minutes'],
['Possible platform defect', 'Engineering via support ticket', 'Same day'],
['SLA at 80%', 'Shift lead', 'Automatic notification']
])}
`}));

  write('14_User_Guides/03-faq-troubleshooting.md', doc({
    vol: 'Volume 14 — User Documentation',
    title: 'FAQ & Troubleshooting',
    owner: 'Documentation',
    body: `
## Frequently asked questions

### Why is my policy value not what I set?

Almost always because a higher-precedence scope or a locked binding is winning. Open the
effective configuration for the affected user and read the provenance chain — it shows
every candidate and which one applied, with the reason.

### Why can I not approve my own request?

Because separation of duties is enforced by a database constraint. This is deliberate and
cannot be overridden by any permission, including Super Admin.

### Why does the platform not show a password after creating a local user?

The password is generated server-side, stored as a vault reference, and substituted on the
host at execution time. It exists in plaintext only momentarily, on the target host. A
password you never see cannot leak from you.

### An endpoint shows "unknown" rather than "healthy". Why not green?

Because we do not know. Unknown means the platform cannot currently verify the state. We
never show green for unverified state — that would be the interface lying to you.

### My agent is offline. Is the endpoint unprotected?

No. Agents cache policy and content locally and continue enforcing indefinitely. Offline
means it is not *reporting*; it does not mean it is not *protecting*.

### Our licence expired. Did protection stop?

No. Licence state never disables security controls. The console becomes read-only and
reporting stops, but endpoints continue enforcing policy. A billing dispute must never
become a security incident.

### Why did my policy change get rejected as a conflict?

Two bindings at the same precedence set contradictory values. The platform refuses to
guess. Set an explicit priority on one of them.

### Can I delete an audit event?

No. Not through the interface, not through the API, and not through direct database
access — triggers refuse UPDATE and DELETE regardless of credential. This is what makes
the audit log evidence rather than logs.

### How do I prove a control was in force on a past date?

Access → Policy → View as of date. It reconstructs the exact effective configuration at
that instant from the automatically maintained history.

### Does the Copilot see our data?

It is grounded in your tenant's data and inherits the calling user's permissions. Your
data is never used for model training. Ultimate tenants can run the model entirely on
their own infrastructure.

## Troubleshooting

### Agent will not enrol

${table(['Symptom', 'Likely cause', 'Resolution'], [
['Connection refused', 'Firewall or proxy blocking', 'Allow outbound 443 to the agent endpoint'],
['Certificate error', 'TLS interception', 'Add the agent endpoint to the inspection bypass list'],
['401 unauthorized', 'Wrong or expired token', 'Reissue the enrolment token'],
['Enrols then disappears', 'Duplicate hostname', 'Hostnames must be unique per tenant'],
['macOS: silent failure', 'Missing TCC grants', 'Deploy the PPPC profile via MDM']
])}

### Sessions failing to start

${table(['Error', 'Meaning', 'Action'], [
['`license_denied`', 'No entitlement or seats exhausted', 'Check Licensing → utilisation'],
['`geo_blocked`', 'Source country not in the allow-list', 'Check the role\'s allowed countries'],
['`risk_blocked`', 'Fused risk exceeded the threshold', 'Review the detection; the breakdown is in the audit log'],
['`host_unavailable`', 'No healthy host in the pool', 'Check Hosts → health'],
['`policy_conflict`', 'Contradictory bindings', 'Resolve with an explicit priority']
])}

### Performance concerns

${table(['Symptom', 'Check', 'Typical cause'], [
['Slow console', 'Browser network tab, then service latency', 'Query returning too much data; add filters'],
['Slow search', 'Time range and result count', 'Range too broad; narrow it'],
['Agent using CPU', 'Whether a scan is running', 'Scheduled scan; adjust the throttle budget'],
['Ingestion lag', 'SIEM → Sources volume', 'Volume increase; scale or tier'],
['Dashboard stale', 'Freshness indicator on the widget', 'Upstream data source degraded']
])}

### Getting help

Include these when raising a ticket — without them the first response will just ask for them:

${bullets([
'Tenant identifier',
'Correlation id from the error response',
'Exact time with timezone',
'Steps to reproduce',
'What you expected versus what happened',
'What you have already tried'
])}
`}));

  console.log('  Volume 14 written');
}

/* ══════════════════ VOLUME 15 — AI CODING PACKAGE ══════════════════════ */
export function volume15() {
  const perms = permissionCatalogue();
  const events = eventCatalogue();

  write('Prompts/01-ai-coding-package.md', doc({
    vol: 'Volume 15 — AI Coding Package',
    title: 'AI Coding Package',
    subtitle: 'Everything an AI development tool needs to generate production-consistent code.',
    owner: 'Engineering',
    body: `
## Purpose

This volume exists so that an AI coding assistant — or a new engineer — can generate code
that fits the existing architecture without being told the conventions each time. Every
section below is written to be pasted into a prompt as context.

## Repository structure

\`\`\`
citadel/
├── supabase/
│   ├── migrations/              # numbered, forward-only SQL
│   └── config.toml
├── packages/
│   ├── api/src/
│   │   ├── server.mjs           # router, auth, permission gate, approval interception
│   │   ├── lib/
│   │   │   ├── db.mjs           # dual driver: Supabase Postgres or in-process PGlite
│   │   │   └── audit.mjs        # the ONLY way anything writes an event
│   │   └── routes/              # one module per domain
│   ├── agent/src/
│   │   ├── agent.mjs            # enrol → heartbeat → poll → execute → report
│   │   └── platform/index.mjs   # Windows / Linux / macOS abstraction
│   └── shared/src/              # types, constants, validation shared by both
├── tests/
│   ├── db.test.mjs              # schema, functions, constraints, RLS
│   ├── api.test.mjs             # HTTP behaviour end to end
│   └── agent.test.mjs           # real platform execution
└── scripts/
    ├── db-harness.mjs           # in-process Postgres for tests
    └── supabase-deploy.mjs      # migration runner
\`\`\`

## Coding standards

${table(['Rule', 'Rationale'], [
['ES modules only, `.mjs` extension', 'No transpilation step; what you write is what runs'],
['No web framework in the API', 'node:http is sufficient; fewer dependencies means less supply-chain surface'],
['Every route handler receives `{ q, ctx, params, query, body }`', 'Consistent signature; `q` is the tenant-scoped query function'],
['Never call the database outside `withTenant()`', 'RLS depends on session variables set by that wrapper'],
['Never write an audit event except through `emit()`', 'Guarantees envelope consistency and chain integrity'],
['Every mutation emits at least one event', 'Enforced by test'],
['Every permission check uses `requirePerm()`', 'Guarantees denials are audited'],
['Critical permissions route through `requireApprovalIfCritical()`', 'Four-eyes cannot be bypassed by forgetting'],
['SQL uses parameterised queries exclusively', 'No string interpolation into SQL, ever'],
['Errors throw `HttpError` with a machine-readable title', 'Consistent RFC 9457 output']
])}

## Naming conventions

${table(['Artefact', 'Convention', 'Example'], [
['Database table', 'singular, snake_case', '`local_user`'],
['Database column', 'snake_case', '`password_set_at`'],
['Database function', 'snake_case, verb-first', '`resolve_config()`'],
['Enum type', 'snake_case', '`os_family`'],
['API path', 'plural, kebab-case', '`/v1/local-users`'],
['Permission key', 'dot-separated, `module.action`', '`localuser.admin_group`'],
['Audit event', 'dot-separated, `category.past_tense`', '`localuser.created`'],
['JS variable', 'camelCase', '`effectiveConfig`'],
['JS constant', 'SCREAMING_SNAKE', '`ADMIN_GROUPS`'],
['File', 'kebab-case', '`local-users.mjs`'],
['Test description', 'plain English assertion', "'locked system binding cannot be overridden'"]
])}

## Domain-driven design boundaries

${table(['Bounded context', 'Owns', 'Never touches'], [
['Identity', 'principal, role, permission, membership, MFA', 'Session state, telemetry'],
['Policy', 'setting_definition, setting_binding, history, snapshot', 'Any module-specific table'],
['Audit', 'audit_event, audit_anchor, retention_policy', 'Everything — it only receives'],
['Access', 'session, host, host_pool, application, local_user', 'Detection data'],
['Detection', 'threat_detection, threat_response, baseline, signature', 'Policy tables'],
['Commerce', 'license, subscription_plan, invoice, activation', 'Security data']
])}

**Cross-context reads go through an API or an event.** Direct table access across a
boundary is a defect, checked in CI.

## Event catalog

${events.length} event types. Naming is \`category.past_tense_verb\`.

${table(['Category', 'Events'],
  Object.entries(events.reduce((a, e) => { (a[e.category] ??= []).push(e.event); return a; }, {}))
    .map(([cat, evs]) => [cat, evs.length + ' — ' + evs.slice(0, 6).map(e=>`\`${e}\``).join(', ') + (evs.length>6?' …':'')]))}

## Permission catalog

${perms.length} permissions. Risk determines enforcement.

${table(['Risk', 'Count', 'Handler requirement'], [
['normal', perms.filter(p=>p.risk==='normal').length, '`await requirePerm(q, ctx, "key")`'],
['sensitive', perms.filter(p=>p.risk==='sensitive').length, '`requirePerm` plus a prominent audit event'],
['critical', perms.filter(p=>p.risk==='critical').length, '`requirePerm` plus `requireApprovalIfCritical` — must return 202']
])}

## Canonical route handler

Copy this shape for every new endpoint:

\`\`\`js
route('POST', '/v1/things', async ({ q, ctx, body }) => {
  // 1. Permission — denials are audited automatically
  await requirePerm(q, ctx, 'thing.create');

  // 2. Critical actions queue instead of executing
  if (body.dangerous) {
    const approval = await requireApprovalIfCritical(
      q, ctx, 'thing.dangerous', body, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval };
  }

  // 3. Validate
  if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');

  // 4. Mutate — parameterised SQL only, inside the tenant transaction
  const rows = await q(
    \`insert into citadel.thing (tenant_id, name) values ($1,$2) returning *\`,
    [ctx.tenantId, body.name]);

  // 5. Audit — mandatory, never optional
  await emit(q, {
    tenantId: ctx.tenantId, category: 'thing', action: 'thing.created',
    actor: actorOf(ctx), target: { kind: 'thing', id: rows[0].id, name: body.name },
    data: { /* the interesting detail */ }
  });

  return rows[0];
});
\`\`\`

## Error handling standard

${table(['Situation', 'Response'], [
['Invalid input', '`throw new HttpError(400, "validation_error", "<what and why>")`'],
['Missing permission', 'Let `requirePerm` throw — it audits the denial'],
['Not found or out of scope', '`throw new HttpError(404, "not_found", "<resource>")`'],
['State conflict', '`throw new HttpError(409, "conflict", "<current state>")`'],
['Critical action', 'Return `{ __status: 202, queued_for_approval }`'],
['Partial success', 'Report per-item outcome; never aggregate to "success"'],
['Security denial', 'Emit the audit event with `durable: true`']
])}

## The durable audit rule

A thrown error rolls back the transaction, taking any audit row with it. For security
denials this loses exactly the evidence that matters. Therefore:

\`\`\`js
await emit(q, { /* … */, durable: true });   // survives rollback
\`\`\`

Use \`durable: true\` for: permission denials, geo blocks, risk terminations, licence
refusals, and any event emitted on a path that will throw.

## Logging conventions

${table(['Level', 'Use', 'Example'], [
['error', 'Unhandled failure requiring investigation', 'Database connection lost'],
['warn', 'Degraded but functioning', 'Threat feed unreachable, using cache'],
['info', 'Significant state change', 'Service started, migration applied'],
['debug', 'Diagnostic detail, off in production', 'Query plan, cache hit']
])}

Every log line carries: timestamp, level, service, correlation id, tenant id (where
applicable). **Never log:** passwords, tokens, vaulted secrets, file contents, or full
request bodies.

## Performance budgets

Enforced in CI. Exceeding one fails the build.

${table(['Operation', 'p95 budget'], [
['Permission check', '12 ms'],
['Policy resolution (cached)', '18 ms'],
['Audit append', '35 ms'],
['Simple API read', '120 ms'],
['Session admission', '2 s'],
['Telemetry search (30d)', '4 s']
])}

## Definition of Done

${numbered([
'Code written and peer-reviewed',
'Unit tests cover logic including failure paths',
'Integration tests run against a real database',
'Relevant acceptance criteria have automated tests',
'Performance budgets met',
'Security scans pass',
'Audit events emitted and verified by test',
'Permissions enforced and denials audited, verified by test',
'Cross-platform verified where applicable',
'Accessibility verified for UI changes',
'Documentation updated',
'Rollback path documented'
])}

## Pull request template

\`\`\`markdown
## What
<one sentence>

## Why
<the problem this solves; link the requirement id from Volume 2>

## How
<approach; call out anything non-obvious>

## Requirements addressed
- [ ] FR id(s):
- [ ] AC id(s):

## Checklist
- [ ] Tests added for new logic and failure paths
- [ ] Audit events emitted for every mutation
- [ ] Permissions enforced; denials audited
- [ ] Critical permissions route to four-eyes approval
- [ ] Cross-platform verified (Windows / Linux / macOS)
- [ ] Performance budgets met
- [ ] Documentation updated
- [ ] Rollback path documented

## Risk
<what could go wrong; how we would detect and revert>
\`\`\`

## AI prompt templates

### Generate a new module route file

\`\`\`
Context: CITADEL platform. Read /Citadel-Docs/Prompts/01-ai-coding-package.md for
conventions, and /Citadel-Docs/04_Backend/FRS/modules/<module>.md for the specification.

Task: Implement the API routes for <module>.

Requirements:
- Follow the canonical route handler shape exactly
- Every mutation calls emit() with an appropriate action from the module's event list
- Every handler begins with requirePerm() using a key from the module's permission table
- Critical permissions call requireApprovalIfCritical() and return 202
- Parameterised SQL only; no string interpolation
- Throw HttpError with machine-readable titles
- Add integration tests covering each acceptance criterion in the FRS

Output: packages/api/src/routes/<module>.mjs plus tests appended to tests/api.test.mjs
\`\`\`

### Generate a migration

\`\`\`
Context: CITADEL platform. Read /Citadel-Docs/06_Database/01-database-design.md.

Task: Create a migration adding <tables> for <module>.

Requirements:
- File name: supabase/migrations/<timestamp>_<name>.sql
- Schema: citadel
- Every tenant-scoped table has tenant_id referencing tenant(id) on delete cascade
- Enable RLS with the standard tenant_isolation policy
- Add indexes for every foreign key and every documented query pattern
- Use enums for closed value sets
- Express invariants as CHECK constraints, not application logic
- Forward-only; no down migration

Verify: node tests/db.test.mjs must pass
\`\`\`

### Generate cross-platform agent capability

\`\`\`
Context: CITADEL agent. Read packages/agent/src/platform/index.mjs.

Task: Add <capability> to the platform abstraction.

Requirements:
- Implement for all three: windows, linux, macos — no platform may be omitted
- Windows uses PowerShell; Linux uses POSIX sh; macOS uses sh with dscl/sysadminctl
- Add corresponding server-side planning to plan_local_user() if it is a provisioning action
- Add a securityChecks entry if it is a posture check
- Never execute directly in the abstraction; return command arrays
- Add tests to tests/agent.test.mjs verifying all three platforms
\`\`\`

## Sprint breakdown

Two-week sprints. Phase 1 shown; later phases follow the same shape.

${table(['Sprint', 'Focus', 'Deliverable', 'Definition of ready'], [
['1', 'Core schema', 'Migrations for tenancy, identity, RBAC', 'ER diagram approved'],
['2', 'Policy engine', 'resolve_config with provenance, tests', 'Precedence rules signed off'],
['3', 'Audit chain', 'audit_append, verify, append-only triggers', 'Envelope schema approved'],
['4', 'API skeleton', 'Router, auth, permission gate, approval interception', 'Auth design approved'],
['5', 'Identity routes', 'Principals, roles, effective roles, approvals', 'FRS section complete'],
['6', 'Policy routes', 'Effective config, simulate, as-of', 'FRS section complete'],
['7', 'Agent core', 'Platform abstraction, enrol, heartbeat', 'Platform matrix approved'],
['8', 'Provisioning', 'Cross-platform local users, job queue', 'Command matrix verified'],
['9', 'Session broker', 'Admission with licence, geo and risk gates', 'Gate order approved'],
['10', 'Console shell', 'Navigation, auth, dashboard', 'Design system published'],
['11', 'Endpoint agent', 'Real-time protection, self-defence', 'Sensor design approved'],
['12', 'Phase 1 hardening', 'Performance, security review, docs', 'All AC automated']
])}

## Feature implementation checklist

For every feature, in order:

${numbered([
'Read the FRS section for the module in Volume 2',
'Identify the functional requirements and acceptance criteria in scope',
'Identify the permissions needed; add them to the catalogue if new',
'Identify the audit events; add them to the catalog if new',
'Write the migration if schema changes are required',
'Write database tests for constraints and functions',
'Implement the route handlers following the canonical shape',
'Write API tests covering each acceptance criterion',
'Implement any agent-side capability for all three platforms',
'Write agent tests verifying all three platforms',
'Add the UI following the design system',
'Verify accessibility',
'Verify performance budgets',
'Update documentation',
'Open the pull request using the template'
])}
`}));

  console.log('  Volume 15 written');
}
