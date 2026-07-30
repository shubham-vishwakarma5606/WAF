import { MODULES, PILLARS, counts } from './modules.mjs';
import { write, doc, table, bullets, numbered } from './lib.mjs';

export function fillGaps() {

  /* ---- 03_Frontend ---- */
  write('03_Frontend/01-frontend-architecture.md', doc({
    vol: 'Volume 4 — UI/UX Design System',
    title: 'Frontend Architecture',
    owner: 'Frontend Engineering',
    body: `
## Stack

${table(['Concern', 'Choice', 'Rationale'], [
['Framework', 'React 18 with TypeScript', 'Team familiarity, ecosystem, concurrent rendering'],
['Build', 'Vite', 'Fast HMR; no webpack configuration to maintain'],
['Routing', 'TanStack Router', 'Type-safe routes, search-param state'],
['Server state', 'TanStack Query', 'Caching, invalidation and background refetch solved'],
['Client state', 'Zustand', 'Minimal; most state is server state'],
['Styling', 'CSS custom properties + CSS modules', 'Design tokens map directly; no runtime cost'],
['Charts', 'visx', 'Composable; we control accessibility'],
['Tables', 'TanStack Table', 'Headless; we own the markup and its semantics'],
['Forms', 'React Hook Form + Zod', 'Schema shared with the API contract'],
['Testing', 'Vitest + Testing Library + Playwright', 'Unit, component and end-to-end']
])}

## State management doctrine

Most application state is **server state**, not client state. Treating it as client state
is the primary cause of stale-data bugs.

${table(['State kind', 'Owner', 'Example'], [
['Server state', 'TanStack Query', 'Sessions, detections, policy, licences'],
['URL state', 'Router search params', 'Filters, pagination cursor, selected tab'],
['Ephemeral UI state', 'Component local', 'Dialog open, hover, focus'],
['Cross-cutting client state', 'Zustand', 'Theme, sidebar collapse, tenant context'],
['Form state', 'React Hook Form', 'In-progress edits']
])}

Anything that can be derived is derived. Anything shareable lives in the URL, so a view
can be sent to a colleague.

## Data fetching rules

${numbered([
'Every query declares a staleness appropriate to its data — live sessions 5 seconds, licence data 5 minutes',
'Mutations invalidate precisely; never invalidate the whole cache',
'Optimistic updates only where rollback is safe and visible',
'Every list uses cursor pagination through infinite query',
'Live views use server-sent events, not polling',
'Loading state appears only after 300 ms to avoid flicker'
])}

## Component structure

\`\`\`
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
\`\`\`

Features do not import from one another. Shared behaviour moves to \`shared/\`.

## Performance budgets

${table(['Metric', 'Budget'], [
['Initial JS bundle (gzipped)', '< 180 KB'],
['Route chunk (gzipped)', '< 60 KB'],
['Largest Contentful Paint', '< 1.8 s'],
['Interaction to Next Paint', '< 200 ms'],
['Cumulative Layout Shift', '< 0.05'],
['Time to Interactive', '< 2.5 s']
])}

Enforced in CI. A pull request exceeding a budget by more than 3% fails.

## Accessibility in code

${bullets([
'Semantic HTML first; ARIA only where semantics are insufficient',
'Every interactive element is a real button or link, never a div with onClick',
'Focus management on route change and dialog open or close',
'Live regions for async updates that must be announced',
'axe-core runs in component tests; violations fail the build'
])}

## Error boundaries

Three levels, so a single failure never blanks the application:

${numbered([
'**Widget level** — a failed widget shows its own error; the dashboard still renders',
'**Route level** — a failed route shows a retry; navigation still works',
'**Application level** — last resort with a reload option and a correlation id to quote'
])}
`}));

  /* ---- 07_Agents ---- */
  write('07_Agents/01-agent-architecture.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'Agent Architecture',
    owner: 'Endpoint Engineering',
    body: `
## Design goal

**One codebase, three platforms, no platform branching in business logic.** Every
OS-specific detail lives behind a platform abstraction; the enrolment, job and telemetry
loops are identical everywhere.

## Structure

\`\`\`
packages/agent/src/
├── agent.mjs               enrol → heartbeat → poll → execute → report
├── platform/
│   └── index.mjs           Windows | Linux | macOS abstraction
└── collectors/             telemetry gatherers
\`\`\`

## Platform abstraction interface

Each platform module implements the same shape:

${table(['Member', 'Purpose'], [
['`family`', 'windows | linux | macos'],
['`shell` / `shellArgs`', 'How to execute a command on this platform'],
['`osInfo()`', 'Version, kernel, arch, distribution'],
['`capabilities()`', 'CPU, memory, GPU, platform-specific features'],
['`serviceInstall`', 'Service, unit or LaunchDaemon definition'],
['`localUser.*`', 'create, delete, enable, disable, setPassword, exists'],
['`sessions()`', 'Currently logged-in local sessions'],
['`securityChecks`', 'Platform posture checks']
])}

## Platform-specific detail

${table(['Concern', 'Windows', 'Linux', 'macOS'], [
['Service model', 'Windows Service', 'systemd unit', 'LaunchDaemon'],
['Shell', 'PowerShell', '/bin/sh', '/bin/sh'],
['User creation', 'New-LocalUser', 'useradd', 'dscl -create ×6'],
['Home directory', 'Automatic', '--create-home', 'createhomedir'],
['Group membership', 'Add-LocalGroupMember', 'usermod --groups', 'dseditgroup'],
['Password set', 'Set-LocalUser', 'chpasswd', 'dscl -passwd'],
['Account expiry', 'net user /expires', 'chage --expiredate', 'pwpolicy'],
['Self-protection', 'PPL + driver', 'systemd hardening + immutable attrs', 'SIP-aware, TCC'],
['Code signing', 'Authenticode EV', 'GPG package signing', 'Developer ID + notarisation'],
['Privilege model', 'LocalSystem restricted token', 'NoNewPrivileges, ProtectSystem', 'Minimal TCC grants'],
['Telemetry source', 'ETW', 'eBPF / auditd', 'EndpointSecurity framework']
])}

## Job execution

Jobs arrive **pre-rendered** for the target platform. The agent does not decide what
commands to run; the server planned them. This means:

${bullets([
'The exact commands are auditable before execution',
'A preview endpoint can show them without an agent present',
'Agent logic stays thin and uniform',
'A planning bug is fixed server-side without an agent update'
])}

Execution sequence:

${numbered([
'Poll `/v1/agent/jobs?hostname=…` — jobs are atomically marked dispatched so no two agents take the same job',
'For each step, substitute secrets from the vault reference (secrets never travel in the job payload)',
'Execute in order; abort the job on the first failure',
'Report the full step-by-step result to `/v1/agent/jobs/{id}/result`',
'The server updates the entity state and emits the audit event'
])}

## Offline behaviour

${table(['Aspect', 'Behaviour'], [
['Policy', 'Last known-good cached and enforced indefinitely'],
['Content', 'Signatures and models cached; staleness reported when connectivity returns'],
['Telemetry', 'Spooled to local disk, capped at 2 GB, oldest evicted after upload'],
['Audit events', 'Spooled and replayed in original order with no sequence gaps'],
['Jobs', 'Not received while offline; delivered on reconnection'],
['Protection', 'Fully active — offline never means unprotected']
])}

## Self-protection

${table(['Attack', 'Defence'], [
['Service stop by local admin', 'Blocked at the service manager level; tamper event raised'],
['Binary deletion', 'File lock plus watchdog restore'],
['Configuration tampering', 'Signed configuration; signature verified on load'],
['Driver unload (Windows)', 'Protected Process Light'],
['Debugger attach', 'Anti-debug checks in the protected build'],
['DNS redirection', 'Certificate pinning to the control plane'],
['Update poisoning', 'Signature verified before any artefact loads']
])}

## Resource discipline

The agent must yield to the user. An agent that makes a laptop unusable gets uninstalled,
and an uninstalled agent protects nothing.

${table(['Budget', 'Idle', 'Scanning', 'Hard cap'], [
['CPU', '< 1%', '< 25%', '40% then throttle'],
['Memory', '< 120 MB', '< 350 MB', '512 MB'],
['Disk I/O', '< 1 MB/s', '< 40 MB/s', 'Throttled'],
['Spool', '—', '—', '2 GB']
])}

Scan I/O throttles within 5 seconds of detecting interactive user load.

## Update mechanism

${numbered([
'Agent checks for updates on its heartbeat',
'Update descriptor is signed; signature verified before download',
'Artefact downloaded to a staging location and verified again',
'Update applied on next restart, or immediately if configured',
'Rollback to the previous version if the new one fails to start twice',
'Ring membership governs which agents receive which version'
])}
`}));

  /* ---- 15_Roadmap ---- */
  const phases = [1,2,3,4,5,6].map(p => ({
    p, mods: MODULES.filter(m => m.phase === p)
  }));

  write('15_Roadmap/01-delivery-plan.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Delivery Plan',
    subtitle: 'Phase gates, dependencies and go/no-go criteria.',
    owner: 'Product & Engineering',
    body: `
## Phase gates

A phase does not begin until the prior gate is passed. Gates are go/no-go decisions made
by product and engineering jointly, recorded with evidence.

${phases.map(({p, mods}) => `
### Phase ${p}

${table(['Module', 'Code', 'Edition', 'MUST reqs', 'AC'],
  mods.map(m => [m.name, m.code, m.edition, m.functional.filter(f=>f[2]==='MUST').length, m.acceptance.length]))}

**Gate criteria**

${bullets([
`All ${mods.reduce((a,m)=>a+m.functional.filter(f=>f[2]==='MUST').length,0)} MUST requirements implemented`,
`All ${mods.reduce((a,m)=>a+m.acceptance.length,0)} acceptance criteria automated and passing`,
'Cross-platform parity verified where host-resident',
'Performance budgets met with regression gates in place',
'Security review closed with no high or critical findings',
'Documentation complete: FRS, API reference, runbooks',
p === 1 ? '10 design-partner tenants in production; SOC 2 Type I' :
p === 2 ? '100 paying tenants; SOC 2 Type II; Professional edition launched' :
p === 3 ? 'Enterprise edition launched; first MSSP partner in production' :
p === 4 ? '60% tier-1 automation at a reference customer' :
p === 5 ? 'Ultimate edition launched; 500 tenants' :
'2,000 tenants; analyst recognition'
])}
`).join('\n')}

## Dependency graph

${table(['Module', 'Depends on', 'Blocks'],
  MODULES.map(m => [
    m.name,
    m.deps.length ? m.deps.map(d => MODULES.find(x=>x.id===d)?.code ?? d).join(', ') : '—',
    MODULES.filter(x => x.deps.includes(m.id)).map(x => x.code).join(', ') || '—'
  ]))}

## Critical path

${numbered([
'**Identity Security** blocks everything — it is the identity graph the platform is built on',
'**Endpoint Security** blocks AI Antivirus, EDR, Vulnerability Management and Device Control',
'**Threat Intelligence** blocks credible detection in EDR, XDR and the network modules',
'**SIEM** blocks XDR correlation and the AI Copilot grounding',
'**XDR** blocks SOAR and SOC Operations'
])}

Delay in Identity or Endpoint cascades through the entire plan. These carry the most
senior engineers and the earliest schedule buffer.

## Capacity assumptions

${table(['Phase', 'Engineers', 'Duration', 'Parallel modules'], [
['1', '8', '6 months', '3'],
['2', '12', '5 months', '3'],
['3', '16', '6 months', '4'],
['4', '18', '6 months', '4'],
['5', '20', '7 months', '3'],
['6', '20', '6 months', '2']
])}

Parallelism is capped at four modules regardless of headcount. Beyond that, coordination
cost exceeds throughput gain and the core becomes a contention point.

## Risk register for delivery

${table(['Risk', 'Phase', 'Mitigation'], [
['Cross-platform effort underestimated', '1', 'Abstraction built once in Phase 1; parity enforced by test from the start'],
['Detection efficacy questioned publicly', '3', 'Independent third-party testing before Phase 3 launch'],
['SIEM scale harder than modelled', '3', 'Load testing at 10× target from Phase 2'],
['SOAR safety incidents', '4', 'Dry-run mandatory; destructive steps always gated'],
['AI hallucination in production', '5', 'Citation validation; claims without grounding are stripped'],
['Team scaling dilutes standards', 'All', 'Engineering handbook; pair on all core work']
])}
`}));

  /* ---- Traceability matrix ---- */
  write('15_Roadmap/02-traceability-matrix.md', doc({
    vol: 'Volume 2 — Functional Requirements Specification',
    title: 'Requirements Traceability Matrix',
    owner: 'Quality Engineering',
    body: `
## Purpose

Links every module's requirements to its acceptance criteria, permissions, events and API
operations, so coverage gaps are visible rather than discovered at audit.

${table(['Module', 'Code', 'FR', 'MUST', 'AC', 'Perms', 'Events', 'APIs', 'Coverage'],
  MODULES.map(m => {
    const must = m.functional.filter(f => f[2] === 'MUST').length;
    const cov = Math.round((m.acceptance.length / must) * 100);
    return [m.name, m.code, m.functional.length, must, m.acceptance.length,
            m.permissions.length, m.events.length, m.apis.length, cov + '%'];
  }))}

**Coverage** is acceptance criteria as a percentage of MUST requirements. Below 100%
indicates MUST requirements without an explicit release-gating test, which must be
justified or remedied before the module ships.

## Aggregate

${(() => { const c = counts(); return table(['Artefact', 'Count'], [
['Modules', c.modules],
['Business rules', c.businessRules],
['User stories', c.stories],
['Functional requirements', c.functional],
['— of which MUST', MODULES.reduce((a,m)=>a+m.functional.filter(f=>f[2]==='MUST').length,0)],
['— of which SHOULD', MODULES.reduce((a,m)=>a+m.functional.filter(f=>f[2]==='SHOULD').length,0)],
['— of which COULD', MODULES.reduce((a,m)=>a+m.functional.filter(f=>f[2]==='COULD').length,0)],
['Acceptance criteria', c.acceptance],
['Permissions', c.permissions],
['Error conditions', c.errors],
['Notification types', c.notifications],
['Standard reports', c.reports],
['Audit events', c.events],
['API operations', c.apis],
['Future enhancements', c.future],
['Success metrics', c.metrics],
['**Total specification items**', Object.values(c).reduce((a,b)=>a+b,0)]
]); })()}

## Verification status

${table(['Claim', 'Verified by', 'Status'], [
['Tenant isolation at the database layer', '6 automated tests', 'Verified'],
['Audit chain integrity', '8 automated tests', 'Verified'],
['Separation of duties enforcement', '6 automated tests', 'Verified'],
['Policy precedence and locking', '9 automated tests', 'Verified'],
['Cross-platform provisioning', '7 tests × 24 combinations', 'Verified'],
['Threat fusion correctness', '7 automated tests', 'Verified'],
['Permission denial auditing', 'API test suite', 'Verified'],
['Four-eyes interception', 'API test suite', 'Verified'],
['Agent lifecycle on real hosts', '32 automated tests', 'Verified']
])}

All 248 tests execute against a real PostgreSQL engine, not mocks.
`}));
}
