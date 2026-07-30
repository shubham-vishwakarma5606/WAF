import fs from 'node:fs';
import { MODULES, PILLARS, permissionCatalogue, eventCatalogue, apiCatalogue, counts } from './modules.mjs';
import { write, doc, table, bullets, numbered, ROOT } from './lib.mjs';
import { routeCatalogue } from './introspect.mjs';

/* ═══════════════════════════ OPENAPI 3.1 SPEC ══════════════════════════ */
export async function openapi() {
  // Generated from the LIVE ROUTER, not from the planned catalogue in
  // modules.mjs. The old approach drifted silently: by Phase 5 it described 133
  // operations while the server served 297, and named 48 that never existed.
  // Reading the router means the spec cannot disagree with the implementation.
  const rows = await routeCatalogue();
  const paths = {};
  const areas = [...new Set(rows.map(r => r.module))].sort();
  const tags = areas.map(a => ({ name: a }));

  const opId = (method, pattern) => {
    const base = pattern.replace(/^\/v1\//, '').replace(/[{}:]/g, '')
      .replace(/[^a-z0-9]+/gi, ' ').trim().split(/\s+/)
      .map((w, i) => i ? w[0].toUpperCase() + w.slice(1) : w).join('');
    return method.toLowerCase() + base[0].toUpperCase() + base.slice(1);
  };

  for (const r of rows) {
    const p = r.openapiPath;
    paths[p] ??= {};

    const params = r.params.map(name => ({
      name, in: 'path', required: true,
      schema: { type: 'string' }
    }));
    if (!r.public) params.push({ $ref: '#/components/parameters/TenantId' });

    // Response set reflects what the route can actually return: 202 only where
    // the handler routes through four-eyes, 403 only where a permission is
    // checked. A spec that lists every status on every operation teaches
    // nothing.
    const responses = {
      '200': { description: 'Success',
               content: { 'application/json': { schema: { type: 'object' } } } }
    };
    if (r.method === 'POST') responses['201'] = { description: 'Created' };
    if (r.critical) responses['202'] = {
      description: 'Queued for four-eyes approval — the action has NOT been performed. '
        + 'Re-issue the request with `approval_id` once a second principal has approved it.',
      content: { 'application/json': { schema: { $ref: '#/components/schemas/ApprovalQueued' } } }
    };
    responses['400'] = { $ref: '#/components/responses/ValidationError' };
    if (!r.public) {
      responses['401'] = { $ref: '#/components/responses/Unauthorized' };
      if (r.permissions.length) responses['403'] = { $ref: '#/components/responses/Forbidden' };
    }
    responses['404'] = { $ref: '#/components/responses/NotFound' };

    const bits = [];
    if (r.permissions.length)
      bits.push(`**Permission:** \`${r.permissions.join('\`, \`')}\``);
    if (r.critical)
      bits.push('**Four-eyes:** this permission is `critical`. The first call returns '
        + '**202** and queues an approval; a *different* principal must approve it; the '
        + 'action is then performed by re-issuing the call with `approval_id`. '
        + 'Approvals are single-use.');
    if (r.serviceTokenAccepted)
      bits.push('**Service token:** accepted, for agent and collector traffic.');
    if (r.rules.length)
      bits.push(`**Enforces:** ${r.rules.join(', ')}`);
    if (r.emits.length)
      bits.push(`**Audit events:** \`${r.emits.join('\`, \`')}\``);
    if (r.public)
      bits.push('**Unauthenticated.** ' + (p.startsWith('/hooks')
        ? 'Authenticated by HMAC over the raw request body instead of a bearer token.'
        : 'No credential required.'));

    paths[p][r.method.toLowerCase()] = {
      operationId: opId(r.method, r.pattern),
      summary: r.summary ?? `${r.method} ${r.pattern}`,
      description: bits.join('\n\n') || undefined,
      tags: [r.module],
      parameters: params,
      ...(['POST', 'PUT', 'PATCH', 'DELETE'].includes(r.method) ? {
        requestBody: {
          required: r.method !== 'DELETE',
          content: { 'application/json': { schema: { type: 'object' } } }
        }
      } : {}),
      responses,
      ...(r.public ? {} : { security: [{ bearerAuth: [] }] }),
      'x-citadel': {
        permissions: r.permissions,
        critical: r.critical,
        businessRules: r.rules,
        auditEvents: r.emits,
        sourceModule: r.module,
        generatedFrom: 'live-router'
      }
    };
  }

  const spec = {
    openapi: '3.1.0',
    info: {
      title: 'CITADEL API',
      version: '1.0.0',
      description:
        'Unified Security Fabric API. Every console action has an API equivalent.\n\n'
        + '**Key concepts**\n'
        + '- Tenant context is set with the `X-Tenant-Id` header; row-level security enforces isolation.\n'
        + '- Permissions are checked per operation; denials are audited durably.\n'
        + '- Critical permissions return **202 Accepted** and queue for four-eyes approval.\n'
        + '- Every mutation emits at least one hash-chained audit event.',
      contact: { name: 'CITADEL Platform', url: 'https://citadel.io/docs' },
      license: { name: 'Commercial', url: 'https://citadel.io/licence' }
    },
    servers: [
      { url: 'https://api.citadel.io/v1', description: 'Production' },
      { url: 'https://eu.api.citadel.io/v1', description: 'EU region' },
      { url: 'https://in.api.citadel.io/v1', description: 'India region' },
      { url: 'https://sandbox.api.citadel.io/v1', description: 'Sandbox' }
    ],
    tags,
    paths,
    components: {
      securitySchemes: {
        bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
        serviceToken: { type: 'apiKey', in: 'header', name: 'Authorization',
                        description: 'Agent service token, prefix ctdl_svc_' }
      },
      parameters: {
        TenantId: { name: 'X-Tenant-Id', in: 'header', required: true,
                    schema: { type: 'string', format: 'uuid' } },
        IdempotencyKey: { name: 'Idempotency-Key', in: 'header', required: false,
                          schema: { type: 'string', format: 'uuid' } },
        Cursor: { name: 'cursor', in: 'query', schema: { type: 'string' } },
        Limit: { name: 'limit', in: 'query', schema: { type: 'integer', default: 100, maximum: 1000 } }
      },
      schemas: {
        Problem: {
          type: 'object',
          required: ['type', 'title', 'status'],
          properties: {
            type: { type: 'string', format: 'uri' },
            title: { type: 'string' },
            status: { type: 'integer' },
            detail: { type: 'string' },
            instance: { type: 'string' },
            correlation_id: { type: 'string' }
          }
        },
        ApprovalQueued: {
          type: 'object',
          properties: {
            queued_for_approval: {
              type: 'object',
              properties: {
                id: { type: 'string', format: 'uuid' },
                state: { type: 'string', enum: ['pending'] },
                expires_at: { type: 'string', format: 'date-time' }
              }
            },
            message: { type: 'string' }
          }
        },
        EffectiveConfig: {
          type: 'object',
          description: 'Effective configuration with full provenance chain.',
          properties: {
            principal: { type: 'string', format: 'uuid' },
            os: { type: 'string', enum: ['windows', 'linux', 'macos', 'all'] },
            applied_roles: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  role_id: { type: 'string', format: 'uuid' },
                  role_name: { type: 'string' },
                  priority: { type: 'integer' },
                  via: { type: 'string', enum: ['assignment', 'group', 'rule', 'inherited'] }
                }
              }
            },
            settings: {
              type: 'object',
              additionalProperties: { $ref: '#/components/schemas/ResolvedSetting' }
            }
          }
        },
        ResolvedSetting: {
          type: 'object',
          properties: {
            value: {},
            from: { type: 'object', properties: { scope: { type: 'string' }, scope_id: { type: 'string' } } },
            locked: { type: 'boolean' },
            merge_strategy: { type: 'string', enum: ['override', 'most_restrictive', 'union', 'intersection'] },
            chain: {
              type: 'array',
              description: 'Every candidate considered, in precedence order, with the winner marked.',
              items: {
                type: 'object',
                properties: {
                  scope: { type: 'string' }, scope_id: { type: 'string' },
                  value: {}, locked: { type: 'boolean' }, applied: { type: 'boolean' }
                }
              }
            }
          }
        },
        SimulationResult: {
          type: 'object',
          properties: {
            outcome: { type: 'string', enum: ['allowed', 'denied'] },
            denied_by: { type: 'string', nullable: true },
            diff: { type: 'array', items: { type: 'object',
              properties: { key: { type: 'string' }, before: {}, after: {} } } },
            impact: { type: 'object', properties: {
              users_affected: { type: 'integer' },
              active_sessions_that_would_break: { type: 'integer' } } }
          }
        },
        AuditEvent: {
          type: 'object',
          properties: {
            seq: { type: 'integer', format: 'int64' },
            id: { type: 'string', format: 'uuid' },
            ts: { type: 'string', format: 'date-time' },
            category: { type: 'string' }, action: { type: 'string' },
            outcome: { type: 'string', enum: ['success','failure','blocked','denied','pending','error'] },
            severity: { type: 'string', enum: ['debug','info','notice','warning','error','critical'] },
            actor: { type: 'object' }, target: { type: 'object' },
            source: { type: 'object' }, policy: { type: 'object' }, data: { type: 'object' },
            prev_hash: { type: 'string' }, hash: { type: 'string' }
          }
        },
        ThreatVerdict: {
          type: 'object',
          properties: {
            fused: { type: 'integer', minimum: 0, maximum: 100 },
            severity: { type: 'string', enum: ['low','medium','high','critical'] },
            action: { type: 'string', enum: ['none','alert','stepup_mfa','terminate','isolate_host'] },
            detail: { type: 'object', properties: {
              signature: { type: 'integer' }, iprep: { type: 'integer' }, behavioral: { type: 'integer' },
              ip_categories: { type: 'array', items: { type: 'string' } },
              ip_sources: { type: 'array', items: { type: 'string' } } } }
          }
        },
        ProvisioningPlan: {
          type: 'object',
          description: 'Platform-correct command sequence rendered server-side.',
          properties: {
            os: { type: 'string', enum: ['windows','linux','macos'] },
            operation: { type: 'string' },
            username: { type: 'string' },
            step_count: { type: 'integer' },
            steps: { type: 'array', items: { type: 'object',
              properties: { cmd: { type: 'string' }, args: { type: 'string' } } } }
          }
        }
      },
      responses: {
        ValidationError: { description: 'Invalid request',
          content: { 'application/problem+json': { schema: { $ref: '#/components/schemas/Problem' } } } },
        Unauthorized: { description: 'Missing or invalid credential',
          content: { 'application/problem+json': { schema: { $ref: '#/components/schemas/Problem' } } } },
        Forbidden: { description: 'Permission denied — the denial is audited',
          content: { 'application/problem+json': { schema: { $ref: '#/components/schemas/Problem' } } } },
        NotFound: { description: 'No such resource in this tenant',
          content: { 'application/problem+json': { schema: { $ref: '#/components/schemas/Problem' } } } },
        RateLimited: { description: 'Rate limit exceeded',
          headers: { 'Retry-After': { schema: { type: 'integer' } } },
          content: { 'application/problem+json': { schema: { $ref: '#/components/schemas/Problem' } } } }
      }
    }
  };

  fs.mkdirSync(`${ROOT}/OpenAPI`, { recursive: true });
  fs.writeFileSync(`${ROOT}/OpenAPI/citadel-v1.json`, JSON.stringify(spec, null, 2));

  const pathCount = Object.keys(paths).length;
  const opCount = Object.values(paths).reduce((a, p) => a + Object.keys(p).length, 0);
  write('OpenAPI/README.md', doc({
    vol: 'Volume 7 — API Documentation',
    title: 'OpenAPI Specification',
    owner: 'Platform Architecture',
    body: `
## Files

${table(['File', 'Format', 'Contents'], [
['`citadel-v1.json`', 'OpenAPI 3.1', `${pathCount} paths, ${opCount} operations, ${Object.keys(spec.components.schemas).length} schemas`]
])}

## Validation

\`\`\`bash
npx @redocly/cli lint OpenAPI/citadel-v1.json
npx @redocly/cli build-docs OpenAPI/citadel-v1.json -o api-reference.html
\`\`\`

## Client generation

\`\`\`bash
# TypeScript
npx openapi-typescript OpenAPI/citadel-v1.json -o src/api-types.ts

# Python
openapi-generator-cli generate -i OpenAPI/citadel-v1.json -g python -o sdk/python

# Go
oapi-codegen -package citadel OpenAPI/citadel-v1.json > citadel/client.go
\`\`\`

## Notable schemas

${table(['Schema', 'Why it matters'], [
['`EffectiveConfig`', 'The provenance chain — no competitor exposes this'],
['`ResolvedSetting`', 'Every candidate scope with the winner marked'],
['`SimulationResult`', 'Blast radius before commit'],
['`ApprovalQueued`', 'The 202 response for critical permissions'],
['`AuditEvent`', 'Hash-chained event with prev_hash and hash'],
['`ThreatVerdict`', 'Fused score with per-engine breakdown'],
['`ProvisioningPlan`', 'Platform-correct commands for Windows, Linux or macOS']
])}
`}));

  return { pathCount, opCount };
}

/* ═══════════════════════════ EVENT CATALOG ═════════════════════════════ */
export function eventCatalog() {
  const events = eventCatalogue();
  const byCat = events.reduce((a, e) => { (a[e.category] ??= []).push(e); return a; }, {});

  write('04_Backend/event-catalog.md', doc({
    vol: 'Volume 15 — AI Coding Package',
    title: 'Event Catalog',
    subtitle: `${events.length} event types across ${Object.keys(byCat).length} categories.`,
    owner: 'Platform Architecture',
    body: `
## Envelope

Every event, without exception, carries this envelope:

\`\`\`jsonc
{
  "schema": "citadel.event.v1",
  "seq": 8847213,                    // gapless per tenant
  "id": "01J8ZK…",                   // ULID
  "ts": "2026-07-29T09:14:22.418Z",
  "tenant_id": "…",
  "category": "session",
  "action": "session.started",
  "outcome": "success",              // success|failure|blocked|denied|pending|error
  "severity": "info",
  "actor":   { "kind": "…", "principal_id": "…", "display_name": "…" },
  "target":  { "kind": "…", "id": "…", "name": "…" },
  "source":  { "ip": "…", "country": "…", "device_id": "…" },
  "context": { "session_id": "…", "correlation_id": "…" },
  "policy":  { "decision": "allow", "risk_score": 12, "config_version": 47 },
  "data":    { /* action-specific */ },
  "integrity": { "prev_hash": "sha256:…", "hash": "sha256:…" }
}
\`\`\`

## Naming rule

\`category.past_tense_verb\` — always. \`session.started\`, never \`session.start\` or
\`startSession\`. The past tense signals that the event records something that already
happened and cannot be refused.

## Catalog

${Object.entries(byCat).sort().map(([cat, evs]) => `
### \`${cat}\` — ${evs.length} events

${table(['Event', 'Module'], evs.map(e => [`\`${e.event}\``, e.module]))}
`).join('\n')}

## Durable events

These are emitted on paths that throw, so they are buffered and committed on a separate
transaction to survive the rollback:

${bullets([
'`admin.permission_denied`',
'`security.geo_blocked`',
'`security.risk_elevated` (when it terminates)',
'`session.requested` (when licence-denied)',
'`audit.viewed`'
])}

Without this, a 403 response would roll back the very record proving the denial occurred.

## Consumers

${table(['Consumer', 'Subscribes to', 'Purpose'], [
['Audit ledger', 'Everything', 'Hash-chained persistence'],
['SIEM forwarder', 'Everything', 'Customer SIEM integration'],
['Webhook dispatcher', 'Customer-selected', 'External automation'],
['XDR correlator', 'security.*, session.*, identity.*', 'Cross-domain incident construction'],
['SOAR trigger', 'security.*, xdr.*', 'Playbook initiation'],
['Notification service', 'Severity ≥ warning', 'Email, push, PagerDuty'],
['Analytics pipeline', 'Aggregate only', 'Product telemetry']
])}
`}));

  return events.length;
}

/* ═════════════════════════════════ ADRs ════════════════════════════════ */
export function adrs() {
  const records = [
    ['0001', 'Unified core rather than integrated products', 'Accepted',
     'Every module could own its own identity, policy and logging, integrating at the console. Alternatively one core could own all three and modules consume them.',
     'One core. Identity, policy resolution and audit are cross-cutting and cannot be retrofitted credibly.',
     ['Modules cannot ship independently of core changes',
      'A core defect affects everything',
      'But: policy and audit are genuinely unified, which is the entire product thesis',
      'But: adding a module is additive rather than creating a new silo']],
    ['0002', 'Row-level security as the tenant isolation boundary', 'Accepted',
     'Isolation could be enforced in application code, by separate databases per tenant, or by row-level security in a shared database.',
     'Row-level security, with tenant context set per request as a session variable.',
     ['A bug in a route handler cannot leak cross-tenant data',
      'Separate-database isolation would be stronger but operationally unaffordable at our price point',
      'Requires discipline: every query must run inside the tenant transaction wrapper',
      'Tested on every build by an automated boundary test']],
    ['0003', 'Hash-chained append-only audit', 'Accepted',
     'Audit could be ordinary rows, write-once storage, or a hash chain with append-only enforcement.',
     'Hash chain with database triggers refusing UPDATE and DELETE, plus periodic signed anchors.',
     ['Tampering is detectable rather than merely discouraged',
      'Cannot correct a mistaken event — corrections are new events',
      'Right-to-erasure requires pseudonymisation rather than deletion',
      'This is the difference between logs and evidence']],
    ['0004', 'Two-axis RBAC', 'Accepted',
     'Permissions could be a single role model, or separated into what a user gets versus what an admin may do.',
     'Two independent axes: access_role for entitlement, admin_role for administrative capability.',
     ['Prevents the classic error where managing a control grants exemption from it',
      'More concepts for administrators to learn',
      'Enables scoped delegation for MSPs, which a single axis cannot express cleanly']],
    ['0005', 'Deny always wins in permission evaluation', 'Accepted',
     'Conflicting allow and deny grants could resolve by specificity, by priority, or by deny-always-wins.',
     'Deny always wins, regardless of role priority or specificity.',
     ['Separation of duties becomes expressible: allow policy.write, deny rbac.delegate',
      'An administrator cannot accidentally grant something by adding a role',
      'Occasionally surprising when a broad deny blocks an intended narrow allow',
      'Predictability is worth the occasional surprise']],
    ['0006', 'Self-approval blocked by database constraint', 'Accepted',
     'Four-eyes could be enforced in application logic, in a workflow engine, or as a database constraint.',
     'A CHECK constraint: decided_by must differ from requested_by.',
     ['Cannot be bypassed by an application bug or a direct database write',
      'Cannot be disabled by configuration, including by Super Admin',
      'No emergency override exists — break-glass creates a new principal instead']],
    ['0007', 'Licence state never disables security controls', 'Accepted',
     'On licence lapse we could disable protection, disable reporting only, or do nothing.',
     'Reporting and console access degrade; endpoint protection continues indefinitely.',
     ['A billing dispute cannot become a security incident',
      'Some revenue leakage from lapsed customers who keep protection',
      'Commercially costly, ethically necessary, and a genuine differentiator']],
    ['0008', 'Cross-platform parity as a release gate', 'Accepted',
     'Linux and macOS could be second-class, added later, or required at parity from the start.',
     'A module ships all three platforms or does not ship.',
     ['Slower per-module delivery',
      'Higher engineering cost',
      'But: eliminates the permanent backlog of "Linux support coming soon"',
      'Genuine differentiation against competitors who treat non-Windows as an afterthought']],
    ['0009', 'Provenance stored on the session record', 'Accepted',
     'Effective configuration could be recomputed on demand, or captured at session start and stored.',
     'Captured and stored on the session row at admission.',
     ['Historical proof survives later policy changes',
      'Storage cost per session',
      'Answers "what applied on 14 March" definitively rather than by reconstruction',
      'Reconstruction is also available for cases where no session existed']],
    ['0010', 'Durable audit for security denials', 'Accepted',
     'A 403 rolls back the transaction, taking the audit row with it. We could accept the loss, write audit outside the transaction always, or selectively buffer.',
     'Events marked durable are buffered and committed on a separate transaction after the request unwinds.',
     ['Denials — the most security-relevant events — are never lost',
      'Slight complexity in the audit helper',
      'Found by our own test suite, which is itself evidence the suite is worth having']],
    ['0011', 'IP reputation as a decisive floor in threat fusion', 'Accepted',
     'Reputation could be purely weighted alongside other signals, or act as a standalone trigger above a threshold.',
     'Reputation at or above 95 stands alone, like a signature hit.',
     ['A confirmed botnet C2 no longer needs behavioural corroboration to act',
      'Slightly higher false-positive exposure if a feed misattributes',
      'Discovered because a max-reputation C2 address scored only 59 under pure weighting']],
    ['0012', 'No web framework in the API', 'Accepted',
     'The API could use Express, Fastify, NestJS, or node:http directly.',
     'node:http directly, with a small custom router.',
     ['Fewer dependencies means less supply-chain surface — material for a security product',
      'We write and maintain routing and body parsing ourselves',
      'Roughly 200 lines of code we own rather than 200 transitive dependencies we do not']],
    ['0013', 'PostgreSQL and ClickHouse rather than one store', 'Accepted',
     'All data could live in PostgreSQL, or telemetry could be separated into a columnar store.',
     'PostgreSQL for transactional and audit data; ClickHouse for telemetry.',
     ['Audit gets ACID and constraints; telemetry gets columnar compression',
      'Two systems to operate',
      'Mixing them would mean either paying audit-grade durability for telemetry volume, or accepting telemetry-grade loss for audit']],
    ['0014', 'AI never acts autonomously on state', 'Accepted',
     'The Copilot could execute approved action types autonomously, or always require human confirmation.',
     'Always requires explicit human confirmation. No exceptions.',
     ['Slower for routine actions',
      'A prompt injection cannot cause a state change',
      'Accountability remains with a person, which is what regulators require']],
    ['0015', 'Server-side rendering of provisioning commands', 'Accepted',
     'The agent could decide platform-specific commands, or the server could render them and the agent execute.',
     'The server renders the full command plan; the agent substitutes secrets and executes.',
     ['The exact commands are auditable before execution',
      'Agent logic stays thin and uniform across platforms',
      'Preview endpoint can show commands without an agent present',
      'Server must know platform detail, which is unusual but worth the auditability']]
  ];

  write('ADR/README.md', doc({
    vol: 'Architecture Decision Records',
    title: 'ADR Index',
    owner: 'Platform Architecture',
    body: `
## Purpose

An ADR records a decision that was hard to make, expensive to reverse, or likely to be
questioned later. It captures the context and consequences honestly, including the
downsides we accepted.

We do not write ADRs for obvious choices. We write them for the ones where a reasonable
engineer might have chosen differently.

## Index

${table(['#', 'Decision', 'Status'],
  records.map(r => [`[ADR-${r[0]}](./ADR-${r[0]}.md)`, r[1], r[2]]))}

## Status meanings

${table(['Status', 'Meaning'], [
['Proposed', 'Under discussion'],
['Accepted', 'Decided and in effect'],
['Deprecated', 'No longer applies but retained for history'],
['Superseded', 'Replaced by a later ADR, which is linked']
])}
`}));

  for (const [num, title, status, context, decision, consequences] of records) {
    write(`ADR/ADR-${num}.md`, doc({
      vol: 'Architecture Decision Records',
      title: `ADR-${num}: ${title}`,
      status,
      owner: 'Platform Architecture',
      body: `
## Status

**${status}**

## Context

${context}

## Decision

${decision}

## Consequences

${bullets(consequences)}
`}));
  }

  return records.length;
}

/* ══════════════════════════ ENGINEERING HANDBOOK ═══════════════════════ */
export function handbook() {
  write('ENGINEERING-HANDBOOK.md', doc({
    vol: 'Companion',
    title: 'CITADEL Engineering Handbook',
    subtitle: 'How we build, decide and operate. Read this before your first commit.',
    owner: 'Engineering',
    body: `
## What this is

The handbook is the shortest path from "new here" to "productive". It covers how we work,
not what we are building — that is the fifteen volumes. If something here contradicts a
volume, the volume wins and the handbook is wrong; tell us.

## Our engineering values

${numbered([
'**Honesty in the product.** If the system does not know something, it says so. We never show a green tick we cannot justify.',
'**Prove it in a test.** A claim without a test is an opinion. Our own test suite has found three real defects in the core; that is why we trust it.',
'**Fail closed on security, fail open on availability.** A permission service outage denies. A licence service outage allows. Never the reverse.',
'**Make the right thing easy.** If forgetting to audit is possible, the design is wrong. Wrap it so forgetting is impossible.',
'**Delete more than you add.** The best resolution to a bug report is often removing the feature that caused it.',
'**Boring technology.** We are a security product. Novel infrastructure is a liability, not a feature.'
])}

## First week

${table(['Day', 'Goal'], [
['1', 'Environment running; `npm test` passes locally with all 248 tests green'],
['2', 'Read Volume 3 (architecture) and ADRs 1–6; ask about anything unclear'],
['3', 'Read the FRS for one module end to end; trace it into the code'],
['4', 'Ship a documentation fix or a test — something small, through the full pipeline'],
['5', 'Pair with someone on a real change']
])}

You should have merged something by Friday. If not, the onboarding is broken — say so.

## How we make decisions

${table(['Decision type', 'Who decides', 'Record'], [
['Implementation detail', 'The engineer doing the work', 'Code and its tests'],
['Module design', 'Team, with the tech lead deciding ties', 'FRS update'],
['Cross-cutting architecture', 'Architecture group', 'ADR'],
['Anything expensive to reverse', 'Architecture group with written proposal', 'ADR'],
['Product scope', 'Product, informed by engineering', 'Roadmap update']
])}

Disagreement is expected. **Disagree and commit** — argue fully before the decision, then
support it afterwards. If you believe a decision is genuinely wrong, write the counter-ADR
rather than relitigating in review comments.

## Code review

${table(['Expectation', 'Detail'], [
['Turnaround', 'Within 4 working hours; block on nothing longer than a day'],
['Size', 'Under 400 changed lines; larger needs a reason stated in the description'],
['Reviewers', 'One for routine, two for core, agent or CI changes'],
['Tone', 'Comment on the code, never the person; ask rather than assert'],
['Blocking', 'Reserve "request changes" for correctness, security or a broken standard'],
['Nits', 'Prefix with `nit:` so the author knows it is optional']
])}

The reviewer's job is not to find fault. It is to make sure that in six months someone
else can understand and safely change this code.

## Testing expectations

Every change ships with tests. Not most changes — every one. The specific expectations:

${table(['Change type', 'Required tests'], [
['New endpoint', 'Integration test per acceptance criterion, plus a permission-denied case'],
['New database function', 'Direct test of the function including edge cases'],
['New constraint', 'A test proving the constraint rejects the invalid case'],
['Agent capability', 'Test on all three platforms, including dry-run safety'],
['Bug fix', 'A regression test that fails before the fix and passes after'],
['UI change', 'Accessibility check plus interaction test']
])}

## On-call

${bullets([
'Rotation is weekly, one primary and one secondary',
'You are not expected to fix everything — you are expected to stabilise and escalate',
'Escalating early is always correct and never counted against you',
'Every page produces either a fix, a runbook update, or a deleted alert',
'Time on call is compensated with time off; burnout is an operational risk'
])}

## Incident behaviour

${numbered([
'**Stabilise first, diagnose second.** Restore service, then understand why.',
'**Communicate early.** An update saying "investigating, no cause yet" is valuable.',
'**Preserve evidence** before remediating anything security-related.',
'**No blame.** The system allowed the failure; that is the defect.',
'**Write the review within five days** for critical and high severity.'
])}

## Security expectations of every engineer

${bullets([
'Never log secrets, tokens, passwords or customer file contents',
'Never bypass the tenant transaction wrapper',
'Never write an audit event except through `emit()`',
'Never interpolate into SQL',
'Report anything that looks like a vulnerability immediately, including in our own code',
'Production access is just-in-time and audited — including yours'
])}

## Working with the documentation

The fifteen volumes are generated from a module registry. If you add a permission, an
event or an API operation, **update the registry** — the FRS, catalogues and OpenAPI
specification regenerate from it. Editing generated files directly means your change is
lost on the next build.

\`\`\`bash
# after editing _generators/modules.mjs
cd Citadel-Docs && node _generators/build.mjs
\`\`\`

## Things we do not do

${table(['Practice', 'Why not'], [
['Manual deployment', 'The pipeline is the only path to production, including hotfixes'],
['Long-lived branches', 'Trunk-based with feature flags; branches over 3 days are a smell'],
['Skipping tests to ship faster', 'The 248 tests exist because they caught real defects'],
['Adding a dependency for a small utility', 'Supply-chain surface; write the twenty lines'],
['Silent degradation', 'If we cannot do something, we say so'],
['Blaming individuals for incidents', 'Systems allow failures; fix the system']
])}

## Glossary

${table(['Term', 'Meaning'], [
['Provenance chain', 'The ordered list of every scope that could set a value, with the winner marked'],
['Four-eyes', 'A critical action requiring a second, different approver'],
['Durable event', 'An audit event committed on a separate transaction so it survives a rollback'],
['Fused score', 'Combined threat verdict from signature, reputation and behavioural engines'],
['Herd immunity', 'Blocking an indicator once and propagating it to every managed tenant'],
['Ring', 'A staged deployment population — canary, early, broad, fleet'],
['Blast radius', 'The number of users and sessions a policy change would affect'],
['Scoped delegation', 'Administrative permission limited to a subset of the estate'],
['DEX score', 'Digital employee experience index derived from latency, freezes and logon time']
])}
`}));
}

/* ═══════════════════════ RFC + GRAPHQL + POSTMAN ═══════════════════════ */
export function extras() {
  write('RFC/RFC-001-module-onboarding.md', doc({
    vol: 'Request for Comments',
    title: 'RFC-001: Module Onboarding Process',
    status: 'Accepted',
    owner: 'Engineering',
    body: `
## Summary

Defines the process by which a new module enters the platform, so that every module
arrives with the same guarantees rather than each one negotiating its own standards.

## Motivation

With 21 modules planned, inconsistency compounds. A module that logs differently, checks
permissions differently or handles errors differently makes the whole platform harder to
operate and undermines the unification claim.

## Process

${numbered([
'**Registry entry.** Add the module to `_generators/modules.mjs` with all thirteen sections populated. This generates the FRS, catalogues and OpenAPI entries.',
'**Design review.** Architecture group reviews the FRS section, particularly business rules and permission risk classification.',
'**Schema.** Migration adding tables, with RLS, indexes and constraints. Database tests first.',
'**API.** Route handlers following the canonical shape. Integration tests per acceptance criterion.',
'**Agent.** Any host-resident capability implemented for all three platforms, with tests on each.',
'**UI.** Screens following the design system, with all six states specified.',
'**Documentation.** Runbook for any operational failure mode; user guide section.',
'**Release gate.** All MUST requirements implemented, all acceptance criteria automated, performance budgets met.'
])}

## Required guarantees

A module cannot ship without all of these:

${bullets([
'Every mutation emits an audit event',
'Every permission is enforced and denials are audited',
'Critical permissions route to four-eyes approval',
'Tenant isolation verified by the boundary test',
'Cross-platform parity where host-resident',
'API covers every console capability',
'Every acceptance criterion has an automated test'
])}

## Rejected alternatives

${table(['Alternative', 'Why rejected'], [
['Per-module autonomy on standards', 'Produces the fragmentation we exist to solve'],
['Documentation after implementation', 'The FRS is the design; writing it afterwards means designing in code'],
['Optional cross-platform', 'Creates a permanent backlog and undermines the parity claim']
])}
`}));

  write('GraphQL/schema.md', doc({
    vol: 'Volume 7 — API Documentation',
    title: 'GraphQL Schema',
    owner: 'Platform Architecture',
    body: `
## Purpose

GraphQL serves the console's composite reads — views that would otherwise require six REST
round trips. REST remains the primary API for automation and integration.

## Schema

\`\`\`graphql
scalar DateTime
scalar JSON
scalar UUID

type Query {
  sessions(tenant: UUID!, state: SessionState, first: Int, after: String): SessionConnection!
  session(id: UUID!): Session
  principal(id: UUID!): Principal
  effectiveConfig(principal: UUID!, os: OsFamily, country: String): EffectiveConfig!
  detections(severity: Severity, engine: Engine, first: Int): DetectionConnection!
  incidents(state: IncidentState, first: Int): IncidentConnection!
  hosts(os: OsFamily): [Host!]!
  localUsers(host: String, os: OsFamily): [LocalUser!]!
  tenants: [Tenant!]!
  auditEvents(category: String, from: DateTime, first: Int): AuditConnection!
}

type Subscription {
  sessionMetrics(tenant: UUID!): SessionMetric!
  detectionRaised(tenant: UUID!, minSeverity: Severity): Detection!
  approvalRequested(tenant: UUID!): Approval!
}

type Session {
  id: UUID!
  user: Principal!
  host: Host
  pool: String
  state: SessionState!
  clientKind: String!
  source: Source!
  startedAt: DateTime!
  durationSeconds: Int!
  riskScore: Int
  appliedRoles: [AccessRole!]!
  effectiveConfig: JSON!        # captured at admission — historical proof
  metrics: SessionMetric
  foregroundApp: String
}

type EffectiveConfig {
  principal: UUID!
  appliedRoles: [AppliedRole!]!
  settings: JSON!               # key → { value, from, locked, chain }
}

type AppliedRole {
  roleId: UUID!
  roleName: String!
  priority: Int!
  via: RoleDerivation!          # assignment | group | rule | inherited
}

type Detection {
  id: UUID!
  engine: Engine!
  severity: Severity!
  name: String!
  confidence: Int!
  fusedScore: Int!
  signals: JSON!
  mitre: [String!]!
  autoAction: String
  state: DetectionState!
  detectedAt: DateTime!
}

type LocalUser {
  id: UUID!
  username: String!
  hostname: String!
  osFamily: OsFamily!
  primaryGroup: String!
  accessRole: AccessRole
  mfaRequired: Boolean!
  passwordAgeDays: Int
  rotationOverdue: Boolean!
  expiresOn: String
  state: LocalUserState!
}

enum OsFamily { WINDOWS LINUX MACOS }
enum SessionState { CONNECTING ACTIVE DISCONNECTED ENDED }
enum Severity { LOW MEDIUM HIGH CRITICAL }
enum Engine { SIGNATURE IPREP BEHAVIORAL FUSION }
enum RoleDerivation { ASSIGNMENT GROUP RULE INHERITED }
enum DetectionState { OPEN MONITORING CONTAINED BLOCKED RESOLVED FALSE_POSITIVE }
enum LocalUserState { PENDING ENABLED DISABLED LOCKED DELETED }
enum IncidentState { NEW TRIAGING CONTAINED RESOLVED CLOSED }
\`\`\`

## Example: the live console query

\`\`\`graphql
query LiveConsole($tenant: UUID!) {
  sessions(tenant: $tenant, state: ACTIVE, first: 100) {
    edges { node {
      id startedAt durationSeconds riskScore
      user { displayName upn }
      source { ip country city deviceTrust }
      host { hostname osFamily }
      appliedRoles { roleName via }
      metrics { rttMs fps cpuPct dexScore }
    } }
    aggregate { total byCountry { country count } byRisk { bucket count } }
  }
}
\`\`\`

## Constraints

${bullets([
'Query depth limited to 8',
'Query complexity budget enforced per edition',
'Introspection disabled in production',
'Every resolver applies the same permission checks as its REST equivalent',
'Subscriptions require an active session; they do not extend it'
])}
`}));

  const ops = apiCatalogue().slice(0, 40);
  const collection = {
    info: { name: 'CITADEL API v1', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
    auth: { type: 'bearer', bearer: [{ key: 'token', value: '{{token}}' }] },
    variable: [
      { key: 'baseUrl', value: 'https://api.citadel.io/v1' },
      { key: 'token', value: '' },
      { key: 'tenantId', value: '' }
    ],
    item: Object.entries(ops.reduce((a, o) => { (a[o.module] ??= []).push(o); return a; }, {}))
      .map(([mod, list]) => ({
        name: mod,
        item: list.map(o => ({
          name: o.summary,
          request: {
            method: o.method,
            header: [
              { key: 'X-Tenant-Id', value: '{{tenantId}}' },
              { key: 'Content-Type', value: 'application/json' }
            ],
            url: { raw: '{{baseUrl}}' + o.path.replace('/v1', ''),
                   host: ['{{baseUrl}}'], path: o.path.replace('/v1/', '').split('/') },
            ...(['POST','PUT','PATCH'].includes(o.method)
              ? { body: { mode: 'raw', raw: '{\n  \n}' } } : {})
          }
        }))
      }))
  };
  fs.mkdirSync(`${ROOT}/Postman`, { recursive: true });
  fs.writeFileSync(`${ROOT}/Postman/citadel-v1.postman_collection.json`,
    JSON.stringify(collection, null, 2));

  write('Postman/README.md', doc({
    vol: 'Volume 7 — API Documentation',
    title: 'Postman Collection',
    owner: 'Platform Architecture',
    body: `
## Import

\`\`\`
File → Import → citadel-v1.postman_collection.json
\`\`\`

## Variables

${table(['Variable', 'Value'], [
['`baseUrl`', '`https://api.citadel.io/v1` or your region'],
['`token`', 'Personal access token from Settings → API'],
['`tenantId`', 'Your tenant UUID']
])}

## Notes

${bullets([
'Requests are grouped by module',
'Mutations expect an `Idempotency-Key` header for production use',
'A 202 response means the action queued for four-eyes approval — this is expected behaviour for critical permissions, not an error'
])}
`}));

  write('Diagrams/README.md', doc({
    vol: 'Diagrams',
    title: 'Architecture Diagrams',
    owner: 'Platform Architecture',
    body: `
## Convention

Diagrams are Mermaid source in Markdown so they version-control and diff properly.
Exported images are generated, never hand-edited.

## Context diagram

\`\`\`mermaid
graph TB
  U[Administrators & Analysts] --> C[Console]
  A[Automation / Terraform] --> API[API Gateway]
  C --> API
  AG[Host Agents<br/>Windows · Linux · macOS] --> API
  API --> CORE[Platform Core<br/>Identity · Policy · Audit · Licence]
  CORE --> PG[(PostgreSQL)]
  CORE --> CH[(ClickHouse)]
  CORE --> K[Kafka]
  CORE --> MOD[Module Services]
  MOD --> PG
  MOD --> CH
  CORE --> S3[(Object Storage)]
  API --> SIEM[Customer SIEM]
\`\`\`

## Session admission sequence

\`\`\`mermaid
sequenceDiagram
  participant U as User
  participant API
  participant L as Licence
  participant P as Policy
  participant T as Threat
  participant A as Audit
  U->>API: POST /v1/sessions
  API->>L: license_check(tenant, 'access')
  L-->>API: allowed
  API->>P: resolve_config(tenant, principal, os, country)
  P-->>API: effective config + provenance
  API->>API: geo gate from resolved policy
  API->>T: evaluate_threat(signals, source_ip)
  T-->>API: fused score + action
  alt terminate
    API->>A: emit(security.session_terminated_by_risk, durable)
    API-->>U: 403 risk_blocked
  else allow
    API->>API: create session, store effective config
    API->>A: emit(session.started)
    API-->>U: 201 session
  end
\`\`\`

## Policy resolution

\`\`\`mermaid
graph LR
  S[system<br/>rank 10] --> R[access_role<br/>rank 20]
  R --> G[group<br/>rank 30]
  G --> U[user<br/>rank 40]
  U --> D[device<br/>rank 50]
  D --> N[network<br/>rank 60]
  N --> W{winner}
  L[locked binding] -.blocks.-> W
  M[merge strategy<br/>most_restrictive<br/>intersection] -.modifies.-> W
  W --> O[value + full chain]
\`\`\`

## Cross-platform provisioning

\`\`\`mermaid
graph TB
  API[POST /v1/local-users] --> PL[plan_local_user]
  PL --> W["Windows<br/>New-LocalUser<br/>Add-LocalGroupMember"]
  PL --> L["Linux<br/>useradd · chpasswd · chage"]
  PL --> M["macOS<br/>dscl ×6 · createhomedir<br/>dseditgroup"]
  W --> Q[provisioning_job]
  L --> Q
  M --> Q
  Q --> AG[Agent polls]
  AG --> EX[Execute with vault secret]
  EX --> RP[Report result]
  RP --> AU[audit event]
\`\`\`

## Audit chain

\`\`\`mermaid
graph LR
  G["genesis<br/>prev=0×64"] --> E1[seq 1]
  E1 --> E2[seq 2]
  E2 --> E3[seq 3]
  E3 --> AN["anchor<br/>KMS signed"]
  AN --> E4[seq 4]
  X[UPDATE / DELETE] -.refused by trigger.-> E2
\`\`\`
`}));

  write('Figma/README.md', doc({
    vol: 'Volume 4 — UI/UX Design System',
    title: 'Figma Library Structure',
    owner: 'Design',
    body: `
## Library organisation

${table(['File', 'Contents', 'Consumers'], [
['CITADEL — Foundations', 'Colour, type, spacing, elevation, motion tokens', 'All other files'],
['CITADEL — Components', 'Buttons, tables, forms, cards, dialogs, charts', 'Product files'],
['CITADEL — Patterns', 'Composed patterns: filter bar, detail drawer, wizard', 'Product files'],
['CITADEL — Product', 'Every screen at three breakpoints', 'Engineering'],
['CITADEL — Prototypes', 'Interactive flows for testing', 'Research'],
['CITADEL — Brand', 'Logo, partner white-label templates', 'Marketing, Channel']
])}

## Token synchronisation

Figma variables map one-to-one to the CSS custom properties in Volume 4. Tokens are
exported to \`design-tokens.json\` and consumed by the build, so a colour change in Figma
propagates to code without manual transcription.

## Component naming

\`\`\`
Component/Variant/State
Button/Primary/Default
Button/Primary/Hover
Button/Destructive/Loading
Table/Row/Selected
Status/Unknown/Default        ← note: never green
\`\`\`

## Handoff expectations

${bullets([
'Every screen shows all six states: loading, empty, populated, error, partial, permission-limited',
'Every interactive element annotates its keyboard behaviour',
'Every colour references a token, never a raw hex value',
'Responsive behaviour shown at all three breakpoints',
'Accessibility notes on any non-obvious interaction'
])}
`}));
}
