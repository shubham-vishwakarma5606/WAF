---
title: "AI Coding Package"
volume: "Volume 15 — AI Coding Package"
status: Approved
version: 1.0
owner: Engineering
updated: 2026-07-29
classification: Internal
---

# AI Coding Package

> Everything an AI development tool needs to generate production-consistent code.

| | |
|---|---|
| **Volume** | Volume 15 — AI Coding Package |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Engineering |
| **Last updated** | 2026-07-29 |

---


## Purpose

This volume exists so that an AI coding assistant — or a new engineer — can generate code
that fits the existing architecture without being told the conventions each time. Every
section below is written to be pasted into a prompt as context.

## Repository structure

```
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
```

## Coding standards

| Rule | Rationale |
| --- | --- |
| ES modules only, `.mjs` extension | No transpilation step; what you write is what runs |
| No web framework in the API | node:http is sufficient; fewer dependencies means less supply-chain surface |
| Every route handler receives `{ q, ctx, params, query, body }` | Consistent signature; `q` is the tenant-scoped query function |
| Never call the database outside `withTenant()` | RLS depends on session variables set by that wrapper |
| Never write an audit event except through `emit()` | Guarantees envelope consistency and chain integrity |
| Every mutation emits at least one event | Enforced by test |
| Every permission check uses `requirePerm()` | Guarantees denials are audited |
| Critical permissions route through `requireApprovalIfCritical()` | Four-eyes cannot be bypassed by forgetting |
| SQL uses parameterised queries exclusively | No string interpolation into SQL, ever |
| Errors throw `HttpError` with a machine-readable title | Consistent RFC 9457 output |

## Naming conventions

| Artefact | Convention | Example |
| --- | --- | --- |
| Database table | singular, snake_case | `local_user` |
| Database column | snake_case | `password_set_at` |
| Database function | snake_case, verb-first | `resolve_config()` |
| Enum type | snake_case | `os_family` |
| API path | plural, kebab-case | `/v1/local-users` |
| Permission key | dot-separated, `module.action` | `localuser.admin_group` |
| Audit event | dot-separated, `category.past_tense` | `localuser.created` |
| JS variable | camelCase | `effectiveConfig` |
| JS constant | SCREAMING_SNAKE | `ADMIN_GROUPS` |
| File | kebab-case | `local-users.mjs` |
| Test description | plain English assertion | 'locked system binding cannot be overridden' |

## Domain-driven design boundaries

| Bounded context | Owns | Never touches |
| --- | --- | --- |
| Identity | principal, role, permission, membership, MFA | Session state, telemetry |
| Policy | setting_definition, setting_binding, history, snapshot | Any module-specific table |
| Audit | audit_event, audit_anchor, retention_policy | Everything — it only receives |
| Access | session, host, host_pool, application, local_user | Detection data |
| Detection | threat_detection, threat_response, baseline, signature | Policy tables |
| Commerce | license, subscription_plan, invoice, activation | Security data |

**Cross-context reads go through an API or an event.** Direct table access across a
boundary is a defect, checked in CI.

## Event catalog

219 event types. Naming is `category.past_tense_verb`.

| Category | Events |
| --- | --- |
| aav | 10 — `aav.engine_disabled`, `aav.false_positive_reported`, `aav.inference_timeout`, `aav.model_deployed`, `aav.model_pinned`, `aav.model_rolled_back` … |
| app | 1 — `app.published` |
| browser | 7 — `browser.credential_reuse`, `browser.download_blocked`, `browser.extension_approved`, `browser.extension_blocked`, `browser.isolation_started`, `browser.page_blocked` … |
| cloud | 10 — `cloud.account_connected`, `cloud.assessment_completed`, `cloud.drift_detected`, `cloud.finding_raised`, `cloud.finding_resolved`, `cloud.iac_scan_failed` … |
| copilot | 9 — `copilot.action_confirmed`, `copilot.action_declined`, `copilot.action_proposed`, `copilot.answer_returned`, `copilot.budget_exceeded`, `copilot.guardrail_refusal` … |
| dashboard | 5 — `dashboard.created`, `dashboard.default_changed`, `dashboard.shared`, `dashboard.viewed`, `dashboard.widget_error` |
| devctl | 8 — `devctl.device_allowed`, `devctl.device_blocked`, `devctl.device_inserted`, `devctl.encryption_enforced`, `devctl.exception_expired`, `devctl.exception_granted` … |
| edr | 15 — `edr.detection_closed`, `edr.detection_raised`, `edr.detection_triaged`, `edr.evidence_collected`, `edr.evidence_exported`, `edr.host_isolated` … |
| endpoint | 16 — `endpoint.content_updated`, `endpoint.enrolled`, `endpoint.exclusion_added`, `endpoint.exclusion_expired`, `endpoint.isolated`, `endpoint.malware_blocked` … |
| identity | 17 — `identity.auth_failure`, `identity.auth_success`, `identity.delegation_denied`, `identity.elevation_expired`, `identity.elevation_granted`, `identity.elevation_requested` … |
| infra | 1 — `infra.host_registered` |
| intel | 9 — `intel.allowlist_collision`, `intel.conflict_raised`, `intel.distribution_completed`, `intel.feed_ingested`, `intel.indicator_added`, `intel.indicator_expired` … |
| localuser | 3 — `localuser.created`, `localuser.deleted`, `localuser.password_reset` |
| mdm | 10 — `mdm.app_deployed`, `mdm.certificate_issued`, `mdm.compliance_changed`, `mdm.device_enrolled`, `mdm.device_retired`, `mdm.jailbreak_detected` … |
| patch | 12 — `patch.approved`, `patch.catalogue_updated`, `patch.deployment_completed`, `patch.deployment_started`, `patch.failed`, `patch.installed` … |
| policy | 2 — `policy.setting_changed`, `policy.simulated` |
| provisioning | 2 — `provisioning.failed`, `provisioning.succeeded` |
| report | 6 — `report.branding_changed`, `report.delivery_failed`, `report.exported`, `report.generated`, `report.scheduled`, `report.template_created` |
| security | 2 — `security.geo_blocked`, `security.risk_elevated` |
| session | 8 — `session.control_taken`, `session.ended`, `session.killed`, `session.reconnected`, `session.recording_started`, `session.requested` … |
| siem | 11 — `siem.backpressure`, `siem.legalhold_applied`, `siem.legalhold_released`, `siem.parse_failure_spike`, `siem.parser_created`, `siem.query_executed` … |
| soar | 12 — `soar.approval_expired`, `soar.approval_granted`, `soar.approval_requested`, `soar.custom_action_registered`, `soar.dryrun_executed`, `soar.execution_completed` … |
| soc | 10 — `soc.case_assigned`, `soc.case_closed`, `soc.case_created`, `soc.case_escalated`, `soc.case_note_added`, `soc.handover_accepted` … |
| vuln | 9 — `vuln.acceptance_expired`, `vuln.assessment_completed`, `vuln.exploit_observed`, `vuln.finding_closed`, `vuln.finding_raised`, `vuln.network_scan_started` … |
| waf | 8 — `waf.bot_detected`, `waf.mode_changed`, `waf.rate_limited`, `waf.request_blocked`, `waf.rule_created`, `waf.virtual_patch_created` … |
| web | 7 — `web.category_appealed`, `web.category_overridden`, `web.policy_changed`, `web.request_allowed`, `web.request_blocked`, `web.shadow_it_discovered` … |
| xdr | 9 — `xdr.connector_configured`, `xdr.correlation_lag`, `xdr.crossdomain_response`, `xdr.entity_resolved`, `xdr.incident_closed`, `xdr.incident_created` … |

## Permission catalog

126 permissions. Risk determines enforcement.

| Risk | Count | Handler requirement |
| --- | --- | --- |
| normal | 38 | `await requirePerm(q, ctx, "key")` |
| sensitive | 59 | `requirePerm` plus a prominent audit event |
| critical | 29 | `requirePerm` plus `requireApprovalIfCritical` — must return 202 |

## Canonical route handler

Copy this shape for every new endpoint:

```js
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
    `insert into citadel.thing (tenant_id, name) values ($1,$2) returning *`,
    [ctx.tenantId, body.name]);

  // 5. Audit — mandatory, never optional
  await emit(q, {
    tenantId: ctx.tenantId, category: 'thing', action: 'thing.created',
    actor: actorOf(ctx), target: { kind: 'thing', id: rows[0].id, name: body.name },
    data: { /* the interesting detail */ }
  });

  return rows[0];
});
```

## Error handling standard

| Situation | Response |
| --- | --- |
| Invalid input | `throw new HttpError(400, "validation_error", "<what and why>")` |
| Missing permission | Let `requirePerm` throw — it audits the denial |
| Not found or out of scope | `throw new HttpError(404, "not_found", "<resource>")` |
| State conflict | `throw new HttpError(409, "conflict", "<current state>")` |
| Critical action | Return `{ __status: 202, queued_for_approval }` |
| Partial success | Report per-item outcome; never aggregate to "success" |
| Security denial | Emit the audit event with `durable: true` |

## The durable audit rule

A thrown error rolls back the transaction, taking any audit row with it. For security
denials this loses exactly the evidence that matters. Therefore:

```js
await emit(q, { /* … */, durable: true });   // survives rollback
```

Use `durable: true` for: permission denials, geo blocks, risk terminations, licence
refusals, and any event emitted on a path that will throw.

## Logging conventions

| Level | Use | Example |
| --- | --- | --- |
| error | Unhandled failure requiring investigation | Database connection lost |
| warn | Degraded but functioning | Threat feed unreachable, using cache |
| info | Significant state change | Service started, migration applied |
| debug | Diagnostic detail, off in production | Query plan, cache hit |

Every log line carries: timestamp, level, service, correlation id, tenant id (where
applicable). **Never log:** passwords, tokens, vaulted secrets, file contents, or full
request bodies.

## Performance budgets

Enforced in CI. Exceeding one fails the build.

| Operation | p95 budget |
| --- | --- |
| Permission check | 12 ms |
| Policy resolution (cached) | 18 ms |
| Audit append | 35 ms |
| Simple API read | 120 ms |
| Session admission | 2 s |
| Telemetry search (30d) | 4 s |

## Definition of Done

1. Code written and peer-reviewed
2. Unit tests cover logic including failure paths
3. Integration tests run against a real database
4. Relevant acceptance criteria have automated tests
5. Performance budgets met
6. Security scans pass
7. Audit events emitted and verified by test
8. Permissions enforced and denials audited, verified by test
9. Cross-platform verified where applicable
10. Accessibility verified for UI changes
11. Documentation updated
12. Rollback path documented

## Pull request template

```markdown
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
```

## AI prompt templates

### Generate a new module route file

```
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
```

### Generate a migration

```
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
```

### Generate cross-platform agent capability

```
Context: CITADEL agent. Read packages/agent/src/platform/index.mjs.

Task: Add <capability> to the platform abstraction.

Requirements:
- Implement for all three: windows, linux, macos — no platform may be omitted
- Windows uses PowerShell; Linux uses POSIX sh; macOS uses sh with dscl/sysadminctl
- Add corresponding server-side planning to plan_local_user() if it is a provisioning action
- Add a securityChecks entry if it is a posture check
- Never execute directly in the abstraction; return command arrays
- Add tests to tests/agent.test.mjs verifying all three platforms
```

## Sprint breakdown

Two-week sprints. Phase 1 shown; later phases follow the same shape.

| Sprint | Focus | Deliverable | Definition of ready |
| --- | --- | --- | --- |
| 1 | Core schema | Migrations for tenancy, identity, RBAC | ER diagram approved |
| 2 | Policy engine | resolve_config with provenance, tests | Precedence rules signed off |
| 3 | Audit chain | audit_append, verify, append-only triggers | Envelope schema approved |
| 4 | API skeleton | Router, auth, permission gate, approval interception | Auth design approved |
| 5 | Identity routes | Principals, roles, effective roles, approvals | FRS section complete |
| 6 | Policy routes | Effective config, simulate, as-of | FRS section complete |
| 7 | Agent core | Platform abstraction, enrol, heartbeat | Platform matrix approved |
| 8 | Provisioning | Cross-platform local users, job queue | Command matrix verified |
| 9 | Session broker | Admission with licence, geo and risk gates | Gate order approved |
| 10 | Console shell | Navigation, auth, dashboard | Design system published |
| 11 | Endpoint agent | Real-time protection, self-defence | Sensor design approved |
| 12 | Phase 1 hardening | Performance, security review, docs | All AC automated |

## Feature implementation checklist

For every feature, in order:

1. Read the FRS section for the module in Volume 2
2. Identify the functional requirements and acceptance criteria in scope
3. Identify the permissions needed; add them to the catalogue if new
4. Identify the audit events; add them to the catalog if new
5. Write the migration if schema changes are required
6. Write database tests for constraints and functions
7. Implement the route handlers following the canonical shape
8. Write API tests covering each acceptance criterion
9. Implement any agent-side capability for all three platforms
10. Write agent tests verifying all three platforms
11. Add the UI following the design system
12. Verify accessibility
13. Verify performance budgets
14. Update documentation
15. Open the pull request using the template

