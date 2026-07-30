import { emit, actorOf } from '../lib/audit.mjs';
import { driverFor, parseIac, CloudDriverError } from '../lib/cloud.mjs';

/**
 * Cloud Security routes.
 *
 *   CSP-BR-01  read-only by default; write is opt-in per account
 *   CSP-BR-02  auto-remediation allow-listed per finding type per account
 *   CSP-BR-03  every finding cites its benchmark control
 *   CSP-BR-04  short-lived role-assumed credentials only
 *   CSP-BR-05  suppressions carry justification, owner and expiry
 */
export function registerCloud({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ────────────────────────────────────────────────────────── accounts ─── */

  route('GET', '/v1/cloud/accounts', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const rows = await q(
      `select a.*,
              (select count(*) from citadel.cloud_resource r
                where r.account_id=a.id and r.deleted_at is null) as resources,
              (select count(*) from citadel.cloud_finding f
                where f.account_id=a.id and f.state in ('open','reopened')) as open_findings,
              case when a.services_available = 0 then null
                   else round(100.0*a.services_assessed/a.services_available,1) end
                as coverage_pct
         from citadel.cloud_account a
        where a.tenant_id=$1 order by a.display_name`, [ctx.tenantId]);
    return {
      data: rows, count: rows.length,
      // CSP-E-002: partial coverage is stated plainly, never implied away
      degraded: rows.filter(r => r.state === 'degraded').map(r => ({
        account: r.display_name, note: r.coverage_note })),
      read_only: rows.filter(r => r.access === 'read_only').length
    };
  });

  route('POST', '/v1/cloud/accounts', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'cloud.account.connect');
    if (!body.provider || !body.account_ref || !body.role_ref)
      throw new HttpError(400, 'validation_error',
        'provider, account_ref and role_ref are required');
    // CSP-BR-04: there is nowhere to put a key, and we say why
    if (body.access_key_id || body.secret_access_key || body.client_secret)
      throw new HttpError(400, 'validation_error',
        'long-lived credentials are never accepted; supply a role to assume');
    if (body.session_seconds && body.session_seconds > 3600)
      throw new HttpError(400, 'validation_error',
        'session_seconds may not exceed 3600 — sessions are short-lived by policy');

    const rows = await q(
      `insert into citadel.cloud_account
         (tenant_id, provider, account_ref, display_name, access, role_ref,
          external_id, session_seconds, regions, services_available, connected_by)
       values ($1,$2::citadel.cloud_provider,$3,$4,
               coalesce($5,'read_only')::citadel.cloud_access,$6,$7,
               coalesce($8,3600),coalesce($9::text,'{}')::text[],
               coalesce($10,0),$11)
       returning *`,
      [ctx.tenantId, body.provider, body.account_ref,
       body.display_name ?? body.account_ref, body.access, body.role_ref,
       body.external_id ?? null, body.session_seconds,
       body.regions ? '{' + body.regions.join(',') + '}' : null,
       body.services_available, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.account_connected',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'cloud_account', id: rows[0].id, name: rows[0].display_name },
      data: { provider: body.provider, access: rows[0].access,
              role_assumed: true, long_lived_keys: false } });

    return { ...rows[0],
      note: rows[0].access === 'read_only'
        ? 'Connected read-only. Remediation requires explicit opt-in.'
        : 'Connected with write access. Remediation is still gated per rule by the allow-list.' };
  });

  /* ──────────────────────────────────────────────────────── assessment ─── */

  route('POST', '/v1/cloud/accounts/:id/assess', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const a = await q(`select * from citadel.cloud_account where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!a.length) throw new HttpError(404, 'not_found', 'cloud account');

    // CSP-AC-04: the session is recorded, and the CHECK refuses anything long
    const driver = driverFor(a[0]);
    const session = await driver.assumeRole(a[0]);
    await q(
      `insert into citadel.cloud_session
         (tenant_id, account_id, assumed_at, expires_at, purpose)
       values ($1,$2,$3,$4,'assess')`,
      [ctx.tenantId, params.id, session.assumed_at, session.expires_at]);

    const t0 = Date.now();
    const r = await q(`select * from citadel.cloud_assess($1)`, [params.id]);
    const ms = Date.now() - t0;

    await emit(q, {
      tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.assessment_completed',
      actor: actorOf(ctx),
      target: { kind: 'cloud_account', id: params.id, name: a[0].display_name },
      data: { raised: r[0].out_raised, resolved: r[0].out_resolved,
              reopened: r[0].out_reopened, rules_evaluated: r[0].out_evaluated,
              resources: r[0].out_resources, duration_ms: ms,
              session_seconds: session.seconds } });

    if (r[0].out_raised > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.finding_raised',
        severity: 'warning', actor: actorOf(ctx),
        target: { kind: 'cloud_account', id: params.id },
        data: { count: r[0].out_raised } });
    }

    return {
      raised: r[0].out_raised, resolved: r[0].out_resolved,
      reopened: r[0].out_reopened, rules_evaluated: r[0].out_evaluated,
      resources_assessed: r[0].out_resources, duration_ms: ms,
      credential: { kind: 'assumed_role', seconds: session.seconds,
                    expires_at: session.expires_at },
      driver: driver.name
    };
  });

  /** Agent or collector pushes a resource snapshot; drift is detected here. */
  route('POST', '/v1/cloud/resources', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'cloud.account.connect');
    if (!body.account_id || !body.resource_ref || !body.resource_kind)
      throw new HttpError(400, 'validation_error',
        'account_id, resource_ref and resource_kind are required');

    const r = await q(
      `select * from citadel.cloud_ingest_resource($1,$2,$3,$4,$5,$6,$7::jsonb)`,
      [body.account_id, body.resource_kind, body.resource_ref,
       body.service ?? 'unknown', body.region ?? null, body.name ?? null,
       JSON.stringify(body.document ?? {})]);

    if (r[0].out_drifted) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.drift_detected',
        severity: 'notice', actor: actorOf(ctx),
        target: { kind: 'cloud_resource', id: r[0].out_resource,
                  name: body.resource_ref },
        data: { from_hash: r[0].out_from, to_hash: r[0].out_to } });
    }
    return { resource_id: r[0].out_resource, drifted: r[0].out_drifted };
  });

  /* ────────────────────────────────────────────────────────── findings ─── */

  route('GET', '/v1/cloud/findings', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const rows = await q(
      `select * from citadel.v_cloud_finding
        where tenant_id=$1
          and ($2::text is null or severity = $2::citadel.finding_severity)
          and ($3::text is null or state = $3::citadel.cloud_finding_state)
          and ($4::uuid is null or account_id = $4::uuid)
        order by case severity when 'critical' then 0 when 'high' then 1
                               when 'medium' then 2 when 'low' then 3 else 4 end,
                 first_seen desc
        limit $5`,
      [ctx.tenantId, query.severity ?? null, query.state ?? null,
       query.account ?? null, Number(query.limit ?? 100)]);
    return {
      data: rows, count: rows.length,
      // CSP-BR-03: provable, not asserted
      all_cite_a_control: rows.every(r => !!r.control_id),
      auto_remediable: rows.filter(r => r.auto_remediable).length
    };
  });

  route('GET', '/v1/cloud/findings/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const f = await q(`select * from citadel.v_cloud_finding
                        where id=$1 and tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!f.length) throw new HttpError(404, 'not_found', 'finding');

    const allow = await q(
      `select * from citadel.cloud_remediation_allow
        where account_id=$1 and rule_key=$2 and enabled`,
      [f[0].account_id, f[0].rule_key]);
    const history = await q(
      `select * from citadel.cloud_remediation where finding_id=$1
        order by executed_at desc`, [params.id]);
    const suppressions = await q(
      `select s.*, p.display_name as owner_name
         from citadel.cloud_suppression s
         left join citadel.principal p on p.id = s.owner_id
        where s.finding_id=$1 order by s.created_at desc`, [params.id]);

    return { ...f[0],
      // CSP-BR-02 made legible at the point of decision
      remediation_permitted: allow.length > 0,
      remediation_blocked_reason: allow.length ? null
        : (f[0].auto_remediable
            ? 'this rule is not on the auto-remediation allow-list for this account'
            : 'this rule has no automated remediation; follow the manual steps'),
      remediation_history: history, suppressions };
  });

  /** CSP-BR-02 / CSP-AC-02: the allow-list is checked before any write. */
  route('POST', '/v1/cloud/findings/:id/remediate', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'cloud.remediate');

    const f = await q(`select * from citadel.v_cloud_finding
                        where id=$1 and tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!f.length) throw new HttpError(404, 'not_found', 'finding');
    const acct = await q(`select * from citadel.cloud_account where id=$1`,
      [f[0].account_id]);
    const rule = await q(`select * from citadel.cloud_rule where key=$1`, [f[0].rule_key]);

    const deny = async (reason) => {
      await q(
        `insert into citadel.cloud_remediation
           (tenant_id, finding_id, account_id, rule_key, mode, outcome,
            denied_reason, executed_by)
         values ($1,$2,$3,$4,$5,'denied',$6,$7)`,
        [ctx.tenantId, params.id, f[0].account_id, f[0].rule_key,
         body.dry_run ? 'manual' : 'auto', reason, ctx.principalId]);
      await emit(q, {
        tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.remediation_denied',
        severity: 'warning', outcome: 'denied', actor: actorOf(ctx),
        target: { kind: 'cloud_finding', id: params.id, name: f[0].title },
        data: { reason, rule_key: f[0].rule_key } });
      // CSP-E-003: present the manual steps rather than just refusing
      return { __status: 409, remediated: false, denied: true, reason,
               manual_remediation: f[0].remediation };
    };

    // CSP-BR-01 and BR-02 are checked BEFORE the four-eyes queue. Sending a
    // colleague an approval request for a write the platform will refuse
    // anyway wastes their attention and teaches them approvals are theatre.
    // Same lesson as the Phase 4 TLS route.
    if (acct[0].access !== 'remediate')
      return await deny('account is connected read-only; write access is not enabled');

    const allow = await q(
      `select * from citadel.cloud_remediation_allow
        where account_id=$1 and rule_key=$2 and enabled`,
      [f[0].account_id, f[0].rule_key]);
    if (!allow.length)
      return await deny('rule is not on the auto-remediation allow-list for this account');

    // A dry run performs no write, so it is not the thing four-eyes exists to
    // control. Gating it would only train people to request approval for
    // harmless previews, which devalues the approval itself.
    if (!body.dry_run) {
      const approval = await requireApprovalIfCritical(
        q, ctx, 'cloud.remediate', { finding_id: params.id }, body.justification,
        body.approval_id);
      if (approval) return { __status: 202, queued_for_approval: approval,
        message: 'Remediation writes to a production cloud account and requires a second approver.' };
    }

    // CSP-BR-02 rate cap
    const recent = await q(
      `select count(*)::int n from citadel.cloud_remediation
        where account_id=$1 and rule_key=$2 and outcome='succeeded'
          and executed_at > now() - interval '1 hour'`,
      [f[0].account_id, f[0].rule_key]);
    if (recent[0].n >= allow[0].max_per_hour) {
      await q(
        `insert into citadel.cloud_remediation
           (tenant_id, finding_id, account_id, rule_key, mode, outcome,
            denied_reason, executed_by)
         values ($1,$2,$3,$4,'auto','rate_limited',$5,$6)`,
        [ctx.tenantId, params.id, f[0].account_id, f[0].rule_key,
         `more than ${allow[0].max_per_hour} in an hour`, ctx.principalId]);
      return { __status: 429, remediated: false,
               reason: `rate cap of ${allow[0].max_per_hour}/hour reached for this rule` };
    }

    if (body.dry_run) {
      await q(
        `insert into citadel.cloud_remediation
           (tenant_id, finding_id, account_id, rule_key, mode, outcome, action, executed_by)
         values ($1,$2,$3,$4,'manual','dry_run',$5::jsonb,$6)`,
        [ctx.tenantId, params.id, f[0].account_id, f[0].rule_key,
         JSON.stringify(rule[0].remediation_action ?? {}), ctx.principalId]);
      return { remediated: false, dry_run: true,
               would_apply: rule[0].remediation_action,
               side_effects: 'none' };
    }

    const driver = driverFor(acct[0]);
    const session = await driver.assumeRole(acct[0]);
    await q(`insert into citadel.cloud_session
               (tenant_id, account_id, assumed_at, expires_at, purpose)
             values ($1,$2,$3,$4,'remediate')`,
      [ctx.tenantId, f[0].account_id, session.assumed_at, session.expires_at]);

    const t0 = Date.now();
    try {
      const result = await driver.remediate(q,
        { account: acct[0], finding: f[0], rule: rule[0] });
      const ms = Date.now() - t0;

      await q(`update citadel.cloud_finding set state='remediating' where id=$1`,
        [params.id]);
      await q(
        `insert into citadel.cloud_remediation
           (tenant_id, finding_id, account_id, rule_key, mode, outcome,
            action, result, executed_by, duration_ms)
         values ($1,$2,$3,$4,'auto','succeeded',$5::jsonb,$6::jsonb,$7,$8)`,
        [ctx.tenantId, params.id, f[0].account_id, f[0].rule_key,
         JSON.stringify(rule[0].remediation_action ?? {}),
         JSON.stringify(result), ctx.principalId, ms]);

      // re-assess so the finding closes on evidence, not on assertion
      await q(`select * from citadel.cloud_assess($1)`, [f[0].account_id]);
      const after = await q(`select state::text from citadel.cloud_finding where id=$1`,
        [params.id]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.remediation_executed',
        severity: 'notice', actor: actorOf(ctx),
        target: { kind: 'cloud_finding', id: params.id, name: f[0].title },
        data: { rule_key: f[0].rule_key, action: rule[0].remediation_action,
                duration_ms: ms, state_after: after[0].state, driver: driver.name } });

      return { remediated: true, action: rule[0].remediation_action,
               state_after: after[0].state, duration_ms: ms,
               verified_by_reassessment: after[0].state === 'resolved',
               driver: driver.name };

    } catch (e) {
      const ms = Date.now() - t0;
      await q(
        `insert into citadel.cloud_remediation
           (tenant_id, finding_id, account_id, rule_key, mode, outcome,
            denied_reason, executed_by, duration_ms)
         values ($1,$2,$3,$4,'auto','failed',$5,$6,$7)`,
        [ctx.tenantId, params.id, f[0].account_id, f[0].rule_key,
         e.message, ctx.principalId, ms]);
      throw new HttpError(502, 'remediation_failed', e.message);
    }
  });

  /* ─────────────────────────────────────────────────────── suppression ─── */

  route('POST', '/v1/cloud/findings/:id/suppress', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'cloud.suppress');
    // CSP-BR-05: all three, or nothing
    if (!body.justification)
      throw new HttpError(400, 'validation_error', 'justification is required');
    if (!body.expires_on)
      throw new HttpError(400, 'validation_error',
        'expires_on is required — a suppression without an expiry is an unrecorded risk acceptance');

    const f = await q(`select * from citadel.cloud_finding where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!f.length) throw new HttpError(404, 'not_found', 'finding');

    const rows = await q(
      `insert into citadel.cloud_suppression
         (tenant_id, finding_id, rule_key, account_id, scope, justification,
          owner_id, expires_on, approved_by)
       values ($1,$2,$3,$4,coalesce($5,'finding'),$6,$7,$8::date,$9)
       returning *`,
      [ctx.tenantId, params.id, f[0].rule_key, f[0].account_id,
       body.scope ?? null, body.justification,
       body.owner_id ?? ctx.principalId, body.expires_on, ctx.principalId]);

    await q(`update citadel.cloud_finding set state='suppressed' where id=$1`, [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.suppression_created',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'cloud_finding', id: params.id, name: f[0].title },
      data: { justification: body.justification, expires_on: body.expires_on,
              owner_id: rows[0].owner_id, scope: rows[0].scope } });
    return rows[0];
  });

  /** CSP-AC-03: expiry brings the finding back and tells the owner. */
  route('POST', '/v1/cloud/suppressions/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'cloud.suppress');
    const before = await q(
      `select s.id, s.owner_id, s.finding_id, f.title
         from citadel.cloud_suppression s
         join citadel.cloud_finding f on f.id = s.finding_id
        where s.tenant_id=$1 and s.revoked_at is null and s.expired_at is null
          and s.expires_on < current_date`, [ctx.tenantId]);

    const r = await q(`select * from citadel.cloud_expire_suppressions($1)`, [ctx.tenantId]);

    for (const s of before) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.suppression_expired',
        severity: 'warning', actor: actorOf(ctx),
        target: { kind: 'cloud_finding', id: s.finding_id, name: s.title },
        data: { owner_id: s.owner_id, requires_rejustification: true } });
    }
    return { expired: r[0].out_expired, findings_reopened: r[0].out_reopened,
             owners_notified: before.length };
  });

  route('GET', '/v1/cloud/suppressions', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const rows = await q(
      `select s.*, p.display_name as owner_name, f.title as finding_title,
              (s.expires_on - current_date) as days_remaining
         from citadel.cloud_suppression s
         left join citadel.principal p on p.id = s.owner_id
         left join citadel.cloud_finding f on f.id = s.finding_id
        where s.tenant_id=$1 and s.revoked_at is null and s.expired_at is null
        order by s.expires_on`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             expiring_within_7_days: rows.filter(r => Number(r.days_remaining) <= 7).length };
  });

  /* ─────────────────────────────────────────────── remediation allow-list */

  route('GET', '/v1/cloud/remediation/allow-list', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const rows = await q(
      `select al.*, a.display_name as account_name, r.title as rule_title
         from citadel.cloud_remediation_allow al
         join citadel.cloud_account a on a.id = al.account_id
         join citadel.cloud_rule r on r.key = al.rule_key
        where al.tenant_id=$1 order by a.display_name, al.rule_key`, [ctx.tenantId]);
    const capable = await q(
      `select count(*)::int n from citadel.cloud_rule where auto_remediable and enabled`);
    return { data: rows, count: rows.length,
             rules_capable_of_automation: capable[0].n,
             // the honest ratio: capability is not permission
             note: 'A rule being auto-remediable means the platform CAN fix it. It is only fixed automatically where a row here says so, for that account.' };
  });

  route('POST', '/v1/cloud/remediation/allow-list', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'cloud.remediate.autolist');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'cloud.remediate.autolist',
      { account_id: body.account_id, rule_key: body.rule_key }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Allow-listing automated writes to a cloud account requires a second approver.' };

    if (!body.account_id || !body.rule_key)
      throw new HttpError(400, 'validation_error', 'account_id and rule_key are required');
    const rule = await q(`select * from citadel.cloud_rule where key=$1`, [body.rule_key]);
    if (!rule.length) throw new HttpError(404, 'not_found', 'rule');
    if (!rule[0].auto_remediable)
      throw new HttpError(400, 'validation_error',
        `${body.rule_key} has no automated remediation; it cannot be allow-listed`);

    const rows = await q(
      `insert into citadel.cloud_remediation_allow
         (tenant_id, account_id, rule_key, max_per_hour, added_by, approved_by)
       values ($1,$2,$3,coalesce($4,5),$5,$6)
       on conflict (account_id, rule_key) do update
         set enabled=true, max_per_hour=excluded.max_per_hour
       returning *`,
      [ctx.tenantId, body.account_id, body.rule_key, body.max_per_hour,
       ctx.principalId, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.autolist_changed',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'cloud_rule', name: body.rule_key },
      data: { account_id: body.account_id, max_per_hour: rows[0].max_per_hour } });
    return rows[0];
  });

  /* ─────────────────────────────────────────────────────── benchmarks ─── */

  route('GET', '/v1/cloud/benchmarks/:framework', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const rows = await q(`select * from citadel.cloud_compliance($1,$2)`,
      [ctx.tenantId, params.framework]);
    if (!rows.length) throw new HttpError(404, 'not_found',
      `no controls loaded for framework ${params.framework}`);

    const pass = rows.filter(r => r.status.startsWith('pass')).length;
    return {
      framework: params.framework,
      controls: rows, total: rows.length,
      passing: pass, failing: rows.length - pass,
      compliance_pct: Math.round(1000 * pass / rows.length) / 10,
      // an auditor needs to know which passes rest on a suppression
      passing_via_suppression:
        rows.filter(r => r.status === 'pass_with_suppression').length
    };
  });

  route('GET', '/v1/cloud/drift', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const rows = await q(
      `select d.*, r.resource_ref, r.resource_kind, a.display_name as account_name,
              round(extract(epoch from (d.detected_at - coalesce(d.introduced_at, d.detected_at)))/60.0,1)
                as detection_latency_minutes
         from citadel.cloud_drift d
         join citadel.cloud_resource r on r.id = d.resource_id
         join citadel.cloud_account a on a.id = r.account_id
        where d.tenant_id=$1 order by d.detected_at desc limit $2`,
      [ctx.tenantId, Number(query.limit ?? 50)]);
    return { data: rows, count: rows.length };
  });

  /* ───────────────────────────────────────────────────── IaC scanning ─── */

  route('POST', '/v1/cloud/iac/scan', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'cloud.view');
    if (!body.format || !body.document)
      throw new HttpError(400, 'validation_error', 'format and document are required');

    let parsed;
    try { parsed = parseIac(body.format, body.document); }
    catch (e) { throw new HttpError(400, 'parse_error', e.message); }

    const rules = await q(
      `select * from citadel.cloud_rule where enabled`);
    const violations = [];

    for (const r of parsed) {
      for (const rule of rules.filter(x => x.resource_kind === r.kind)) {
        const hit = await q(`select citadel.cloud_eval($1::jsonb,$2::jsonb) v`,
          [JSON.stringify(rule.condition), JSON.stringify(r.document)]);
        if (hit[0].v) {
          violations.push({
            resource: r.address, index: r.index, rule: rule.key,
            severity: rule.severity, title: rule.title,
            // CSP-BR-03 applies to IaC findings too
            control: rule.benchmark_key,
            remediation: rule.remediation
          });
        }
      }
    }

    const passed = violations.length === 0;
    const rows = await q(
      `insert into citadel.cloud_iac_scan
         (tenant_id, name, format, passed, resources, violations, scanned_by)
       values ($1,$2,$3,$4,$5,$6::jsonb,$7) returning *`,
      [ctx.tenantId, body.name ?? 'unnamed', body.format, passed,
       parsed.length, JSON.stringify(violations), ctx.principalId]);

    if (!passed) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'cloud', action: 'cloud.iac_scan_failed',
        severity: 'warning', outcome: 'failure', actor: actorOf(ctx),
        target: { kind: 'iac_scan', id: rows[0].id, name: body.name ?? 'unnamed' },
        data: { violations: violations.length, resources: parsed.length,
                critical: violations.filter(v => v.severity === 'critical').length } });
    }

    return { scan_id: rows[0].id, passed, resources_parsed: parsed.length,
             violations,
             // CSP-AC-05: a pipeline needs a non-zero exit signal
             exit_code: passed ? 0 : 1 };
  });

  route('GET', '/v1/cloud/posture', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'cloud.view');
    const bySev = await q(
      `select severity::text, count(*)::int n from citadel.cloud_finding
        where tenant_id=$1 and state in ('open','reopened') group by severity`,
      [ctx.tenantId]);
    const byAcct = await q(
      `select a.display_name, a.provider::text, a.state::text,
              count(f.id) filter (where f.state in ('open','reopened'))::int findings
         from citadel.cloud_account a
         left join citadel.cloud_finding f on f.account_id = a.id
        where a.tenant_id=$1 group by 1,2,3 order by findings desc`, [ctx.tenantId]);
    const frameworks = await q(
      `select distinct framework from citadel.cloud_benchmark order by framework`);
    return { by_severity: bySev, by_account: byAcct,
             frameworks: frameworks.map(f => f.framework) };
  });
}
