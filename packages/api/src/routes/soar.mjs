import { emit, actorOf } from '../lib/audit.mjs';
import { execute } from '../lib/soar.mjs';

/**
 * SOAR routes — playbooks, versions, executions, approvals, action library.
 *
 *   SOR-BR-01  destructive + irreversible requires approval; enforced at save
 *   SOR-BR-02  an execution is pinned to the version it launched with
 *   SOR-BR-03  dry-run produces the full planned action list, no side effects
 *   SOR-BR-04  automated actions audited with the playbook as actor
 *   SOR-BR-05  failure leaves a documented state and a remediation path
 *   SOR-BR-06  runtime and iteration caps
 */
export function registerSoar({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ─────────────────────────────────────────────────── action library ──── */

  route('GET', '/v1/soar/actions', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'soar.view');
    const rows = await q(
      `select * from citadel.soar_action
        where (builtin or tenant_id=$1)
          and ($2::text is null or category=$2)
        order by category, key`, [ctx.tenantId, query.category ?? null]);
    return {
      data: rows, count: rows.length,
      destructive: rows.filter(r => r.destructive).length,
      irreversible: rows.filter(r => r.destructive && !r.reversible).length
    };
  });

  /** Registering executable code is critical: four-eyes, no exception. */
  route('POST', '/v1/soar/actions', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soar.action.custom');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'soar.action.custom', { key: body.key }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'A custom action executes code inside the platform and requires a second approver.' };

    if (!body.key || !body.category)
      throw new HttpError(400, 'validation_error', 'key and category are required');

    const rows = await q(
      `insert into citadel.soar_action
         (key, category, description, destructive, reversible, input_schema,
          timeout_seconds, builtin, tenant_id, sandbox_ref, created_by)
       values ($1,$2,$3,coalesce($4,false),coalesce($5,true),$6::jsonb,
               coalesce($7,60),false,$8,$9,$10) returning *`,
      [body.key, body.category, body.description ?? body.key, body.destructive,
       body.reversible, JSON.stringify(body.input_schema ?? {}),
       body.timeout_seconds, ctx.tenantId, body.sandbox_ref ?? null, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation',
      action: 'soar.custom_action_registered', severity: 'warning',
      actor: actorOf(ctx), target: { kind: 'soar_action', name: body.key },
      data: { category: body.category, destructive: rows[0].destructive,
              sandbox_ref: rows[0].sandbox_ref } });
    return rows[0];
  });

  /* ───────────────────────────────────────────────────────── playbooks ─── */

  route('GET', '/v1/soar/playbooks', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'soar.view');
    const rows = await q(
      `select * from citadel.v_soar_playbook
        where tenant_id=$1 and ($2::text is null or state=$2::citadel.playbook_state)
        order by name`, [ctx.tenantId, query.state ?? null]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/soar/playbooks/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'soar.view');
    const p = await q(`select * from citadel.v_soar_playbook where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'playbook');

    const versions = await q(
      `select version, notes, published_at, published_by,
              (select count(*) from jsonb_array_elements(definition)) steps
         from citadel.soar_playbook_version
        where playbook_id=$1 order by version desc`, [params.id]);
    const current = await q(
      `select definition from citadel.soar_playbook_version
        where playbook_id=$1 and version=$2`, [params.id, p[0].current_version]);
    const runs = await q(
      `select id, version, state::text, dry_run, started_at, duration_ms
         from citadel.soar_execution where playbook_id=$1
        order by started_at desc limit 20`, [params.id]);

    return { ...p[0], definition: current[0]?.definition ?? [], versions, executions: runs };
  });

  route('POST', '/v1/soar/playbooks', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soar.playbook.write');
    if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');

    // SOR-AC-01: validate before anything is written
    if (body.definition) {
      const v = await q(`select * from citadel.soar_validate($1,$2::jsonb)`,
        [ctx.tenantId, JSON.stringify(body.definition)]);
      if (!v[0].out_ok) return { __status: 400, error: 'VALIDATION_FAILED',
        title: 'validation_failed', errors: v[0].out_errors };
    }

    const rows = await q(
      `insert into citadel.soar_playbook
         (tenant_id, name, description, trigger_on, trigger_filter,
          max_runtime_seconds, max_iterations, created_by)
       values ($1,$2,$3,coalesce($4,'manual')::citadel.trigger_kind,
               coalesce($5::jsonb,'{}'),coalesce($6,900),coalesce($7,25),$8)
       returning *`,
      [ctx.tenantId, body.name, body.description ?? null, body.trigger_on,
       body.trigger_filter ? JSON.stringify(body.trigger_filter) : null,
       body.max_runtime_seconds, body.max_iterations, ctx.principalId]);

    let version = 0;
    if (body.definition) {
      const v = await q(`select citadel.soar_publish($1,$2::jsonb,$3,$4) v`,
        [rows[0].id, JSON.stringify(body.definition), 'initial version', ctx.principalId]);
      version = v[0].v;
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation', action: 'soar.playbook_created',
      actor: actorOf(ctx),
      target: { kind: 'soar_playbook', id: rows[0].id, name: body.name },
      data: { trigger_on: rows[0].trigger_on, version } });
    return { ...rows[0], current_version: version };
  });

  /** SOR-BR-02: publishing creates a version; it never edits one. */
  route('POST', '/v1/soar/playbooks/:id/versions', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soar.playbook.write');
    if (!body.definition)
      throw new HttpError(400, 'validation_error', 'definition is required');

    const p = await q(`select * from citadel.soar_playbook where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'playbook');

    const v = await q(`select * from citadel.soar_validate($1,$2::jsonb)`,
      [ctx.tenantId, JSON.stringify(body.definition)]);
    if (!v[0].out_ok) return { __status: 400, error: 'VALIDATION_FAILED',
      title: 'validation_failed', errors: v[0].out_errors };

    const pub = await q(`select citadel.soar_publish($1,$2::jsonb,$3,$4) v`,
      [params.id, JSON.stringify(body.definition), body.notes ?? null, ctx.principalId]);

    const after = await q(`select state::text from citadel.soar_playbook where id=$1`,
      [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation', action: 'soar.playbook_versioned',
      actor: actorOf(ctx),
      target: { kind: 'soar_playbook', id: params.id, name: p[0].name },
      data: { version: pub[0].v, previous_version: p[0].current_version,
              state: after[0].state } });

    return { playbook_id: params.id, version: pub[0].v, state: after[0].state,
             note: after[0].state === 'testing'
               ? 'A new version returns the playbook to testing; dry-run it, then re-enable.'
               : undefined };
  });

  route('POST', '/v1/soar/playbooks/:id/enable', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soar.playbook.enable');
    const p = await q(`select * from citadel.soar_playbook where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'playbook');
    if (p[0].current_version === 0)
      throw new HttpError(409, 'conflict', 'publish a version before enabling');

    const want = body.enabled === false ? 'disabled' : 'enabled';
    const upd = await q(
      `update citadel.soar_playbook
          set state=$2::citadel.playbook_state,
              enabled_by=case when $2='enabled' then $3::uuid else enabled_by end,
              enabled_at=case when $2='enabled' then now() else enabled_at end,
              updated_at=now()
        where id=$1 returning *`, [params.id, want, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation', action: 'soar.playbook_enabled',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'soar_playbook', id: params.id, name: p[0].name },
      data: { state: want, version: p[0].current_version } });
    return upd[0];
  });

  route('POST', '/v1/soar/playbooks/:id/validate', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soar.view');
    let def = body.definition;
    if (!def) {
      const p = await q(
        `select v.definition from citadel.soar_playbook p
           join citadel.soar_playbook_version v
             on v.playbook_id=p.id and v.version=p.current_version
          where p.id=$1 and p.tenant_id=$2`, [params.id, ctx.tenantId]);
      if (!p.length) throw new HttpError(404, 'not_found', 'playbook');
      def = p[0].definition;
    }
    const v = await q(`select * from citadel.soar_validate($1,$2::jsonb)`,
      [ctx.tenantId, JSON.stringify(def)]);
    return { ok: v[0].out_ok, errors: v[0].out_errors, steps: def.length };
  });

  /* ──────────────────────────────────────────────────────── executions ─── */

  route('POST', '/v1/soar/playbooks/:id/execute', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soar.execute');
    const dryRun = body.dry_run === true;

    const p = await q(`select state::text from citadel.soar_playbook
                        where id=$1 and tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'playbook');
    // a disabled playbook may still be dry-run — that is how you get it back
    if (!dryRun && !['enabled', 'testing'].includes(p[0].state))
      throw new HttpError(409, 'conflict',
        `playbook is ${p[0].state}; enable it or use dry_run`);

    const out = await execute(q, ctx, {
      playbookId: params.id, dryRun,
      triggerOn: body.trigger_on ?? 'manual',
      triggerRef: body.incident_id ?? null,
      context: body.context ?? {}
    });

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation', action: 'soar.execution_started',
      actor: actorOf(ctx),
      target: { kind: 'soar_execution', id: out.execution.id },
      data: { playbook_id: params.id, version: out.execution.version, dry_run: dryRun } });

    return {
      execution_id: out.execution.id,
      state: out.execution.state,
      version: out.execution.version,
      dry_run: dryRun,
      // SOR-BR-03/AC-03
      side_effects: dryRun ? 'none' : 'applied',
      planned: out.planned,
      steps: out.steps,
      awaiting_approval: out.awaiting ?? null,
      failure: out.failure ?? null
    };
  });

  route('GET', '/v1/soar/executions', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'soar.view');
    const rows = await q(
      `select e.*, p.name as playbook_name
         from citadel.soar_execution e
         join citadel.soar_playbook p on p.id = e.playbook_id
        where e.tenant_id=$1
          and ($2::text is null or e.state = $2::citadel.execution_state)
        order by e.started_at desc limit $3`,
      [ctx.tenantId, query.state ?? null, Number(query.limit ?? 50)]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/soar/executions/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'soar.view');
    const e = await q(
      `select e.*, p.name as playbook_name
         from citadel.soar_execution e
         join citadel.soar_playbook p on p.id = e.playbook_id
        where e.id=$1 and e.tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!e.length) throw new HttpError(404, 'not_found', 'execution');

    const steps = await q(
      `select step_index, step_id, action_key, state::text, iteration,
              input, output, error, duration_ms, started_at, finished_at
         from citadel.soar_step_run where execution_id=$1
        order by step_index, iteration`, [params.id]);
    const approvals = await q(
      `select a.*, p.display_name as decided_by_name
         from citadel.soar_approval a
         left join citadel.principal p on p.id = a.decided_by
        where a.execution_id=$1 order by a.requested_at`, [params.id]);

    return { ...e[0], steps, approvals,
             // SOR-BR-02 made visible: the version is the pinned one
             ran_on_version: e[0].version };
  });

  /* ───────────────────────────────────────────────────────── approvals ─── */

  route('GET', '/v1/soar/approvals', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'soar.view');
    const rows = await q(
      `select a.*, e.playbook_id, p.name as playbook_name,
              (a.expires_at < now()) as overdue,
              round(extract(epoch from (a.expires_at - now()))/60.0, 1) as minutes_left
         from citadel.soar_approval a
         join citadel.soar_execution e on e.id = a.execution_id
         join citadel.soar_playbook p on p.id = e.playbook_id
        where a.tenant_id=$1 and ($2::text is null or a.state=$2)
        order by a.expires_at`, [ctx.tenantId, query.state ?? 'pending']);
    return { data: rows, count: rows.length };
  });

  route('POST', '/v1/soar/approvals/:id/approve', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soar.approve');
    const a = await q(`select * from citadel.soar_approval where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!a.length) throw new HttpError(404, 'not_found', 'approval');
    if (a[0].state !== 'pending')
      throw new HttpError(409, 'conflict', `approval is already ${a[0].state}`);
    if (new Date(a[0].expires_at) < new Date())
      throw new HttpError(409, 'approval_expired',
        'this approval expired; the execution halted and must be re-run');

    const decision = body.approve === false ? 'rejected' : 'approved';

    // separation of duties: the requester cannot approve their own step
    if (a[0].requested_by && a[0].requested_by === ctx.principalId)
      throw new HttpError(403, 'forbidden',
        'the principal who triggered the execution cannot approve its own step');

    await q(`update citadel.soar_approval
                set state=$2, decided_by=$3, decided_at=now(), note=$4 where id=$1`,
      [params.id, decision, ctx.principalId, body.note ?? null]);
    await q(`update citadel.soar_step_run set state=$2 where id=$1`,
      [a[0].step_run_id, decision === 'approved' ? 'pending' : 'skipped']);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation',
      action: decision === 'approved' ? 'soar.approval_granted' : 'soar.approval_rejected',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'soar_approval', id: params.id },
      data: { step_id: a[0].step_id, action_key: a[0].action_key,
              execution_id: a[0].execution_id, note: body.note ?? null } });

    if (decision === 'rejected') {
      await q(`update citadel.soar_execution
                  set state='halted', finished_at=now(),
                      halt_reason='approval rejected',
                      remediation=$2
                where id=$1`,
        [a[0].execution_id,
         'The remaining steps were not executed. Complete them manually if still required.']);
      return { state: 'rejected', execution_state: 'halted' };
    }

    // resume on the pinned version
    const out = await execute(q, ctx, { resumeExecution: a[0].execution_id });
    return { state: 'approved', execution_id: a[0].execution_id,
             execution_state: out.execution.state, steps: out.steps,
             awaiting_approval: out.awaiting ?? null, failure: out.failure ?? null };
  });

  /** SOR-E-002: expiry escalates and halts. It never approves. */
  route('POST', '/v1/soar/approvals/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soar.approve');
    const r = await q(`select * from citadel.soar_expire_approvals($1)`, [ctx.tenantId]);
    if (r[0].out_expired > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'automation', action: 'soar.approval_expired',
        severity: 'critical', outcome: 'failure', actor: actorOf(ctx),
        data: { expired: r[0].out_expired, escalated: r[0].out_escalated,
                auto_approved: 0 } });
    }
    return { expired: r[0].out_expired, escalated: r[0].out_escalated,
             auto_approved: 0 };
  });

  route('GET', '/v1/soar/metrics', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'soar.view');
    const days = Number(query.days ?? 30);
    const m = await q(`select * from citadel.soar_metrics($1,$2)`, [ctx.tenantId, days]);
    const byPlaybook = await q(
      `select p.name, count(*)::int runs,
              count(*) filter (where e.state='succeeded')::int succeeded,
              round(avg(e.duration_ms))::int avg_ms
         from citadel.soar_execution e
         join citadel.soar_playbook p on p.id=e.playbook_id
        where e.tenant_id=$1 and not e.dry_run
          and e.started_at > now() - ($2 || ' days')::interval
        group by p.name order by runs desc`, [ctx.tenantId, String(days)]);
    const actions = await q(
      `select action_key, count(*)::int uses,
              count(*) filter (where state='failed')::int failures
         from citadel.soar_step_run
        where tenant_id=$1 group by action_key order by uses desc limit 10`,
      [ctx.tenantId]);
    return { window_days: days, ...m[0], by_playbook: byPlaybook, top_actions: actions };
  });
}
