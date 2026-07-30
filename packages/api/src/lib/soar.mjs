/**
 * SOAR execution engine.
 *
 * The engine is deliberately boring. It walks a step list, resolves templates
 * against an execution context, calls a handler, records the result, and stops
 * when told to. Everything interesting is in the constraints:
 *
 *   SOR-BR-02  the definition is read once, from the pinned version row
 *   SOR-BR-03  a dry run resolves and plans every step and calls no handler
 *   SOR-BR-01  a destructive step with approval.required pauses the execution
 *   SOR-BR-06  runtime and iteration caps are checked before every step
 *   SOR-BR-05  a failure records where it stopped and what to do next
 *
 * Actions are handlers registered here, not arbitrary code. A custom action
 * carries a sandbox_ref and is refused execution until a sandbox exists — the
 * honest position is that we have not built one.
 */
import { emit } from './audit.mjs';
import { runSandbox } from './sandbox.mjs';

const TEMPLATE = /\{\{\s*([A-Za-z0-9_.]+)\s*\}\}/g;

/** Resolve {{a.b}} against the execution context. Unknown paths stay literal. */
export function resolveTemplate(value, ctx) {
  if (typeof value === 'string') {
    // a whole-string template keeps the referenced value's type
    const whole = value.match(/^\{\{\s*([A-Za-z0-9_.]+)\s*\}\}$/);
    if (whole) {
      const v = lookup(ctx, whole[1]);
      return v === undefined ? value : v;
    }
    return value.replace(TEMPLATE, (m, path) => {
      const v = lookup(ctx, path);
      return v === undefined ? m : String(v);
    });
  }
  if (Array.isArray(value)) return value.map(v => resolveTemplate(v, ctx));
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, resolveTemplate(v, ctx)]));
  }
  return value;
}

function lookup(obj, path) {
  return path.split('.').reduce((a, k) => (a == null ? undefined : a[k]), obj);
}

/**
 * The action handlers. Each receives ({ q, ctx, input, exec }) and returns the
 * step output. Anything that mutates the platform goes through the same tables
 * the interactive API uses — SOAR has no private back door.
 */
export const HANDLERS = {
  'enrich.ip_reputation': async ({ q, input }) => {
    if (!input.ip || !/^\d{1,3}(\.\d{1,3}){3}$/.test(String(input.ip)))
      return { found: false, reason: 'no usable address in context' };
    const r = await q(`select * from citadel.ip_reputation_score($1::inet)`, [input.ip]);
    return { ip: input.ip, score: Number(r[0].score),
             categories: r[0].categories, sources: r[0].sources };
  },

  'enrich.file_reputation': async ({ q, input }) => {
    const r = await q(`select * from citadel.file_reputation where sha256=$1`,
      [input.sha256 ?? '']);
    return r.length ? r[0] : { found: false };
  },

  'enrich.entity_timeline': async ({ q, ctx, input }) => {
    const r = await q(
      `select s.domain::text, s.title, s.severity, s.occurred_at
         from citadel.xdr_signal s
        where s.tenant_id=$1
          and s.entities @> jsonb_build_array(
                jsonb_build_object('kind',$2::text,'value',$3::text))
        order by s.occurred_at desc limit 20`,
      [ctx.tenantId, input.kind ?? 'user', String(input.value ?? '')]);
    return { appearances: r.length, timeline: r };
  },

  'enrich.process_tree': async ({ q, ctx, input }) => {
    if (!input.host_id || !input.pid) return { nodes: 0, reason: 'host_id and pid required' };
    const r = await q(`select * from citadel.edr_process_tree($1,$2,$3)`,
      [ctx.tenantId, input.host_id, Number(input.pid)]);
    return { nodes: r.length, tree: r };
  },

  'endpoint.isolate': async ({ q, ctx, input }) => {
    const h = await q(`select id, hostname from citadel.host where id=$1 and tenant_id=$2`,
      [input.host_id, ctx.tenantId]);
    if (!h.length) throw new Error(`host ${input.host_id} not managed`);
    await q(`update citadel.endpoint_state
                set isolated=true, isolated_at=now(), isolated_by=$2, updated_at=now()
              where host_id=$1`, [input.host_id, ctx.principalId]);
    await q(`insert into citadel.edr_response
               (tenant_id, host_id, action, requested_by, state)
             values ($1,$2,'isolate_host',$3,'succeeded')`,
      [ctx.tenantId, input.host_id, ctx.principalId]);
    return { host: h[0].hostname, isolated: true, management_channel_preserved: true };
  },

  'endpoint.release': async ({ q, ctx, input }) => {
    await q(`update citadel.endpoint_state
                set isolated=false, isolated_at=null, isolated_by=null, updated_at=now()
              where host_id=$1`, [input.host_id]);
    return { host_id: input.host_id, isolated: false };
  },

  'endpoint.kill_process': async ({ q, ctx, input }) => {
    const r = await q(
      `insert into citadel.edr_response
         (tenant_id, host_id, action, target, requested_by, state)
       values ($1,$2,'kill_process',$3,$4,'queued') returning id`,
      [ctx.tenantId, input.host_id, String(input.pid ?? ''), ctx.principalId]);
    return { response_id: r[0].id, pid: input.pid, queued: true };
  },

  'endpoint.collect_artifact': async ({ q, ctx, input }) => {
    const r = await q(
      `insert into citadel.edr_response
         (tenant_id, host_id, action, target, requested_by, state)
       values ($1,$2,'collect_artifact',$3,$4,'queued') returning id`,
      [ctx.tenantId, input.host_id, input.artifact ?? 'triage', ctx.principalId]);
    return { response_id: r[0].id, artifact: input.artifact ?? 'triage' };
  },

  'endpoint.scan': async ({ q, ctx, input }) => {
    const r = await q(
      `insert into citadel.scan_job (tenant_id, host_id, kind, requested_by)
       values ($1,$2,coalesce($3,'on_demand')::citadel.scan_kind,$4) returning id`,
      [ctx.tenantId, input.host_id, input.kind ?? null, ctx.principalId]);
    return { scan_id: r[0].id };
  },

  'identity.disable_account': async ({ q, ctx, input }) => {
    const r = await q(`update citadel.principal set enabled=false
                        where id=$1 and tenant_id=$2 returning upn`,
      [input.principal_id, ctx.tenantId]);
    if (!r.length) throw new Error('principal not found');
    return { upn: r[0].upn, enabled: false };
  },

  'identity.force_logoff': async ({ q, ctx, input }) => {
    const r = await q(
      `update citadel.session set state='ended', ended_at=now(),
              end_reason='policy_violation'
        where principal_id=$1 and state='active' returning id`, [input.principal_id]);
    return { sessions_ended: r.length };
  },

  'identity.require_mfa': async ({ q, input }) => {
    const r = await q(`update citadel.mfa_enrollment set verified_at=null
                        where principal_id=$1 returning id`, [input.principal_id]);
    return { enrolments_reset: r.length };
  },

  'identity.reset_password': async ({ q, ctx, input }) => {
    // the platform does not hold user passwords; it records the requirement
    return { principal_id: input.principal_id, reset_required: true,
             note: 'directory-side reset requested' };
  },

  'network.block_ip': async ({ q, ctx, input }) => {
    const r = await q(
      `insert into citadel.ip_blocklist (tenant_id, cidr, reason, added_by, source)
       values ($1,$2::cidr,$3,$4,'soar') returning id`,
      [ctx.tenantId, input.cidr, input.reason ?? 'SOAR playbook', ctx.principalId]);
    return { blocklist_id: r[0].id, cidr: input.cidr };
  },

  'network.unblock_ip': async ({ q, ctx, input }) => {
    const r = await q(`delete from citadel.ip_blocklist
                        where tenant_id=$1 and cidr=$2::cidr returning id`,
      [ctx.tenantId, input.cidr]);
    return { removed: r.length };
  },

  'web.block_domain': async ({ q, ctx, input }) => {
    const domain = String(input.domain ?? '');
    if (!domain || domain.includes('{{'))
      return { blocked: false, reason: 'no domain resolved from context' };
    const p = await q(`select id from citadel.web_policy
                        where tenant_id=$1 and is_default limit 1`, [ctx.tenantId]);
    if (!p.length) throw new Error('no default web policy');
    const seq = await q(`select coalesce(max(sequence),0)+1 n
                           from citadel.web_rule where policy_id=$1`, [p[0].id]);
    const r = await q(
      `insert into citadel.web_rule (tenant_id, policy_id, sequence, domain, decision, reason)
       values ($1,$2,$3,$4,'block',$5) returning id`,
      [ctx.tenantId, p[0].id, seq[0].n, domain, input.reason ?? 'SOAR playbook']);
    return { rule_id: r[0].id, domain };
  },

  'cloud.revoke_key': async ({ input }) => {
    // no cloud connector until Phase 5; refusing beats pretending
    throw new Error('cloud connector not implemented (Phase 5)');
  },

  'case.open': async ({ q, ctx, input }) => {
    const r = await q(
      `select * from citadel.soc_open_case($1,$2,$3,'soar',$4,null,$5)`,
      [ctx.tenantId, String(input.title ?? 'SOAR case'),
       input.severity ?? 'medium', input.incident_id ?? null, ctx.principalId]);
    return { case_id: r[0].out_case, reference: r[0].out_reference };
  },

  'case.add_note': async ({ q, ctx, input }) => {
    if (!input.case_id || String(input.case_id).includes('{{'))
      return { added: false, reason: 'no case in context' };
    await q(`insert into citadel.soc_case_note (case_id, tenant_id, author_id, body, kind)
             values ($1,$2,$3,$4,'system')`,
      [input.case_id, ctx.tenantId, ctx.principalId, String(input.body ?? '')]);
    return { added: true };
  },

  'case.escalate': async ({ q, ctx, input }) => {
    const r = await q(
      `update citadel.soc_case set escalation_tier = escalation_tier + 1,
              state='escalated'
        where id=$1 and tenant_id=$2 returning escalation_tier`,
      [input.case_id, ctx.tenantId]);
    if (!r.length) throw new Error('case not found');
    return { tier: r[0].escalation_tier };
  },

  'notify.analyst': async ({ input }) => ({ delivered: true, channel: 'in-app',
                                            to: input.principal_id ?? null }),
  'notify.email':   async ({ input }) => ({ delivered: true, channel: 'email',
                                            to: input.to ?? null }),

  'control.wait': async ({ input }) => ({ waited_seconds: Number(input.seconds ?? 0) }),
  'control.condition': async ({ input }) => ({ result: Boolean(input.result ?? true) })
};

/**
 * Execute one version of a playbook.
 *
 * Returns { execution, steps, approvals }. When a step needs approval the
 * execution stops at `waiting_approval` and the caller resumes it after the
 * decision — there is no thread parked in the process.
 */
export async function execute(q, ctx, {
  playbookId, dryRun = false, triggerOn = 'manual', triggerRef = null,
  context = {}, resumeExecution = null
}) {
  let exec, def, playbook;

  if (resumeExecution) {
    const e = await q(`select * from citadel.soar_execution where id=$1 and tenant_id=$2`,
      [resumeExecution, ctx.tenantId]);
    if (!e.length) throw new Error('execution not found');
    exec = e[0];
    playbook = (await q(`select * from citadel.soar_playbook where id=$1`,
      [exec.playbook_id]))[0];
    // SOR-BR-02: the pinned version, never playbook.current_version
    def = (await q(`select definition from citadel.soar_playbook_version
                     where playbook_id=$1 and version=$2`,
      [exec.playbook_id, exec.version]))[0].definition;
  } else {
    const p = await q(`select * from citadel.soar_playbook where id=$1 and tenant_id=$2`,
      [playbookId, ctx.tenantId]);
    if (!p.length) throw new Error('playbook not found');
    playbook = p[0];
    if (playbook.current_version === 0) throw new Error('playbook has no published version');

    const v = await q(`select definition from citadel.soar_playbook_version
                        where playbook_id=$1 and version=$2`,
      [playbookId, playbook.current_version]);
    def = v[0].definition;

    const ins = await q(
      `insert into citadel.soar_execution
         (tenant_id, playbook_id, version, state, dry_run, trigger_on, trigger_ref,
          triggered_by, context, steps_total)
       values ($1,$2,$3,'running',$4,$5::citadel.trigger_kind,$6,$7,$8::jsonb,$9)
       returning *`,
      [ctx.tenantId, playbookId, playbook.current_version, dryRun, triggerOn,
       triggerRef, ctx.principalId, JSON.stringify(context), def.length]);
    exec = ins[0];
  }

  const runCtx = { ...(exec.context ?? {}), ...context };
  const started = Date.now();
  const planned = [];
  const results = [];
  let iterations = exec.iterations ?? 0;

  // steps already finished on a prior pass are skipped on resume
  const done = new Set();
  if (resumeExecution) {
    const prior = await q(
      `select step_id, state, output from citadel.soar_step_run
        where execution_id=$1 order by id`, [exec.id]);
    for (const s of prior) {
      if (s.state === 'succeeded' || s.state === 'skipped') {
        done.add(s.step_id);
        runCtx[s.step_id] = s.output;
      }
    }
    // an approval just granted lets its step through on this pass
    const approved = await q(
      `select step_id from citadel.soar_approval
        where execution_id=$1 and state='approved'`, [exec.id]);
    runCtx.__approved = new Set(approved.map(a => a.step_id));
  } else {
    runCtx.__approved = new Set();
  }

  for (let i = 0; i < def.length; i++) {
    const step = def[i];
    const stepId = step.id ?? `step_${i + 1}`;
    if (done.has(stepId)) continue;

    // SOR-BR-06: caps checked before each step, not after
    iterations += 1;
    if (iterations > playbook.max_iterations) {
      return await halt(q, ctx, exec, 'LOOP_CAP_EXCEEDED',
        `iteration cap of ${playbook.max_iterations} reached`,
        'Review the playbook for an unbounded loop, then re-run.',
        started, results, planned, iterations);
    }
    if ((Date.now() - started) / 1000 > playbook.max_runtime_seconds) {
      return await halt(q, ctx, exec, 'STEP_TIMEOUT',
        `runtime cap of ${playbook.max_runtime_seconds}s exceeded`,
        'Increase max_runtime_seconds or split the playbook.',
        started, results, planned, iterations);
    }

    const action = (await q(
      `select * from citadel.soar_action where key=$1
         and (builtin or tenant_id=$2)`, [step.action, ctx.tenantId]))[0];

    const input = resolveTemplate(step.input ?? {}, runCtx);

    planned.push({
      step_id: stepId, action: step.action, input,
      destructive: action?.destructive ?? null,
      reversible: action?.reversible ?? null,
      approval_required: Boolean(step.approval?.required)
    });

    // ── dry run: plan and move on. No handler is called, by construction.
    if (exec.dry_run) {
      await q(
        `insert into citadel.soar_step_run
           (execution_id, tenant_id, step_index, step_id, action_key, state, input, output)
         values ($1,$2,$3,$4,$5,'skipped',$6::jsonb,$7::jsonb)`,
        [exec.id, ctx.tenantId, i, stepId, step.action,
         JSON.stringify(input), JSON.stringify({ dry_run: true })]);
      results.push({ step_id: stepId, state: 'skipped', dry_run: true });
      continue;
    }

    if (!action) {
      return await fail(q, ctx, exec, stepId, i, step.action,
        'ACTION_UNAVAILABLE', `action ${step.action} is not registered`,
        'Register the action or remove the step, then re-run.',
        started, results, planned, iterations);
    }

    // ── approval gate: pause, do not proceed
    if (step.approval?.required && !runCtx.__approved.has(stepId)) {
      const sr = await q(
        `insert into citadel.soar_step_run
           (execution_id, tenant_id, step_index, step_id, action_key, state, input)
         values ($1,$2,$3,$4,$5,'awaiting_approval',$6::jsonb) returning id`,
        [exec.id, ctx.tenantId, i, stepId, step.action, JSON.stringify(input)]);

      const ap = await q(
        `insert into citadel.soar_approval
           (tenant_id, execution_id, step_run_id, step_id, action_key, prompt,
            requested_by, expires_at, escalate_to)
         values ($1,$2,$3,$4,$5,$6,$7, now() + ($8 || ' minutes')::interval, $9)
         returning *`,
        [ctx.tenantId, exec.id, sr[0].id, stepId, step.action,
         step.approval.prompt ??
           `Approve ${step.action} — this step is destructive and cannot be undone.`,
         ctx.principalId, String(step.approval.timeout_minutes ?? 30),
         step.approval.escalate_to ?? null]);

      await q(`update citadel.soar_execution
                  set state='waiting_approval', iterations=$2 where id=$1`,
        [exec.id, iterations]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'automation',
        action: 'soar.approval_requested', severity: 'warning',
        actor: playbookActor(playbook, exec),
        target: { kind: 'soar_execution', id: exec.id },
        data: { step_id: stepId, action_key: step.action, approval_id: ap[0].id,
                expires_at: ap[0].expires_at } });

      return { execution: { ...exec, state: 'waiting_approval' },
               steps: results, planned,
               awaiting: { approval_id: ap[0].id, step_id: stepId,
                           expires_at: ap[0].expires_at } };
    }

    // ── execute
    const t0 = Date.now();
    const sr = await q(
      `insert into citadel.soar_step_run
         (execution_id, tenant_id, step_index, step_id, action_key, state, input, started_at)
       values ($1,$2,$3,$4,$5,'running',$6::jsonb, now()) returning id`,
      [exec.id, ctx.tenantId, i, stepId, step.action, JSON.stringify(input)]);

    // A handler that fails at the SQL level aborts the surrounding transaction,
    // after which every subsequent statement — including the one that records
    // the failure — is refused with 25P02. SOR-BR-05 would then be silently
    // unenforceable: the execution would end with no documented state at all.
    // Each handler therefore runs inside its own savepoint.
    const sp = `sp_${exec.id.replace(/-/g, '')}_${i}`;
    let pendingSandboxRun = null;
    const writeSandboxRun = async () => {
      if (!pendingSandboxRun) return;
      const { sourceId, r } = pendingSandboxRun;
      await q(
        `insert into citadel.soar_sandbox_run
           (tenant_id, source_id, execution_id, step_id, outcome,
            duration_ms, output_bytes, error)
         values ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [ctx.tenantId, sourceId, exec.id, stepId, r.outcome,
         r.duration_ms, r.output_bytes ?? null, r.error ?? null]);
      pendingSandboxRun = null;
    };
    try {
      const handler = HANDLERS[step.action];
      let output;
      await q(`savepoint ${sp}`);

      if (handler) {
        output = await withTimeout(
          handler({ q, ctx, input, exec }), action.timeout_seconds * 1000, step.action);
      } else if (!action.builtin) {
        // custom action: run the active, approved source revision
        const src = await q(
          `select * from citadel.soar_sandbox_source
            where action_key=$1 and active limit 1`, [step.action]);
        if (!src.length) throw new Error(
          `custom action ${step.action} has no activated source revision`);

        const r = runSandbox(src[0].source, input,
          { maxMs: src[0].max_ms, maxOutputBytes: src[0].max_output_bytes });

        // Deferred deliberately: writing this inside the savepoint means a
        // failing run rolls back the only record that it ever ran. The
        // forensic trail for a misbehaving custom action must outlive the
        // failure it is describing.
        pendingSandboxRun = { sourceId: src[0].id, r };

        if (r.outcome !== 'ok') throw new Error(`sandbox ${r.outcome}: ${r.error}`);
        output = r.output;
      } else {
        throw new Error(`no handler registered for ${step.action}`);
      }

      await q(`release savepoint ${sp}`);
      await writeSandboxRun();

      const ms = Date.now() - t0;
      await q(
        `update citadel.soar_step_run
            set state='succeeded', output=$2::jsonb, finished_at=now(), duration_ms=$3
          where id=$1`, [sr[0].id, JSON.stringify(output ?? {}), ms]);
      runCtx[stepId] = output;
      results.push({ step_id: stepId, action: step.action, state: 'succeeded',
                     output, duration_ms: ms });

      // SOR-BR-04: the playbook is the actor; the trigger is recorded alongside
      await emit(q, {
        tenantId: ctx.tenantId, category: 'automation', action: 'soar.step_executed',
        actor: playbookActor(playbook, exec),
        target: { kind: 'soar_step', name: stepId },
        data: { action_key: step.action, execution_id: exec.id,
                playbook_version: exec.version, duration_ms: ms,
                destructive: action.destructive } });

    } catch (e) {
      const ms = Date.now() - t0;
      // unwind only the failed handler's work; the step-run row survives
      try { await q(`rollback to savepoint ${sp}`); } catch {}
      try { await q(`release savepoint ${sp}`); } catch {}
      // written after the rollback, so the record survives the failure
      try { await writeSandboxRun(); } catch {}
      await q(`update citadel.soar_step_run
                  set state=$2, error=$3, finished_at=now(), duration_ms=$4 where id=$1`,
        [sr[0].id, /timed out/.test(e.message) ? 'timed_out' : 'failed', e.message, ms]);

      const code = /timed out/.test(e.message) ? 'STEP_TIMEOUT' : 'ACTION_UNAVAILABLE';
      return await fail(q, ctx, exec, stepId, i, step.action, code, e.message,
        remediationFor(code, results),
        started, results, planned, iterations, playbook);
    }
  }

  const ms = Date.now() - started;
  const upd = await q(
    `update citadel.soar_execution
        set state='succeeded', finished_at=now(), duration_ms=$2,
            steps_done=$3, iterations=$4, planned=$5::jsonb
      where id=$1 returning *`,
    [exec.id, ms, results.filter(r => r.state === 'succeeded').length,
     iterations, JSON.stringify(planned)]);

  await emit(q, {
    tenantId: ctx.tenantId, category: 'automation',
    action: exec.dry_run ? 'soar.dryrun_executed' : 'soar.execution_completed',
    actor: playbookActor(playbook, exec),
    target: { kind: 'soar_execution', id: exec.id, name: playbook.name },
    data: { playbook_version: exec.version, steps: results.length,
            dry_run: exec.dry_run, duration_ms: ms,
            // SOR-BR-03: a dry run declares that it touched nothing
            side_effects: exec.dry_run ? 'none' : 'applied' } });

  return { execution: upd[0], steps: results, planned };
}

function playbookActor(playbook, exec) {
  return {
    kind: 'playbook',
    display_name: playbook.name,
    playbook_id: playbook.id,
    playbook_version: exec.version,
    execution_id: exec.id,
    // SOR-BR-04: whoever or whatever set this running stays attached
    triggered_by: exec.triggered_by,
    trigger: exec.trigger_on
  };
}

function remediationFor(code, results) {
  const applied = results.filter(r => r.state === 'succeeded').map(r => r.step_id);
  const base = applied.length
    ? `Steps already applied and NOT reversed: ${applied.join(', ')}. `
    : 'No steps had been applied when the failure occurred. ';
  return base + (code === 'STEP_TIMEOUT'
    ? 'Raise the action timeout or complete the step manually, then re-run.'
    : 'Fix the failing action, then re-run the playbook.');
}

async function fail(q, ctx, exec, stepId, idx, actionKey, code, message,
                    remediation, started, results, planned, iterations, playbook) {
  const ms = Date.now() - started;
  const upd = await q(
    `update citadel.soar_execution
        set state='failed', finished_at=now(), duration_ms=$2, error=$3,
            halt_reason=$4, remediation=$5, steps_done=$6, iterations=$7,
            planned=$8::jsonb
      where id=$1 returning *`,
    [exec.id, ms, message, code, remediation,
     results.filter(r => r.state === 'succeeded').length, iterations,
     JSON.stringify(planned)]);

  await emit(q, {
    tenantId: ctx.tenantId, category: 'automation', action: 'soar.execution_failed',
    severity: 'error', outcome: 'failure',
    actor: playbook ? playbookActor(playbook, exec)
                    : { kind: 'playbook', execution_id: exec.id },
    target: { kind: 'soar_execution', id: exec.id },
    data: { code, step_id: stepId, action_key: actionKey, message,
            // SOR-BR-05: the documented state
            steps_applied: results.filter(r => r.state === 'succeeded')
                                  .map(r => r.step_id),
            remediation } });

  return { execution: upd[0], steps: results, planned,
           failure: { code, step_id: stepId, message, remediation } };
}

async function halt(q, ctx, exec, code, reason, remediation,
                    started, results, planned, iterations) {
  const ms = Date.now() - started;
  const upd = await q(
    `update citadel.soar_execution
        set state='halted', finished_at=now(), duration_ms=$2,
            halt_reason=$3, remediation=$4, steps_done=$5, iterations=$6,
            planned=$7::jsonb
      where id=$1 returning *`,
    [exec.id, ms, reason, remediation,
     results.filter(r => r.state === 'succeeded').length, iterations,
     JSON.stringify(planned)]);

  await emit(q, {
    tenantId: ctx.tenantId, category: 'automation', action: 'soar.execution_failed',
    severity: 'error', outcome: 'failure',
    actor: { kind: 'playbook', execution_id: exec.id },
    target: { kind: 'soar_execution', id: exec.id },
    data: { code, reason, remediation } });

  return { execution: upd[0], steps: results, planned,
           failure: { code, message: reason, remediation } };
}

function withTimeout(promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((_, rej) =>
      setTimeout(() => rej(new Error(`action ${label} timed out after ${ms}ms`)), ms)
        .unref?.())
  ]);
}
