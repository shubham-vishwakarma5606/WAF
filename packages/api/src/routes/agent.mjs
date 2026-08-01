import { emit, actorOf } from '../lib/audit.mjs';
import { telemetry } from '../lib/telemetry.mjs';

/**
 * Host-agent endpoints. Agents authenticate with a service token + mTLS in
 * production; they enrol, heartbeat, poll for provisioning jobs and report back.
 * Identical contract on Windows, Linux and macOS.
 *
 * Also hosts the Bitdefender-style operations surface:
 *   Scan Host        POST /v1/agent/scan         — queues agent_job(kind=scan)
 *   Fetch Reports    GET  /v1/agent/reports      — what the agent uploaded
 *   Remote Uninstall POST /v1/agent/uninstall    — critical → four-eyes first
 *   Agent Jobs       GET  /v1/agent/jobs/queue   — console job monitor
 * and the agent-side fulfilment contract:
 *   GET  /v1/agent/tasks                — claim queued work
 *   POST /v1/agent/tasks/:id/start      — mark a job running
 *   POST /v1/agent/tasks/:id/result     — complete it, uploading reports
 *
 * Business rules enforced here:
 *   AGT-BR-01  console actions are never executed inline against a host —
 *              they are queued; the agent fulfils on its next poll and the
 *              job row is the full audit trail of who asked and what happened.
 *   AGT-BR-02  remote uninstall is critical: without a consumed four-eyes
 *              approval there is no job at all, and the approval ID is stored
 *              on the job so the grant that authorised it stays provable.
 *   AGT-BR-03  reports outlive their job: agent_report rows reference the
 *              job with ON DELETE SET NULL, so evidence survives cleanup.
 */
export function registerAgent({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  route('POST', '/v1/agent/enroll', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    if (!body.hostname || !body.os_family)
      throw new HttpError(400, 'validation_error', 'hostname and os_family required');

    let poolId = null;
    if (body.pool) {
      const p = await q(`select id from citadel.host_pool where tenant_id=$1 and name=$2`,
        [ctx.tenantId, body.pool]);
      poolId = p[0]?.id ?? null;
    }

    const rows = await q(
      `insert into citadel.host
         (tenant_id, pool_id, hostname, fqdn, os_family, os_version, kernel, arch,
          distro, agent_version, capabilities, state, health_score, last_heartbeat)
       values ($1,$2,$3,$4,$5::citadel.os_family,$6,$7,$8,$9,$10,$11::jsonb,'healthy',100,now())
       on conflict (tenant_id, hostname) do update
         set os_version=excluded.os_version, kernel=excluded.kernel,
             arch=excluded.arch, distro=excluded.distro,
             agent_version=excluded.agent_version, capabilities=excluded.capabilities,
             state='healthy', last_heartbeat=now()
       returning *`,
      [ctx.tenantId, poolId, body.hostname, body.fqdn ?? null, body.os_family,
       body.os_version ?? null, body.kernel ?? null, body.arch ?? 'x86_64',
       body.distro ?? null, body.agent_version ?? null,
       JSON.stringify(body.capabilities ?? {})]);

    await emit(q, { tenantId: ctx.tenantId, category: 'infra', action: 'infra.host_registered',
      actor: { kind: 'agent', display_name: body.hostname },
      target: { kind: 'host', id: rows[0].id, name: body.hostname },
      data: { os_family: body.os_family, os_version: body.os_version,
              arch: body.arch, distro: body.distro } });
    return rows[0];
  });

  route('POST', '/v1/agent/heartbeat', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const rows = await q(
      `update citadel.host
          set last_heartbeat=now(), health_score=$3::smallint,
              state = case when $3::smallint < 70 then 'degraded'::citadel.host_state
                           else 'healthy'::citadel.host_state end
        where tenant_id=$1 and hostname=$2 returning id, state, health_score`,
      [ctx.tenantId, body.hostname, body.health_score ?? 100]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'host not enrolled');
    return { ok: true, ...rows[0] };
  });

  /** Agents poll here; jobs are already rendered for their platform. */
  route('GET', '/v1/agent/jobs', async ({ q, ctx, query }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const host = await q(`select id, os_family from citadel.host
                           where tenant_id=$1 and hostname=$2`, [ctx.tenantId, query.hostname]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');

    const jobs = await q(
      `update citadel.provisioning_job
          set state='dispatched', dispatched_at=now(), attempts=attempts+1
        where id in (select id from citadel.provisioning_job
                      where host_id=$1 and state='queued'
                      order by created_at limit $2)
        returning id, operation, os_family, plan, payload,
                  (select username from citadel.local_user lu where lu.id = local_user_id) username`,
      [host[0].id, Number(query.limit ?? 10)]);
    return { host: query.hostname, os_family: host[0].os_family, jobs };
  });

  route('POST', '/v1/agent/jobs/:id/result', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const ok = body.success !== false;
    const upd = await q(
      `update citadel.provisioning_job
          set state=$2, completed_at=now(), result=$3::jsonb, last_error=$4
        where id=$1 returning *`,
      [params.id, ok ? 'succeeded' : 'failed', JSON.stringify(body.result ?? {}),
       body.error ?? null]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'job');
    const job = upd[0];

    if (ok && job.local_user_id) {
      const next = job.operation === 'delete_user' ? 'deleted'
        : job.operation === 'disable_user' ? 'disabled'
        : job.operation === 'create_user' || job.operation === 'enable_user' ? 'enabled' : null;
      if (next) await q(`update citadel.local_user set state=$2, updated_at=now() where id=$1`,
        [job.local_user_id, next]);
    }

    await emit(q, { tenantId: ctx.tenantId, category: 'provisioning',
      action: `provisioning.${ok ? 'succeeded' : 'failed'}`,
      outcome: ok ? 'success' : 'failure', severity: ok ? 'info' : 'error',
      actor: { kind: 'agent' }, target: { kind: 'provisioning_job', id: params.id },
      data: { operation: job.operation, os_family: job.os_family, error: body.error ?? null } });
    return job;
  });

  /**
   * EDR telemetry stream. Agents spool locally and replay in order, so a
   * sequence gap here means genuine loss and is surfaced rather than tolerated.
   */
  route('POST', '/v1/agent/telemetry/events', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const host = await q(`select id, hostname from citadel.host
                           where tenant_id=$1 and hostname=$2`, [ctx.tenantId, body.hostname]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host not enrolled');
    if (!Array.isArray(body.events) || !body.events.length)
      return { accepted: 0, gap: null };

    const r = await telemetry().ingest(q, {
      tenantId: ctx.tenantId, hostId: host[0].id, events: body.events });

    if (r.gap) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'detection', action: 'edr.telemetry_gap',
        outcome: 'failure', severity: 'warning',
        actor: { kind: 'agent', display_name: body.hostname },
        target: { kind: 'host', id: host[0].id, name: body.hostname },
        data: { gap_from: r.gap.from, gap_to: r.gap.to,
                lost_events: r.gap.to - r.gap.from + 1,
                note: 'timeline for this window is incomplete' },
        durable: true });
    }

    // evaluate enabled rules against what just arrived
    let raised = 0;
    if (body.evaluate !== false) {
      const ev = await q(
        `select citadel.edr_evaluate_rules($1, now() - interval '5 minutes') n`,
        [ctx.tenantId]);
      raised = ev[0].n;
    }
    return { accepted: r.accepted, gap: r.gap, detections_raised: raised };
  });

  /** Telemetry + local security signals from the host. */
  route('POST', '/v1/agent/telemetry', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    for (const m of body.metrics ?? []) {
      await q(
        `insert into citadel.session_metric
           (session_id, ts, rtt_ms, fps, cpu_pct, ram_mb, bw_in_kbps, bw_out_kbps)
         values ($1,coalesce($2::timestamptz,now()),$3,$4,$5,$6,$7,$8)
         on conflict do nothing`,
        [m.session_id, m.ts ?? null, m.rtt_ms ?? null, m.fps ?? null, m.cpu_pct ?? null,
         m.ram_mb ?? null, m.bw_in_kbps ?? null, m.bw_out_kbps ?? null]);
    }

    const detections = [];
    for (const s of body.signals ?? []) {
      const res = await q(
        `select * from citadel.evaluate_threat($1,$2,$3,$4::inet,$5::jsonb)`,
        [ctx.tenantId, s.principal_id ?? null, s.session_id ?? null,
         s.source_ip ?? '0.0.0.0', JSON.stringify(s.signals ?? [])]);
      if (res[0].fused >= 45) detections.push({ ...res[0], subject: s.subject });
    }
    return { ok: true, metrics: (body.metrics ?? []).length, detections };
  });

  /* ══════════════════ BITDEFENDER-STYLE OPERATIONS ══════════════════ */

  async function hostFor(q, ctx, body) {
    const rows = await q(
      `select id, hostname, state from citadel.host
        where tenant_id=$1 and ($2::text is not null and hostname=$2
              or $3::text is not null and id::text=$3)`,
      [ctx.tenantId, body.hostname ?? body.host ?? null, body.host_id ?? null]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'host not found in this tenant');
    return rows[0];
  }

  /**
   * Scan Host. Queues a scan job; the agent picks it up on its next poll and
   * uploads a report. Nothing runs on the host because this API returned 201 —
   * AGT-BR-01. kind: quick | full | custom (custom requires payload.path).
   */
  route('POST', '/v1/agent/scan', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'agent.scan');
    const host = await hostFor(q, ctx, body);
    const kind = ['quick', 'full', 'custom'].includes(body.kind) ? body.kind : 'quick';
    if (kind === 'custom' && !body.path)
      throw new HttpError(400, 'validation_error', 'custom scans require a path');

    const rows = await q(
      `insert into citadel.agent_job
         (tenant_id, host_id, kind, payload, requested_by)
       values ($1,$2,'scan',$3::jsonb,$4) returning *`,
      [ctx.tenantId, host.id,
       JSON.stringify({ scan_kind: kind, path: body.path ?? null }), ctx.principalId]);

    await emit(q, { tenantId: ctx.tenantId, category: 'agent', action: 'agent.scan_requested',
      actor: actorOf(ctx), target: { kind: 'host', id: host.id, name: host.hostname },
      data: { job_id: rows[0].id, scan_kind: kind, path: body.path ?? null } });
    return { ...rows[0], hostname: host.hostname };
  });

  /** Agent Jobs — the console's job monitor. Newest first, counts included. */
  route('GET', '/v1/agent/jobs/queue', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'agent.reports');
    const rows = await q(
      `select j.*, h.hostname, p.display_name requested_by_name
         from citadel.agent_job j
         join citadel.host h on h.id = j.host_id
         left join citadel.principal p on p.id = j.requested_by
        where j.tenant_id=$1
          and ($2::text is null or h.hostname=$2)
          and ($3::text is null or j.state=$3)
          and ($4::text is null or j.kind=$4)
        order by j.created_at desc
        limit $5`,
      [ctx.tenantId, query.hostname ?? null, query.state ?? null,
       query.kind ?? null, Math.min(Number(query.limit ?? 100), 500)]);
    const counts = await q(
      `select state, count(*)::int n from citadel.agent_job
        where tenant_id=$1 group by state`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             by_state: Object.fromEntries(counts.map(c => [c.state, c.n])) };
  });

  /** Fetch Reports — scan and inventory output the agents uploaded. */
  route('GET', '/v1/agent/reports', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'agent.reports');
    const rows = await q(
      `select r.id, r.tenant_id, r.host_id, r.job_id, r.kind, r.engine, r.status,
              r.summary, r.created_at, h.hostname,
              jsonb_array_length(r.findings) findings
         from citadel.agent_report r join citadel.host h on h.id = r.host_id
        where r.tenant_id=$1
          and ($2::text is null or h.hostname=$2)
          and ($3::text is null or r.kind=$3)
          and ($4::text is null or r.status=$4)
        order by r.created_at desc
        limit $5`,
      [ctx.tenantId, query.hostname ?? null, query.kind ?? null,
       query.status ?? null, Math.min(Number(query.limit ?? 100), 500)]);
    return { data: rows, count: rows.length };
  });

  /** One report, with the full findings list. */
  route('GET', '/v1/agent/reports/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'agent.reports');
    const rows = await q(
      `select r.*, h.hostname from citadel.agent_report r
         join citadel.host h on h.id = r.host_id
        where r.tenant_id=$1 and r.id=$2`, [ctx.tenantId, params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'report');
    return rows[0];
  });

  /**
   * Remote Uninstall. Critical: the first call queues four-eyes approval and
   * returns 202 (AGT-BR-02). Only once a second principal approves — and the
   * requester re-issues with approval_id — does the uninstall job exist.
   */
  route('POST', '/v1/agent/uninstall', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'agent.uninstall');
    const host = await hostFor(q, ctx, body);

    const approval = await requireApprovalIfCritical(q, ctx, 'agent.uninstall',
      { host_id: host.id, hostname: host.hostname, wipe_logs: body.wipe_logs === true },
      body.justification, body.approval_id ?? null);
    if (approval) return { __status: 202, ...approval, queued: 'approval',
      detail: 'Remote uninstall is critical: queued for four-eyes approval. '
            + 'A different administrator must approve, then re-issue this call with approval_id.' };

    const rows = await q(
      `insert into citadel.agent_job (tenant_id, host_id, kind, payload, requested_by, approval_id)
       values ($1,$2,'uninstall',$3::jsonb,$4,$5) returning *`,
      [ctx.tenantId, host.id,
       JSON.stringify({ wipe_logs: body.wipe_logs === true }),
       ctx.principalId, body.approval_id ?? null]);

    await emit(q, { tenantId: ctx.tenantId, category: 'agent',
      action: 'agent.uninstall_requested', severity: 'notice',
      actor: actorOf(ctx), target: { kind: 'host', id: host.id, name: host.hostname },
      data: { job_id: rows[0].id, approval_id: body.approval_id ?? null,
              wipe_logs: body.wipe_logs === true } });
    return { ...rows[0], hostname: host.hostname };
  });

  /* ═══════════════ agent-side fulfilment (service token) ═══════════════ */

  /** Agents poll here for queued operations; claiming is atomic per host. */
  route('GET', '/v1/agent/tasks', async ({ q, ctx, query }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const host = await q(`select id, os_family from citadel.host
                           where tenant_id=$1 and hostname=$2`, [ctx.tenantId, query.hostname]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');

    const jobs = await q(
      `update citadel.agent_job
          set state='dispatched', dispatched_at=now(), attempts=attempts+1
        where id in (select id from citadel.agent_job
                      where host_id=$1 and state='queued'
                      order by created_at limit $2)
        returning id, kind, payload, approval_id, created_at`,
      [host[0].id, Number(query.limit ?? 5)]);
    return { host: query.hostname, os_family: host[0].os_family, jobs };
  });

  /** Mark a claimed job running. */
  route('POST', '/v1/agent/tasks/:id/start', async ({ q, ctx, params }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const rows = await q(
      `update citadel.agent_job set state='running', started_at=now()
        where id=$1 and state in ('dispatched','queued') returning id, state`, [params.id]);
    if (!rows.length) throw new HttpError(409, 'conflict', 'job is not in a startable state');
    return rows[0];
  });

  /**
   * Complete a job. A `report` in the result body is persisted to
   * agent_report (AGT-BR-03); a successful uninstall flips the host offline,
   * which is what "agent gone" means from the console's point of view.
   */
  route('POST', '/v1/agent/tasks/:id/result', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const ok = body.success !== false;
    const upd = await q(
      `update citadel.agent_job
          set state=$2, completed_at=now(), result=$3::jsonb, last_error=$4
        where id=$1 returning *`,
      [params.id, ok ? 'succeeded' : 'failed',
       JSON.stringify(body.result ?? {}), body.error ?? null]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'job');
    const job = upd[0];

    let report = null;
    if (ok && body.report) {
      const r = await q(
        `insert into citadel.agent_report
           (tenant_id, host_id, job_id, kind, engine, status, summary, findings)
         values ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb) returning *`,
        [job.tenant_id, job.host_id, job.id,
         ['quick_scan','full_scan','custom_scan','inventory','uninstall']
           .includes(body.report.kind) ? body.report.kind : 'quick_scan',
         body.report.engine ?? 'citadel-agent',
         ['clean','threats_found','partial','error']
           .includes(body.report.status) ? body.report.status : 'clean',
         JSON.stringify(body.report.summary ?? {}),
         JSON.stringify(body.report.findings ?? [])]);
      report = r[0];
    }

    if (job.kind === 'uninstall' && ok)
      await q(`update citadel.host set state='offline', last_heartbeat=now() where id=$1`,
        [job.host_id]);

    await emit(q, { tenantId: ctx.tenantId, category: 'agent',
      action: `agent.${job.kind}_${ok ? 'completed' : 'failed'}`,
      outcome: ok ? 'success' : 'failure', severity: ok ? 'info' : 'error',
      actor: { kind: 'agent' }, target: { kind: 'agent_job', id: params.id },
      data: { host_id: job.host_id, report_id: report?.id ?? null,
              approval_id: job.approval_id, error: body.error ?? null } });
    return { ...job, report };
  });
}
