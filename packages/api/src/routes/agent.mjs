import { emit } from '../lib/audit.mjs';
import { telemetry } from '../lib/telemetry.mjs';

/**
 * Host-agent endpoints. Agents authenticate with a service token + mTLS in
 * production; they enrol, heartbeat, poll for provisioning jobs and report back.
 * Identical contract on Windows, Linux and macOS.
 */
export function registerAgent({ route, HttpError }) {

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
}
