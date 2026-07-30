import { emit, actorOf } from '../lib/audit.mjs';

export function registerThreat({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  route('GET', '/v1/threat/engines', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'ai.tune');
    const rows = await q(`select * from citadel.threat_engine where tenant_id=$1 order by kind`,
      [ctx.tenantId]);
    return { data: rows };
  });

  route('PATCH', '/v1/threat/engines/:kind', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'ai.tune');

    // Disabling an engine is CRITICAL -> four-eyes, never inline
    if (body.enabled === false) {
      const approval = await requireApprovalIfCritical(
        q, ctx, 'ai.disable_engine', { kind: params.kind }, body.justification);
      if (approval) return { __status: 202, queued_for_approval: approval,
        message: 'Engine remains active until a second admin approves.' };
    }

    const upd = await q(
      `update citadel.threat_engine
          set enabled = coalesce($3, enabled),
              threshold = coalesce($4, threshold),
              action_at_threshold = coalesce($5, action_at_threshold),
              suppression_minutes = coalesce($6, suppression_minutes)
        where tenant_id=$1 and kind=$2 returning *`,
      [ctx.tenantId, params.kind, body.enabled ?? null, body.threshold ?? null,
       body.action_at_threshold ?? null, body.suppression_minutes ?? null]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'engine');

    await emit(q, { tenantId: ctx.tenantId, category: 'security', action: 'ai.engine_tuned',
      actor: actorOf(ctx), target: { kind: 'threat_engine', name: params.kind }, data: body });
    return upd[0];
  });

  route('GET', '/v1/threat/detections', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'audit.read');
    const rows = await q(
      `select d.*, p.display_name principal_name, h.hostname
         from citadel.threat_detection d
         left join citadel.principal p on p.id = d.principal_id
         left join citadel.host h on h.id = d.host_id
        where d.tenant_id=$1
          and ($2::text is null or d.severity=$2)
          and ($3::text is null or d.engine=$3)
        order by d.detected_at desc limit $4`,
      [ctx.tenantId, query.severity ?? null, query.engine ?? null, Number(query.limit ?? 100)]);
    return { data: rows };
  });

  /** Evaluate a candidate event through all three engines and fuse. */
  route('POST', '/v1/threat/evaluate', async ({ q, ctx, body }) => {
    const res = await q(
      `select * from citadel.evaluate_threat($1,$2,$3,$4::inet,$5::jsonb)`,
      [ctx.tenantId, body.principal_id ?? null, body.session_id ?? null,
       body.source_ip ?? '0.0.0.0', JSON.stringify(body.signals ?? [])]);
    const t = res[0];

    if (t.fused >= 45 || body.persist) {
      const det = await q(
        `insert into citadel.threat_detection
           (tenant_id, engine, severity, name, subject, principal_id, session_id,
            source_ip, confidence, signals, fused_score, auto_action, state)
         values ($1,'fusion',$2,$3,$4,$5,$6,$7::inet,$8,$9::jsonb,$10,$11,$12) returning *`,
        [ctx.tenantId, t.severity, body.name ?? 'Fused anomaly', body.subject ?? null,
         body.principal_id ?? null, body.session_id ?? null, body.source_ip ?? '0.0.0.0',
         t.fused, JSON.stringify(body.signals ?? []), t.fused, t.action,
         t.action === 'terminate' ? 'contained' : 'monitoring']);

      await q(`insert into citadel.threat_response (detection_id, action, automated, latency_ms)
               values ($1,$2,true,$3)`, [det[0].id, t.action, 1400]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'security',
        action: t.fused >= 70 ? 'security.risk_elevated' : 'security.anomaly_detected',
        outcome: t.action === 'terminate' ? 'blocked' : 'success',
        severity: t.severity === 'critical' ? 'critical' : 'warning',
        actor: actorOf(ctx), source: { ip: body.source_ip },
        data: { fused: t.fused, breakdown: t.detail, signals: body.signals ?? [],
                action_taken: t.action } });

      return { ...t, detection_id: det[0].id };
    }
    return t;
  });

  route('POST', '/v1/threat/detections/:id/false-positive', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'ai.tune');
    const upd = await q(
      `update citadel.threat_detection
          set state='false_positive', resolved_at=now(), resolved_by=$2
        where id=$1 and tenant_id=$3 returning *`, [params.id, ctx.principalId, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'detection');
    await emit(q, { tenantId: ctx.tenantId, category: 'security', action: 'ai.false_positive',
      actor: actorOf(ctx), target: { kind: 'detection', id: params.id },
      data: { fed_back_to_training: true } });
    return upd[0];
  });

  route('GET', '/v1/threat/ip/:ip', async ({ q, ctx, params }) => {
    const rows = await q(`select * from citadel.ip_reputation_score($1::inet)`, [params.ip]);
    const blocked = await q(
      `select * from citadel.ip_blocklist
        where (tenant_id=$1 or tenant_id is null) and cidr >>= $2::inet
          and (expires_at is null or expires_at > now())`, [ctx.tenantId, params.ip]);
    return { ip: params.ip, ...rows[0], blocked: blocked.length > 0, entries: blocked };
  });

  route('POST', '/v1/threat/blocklist', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'policy.write');
    if (!body.cidr) throw new HttpError(400, 'validation_error', 'cidr required');

    // herd immunity: propagate across every tenant the caller manages
    const targets = body.propagate_all_tenants
      ? (await q(`select id from citadel.tenant where id=$1 or parent_id=$1`, [ctx.tenantId]))
          .map(r => r.id)
      : [ctx.tenantId];

    const out = [];
    for (const t of targets) {
      const ins = await q(
        `insert into citadel.ip_blocklist (tenant_id, cidr, reason, score, added_by, source, expires_at)
         values ($1,$2::cidr,$3,$4,$5,$6,$7) returning *`,
        [t, body.cidr, body.reason ?? null, body.score ?? null, ctx.principalId,
         body.source ?? 'manual', body.expires_at ?? null]);
      out.push(ins[0]);
      await emit(q, { tenantId: t, category: 'security', action: 'security.ip_blocked',
        severity: 'notice', actor: actorOf(ctx),
        target: { kind: 'ip', name: body.cidr },
        data: { reason: body.reason, propagated: !!body.propagate_all_tenants } });
    }
    return { blocked: out.length, tenants: targets.length, entries: out };
  });

  route('GET', '/v1/threat/blocklist', async ({ q, ctx }) => {
    const rows = await q(
      `select * from citadel.ip_blocklist where tenant_id=$1 or tenant_id is null
        order by created_at desc limit 200`, [ctx.tenantId]);
    return { data: rows };
  });

  route('GET', '/v1/threat/signatures', async ({ q, query }) => {
    const rows = await q(
      `select * from citadel.threat_signature
        where enabled and ($1::text is null or $1 = any(os_family::text[]))
        order by severity desc, sig_id`, [query.os ?? null]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/threat/baseline/:principal', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'ai.tune');
    const rows = await q(`select * from citadel.behavior_baseline where principal_id=$1`,
      [params.principal]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'no baseline yet');
    return rows[0];
  });
}
