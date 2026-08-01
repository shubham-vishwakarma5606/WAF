import { emit, actorOf } from '../lib/audit.mjs';

export function registerSessions({ route, requirePerm, HttpError }) {

  route('GET', '/v1/sessions', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'session.view');
    const rows = await q(
      `select * from citadel.v_live_session
        where tenant_id=$1
          and ($2::text is null or state=$2::citadel.session_state)
          and ($3::int is null or coalesce(risk_score,0) >= $3::int)
        order by started_at desc limit $4`,
      [ctx.tenantId, query.state ?? null, query.min_risk ?? null, Number(query.limit ?? 200)]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/sessions/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'session.view');
    const rows = await q(`select * from citadel.session where id=$1`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'session');
    return rows[0];
  });

  // What config ACTUALLY applied to this session — stored, provable later
  route('GET', '/v1/sessions/:id/effective-config', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'session.view');
    const rows = await q(`select effective_config, applied_roles, started_at
                            from citadel.session where id=$1`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'session');
    return rows[0];
  });

  route('POST', '/v1/sessions', async ({ q, ctx, body }) => {
    /* "My shortcut": omitting principal_id brokers a session for the CALLER.
       An operator brokering for someone else names them — the per-host
       Connect button relies on exactly this default. */
    const principalId = body.principal_id ?? ctx.principalId;
    // Broker admission: licence gate -> policy resolve -> threat eval -> create
    const lic = await q(`select * from citadel.license_check($1,'access')`, [ctx.tenantId]);
    if (!lic[0].allowed) {
      await emit(q, { tenantId: ctx.tenantId, category: 'session',
        action: 'session.requested', outcome: 'blocked', severity: 'warning',
        actor: actorOf(ctx), data: { reason: lic[0].reason }, durable: true });
      throw new HttpError(402, 'license_denied', lic[0].reason);
    }

    const host = await q(`select id, os_family, hostname, pool_id from citadel.host
                           where tenant_id=$1 and hostname=$2`, [ctx.tenantId, body.host]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');
    const h = host[0];

    const cfgRows = await q(
      `select setting_key, value, scope_kind, locked
         from citadel.resolve_config($1,$2,null,$3,$4::citadel.os_family)`,
      [ctx.tenantId, principalId, body.country ?? null, h.os_family]);
    const cfg = Object.fromEntries(cfgRows.map(r =>
      [r.setting_key, { value: r.value, from: r.scope_kind, locked: r.locked }]));

    // geo gate straight from resolved policy
    const allowed = cfg['security.allowed_countries']?.value;
    if (body.country && Array.isArray(allowed) && allowed.length && !allowed.includes(body.country)) {
      await emit(q, { tenantId: ctx.tenantId, category: 'security',
        action: 'security.geo_blocked', outcome: 'blocked', severity: 'warning',
        actor: actorOf(ctx), source: { ip: body.source_ip, country: body.country },
        policy: { decision: 'deny', rules_matched: ['security.allowed_countries'] },
        data: { allowed, attempted: body.country }, durable: true });
      throw new HttpError(403, 'geo_blocked', `country ${body.country} not permitted`);
    }

    const threat = await q(
      `select * from citadel.evaluate_threat($1,$2,null,$3::inet,$4::jsonb)`,
      [ctx.tenantId, principalId, body.source_ip ?? '0.0.0.0',
       JSON.stringify(body.signals ?? [])]);
    const t = threat[0];
    if (t.action === 'terminate') {
      await emit(q, { tenantId: ctx.tenantId, category: 'security',
        action: 'security.session_terminated_by_risk', outcome: 'blocked', severity: 'critical',
        actor: actorOf(ctx), source: { ip: body.source_ip },
        data: { fused: t.fused, detail: t.detail }, durable: true });
      throw new HttpError(403, 'risk_blocked', `risk score ${t.fused} exceeds threshold`);
    }

    const roles = await q(`select role_id from citadel.effective_roles($1)`, [principalId]);
    const ins = await q(
      `insert into citadel.session
         (tenant_id, principal_id, host_id, pool_id, client_kind, source_ip, geo_country,
          effective_config, applied_roles, risk_score, mfa_method, state)
       values ($1,$2,$3,$4,$5,$6::inet,$7,$8::jsonb,$9::uuid[],$10,$11,'active') returning *`,
      [ctx.tenantId, principalId, h.id, h.pool_id, body.client_kind ?? 'html5',
       body.source_ip ?? '0.0.0.0', body.country ?? null, JSON.stringify(cfg),
       roles.map(r => r.role_id), t.fused, body.mfa_method ?? 'totp']);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'session', action: 'session.started',
      actor: actorOf(ctx),
      target: { kind: 'session', id: ins[0].id, name: `${h.hostname}` },
      source: { ip: body.source_ip, country: body.country },
      policy: { decision: 'allow', risk_score: t.fused },
      data: { effective_config: cfg, os_family: h.os_family, applied_roles: roles.length }
    });
    return ins[0];
  });

  route('POST', '/v1/sessions/:id/disconnect', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'session.disconnect');
    const upd = await q(
      `update citadel.session set state='ended', ended_at=now(), end_reason='admin_kill'
        where id=$1 and tenant_id=$2 returning *`, [params.id, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'session');
    await emit(q, {
      tenantId: ctx.tenantId, category: 'session', action: 'session.killed',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'session', id: params.id }, data: { reason: body.reason ?? null } });
    return upd[0];
  });

  route('POST', '/v1/sessions/:id/shadow', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, body.mode === 'control' ? 'session.control' : 'session.shadow');
    await emit(q, {
      tenantId: ctx.tenantId, category: 'session',
      action: body.mode === 'control' ? 'session.control_taken' : 'session.shadowed',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'session', id: params.id },
      data: { mode: body.mode ?? 'view', consent: body.consent ?? 'prompt' } });
    return { ok: true, mode: body.mode ?? 'view', consent_required: body.consent !== 'silent' };
  });

  route('GET', '/v1/hosts', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'session.view');
    const rows = await q(
      `select h.*, p.name pool_name,
              (select count(*) from citadel.session s
                where s.host_id=h.id and s.state='active') active_sessions
         from citadel.host h left join citadel.host_pool p on p.id = h.pool_id
        where h.tenant_id=$1 and ($2::text is null or h.os_family=$2::citadel.os_family)
        order by h.hostname`, [ctx.tenantId, query.os ?? null]);
    return { data: rows };
  });
}
