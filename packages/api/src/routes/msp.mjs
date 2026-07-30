import { emit, actorOf } from '../lib/audit.mjs';

export function registerMsp({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  route('GET', '/v1/tenants', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'license.manage');
    const rows = await q(
      `select t.id, t.slug, t.display_name, t.status, t.created_at,
              sp.edition plan, sp.seats, sp.mrr_usd, sp.renews_on, sp.state plan_state,
              (select count(*) from citadel.host h where h.tenant_id=t.id) hosts,
              (select count(*) from citadel.session s
                where s.tenant_id=t.id and s.state='active') live_sessions,
              (select count(distinct s.principal_id) from citadel.session s
                where s.tenant_id=t.id and s.state='active') seats_used,
              (select count(*) from citadel.threat_detection d
                where d.tenant_id=t.id and d.state not in ('resolved','false_positive')
                  and d.severity in ('high','critical')) open_threats
         from citadel.tenant t
         left join citadel.subscription_plan sp on sp.tenant_id = t.id
        where t.id=$1 or t.parent_id=$1
        order by t.display_name`, [ctx.tenantId]);
    const totalMrr = rows.reduce((a, r) => a + Number(r.mrr_usd ?? 0), 0);
    return { data: rows, summary: { tenants: rows.length, mrr_usd: totalMrr,
      arr_usd: totalMrr * 12 } };
  });

  route('POST', '/v1/tenants', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'license.manage');
    const approval = await requireApprovalIfCritical(q, ctx, 'tenant.manage', body,
      body.justification ?? `onboard ${body.display_name}`);
    if (approval) return { __status: 202, queued_for_approval: approval };

    if (!body.display_name || !body.slug)
      throw new HttpError(400, 'validation_error', 'display_name and slug required');

    const ins = await q(
      `insert into citadel.tenant (slug, display_name, parent_id, status)
       values ($1,$2,$3,$4) returning *`,
      [body.slug, body.display_name, ctx.tenantId, body.status ?? 'trial']);
    const t = ins[0];

    // baseline policy template
    if (body.apply_baseline !== false) {
      const defaults = [
        ['session.idle_timeout_min', 30], ['security.mfa_required', true],
        ['redirect.drives', false], ['dlp.watermark_enabled', false]
      ];
      for (const [k, v] of defaults) {
        await q(`insert into citadel.setting_binding
                   (tenant_id, setting_key, scope_kind, value, set_by, reason)
                 values ($1,$2,'system',$3::jsonb,$4,'tenant baseline v3')`,
          [t.id, k, JSON.stringify(v), ctx.principalId]);
      }
    }
    // engines on by default
    for (const kind of ['signature','iprep','behavioral','autoresponse']) {
      await q(`insert into citadel.threat_engine (tenant_id, kind, enabled) values ($1,$2,true)`,
        [t.id, kind]);
    }
    if (body.seats) {
      await q(`insert into citadel.subscription_plan
                 (tenant_id, edition, seats, unit_price_usd, renews_on, state)
               values ($1,$2,$3,$4,$5,$6)`,
        [t.id, body.edition ?? 'ultimate', body.seats, body.unit_price ?? 7,
         body.renews_on ?? null, body.status === 'trial' ? 'trial' : 'active']);
    }

    await emit(q, { tenantId: ctx.tenantId, category: 'billing', action: 'tenant.created',
      actor: actorOf(ctx), target: { kind: 'tenant', id: t.id, name: t.display_name },
      data: { seats: body.seats ?? null, baseline_applied: body.apply_baseline !== false } });
    return t;
  });

  route('POST', '/v1/tenants/:id/suspend', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'license.manage');
    const upd = await q(
      `update citadel.tenant set status=$2 where id=$1 and parent_id=$3 returning *`,
      [params.id, body.resume ? 'active' : 'suspended', ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'tenant (or not yours to manage)');

    if (!body.resume) {
      await q(`update citadel.session set state='ended', ended_at=now(),
                 end_reason='policy_violation' where tenant_id=$1 and state='active'`, [params.id]);
    }
    await emit(q, { tenantId: ctx.tenantId, category: 'billing',
      action: body.resume ? 'tenant.resumed' : 'tenant.suspended',
      severity: body.resume ? 'info' : 'warning', actor: actorOf(ctx),
      target: { kind:'tenant', id: params.id, name: upd[0].display_name },
      data: { reason: body.reason ?? null } });
    return upd[0];
  });

  /** Cross-tenant threat correlation — the MSP herd-immunity view. */
  route('GET', '/v1/msp/cross-tenant-threats', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'audit.read');
    const rows = await q(
      `select d.source_ip, count(distinct d.tenant_id)::int tenants_hit,
              count(*)::int events, max(d.severity) worst,
              array_agg(distinct t.display_name) tenant_names,
              min(d.detected_at) first_seen, max(d.detected_at) last_seen
         from citadel.threat_detection d
         join citadel.tenant t on t.id = d.tenant_id
        where (t.id=$1 or t.parent_id=$1) and d.source_ip is not null
        group by d.source_ip
       having count(distinct d.tenant_id) >= 1
        order by tenants_hit desc, events desc limit 50`, [ctx.tenantId]);
    return { data: rows,
      campaigns: rows.filter(r => r.tenants_hit > 1).length };
  });

  route('GET', '/v1/msp/billing', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'license.manage');
    const rows = await q(
      `select t.display_name tenant, sp.edition, sp.seats, sp.unit_price_usd,
              sp.mrr_usd, sp.state, sp.renews_on
         from citadel.subscription_plan sp
         join citadel.tenant t on t.id = sp.tenant_id
        where t.id=$1 or t.parent_id=$1 order by sp.mrr_usd desc`, [ctx.tenantId]);
    const total = rows.reduce((a,r)=>a+Number(r.mrr_usd ?? 0),0);
    return { data: rows, total_mrr_usd: total, total_arr_usd: total*12 };
  });
}
