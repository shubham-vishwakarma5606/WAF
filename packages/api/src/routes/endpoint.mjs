import { emit, actorOf } from '../lib/audit.mjs';

/**
 * Endpoint Security (EPS) routes.
 *
 * Business rules enforced here:
 *   EPS-BR-01  "protected" requires realtime + behavioural + self-protection
 *   EPS-BR-02  quarantine is reversible for 30 days; delete is four-eyes
 *   EPS-BR-03  exclusions are time-bounded and justified
 *   EPS-BR-06  self-protection disable is four-eyes
 *   EPS-BR-07  blocks are audited even when the control plane is unreachable
 */
export function registerEndpoint({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ─────────────────────────────────────────────── posture & inventory ─── */

  route('GET', '/v1/endpoints', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(
      `select * from citadel.v_endpoint_posture
        where tenant_id = $1
          and ($2::text is null or effective_state = $2::citadel.protection_state)
          and ($3::text is null or os_family = $3::citadel.os_family)
          and ($4::boolean is not true or content_stale)
        order by
          case effective_state when 'at_risk' then 0 when 'degraded' then 1
                               when 'unknown' then 2 else 3 end,
          hostname
        limit $5`,
      [ctx.tenantId, query.state ?? null, query.os ?? null,
       query.stale === 'true', Number(query.limit ?? 200)]);
    return { data: rows, count: rows.length };
  });

  
  /* literal segments must register before the ':id' pattern */

route('GET', '/v1/endpoints/summary', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(`select * from citadel.endpoint_posture_summary($1)`, [ctx.tenantId]);
    return rows[0];
  });

route('GET', '/v1/endpoints/policies', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(
      `select p.*, (select count(*) from citadel.endpoint_state e where e.policy_id = p.id) endpoints
         from citadel.protection_policy p where p.tenant_id=$1 order by p.is_default desc, p.name`,
      [ctx.tenantId]);
    return { data: rows };
  });

route('POST', '/v1/endpoints/policies', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'endpoint.policy.write');
    if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');

    const rows = await q(
      `insert into citadel.protection_policy
         (tenant_id, name, description, os_family, realtime_enabled, behavioral_enabled,
          ml_enabled, selfprotect_enabled, cpu_budget_pct, io_budget_mbps,
          on_malware, on_pup, quarantine_days, content_warn_hours, created_by)
       values ($1,$2,$3,coalesce($4::text,'{windows,linux,macos}')::citadel.os_family[],
               coalesce($5,true),coalesce($6,true),coalesce($7,true),coalesce($8,true),
               coalesce($9,25),coalesce($10,40),coalesce($11,'quarantine'),
               coalesce($12,'report'),coalesce($13,30),coalesce($14,72),$15)
       returning *`,
      [ctx.tenantId, body.name, body.description ?? null,
       body.os_family ? '{' + body.os_family.join(',') + '}' : null,
       body.realtime_enabled, body.behavioral_enabled, body.ml_enabled,
       body.selfprotect_enabled, body.cpu_budget_pct, body.io_budget_mbps,
       body.on_malware, body.on_pup, body.quarantine_days, body.content_warn_hours,
       ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'endpoint.policy_created',
      actor: actorOf(ctx),
      target: { kind: 'protection_policy', id: rows[0].id, name: body.name },
      data: { os_family: rows[0].os_family, on_malware: rows[0].on_malware }
    });
    return rows[0];
  });

route('GET', '/v1/endpoints/scans', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(
      `select s.*, h.hostname from citadel.scan_job s join citadel.host h on h.id = s.host_id
        where s.tenant_id=$1 and ($2::text is null or s.state = $2::citadel.scan_state)
        order by s.created_at desc limit $3`,
      [ctx.tenantId, query.state ?? null, Number(query.limit ?? 50)]);
    return { data: rows };
  });

route('GET', '/v1/endpoints/exclusions', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(
      `select e.*, p.name as policy_name, o.display_name as owner_name,
              (e.expires_on < current_date) as expired,
              (e.expires_on - current_date) as days_remaining
         from citadel.scan_exclusion e
         left join citadel.protection_policy p on p.id = e.policy_id
         left join citadel.principal o on o.id = e.owner_id
        where e.tenant_id=$1 and e.revoked_at is null
        order by e.expires_on`, [ctx.tenantId]);
    return { data: rows };
  });

  /** EPS-BR-03: exclusions require justification and an expiry, and are critical. */
route('POST', '/v1/endpoints/exclusions', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'endpoint.exclusion.write');
    if (!body.pattern) throw new HttpError(400, 'validation_error', 'pattern is required');
    if (!body.justification)
      throw new HttpError(400, 'validation_error', 'justification is required');
    if (!body.expires_on)
      throw new HttpError(400, 'validation_error', 'expires_on is required — exclusions must be time-bounded');

    const approval = await requireApprovalIfCritical(
      q, ctx, 'endpoint.exclusion.write', body, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Scan exclusions weaken protection and require a second approver.' };

    let policyId = null;
    if (body.policy) {
      const p = await q(`select id from citadel.protection_policy where tenant_id=$1 and name=$2`,
        [ctx.tenantId, body.policy]);
      if (!p.length) throw new HttpError(404, 'not_found', 'policy');
      policyId = p[0].id;
    }
    if (!policyId && !body.host_id)
      throw new HttpError(400, 'validation_error', 'policy or host_id is required');

    const rows = await q(
      `insert into citadel.scan_exclusion
         (tenant_id, policy_id, host_id, kind, pattern, os_family, justification,
          owner_id, expires_on, created_by)
       values ($1,$2,$3,$4,$5,coalesce($6::citadel.os_family[],'{windows,linux,macos}'),
               $7,$8,$9::date,$10) returning *`,
      [ctx.tenantId, policyId, body.host_id ?? null, body.kind ?? 'path', body.pattern,
       body.os_family ?? null, body.justification, body.owner_id ?? ctx.principalId,
       body.expires_on, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'endpoint.exclusion_added',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'scan_exclusion', id: rows[0].id, name: body.pattern },
      data: { kind: body.kind ?? 'path', justification: body.justification,
              expires_on: body.expires_on }
    });
    return rows[0];
  });

route('POST', '/v1/endpoints/exclusions/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'endpoint.exclusion.write');
    const rows = await q(`select citadel.expire_scan_exclusions($1) n`, [ctx.tenantId]);
    const n = rows[0].n;
    if (n > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'endpoint', action: 'endpoint.exclusion_expired',
        actor: actorOf(ctx), target: { kind: 'scan_exclusion', name: `${n} exclusions` },
        data: { count: n }
      });
    }
    return { expired: n };
  });

route('GET', '/v1/endpoints/tamper', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(
      `select t.*, h.hostname from citadel.tamper_event t
         join citadel.host h on h.id = t.host_id
        where t.tenant_id=$1 order by t.occurred_at desc limit $2`,
      [ctx.tenantId, Number(query.limit ?? 50)]);
    return { data: rows };
  });

  /** EPS-BR-06: disabling self-protection is four-eyes. */
  route('GET', '/v1/endpoints/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(
      `select * from citadel.v_endpoint_posture where host_id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'endpoint');
    const tamper = await q(
      `select * from citadel.tamper_event where host_id=$1 order by occurred_at desc limit 10`,
      [params.id]);
    const scans = await q(
      `select * from citadel.scan_job where host_id=$1 order by created_at desc limit 5`,
      [params.id]);
    const model = await q(`select * from citadel.active_model_for_host($1)`, [params.id]);
    return { ...rows[0], recent_tamper: tamper, recent_scans: scans, active_model: model[0] ?? null };
  });

  /* ───────────────────────────────────────────────────────── policies ──── */

  
  
  route('POST', '/v1/endpoints/policies/:id/assign', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'endpoint.policy.write');
    if (!['host', 'host_pool', 'site', 'tenant', 'rule'].includes(body.scope_kind))
      throw new HttpError(400, 'validation_error', 'invalid scope_kind');

    let scopeId = body.scope_id ?? null;
    if (body.scope_kind === 'host' && body.hostname) {
      const h = await q(`select id from citadel.host where tenant_id=$1 and hostname=$2`,
        [ctx.tenantId, body.hostname]);
      if (!h.length) throw new HttpError(404, 'not_found', 'host');
      scopeId = h[0].id;
    }
    if (body.scope_kind === 'tenant') scopeId = ctx.tenantId;

    const rows = await q(
      `insert into citadel.protection_assignment (policy_id, scope_kind, scope_id, priority)
       values ($1,$2,$3,coalesce($4,100)) returning *`,
      [params.id, body.scope_kind, scopeId ?? null, body.priority ?? null]);

    // reflect the new resolution onto affected endpoints immediately
    if (body.scope_kind === 'host' && scopeId) {
      await q(`update citadel.endpoint_state set policy_id=$2, updated_at=now() where host_id=$1`,
        [scopeId, params.id]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'endpoint.policy_assigned',
      actor: actorOf(ctx), target: { kind: 'protection_policy', id: params.id },
      data: { scope_kind: body.scope_kind, scope_id: scopeId }
    });
    return rows[0];
  });

  /** Which policy actually applies to a host, and why. */
  route('GET', '/v1/endpoints/:id/policy', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(`select * from citadel.resolve_protection_policy($1)`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'no policy resolves for this host');
    const full = await q(`select * from citadel.protection_policy where id=$1`, [rows[0].policy_id]);
    return { ...rows[0], policy: full[0] };
  });

  /* ────────────────────────────────────────────────────────── scanning ──── */

  route('POST', '/v1/endpoints/:id/scan', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'endpoint.scan.trigger');
    const h = await q(`select id, hostname from citadel.host where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!h.length) throw new HttpError(404, 'not_found', 'host');

    const rows = await q(
      `insert into citadel.scan_job (tenant_id, host_id, kind, scope, requested_by)
       values ($1,$2,coalesce($3,'on_demand')::citadel.scan_kind,$4::jsonb,$5) returning *`,
      [ctx.tenantId, params.id, body.kind ?? null,
       JSON.stringify(body.scope ?? {}), ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'endpoint.scan_started',
      actor: actorOf(ctx), target: { kind: 'host', id: params.id, name: h[0].hostname },
      data: { scan_id: rows[0].id, kind: rows[0].kind, scope: body.scope ?? {} }
    });
    return rows[0];
  });

  
  /* ──────────────────────────────────────────────────────── quarantine ──── */

  route('GET', '/v1/quarantine', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'endpoint.view');
    const rows = await q(
      `select qi.*, h.hostname from citadel.quarantine_item qi
         join citadel.host h on h.id = qi.host_id
        where qi.tenant_id=$1
          and ($2::text is null or qi.state = $2::citadel.quarantine_state)
        order by qi.quarantined_at desc limit $3`,
      [ctx.tenantId, query.state ?? 'quarantined', Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  route('POST', '/v1/quarantine/:id/restore', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'endpoint.quarantine.restore');
    const rows = await q(
      `select qi.*, h.hostname from citadel.quarantine_item qi
         join citadel.host h on h.id = qi.host_id
        where qi.id=$1 and qi.tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'quarantine item');
    const item = rows[0];
    if (item.state !== 'quarantined')
      throw new HttpError(409, 'conflict', `item is ${item.state}, not restorable`);

    const upd = await q(
      `update citadel.quarantine_item
          set state='restored', restored_at=now(), restored_by=$2
        where id=$1 returning *`, [params.id, ctx.principalId]);

    await q(`update citadel.endpoint_state
                set quarantine_count = greatest(0, quarantine_count - 1), updated_at = now()
              where host_id = $1`, [item.host_id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'endpoint.quarantine_restored',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'quarantine_item', id: params.id, name: item.file_name },
      data: { host: item.hostname, sha256: item.sha256, threat_name: item.threat_name,
              reason: body.reason ?? null }
    });
    return upd[0];
  });

  /** EPS-BR-02: destructive delete of evidence is four-eyes. */
  route('DELETE', '/v1/quarantine/:id', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'endpoint.quarantine.delete');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'endpoint.quarantine.delete', { quarantine_id: params.id }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Deleting quarantined evidence requires a second approver.' };

    const upd = await q(
      `update citadel.quarantine_item set state='deleted', deleted_at=now(), deleted_by=$2
        where id=$1 and tenant_id=$3 returning *`,
      [params.id, ctx.principalId, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'quarantine item');

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'endpoint.quarantine_deleted',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'quarantine_item', id: params.id, name: upd[0].file_name },
      data: { sha256: upd[0].sha256, irreversible: true }
    });
    return upd[0];
  });

  /* ───────────────────────────────────────────────────────── exclusions ─── */

  
  
  
  /* ────────────────────────────────────────────── isolation & tamper ───── */

  route('POST', '/v1/endpoints/:id/isolate', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'endpoint.isolate');
    const h = await q(`select id, hostname from citadel.host where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!h.length) throw new HttpError(404, 'not_found', 'host');

    const release = body.release === true;
    const upd = await q(
      `update citadel.endpoint_state
          set isolated=$2, isolated_at=case when $2 then now() else null end,
              isolated_by=case when $2 then $3::uuid else null end, updated_at=now()
        where host_id=$1 returning *`, [params.id, !release, ctx.principalId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'endpoint state');

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint',
      action: release ? 'endpoint.released' : 'endpoint.isolated',
      severity: release ? 'notice' : 'warning', actor: actorOf(ctx),
      target: { kind: 'host', id: params.id, name: h[0].hostname },
      data: { reason: body.reason ?? null,
              management_channel_preserved: true }   // EPS-FR-07
    });
    return { ...upd[0], management_channel_preserved: true };
  });

  
  route('POST', '/v1/endpoints/:id/selfprotect', async ({ q, ctx, params, body }) => {
    if (body.enabled === false) {
      await requirePerm(q, ctx, 'endpoint.selfprotect.disable');
      const approval = await requireApprovalIfCritical(
        q, ctx, 'endpoint.selfprotect.disable',
        { host_id: params.id }, body.justification);
      if (approval) return { __status: 202, queued_for_approval: approval,
        message: 'Disabling self-protection requires a second approver.' };
    } else {
      await requirePerm(q, ctx, 'endpoint.policy.write');
    }

    const upd = await q(
      `update citadel.endpoint_state set selfprotect_active=$2, updated_at=now()
        where host_id=$1 and tenant_id=$3 returning *`,
      [params.id, body.enabled !== false, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'endpoint');

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint',
      action: body.enabled === false ? 'endpoint.selfprotect_disabled' : 'endpoint.selfprotect_enabled',
      severity: body.enabled === false ? 'critical' : 'info', actor: actorOf(ctx),
      target: { kind: 'host', id: params.id },
      data: { justification: body.justification ?? null }
    });
    return upd[0];
  });
}
