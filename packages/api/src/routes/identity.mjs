import { emit, actorOf } from '../lib/audit.mjs';

export function registerIdentity({ route, requirePerm, HttpError }) {

  route('GET', '/v1/principals', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(
      `select id, kind, upn, display_name, email, attributes, enabled
         from citadel.principal
        where ($1::text is null or display_name ilike '%'||$1||'%' or upn ilike '%'||$1||'%')
          and ($2::text is null or kind = $2::citadel.principal_kind)
        order by display_name limit $3`,
      [query.q ?? null, query.kind ?? null, Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/principals/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(`select * from citadel.principal where id=$1`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'principal');
    return rows[0];
  });

  // Effective end-user roles WITH the reason each one applies
  route('GET', '/v1/principals/:id/roles', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(
      `select role_id, role_name, priority, via from citadel.effective_roles($1)
        order by priority desc, role_name`, [params.id]);
    return { data: rows };
  });

  // Unified per-user timeline: the whole point of one event bus
  route('GET', '/v1/principals/:id/timeline', async ({ q, ctx, params, query }) => {
    await requirePerm(q, ctx, 'audit.read');
    const p = await q(`select upn, display_name from citadel.principal where id=$1`, [params.id]);
    if (!p.length) throw new HttpError(404, 'not_found', 'principal');
    const rows = await q(
      `select seq, ts, category, action, outcome, severity, target, source, data
         from citadel.audit_event
        where tenant_id=$1
          and (actor->>'principal_id' = $2 or actor->>'upn' = $3
               or target->>'principal_id' = $2)
        order by seq desc limit $4`,
      [ctx.tenantId, params.id, p[0].upn, Number(query.limit ?? 100)]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'audit', action: 'audit.viewed',
      actor: actorOf(ctx), target: { kind: 'timeline', id: params.id, name: p[0].display_name }, durable: true
    });
    return { principal: p[0], events: rows };
  });

  route('GET', '/v1/access-roles', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(
      `select ar.id, ar.name, ar.priority, ar.enabled, parent.name parent_name,
              (select count(*) from citadel.access_role_assignment a
                where a.role_id = ar.id) static_members,
              (select count(*) from citadel.access_role_rule r
                where r.role_id = ar.id and r.enabled) rules
         from citadel.access_role ar
         left join citadel.access_role ar2 on false
         left join citadel.access_role parent on parent.id = ar.parent_id
        where ar.tenant_id = $1 order by ar.priority, ar.name`, [ctx.tenantId]);
    return { data: rows };
  });

  route('POST', '/v1/access-roles', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'rbac.write');
    if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');

    let parentId = null;
    if (body.parent) {
      const p = await q(`select id from citadel.access_role where tenant_id=$1 and name=$2`,
        [ctx.tenantId, body.parent]);
      if (!p.length) throw new HttpError(400, 'validation_error', `unknown parent role ${body.parent}`);
      parentId = p[0].id;
    }

    const ins = await q(
      `insert into citadel.access_role (tenant_id, name, description, parent_id, priority)
       values ($1,$2,$3,$4,$5) returning *`,
      [ctx.tenantId, body.name, body.description ?? null, parentId, body.priority ?? 100]);
    const role = ins[0];

    // config bundle attaches directly to the role
    for (const [key, raw] of Object.entries(body.settings ?? {})) {
      const val = (raw && typeof raw === 'object' && 'value' in raw) ? raw.value : raw;
      const locked = !!(raw && typeof raw === 'object' && raw.locked);
      await q(
        `insert into citadel.setting_binding
           (tenant_id, setting_key, scope_kind, scope_id, value, locked, set_by, reason)
         values ($1,$2,'access_role',$3,$4::jsonb,$5,$6,$7)`,
        [ctx.tenantId, key, role.id, JSON.stringify(val), locked, ctx.principalId,
         `role ${body.name} creation`]);
    }
    for (const rule of body.rules ?? []) {
      await q(`insert into citadel.access_role_rule (role_id, expression) values ($1,$2::jsonb)`,
        [role.id, JSON.stringify(rule)]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'policy', action: 'policy.role_created',
      actor: actorOf(ctx), target: { kind: 'access_role', id: role.id, name: role.name },
      data: { settings: Object.keys(body.settings ?? {}), rules: (body.rules ?? []).length }
    });
    return role;
  });

  // Preview dynamic membership BEFORE saving the rule
  route('POST', '/v1/access-roles/rules/preview', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'rbac.read');
    if (!body.expression) throw new HttpError(400, 'validation_error', 'expression required');
    const rows = await q(
      `select id, display_name, upn, attributes from citadel.principal
        where tenant_id=$1 and enabled and citadel.eval_rule($2::jsonb, attributes)
        order by display_name`,
      [ctx.tenantId, JSON.stringify(body.expression)]);
    return { would_match: rows.length, principals: rows };
  });

  route('POST', '/v1/access-roles/:id/members', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'rbac.write');
    const ins = await q(
      `insert into citadel.access_role_assignment
         (role_id, principal_id, valid_until, granted_by, justification)
       values ($1,$2,$3,$4,$5) returning *`,
      [params.id, body.principal_id, body.valid_until ?? null, ctx.principalId,
       body.justification ?? null]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'policy', action: 'policy.role_assigned',
      actor: actorOf(ctx), target: { kind: 'access_role', id: params.id },
      data: { principal_id: body.principal_id, valid_until: body.valid_until ?? null,
              jit: !!body.valid_until }
    });
    return ins[0];
  });

  route('GET', '/v1/permissions', async ({ q }) => {
    const rows = await q(`select * from citadel.permission order by category, key`);
    return { data: rows };
  });

  route('GET', '/v1/me/permissions', async ({ q, ctx }) => {
    const rows = await q(
      `select p.key, p.risk, citadel.has_permission($1, p.key) granted
         from citadel.permission p order by p.category, p.key`, [ctx.principalId]);
    const roles = ctx.principalId ? await q(
      `select r.name from citadel.admin_role_assignment a
         join citadel.admin_role r on r.id = a.role_id
        where a.principal_id = $1`, [ctx.principalId]) : [];
    return { principal_id: ctx.principalId, service_role: !!ctx.serviceRole,
             upn: ctx.upn ?? null, display_name: ctx.displayName ?? null,
             roles: roles.map(r => r.name),
             is_admin: !!ctx.serviceRole || roles.some(r => r.name === 'Super Admin'),
             permissions: rows };
  });

  route('GET', '/v1/approvals', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(
      `select ca.*, rp.display_name requester_name
         from citadel.change_approval ca
         join citadel.principal rp on rp.id = ca.requested_by
        where ca.tenant_id=$1 and ($2::text is null or ca.state=$2)
        order by ca.created_at desc`, [ctx.tenantId, query.state ?? 'pending']);
    return { data: rows };
  });

  route('POST', '/v1/approvals/:id/approve', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(`select * from citadel.change_approval where id=$1`, [params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'approval');
    const a = rows[0];
    if (a.requested_by === ctx.principalId)
      throw new HttpError(403, 'separation_of_duties', 'you cannot approve your own request');
    if (a.state !== 'pending')
      throw new HttpError(409, 'conflict', `approval already ${a.state}`);

    const upd = await q(
      `update citadel.change_approval
          set state='approved', decided_by=$2, decided_at=now(), decision_note=$3
        where id=$1 returning *`, [params.id, ctx.principalId, body.note ?? null]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'admin', action: 'admin.approval_granted',
      actor: actorOf(ctx), target: { kind: 'permission', name: a.permission_key },
      data: { approval_id: a.id, payload: a.payload, requested_by: a.requested_by }
    });
    return upd[0];
  });

  route('POST', '/v1/approvals/:id/reject', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const upd = await q(
      `update citadel.change_approval
          set state='rejected', decided_by=$2, decided_at=now(), decision_note=$3
        where id=$1 and state='pending' and requested_by <> $2 returning *`,
      [params.id, ctx.principalId, body.note ?? null]);
    if (!upd.length) throw new HttpError(409, 'conflict', 'not pending, or self-rejection');
    await emit(q, {
      tenantId: ctx.tenantId, category: 'admin', action: 'admin.approval_rejected',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'permission', name: upd[0].permission_key }, data: { approval_id: params.id }
    });
    return upd[0];
  });

  /** Role catalogue: names + permission counts, for the assignment UI. */
  route('GET', '/v1/admin-roles', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(
      `select r.id, r.name, r.description, r.is_builtin,
              count(ap.permission_key) filter (where ap.effect = 'allow') grants,
              count(a.principal_id)                          members
         from citadel.admin_role r
         left join citadel.admin_role_permission ap on ap.role_id = r.id
         left join citadel.admin_role_assignment a on a.role_id = r.id
        where r.tenant_id = $1
        group by r.id order by r.name`, [ctx.tenantId]);
    return { data: rows };
  });

  /** All assignments in one batched join — the console directory needs the
     answer for every principal without an N+1. */
  route('GET', '/v1/admin-roles/assignments', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'rbac.read');
    const rows = await q(
      `select a.principal_id, array_agg(r.name order by r.name) roles
         from citadel.admin_role_assignment a
         join citadel.admin_role r on r.id = a.role_id
        where r.tenant_id = $1
        group by a.principal_id`, [ctx.tenantId]);
    return { data: rows };
  });

  /* Gap from the operator review: activation and role assignment had no
     API — a new user sat disabled and the only way out was psql. Both are
     rbac.write; both are audited with the names, not just ids. */
  route('POST', '/v1/principals/:id/activate', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'rbac.write');
    const rows = await q(
      `update citadel.principal set enabled = true
        where id = $1 and tenant_id = $2 and enabled = false
        returning id, upn, display_name`, [params.id, ctx.tenantId]);
    if (!rows.length)
      throw new HttpError(409, 'conflict', 'principal is already active or does not exist');
    await emit(q, {
      tenantId: ctx.tenantId, category: 'rbac', action: 'rbac.principal_activated',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'principal', id: rows[0].id, name: rows[0].upn },
      data: { display_name: rows[0].display_name } });
    return { __status: 200, ...rows[0] };
  });

  route('POST', '/v1/principals/:id/deactivate', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'rbac.write');
    if (params.id === ctx.principalId)
      throw new HttpError(400, 'validation_error', 'you cannot deactivate yourself');
    const rows = await q(
      `update citadel.principal set enabled = false
        where id = $1 and tenant_id = $2 and enabled = true
        returning id, upn, display_name`, [params.id, ctx.tenantId]);
    if (!rows.length)
      throw new HttpError(409, 'conflict', 'principal is already disabled or does not exist');
    // a deactivated principal WANTS their sessions dead — revoke local auth
    // sessions too, or the flip is cosmetic for the next 8 hours
    await q(`update citadel.auth_session set revoked_at = now()
              where principal_id = $1 and revoked_at is null`, [params.id]);
    await q(`update citadel.session set state = 'ended'
              where principal_id = $1 and state in ('active','connecting')`, [params.id]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'rbac', action: 'rbac.principal_deactivated',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'principal', id: rows[0].id, name: rows[0].upn },
      data: { reason: body.reason ?? null } });
    return { __status: 200, ...rows[0] };
  });

  route('POST', '/v1/admin-roles/:name/assign', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'rbac.write');
    const role = await q(
      `select id, name from citadel.admin_role where tenant_id = $1 and name = $2`,
      [ctx.tenantId, params.name]);
    if (!role.length) throw new HttpError(404, 'not_found', 'admin role');
    // accept an id or the upn the administrator actually knows
    const p = await q(
      `select id, upn, enabled from citadel.principal
        where tenant_id = $1 and (id::text = $2 or upn = $2)`,
      [ctx.tenantId, body.principal ?? '']);
    if (!p.length) throw new HttpError(404, 'not_found', 'principal');
    await q(
      `insert into citadel.admin_role_assignment (role_id, principal_id, scope_kind)
       values ($1, $2, 'tenant') on conflict do nothing`, [role[0].id, p[0].id]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'rbac', action: 'rbac.admin_role_assigned',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'principal', id: p[0].id, name: p[0].upn },
      data: { role: role[0].name } });
    return { principal: p[0].upn, role: role[0].name, active: p[0].enabled };
  });

  route('DELETE', '/v1/admin-roles/:name/assign/:principal', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'rbac.write');
    const del = await q(
      `delete from citadel.admin_role_assignment a
        using citadel.admin_role r, citadel.principal p
        where a.role_id = r.id and a.principal_id = p.id
          and r.tenant_id = $1 and r.name = $2 and (p.upn = $3 or p.id::text = $3)
        returning p.upn`, [ctx.tenantId, params.name, params.principal]);
    if (!del.length) throw new HttpError(404, 'not_found', 'assignment');
    await emit(q, {
      tenantId: ctx.tenantId, category: 'rbac', action: 'rbac.admin_role_revoked',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'principal', name: del[0].upn }, data: { role: params.name } });
    return { principal: del[0].upn, role: params.name, revoked: true };
  });
}
