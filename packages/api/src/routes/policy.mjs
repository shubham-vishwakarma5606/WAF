import { emit, actorOf } from '../lib/audit.mjs';

export function registerPolicy({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  route('GET', '/v1/settings/definitions', async ({ q, query }) => {
    const rows = await q(
      `select * from citadel.setting_definition
        where ($1::text is null or $1 = any(os_scope::text[]))
        order by category, key`, [query.os ?? null]);
    return { data: rows };
  });

  /**
   * THE differentiating endpoint: effective config with full provenance.
   * Answers "why is this value set?" and, months later, "what applied on 14 March?"
   */
  route('GET', '/v1/settings/effective', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'policy.read');
    if (!query.principal) throw new HttpError(400, 'validation_error', 'principal required');

    const roles = await q(
      `select role_id, role_name, priority, via from citadel.effective_roles($1)
        order by priority desc`, [query.principal]);

    const rows = await q(
      `select setting_key, value, scope_kind, scope_id, locked, provenance
         from citadel.resolve_config($1,$2,$3,$4,$5::citadel.os_family)
        order by setting_key`,
      [ctx.tenantId, query.principal, query.device ?? null,
       query.country ?? null, query.os ?? null]);

    const settings = {};
    for (const r of rows) {
      settings[r.setting_key] = {
        value: r.value,
        from: { scope: r.scope_kind, scope_id: r.scope_id },
        locked: r.locked,
        merge_strategy: r.provenance.merge_strategy,
        os_scope: r.provenance.os_scope,
        chain: r.provenance.chain
      };
    }
    return {
      principal: query.principal,
      os: query.os ?? 'all',
      applied_roles: roles,
      settings
    };
  });

  route('PUT', '/v1/settings/bindings', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'policy.write');
    const items = Array.isArray(body) ? body : [body];
    const out = [];

    for (const it of items) {
      // opening a geo allow-list is a critical change → four-eyes
      if (it.setting_key === 'security.allowed_countries') {
        const approval = await requireApprovalIfCritical(
          q, ctx, 'policy.geo_open', it, it.justification);
        if (approval) { out.push({ queued_for_approval: approval }); continue; }
      }
      if (it.setting_key === 'security.mfa_required' && it.value === false) {
        const approval = await requireApprovalIfCritical(
          q, ctx, 'policy.mfa_exempt', it, it.justification);
        if (approval) { out.push({ queued_for_approval: approval }); continue; }
      }

      const prior = await q(
        `select value from citadel.setting_binding
          where tenant_id=$1 and setting_key=$2 and scope_kind=$3::citadel.scope_kind
            and coalesce(scope_id,'00000000-0000-0000-0000-000000000000'::uuid)
              = coalesce($4::uuid,'00000000-0000-0000-0000-000000000000'::uuid)`,
        [ctx.tenantId, it.setting_key, it.scope_kind, it.scope_id ?? null]);

      const rows = await q(
        `insert into citadel.setting_binding
           (tenant_id, setting_key, scope_kind, scope_id, value, locked, set_by, reason)
         values ($1,$2,$3::citadel.scope_kind,$4,$5::jsonb,$6,$7,$8)
         on conflict (tenant_id, setting_key, scope_kind,
                      coalesce(scope_id,'00000000-0000-0000-0000-000000000000'::uuid))
         do update set value = excluded.value, locked = excluded.locked,
                       set_by = excluded.set_by, reason = excluded.reason,
                       updated_at = now()
         returning *`,
        [ctx.tenantId, it.setting_key, it.scope_kind, it.scope_id ?? null,
         JSON.stringify(it.value), !!it.locked, ctx.principalId, it.reason ?? null]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'policy', action: 'policy.setting_changed',
        actor: actorOf(ctx),
        target: { kind: 'setting', name: it.setting_key },
        data: {
          scope: { kind: it.scope_kind, id: it.scope_id ?? null },
          old_value: prior[0]?.value ?? null, new_value: it.value,
          locked: !!it.locked, reason: it.reason ?? null
        }
      });
      out.push(rows[0]);
    }
    return { data: out };
  });

  /** Simulate before you save — blast radius, not guesswork. */
  route('POST', '/v1/settings/simulate', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'policy.read');
    if (!body.principal) throw new HttpError(400, 'validation_error', 'principal required');

    const before = Object.fromEntries((await q(
      `select setting_key, value from citadel.resolve_config($1,$2,$3,$4)`,
      [ctx.tenantId, body.principal, body.device ?? null, body.context?.country ?? null]
    )).map(r => [r.setting_key, r.value]));

    // apply proposals inside a savepoint, measure, then roll back
    await q(`savepoint sim`);
    let after, affected = [], breaking = 0, denied = false;
    try {
      for (const ch of body.proposed_changes ?? []) {
        await q(
          `insert into citadel.setting_binding
             (tenant_id, setting_key, scope_kind, scope_id, value, locked, set_by, reason)
           values ($1,$2,$3::citadel.scope_kind,$4,$5::jsonb,$6,$7,'simulation')
           on conflict (tenant_id, setting_key, scope_kind,
                        coalesce(scope_id,'00000000-0000-0000-0000-000000000000'::uuid))
           do update set value = excluded.value`,
          [ctx.tenantId, ch.setting_key, ch.scope_kind, ch.scope_id ?? null,
           JSON.stringify(ch.value), !!ch.locked, ctx.principalId]);

        if (ch.scope_kind === 'access_role' && ch.scope_id) {
          const m = await q(
            `select count(distinct p.id)::int n from citadel.principal p
              where p.tenant_id=$1 and exists (
                select 1 from citadel.effective_roles(p.id) er where er.role_id=$2)`,
            [ctx.tenantId, ch.scope_id]);
          affected.push({ scope_id: ch.scope_id, users: m[0].n });
        }
      }

      after = Object.fromEntries((await q(
        `select setting_key, value from citadel.resolve_config($1,$2,$3,$4)`,
        [ctx.tenantId, body.principal, body.device ?? null, body.context?.country ?? null]
      )).map(r => [r.setting_key, r.value]));

      // Would the simulated context now be denied by the new policy?
      // NOTE: denial is a policy verdict — it is independent of how many
      // sessions happen to be live right now. Keep the two separate.
      const ctry = body.context?.country;
      const allowed = after['security.allowed_countries'];
      denied = !!(ctry && Array.isArray(allowed) && allowed.length && !allowed.includes(ctry));

      const live = await q(
        `select count(*)::int n from citadel.session
          where tenant_id=$1 and state='active'
            and ($2::text is null or geo_country = $2)`, [ctx.tenantId, ctry ?? null]);
      breaking = denied ? live[0].n : 0;
    } finally {
      await q(`rollback to savepoint sim`);
    }

    const diff = Object.keys({ ...before, ...after })
      .filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]))
      .map(k => ({ key: k, before: before[k], after: after[k] }));

    await emit(q, {
      tenantId: ctx.tenantId, category: 'policy', action: 'policy.simulated',
      actor: actorOf(ctx), target: { kind: 'principal', id: body.principal },
      data: { changes: body.proposed_changes ?? [], diff_count: diff.length }
    });

    return {
      outcome: denied ? 'denied' : 'allowed',
      denied_by: denied ? 'security.allowed_countries' : null,
      diff,
      impact: {
        users_affected: affected.reduce((a, b) => a + b.users, 0),
        active_sessions_that_would_break: breaking
      }
    };
  });

  /** Reconstruct the exact effective config at a past instant. */
  route('GET', '/v1/policy/as-of', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'policy.read');
    if (!query.at) throw new HttpError(400, 'validation_error', 'at (timestamp) required');
    const rows = await q(
      `with ranked as (
         select setting_key, scope_kind, scope_id, new_value, operation, changed_at,
                row_number() over (partition by setting_key, scope_kind, scope_id
                                   order by changed_at desc) rn
           from citadel.setting_binding_history
          where tenant_id=$1 and changed_at <= $2::timestamptz)
       select setting_key, scope_kind, scope_id, new_value value
         from ranked where rn=1 and operation <> 'delete'
        order by setting_key`, [ctx.tenantId, query.at]);
    return { as_of: query.at, bindings: rows };
  });

  route('GET', '/v1/policy/history', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'policy.read');
    const rows = await q(
      `select h.*, p.display_name changed_by_name
         from citadel.setting_binding_history h
         left join citadel.principal p on p.id = h.changed_by
        where h.tenant_id=$1
          and ($2::timestamptz is null or h.changed_at >= $2::timestamptz)
        order by h.changed_at desc limit $3`,
      [ctx.tenantId, query.since ?? null, Number(query.limit ?? 100)]);
    return { data: rows };
  });
}
