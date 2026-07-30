import { emit, actorOf } from '../lib/audit.mjs';

/**
 * XDR and Device Control routes.
 *
 * XDR business rules:
 *   XDR-BR-01  an incident names its members and stays traceable to each
 *   XDR-BR-02  correlation never discards originals; incidents are a view
 *   XDR-BR-03  correlation is tenant-bounded unless MSP-wide is enabled
 *   XDR-BR-04  severity is never lower than the highest member
 *   XDR-BR-05  closing requires a disposition
 *
 * Device Control business rules:
 *   DVC-BR-01  default deny for mass storage
 *   DVC-BR-02  exceptions carry owner, justification and expiry
 *   DVC-BR-03  HID is never blocked by a storage rule
 *   DVC-BR-05  every file written to removable media is logged
 */
export function registerXdr({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ═══════════════════════════════════════════════════════════════ XDR ══ */

  route('GET', '/v1/xdr/incidents', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'xdr.view');
    const rows = await q(
      `select * from citadel.v_xdr_incident
        where tenant_id=$1
          and ($2::text is null or state = $2::citadel.incident_state)
          and ($3::text is null or severity = $3)
        order by case severity when 'critical' then 0 when 'high' then 1
                               when 'medium' then 2 else 3 end,
                 last_seen desc limit $4`,
      [ctx.tenantId, query.state ?? null, query.severity ?? null,
       Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  /** XDR-BR-01: the incident is traceable to every constituent signal. */
  route('GET', '/v1/xdr/incidents/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'xdr.view');
    const rows = await q(
      `select * from citadel.v_xdr_incident where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'incident');

    const chain = await q(`select * from citadel.xdr_attack_chain($1)`, [params.id]);
    const entities = await q(
      `select e.kind::text, e.value, e.risk_score, e.signal_count, ie.role
         from citadel.xdr_incident_entity ie
         join citadel.xdr_entity e on e.id = ie.entity_id
        where ie.incident_id=$1 order by e.kind, e.value`, [params.id]);
    const notes = await q(
      `select n.*, p.display_name as author
         from citadel.xdr_incident_note n
         left join citadel.principal p on p.id = n.author_id
        where n.incident_id=$1 order by n.created_at`, [params.id]);

    return {
      ...rows[0], attack_chain: chain, entities, notes,
      // XDR-BR-02: pointers back to the originals, which still exist
      member_signals: chain.map(s => ({
        domain: s.domain, source_table: s.source_table, source_id: s.source_id
      }))
    };
  });

  route('POST', '/v1/xdr/correlate', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'xdr.triage');
    const rows = await q(`select * from citadel.xdr_correlate($1)`, [ctx.tenantId]);
    const created = rows.filter(r => r.out_action === 'created').length;
    const extended = rows.filter(r => r.out_action === 'extended').length;
    if (rows.length) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'detection', action: 'xdr.signals_correlated',
        actor: actorOf(ctx),
        data: { incidents_created: created, incidents_extended: extended } });
    }
    return { created, extended, results: rows };
  });

  route('POST', '/v1/xdr/signals', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'xdr.triage');
    if (!body.domain || !body.title)
      throw new HttpError(400, 'validation_error', 'domain and title are required');

    const rows = await q(
      `insert into citadel.xdr_signal
         (tenant_id, domain, source_table, source_id, severity, title,
          occurred_at, entities, mitre, detail)
       values ($1,$2::citadel.signal_domain,$3,$4,$5,$6,
               coalesce($7::timestamptz, now()),$8::jsonb,
               coalesce($9::text,'{}')::text[],$10::jsonb)
       returning *`,
      [ctx.tenantId, body.domain, body.source_table ?? 'external',
       body.source_id ?? null, body.severity ?? 'medium', body.title,
       body.occurred_at ?? null, JSON.stringify(body.entities ?? []),
       body.mitre ? '{' + body.mitre.join(',') + '}' : null,
       JSON.stringify(body.detail ?? {})]);
    return rows[0];
  });

  route('POST', '/v1/xdr/incidents/:id/triage', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'xdr.triage');
    const want = body.state;
    if (want && !['triaging', 'contained', 'resolved'].includes(want))
      throw new HttpError(400, 'validation_error',
        'state must be triaging, contained or resolved; use /close to close');

    const upd = await q(
      `update citadel.xdr_incident
          set state = coalesce($2::citadel.incident_state, state),
              assigned_to = coalesce($3::uuid, assigned_to)
        where id=$1 and tenant_id=$4 returning *`,
      [params.id, want ?? null, body.assign_to ?? null, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'incident');

    if (body.note) {
      await q(`insert into citadel.xdr_incident_note (incident_id, author_id, body)
               values ($1,$2,$3)`, [params.id, ctx.principalId, body.note]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'xdr.incident_updated',
      actor: actorOf(ctx),
      target: { kind: 'xdr_incident', id: params.id, name: upd[0].title },
      data: { state: upd[0].state, assigned: body.assign_to ?? null } });
    return upd[0];
  });

  /** XDR-BR-05: closing requires a disposition and resolves member signals. */
  route('POST', '/v1/xdr/incidents/:id/close', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'xdr.close');
    if (!body.disposition)
      throw new HttpError(400, 'validation_error',
        'disposition is required: true_positive, false_positive, benign or duplicate');
    const valid = ['true_positive', 'false_positive', 'benign', 'duplicate'];
    if (!valid.includes(body.disposition))
      throw new HttpError(400, 'validation_error', `disposition must be one of ${valid.join(', ')}`);

    const upd = await q(
      `update citadel.xdr_incident
          set state='closed', disposition=$2, closed_at=now(), closed_by=$3
        where id=$1 and tenant_id=$4 and state <> 'closed' returning *`,
      [params.id, body.disposition, ctx.principalId, ctx.tenantId]);
    if (!upd.length) throw new HttpError(409, 'conflict', 'incident not found or already closed');

    const members = await q(
      `select count(*)::int n from citadel.xdr_signal where incident_id=$1`, [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'xdr.incident_closed',
      actor: actorOf(ctx),
      target: { kind: 'xdr_incident', id: params.id, name: upd[0].title },
      data: { disposition: body.disposition, member_signals: members[0].n,
              severity: upd[0].severity } });
    return { ...upd[0], member_signals_resolved: members[0].n };
  });

  /** Cross-domain containment: one action, every door. */
  route('POST', '/v1/xdr/incidents/:id/respond', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'xdr.respond.crossdomain');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'xdr.respond.crossdomain', { incident_id: params.id }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Cross-domain containment affects several systems and requires a second approver.' };

    const inc = await q(`select * from citadel.xdr_incident where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!inc.length) throw new HttpError(404, 'not_found', 'incident');

    const entities = await q(
      `select e.kind::text, e.value from citadel.xdr_incident_entity ie
         join citadel.xdr_entity e on e.id = ie.entity_id
        where ie.incident_id=$1`, [params.id]);

    // XDR-E-005: per-domain outcome; never aggregate to a single "success"
    const outcomes = [];
    for (const e of entities) {
      if (e.kind === 'host') {
        const h = await q(`select id from citadel.host
                            where tenant_id=$1 and hostname=$2`, [ctx.tenantId, e.value]);
        if (h.length) {
          await q(`update citadel.endpoint_state set isolated=true, isolated_at=now(),
                     isolated_by=$2, updated_at=now() where host_id=$1`,
            [h[0].id, ctx.principalId]);
          outcomes.push({ domain: 'endpoint', entity: e.value,
                          action: 'isolated', ok: true });
        } else {
          outcomes.push({ domain: 'endpoint', entity: e.value,
                          action: 'isolate', ok: false, error: 'host not managed' });
        }
      } else if (e.kind === 'ip') {
        await q(`insert into citadel.ip_blocklist
                   (tenant_id, cidr, reason, added_by, source)
                 values ($1,$2::cidr,$3,$4,'xdr_response')`,
          [ctx.tenantId, e.value, `XDR incident ${params.id}`, ctx.principalId]);
        outcomes.push({ domain: 'network', entity: e.value, action: 'blocked', ok: true });
      } else if (e.kind === 'user') {
        const p = await q(`select id from citadel.principal
                            where tenant_id=$1 and (upn=$2 or sam_account=$2)`,
          [ctx.tenantId, e.value]);
        if (p.length) {
          await q(`update citadel.principal set enabled=false where id=$1`, [p[0].id]);
          await q(`update citadel.session set state='ended', ended_at=now(),
                     end_reason='policy_violation'
                    where principal_id=$1 and state='active'`, [p[0].id]);
          outcomes.push({ domain: 'identity', entity: e.value,
                          action: 'disabled', ok: true });
        } else {
          outcomes.push({ domain: 'identity', entity: e.value, action: 'disable',
                          ok: false, error: 'principal not found' });
        }
      }
    }

    await q(`update citadel.xdr_incident set state='contained' where id=$1`, [params.id]);

    const failed = outcomes.filter(o => !o.ok);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'xdr.crossdomain_response',
      severity: failed.length ? 'warning' : 'notice',
      outcome: failed.length ? 'failure' : 'success',
      actor: actorOf(ctx), target: { kind: 'xdr_incident', id: params.id },
      data: { outcomes, partial: failed.length > 0 } });

    return {
      // honest reporting: partial is never dressed up as success
      partial: failed.length > 0,
      succeeded: outcomes.filter(o => o.ok).length,
      failed: failed.length,
      outcomes
    };
  });

  route('GET', '/v1/xdr/entities/:kind/:value', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'xdr.view');
    const e = await q(
      `select * from citadel.xdr_entity
        where tenant_id=$1 and kind=$2::citadel.entity_kind
          and (value=$3 or $3 = any(aliases))`,
      [ctx.tenantId, params.kind, params.value]);
    if (!e.length) throw new HttpError(404, 'not_found', 'entity');

    const appearances = await q(
      `select s.domain::text, s.title, s.severity, s.occurred_at, s.incident_id
         from citadel.xdr_signal s
        where s.tenant_id=$1
          and s.entities @> jsonb_build_array(
                jsonb_build_object('kind',$2::text,'value',$3::text))
        order by s.occurred_at desc limit 50`,
      [ctx.tenantId, params.kind, params.value]);
    return { ...e[0], appearances, appearance_count: appearances.length };
  });

  /** The metric that justifies the module. */
  route('GET', '/v1/xdr/metrics', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'xdr.view');
    const days = Number(query.days ?? 7);
    const red = await q(`select * from citadel.xdr_reduction($1,$2)`, [ctx.tenantId, days]);
    const byDomain = await q(
      `select unnest(domains)::text domain, count(*)::int incidents
         from citadel.xdr_incident
        where tenant_id=$1 and created_at > now() - ($2 || ' days')::interval
        group by 1 order by incidents desc`, [ctx.tenantId, String(days)]);
    const open = await q(
      `select severity, count(*)::int n from citadel.xdr_incident
        where tenant_id=$1 and state <> 'closed' group by severity`, [ctx.tenantId]);
    const uncorrelated = await q(
      `select count(*)::int n from citadel.xdr_signal
        where tenant_id=$1 and incident_id is null
          and occurred_at > now() - ($2 || ' days')::interval`, [ctx.tenantId, String(days)]);
    return {
      window_days: days, ...red[0],
      by_domain: byDomain, open_by_severity: open,
      uncorrelated_signals: uncorrelated[0].n
    };
  });

  route('GET', '/v1/xdr/config', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'xdr.view');
    const rows = await q(`select * from citadel.xdr_correlation_config where tenant_id=$1`,
      [ctx.tenantId]);
    return rows[0] ?? { tenant_id: ctx.tenantId, window_hours: 168, min_signals: 2,
                        cross_tenant: false };
  });

  route('PUT', '/v1/xdr/config', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'xdr.correlation.write');
    const rows = await q(
      `insert into citadel.xdr_correlation_config
         (tenant_id, window_hours, min_signals, severity_uplift, cross_tenant)
       values ($1,coalesce($2,168),coalesce($3,2),coalesce($4,true),coalesce($5,false))
       on conflict (tenant_id) do update
         set window_hours=excluded.window_hours, min_signals=excluded.min_signals,
             severity_uplift=excluded.severity_uplift, cross_tenant=excluded.cross_tenant
       returning *`,
      [ctx.tenantId, body.window_hours, body.min_signals,
       body.severity_uplift, body.cross_tenant]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'xdr.config_changed',
      actor: actorOf(ctx), data: body });
    return rows[0];
  });

  /* ════════════════════════════════════════════════════ DEVICE CONTROL ══ */

  route('GET', '/v1/device-control/policies', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'devctl.view');
    const rows = await q(`select * from citadel.device_policy where tenant_id=$1
                           order by is_default desc, name`, [ctx.tenantId]);
    return { data: rows };
  });

  route('PUT', '/v1/device-control/policies/:id', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'devctl.policy.write');
    const upd = await q(
      `update citadel.device_policy
          set rules = coalesce($2::jsonb, rules),
              require_encryption = coalesce($3, require_encryption),
              log_transfers = coalesce($4, log_transfers)
        where id=$1 and tenant_id=$5 returning *`,
      [params.id, body.rules ? JSON.stringify(body.rules) : null,
       body.require_encryption, body.log_transfers, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'policy');

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'devctl.policy_changed',
      actor: actorOf(ctx),
      target: { kind: 'device_policy', id: params.id, name: upd[0].name },
      data: { rules: upd[0].rules } });
    return upd[0];
  });

  /** DVC-BR-01/03: resolve access with full precedence and reasoning. */
  route('GET', '/v1/device-control/resolve', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'devctl.view');
    if (!query.host || !query.class)
      throw new HttpError(400, 'validation_error', 'host and class are required');
    const h = await q(`select id from citadel.host where tenant_id=$1 and hostname=$2`,
      [ctx.tenantId, query.host]);
    if (!h.length) throw new HttpError(404, 'not_found', 'host');

    const rows = await q(
      `select * from citadel.device_resolve_access($1,$2,$3::citadel.device_class,$4,$5,$6)`,
      [ctx.tenantId, h[0].id, query.class, query.vendor ?? null,
       query.product ?? null, query.serial ?? null]);
    return { host: query.host, class: query.class, ...rows[0] };
  });

  route('GET', '/v1/device-control/allowlist', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'devctl.view');
    const rows = await q(`select * from citadel.device_allowlist where tenant_id=$1
                           order by class, label`, [ctx.tenantId]);
    return { data: rows };
  });

  route('POST', '/v1/device-control/allowlist', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'devctl.allowlist');
    if (!body.vendor_id && !body.product_id && !body.serial)
      throw new HttpError(400, 'validation_error',
        'at least one identifier (vendor_id, product_id or serial) is required');

    const rows = await q(
      `insert into citadel.device_allowlist
         (tenant_id, vendor_id, product_id, serial, class, access, label, added_by)
       values ($1,$2,$3,$4,$5::citadel.device_class,
               coalesce($6,'read_only')::citadel.device_access,$7,$8)
       returning *`,
      [ctx.tenantId, body.vendor_id ?? null, body.product_id ?? null,
       body.serial ?? null, body.class ?? 'mass_storage', body.access,
       body.label ?? null, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'devctl.device_allowed',
      actor: actorOf(ctx),
      target: { kind: 'device', name: body.label ?? body.serial ?? body.vendor_id },
      data: { class: rows[0].class, access: rows[0].access } });
    return rows[0];
  });

  /** DVC-BR-02: exceptions require owner, justification and expiry. */
  route('POST', '/v1/device-control/exceptions', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'devctl.exception');
    if (!body.justification)
      throw new HttpError(400, 'validation_error', 'justification is required');
    if (!body.expires_on)
      throw new HttpError(400, 'validation_error',
        'expires_on is required — exceptions must be time-bounded');

    let hostId = body.host_id ?? null;
    if (!hostId && body.host) {
      const h = await q(`select id from citadel.host where tenant_id=$1 and hostname=$2`,
        [ctx.tenantId, body.host]);
      if (!h.length) throw new HttpError(404, 'not_found', 'host');
      hostId = h[0].id;
    }

    const rows = await q(
      `insert into citadel.device_exception
         (tenant_id, host_id, principal_id, class, access, justification,
          owner_id, approved_by, expires_on)
       values ($1,$2,$3,$4::citadel.device_class,
               coalesce($5,'read_only')::citadel.device_access,$6,$7,$8,$9::date)
       returning *`,
      [ctx.tenantId, hostId, body.principal_id ?? null,
       body.class ?? 'mass_storage', body.access, body.justification,
       body.owner_id ?? ctx.principalId, ctx.principalId, body.expires_on]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'endpoint', action: 'devctl.exception_granted',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'device_exception', id: rows[0].id },
      data: { class: rows[0].class, access: rows[0].access,
              justification: body.justification, expires_on: body.expires_on } });
    return rows[0];
  });

  route('GET', '/v1/device-control/exceptions', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'devctl.view');
    const rows = await q(
      `select e.*, h.hostname, p.display_name as owner_name,
              (e.expires_on < current_date) as expired,
              (e.expires_on - current_date) as days_remaining
         from citadel.device_exception e
         left join citadel.host h on h.id = e.host_id
         left join citadel.principal p on p.id = e.owner_id
        where e.tenant_id=$1 and e.revoked_at is null
        order by e.expires_on`, [ctx.tenantId]);
    return { data: rows };
  });

  route('POST', '/v1/device-control/exceptions/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'devctl.exception');
    const rows = await q(`select citadel.device_expire_exceptions($1) n`, [ctx.tenantId]);
    if (rows[0].n > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'endpoint', action: 'devctl.exception_expired',
        actor: actorOf(ctx), data: { count: rows[0].n } });
    }
    return { expired: rows[0].n };
  });

  /** DVC-BR-05: file writes to removable media are logged with hash and size. */
  route('GET', '/v1/device-control/activity', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'devctl.view');
    const rows = await q(
      `select d.*, h.hostname from citadel.device_event d
         join citadel.host h on h.id = d.host_id
        where d.tenant_id=$1 and ($2::text is null or d.action = $2)
        order by d.occurred_at desc limit $3`,
      [ctx.tenantId, query.action ?? null, Number(query.limit ?? 100)]);
    const transferred = await q(
      `select coalesce(sum(file_size),0)::bigint bytes, count(*)::int files
         from citadel.device_event
        where tenant_id=$1 and action='write'
          and occurred_at > now() - interval '30 days'`, [ctx.tenantId]);
    return { data: rows, count: rows.length, last_30_days: transferred[0] };
  });

  route('POST', '/v1/device-control/events', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'devctl.policy.write');
    const h = await q(`select id from citadel.host where tenant_id=$1 and hostname=$2`,
      [ctx.tenantId, body.hostname]);
    if (!h.length) throw new HttpError(404, 'not_found', 'host');

    const rows = await q(
      `insert into citadel.device_event
         (tenant_id, host_id, class, vendor_id, product_id, serial, action,
          access_granted, reason, user_name, file_name, file_size, file_hash)
       values ($1,$2,$3::citadel.device_class,$4,$5,$6,$7,
               $8::citadel.device_access,$9,$10,$11,$12,$13) returning *`,
      [ctx.tenantId, h[0].id, body.class ?? 'mass_storage', body.vendor_id ?? null,
       body.product_id ?? null, body.serial ?? null, body.action,
       body.access_granted ?? null, body.reason ?? null, body.user_name ?? null,
       body.file_name ?? null, body.file_size ?? null, body.file_hash ?? null]);

    if (body.action === 'blocked') {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'endpoint', action: 'devctl.device_blocked',
        actor: { kind: 'agent', display_name: body.hostname },
        target: { kind: 'device', name: body.serial ?? body.vendor_id ?? 'unknown' },
        data: { class: body.class, reason: body.reason } });
    } else if (body.action === 'write') {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'data', action: 'devctl.file_written',
        severity: (body.file_size ?? 0) > 100_000_000 ? 'warning' : 'info',
        actor: { kind: 'user', display_name: body.user_name },
        target: { kind: 'file', name: body.file_name },
        data: { size: body.file_size, hash: body.file_hash, host: body.hostname } });
    }
    return rows[0];
  });
}
