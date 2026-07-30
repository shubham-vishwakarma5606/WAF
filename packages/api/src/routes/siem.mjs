import { emit, actorOf } from '../lib/audit.mjs';

/**
 * SIEM routes — sources, parsers, ingestion, search, correlation, retention.
 *
 * Business rules enforced here:
 *   SIM-BR-01  events are immutable; enrichment adds fields, never edits raw
 *   SIM-BR-02  retention is contractual; expiry never runs early
 *   SIM-BR-03  parse failures are counted and inspectable; no silent drops
 *   SIM-BR-04  cold search returns identical results, only slower
 *   SIM-BR-05  ingestion authenticates; anonymous sources are rejected
 *   SIM-BR-06  legal hold overrides every retention rule
 */
export function registerSiem({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ───────────────────────────────────────────────────────── sources ──── */

  route('GET', '/v1/siem/sources', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'siem.search');
    const rows = await q(
      `select * from citadel.v_siem_source where tenant_id=$1 order by name`,
      [ctx.tenantId]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/siem/health', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'siem.search');
    const rows = await q(`select * from citadel.siem_health($1)`, [ctx.tenantId]);
    const silent = rows.filter(r => r.silent);
    const degraded = rows.filter(r => r.parse_rate !== null && Number(r.parse_rate) < 99.5);
    return {
      data: rows,
      // a feed that stopped is a failure, not a quiet success
      silent_sources: silent.length,
      degraded_sources: degraded.length,
      total_dead_letters: rows.reduce((a, r) => a + Number(r.dead_letters), 0)
    };
  });

  route('POST', '/v1/siem/sources', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'siem.source.write');
    if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');
    if (!body.kind) throw new HttpError(400, 'validation_error', 'kind is required');
    // SIM-BR-05
    if (!body.credential_ref)
      throw new HttpError(400, 'validation_error',
        'credential_ref is required — anonymous ingestion is never permitted');

    let parserId = body.parser_id ?? null;
    if (!parserId && body.parser) {
      const p = await q(
        `select id from citadel.log_parser
          where name=$1 and (tenant_id=$2 or builtin) limit 1`, [body.parser, ctx.tenantId]);
      if (!p.length) throw new HttpError(404, 'not_found', 'parser');
      parserId = p[0].id;
    }

    const rows = await q(
      `insert into citadel.log_source
         (tenant_id, name, kind, description, credential_ref, parser_id,
          rate_limit_eps, created_by)
       values ($1,$2,$3::citadel.source_kind,$4,$5,$6,coalesce($7,10000),$8)
       returning *`,
      [ctx.tenantId, body.name, body.kind, body.description ?? null,
       body.credential_ref, parserId, body.rate_limit_eps, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'siem', action: 'siem.source_onboarded',
      actor: actorOf(ctx),
      target: { kind: 'log_source', id: rows[0].id, name: body.name },
      data: { kind: body.kind, parser_id: parserId, authenticated: true }
    });
    return rows[0];
  });

  /* ───────────────────────────────────────────────────────── parsers ──── */

  route('GET', '/v1/siem/parsers', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'siem.search');
    const rows = await q(
      `select id, tenant_id, name, kind, builtin, field_map,
              jsonb_array_length(rules) as rule_count
         from citadel.log_parser
        where builtin or tenant_id=$1 order by builtin desc, name`, [ctx.tenantId]);
    return { data: rows };
  });

  /** Guided parser building: test against samples before committing. */
  route('POST', '/v1/siem/parsers/test', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'siem.search');
    if (!body.samples?.length)
      throw new HttpError(400, 'validation_error', 'samples are required');

    let parserId = body.parser_id;
    let temp = false;
    if (!parserId) {
      if (!body.rules) throw new HttpError(400, 'validation_error',
        'parser_id or rules are required');
      const t = await q(
        `insert into citadel.log_parser (tenant_id, name, kind, rules, field_map)
         values ($1,$2,$3::citadel.source_kind,$4::jsonb,$5::jsonb) returning id`,
        [ctx.tenantId, `__test_${Date.now()}`, body.kind ?? 'custom',
         JSON.stringify(body.rules), JSON.stringify(body.field_map ?? {})]);
      parserId = t[0].id; temp = true;
    }

    const results = [];
    for (const raw of body.samples) {
      const r = await q(`select citadel.siem_parse($1,$2) parsed`, [parserId, raw]);
      results.push({ raw, parsed: r[0].parsed, matched: r[0].parsed !== null });
    }
    if (temp) await q(`delete from citadel.log_parser where id=$1`, [parserId]);

    const matched = results.filter(r => r.matched).length;
    return {
      results, matched, total: results.length,
      // never let someone deploy a parser that silently fails
      match_rate_pct: Math.round((matched / results.length) * 1000) / 10,
      safe_to_deploy: matched === results.length
    };
  });

  /* ─────────────────────────────────────────────────────── ingestion ──── */

  route('POST', '/v1/siem/ingest', async ({ q, ctx, body }) => {
    // agents and collectors use a service token; humans need source.write
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'siem.source.write');
    if (!body.source_id && !body.source)
      throw new HttpError(400, 'validation_error', 'source_id or source is required');
    if (!Array.isArray(body.lines) || !body.lines.length)
      return { accepted: 0, failed: 0 };

    let sourceId = body.source_id;
    if (!sourceId) {
      const s = await q(`select id from citadel.log_source
                          where tenant_id=$1 and name=$2`, [ctx.tenantId, body.source]);
      if (!s.length) throw new HttpError(404, 'not_found', 'source');
      sourceId = s[0].id;
    }

    const lines = body.lines.map(l => typeof l === 'string' ? { raw: l } : l);
    let rows;
    try {
      rows = await q(`select * from citadel.siem_ingest($1,$2,$3::jsonb)`,
        [ctx.tenantId, sourceId, JSON.stringify(lines)]);
    } catch (e) {
      if (/unauthorised|disabled/.test(e.message))
        throw new HttpError(403, 'source_rejected', e.message);
      throw e;
    }

    const { accepted, failed } = rows[0];
    if (failed > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'siem', action: 'siem.parse_failure',
        outcome: 'failure', severity: 'warning',
        actor: actorOf(ctx), target: { kind: 'log_source', id: sourceId },
        data: { accepted, failed, note: 'raw events preserved in the dead-letter store' }
      });
    }

    let alerts = 0;
    if (body.correlate !== false) {
      const a = await q(`select citadel.siem_evaluate_all($1) n`, [ctx.tenantId]);
      alerts = a[0].n;
    }
    return { accepted, failed, alerts_raised: alerts };
  });

  /** SIM-BR-03: the dead-letter store is inspectable, not a black hole. */
  route('GET', '/v1/siem/dead-letters', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'siem.search');
    const rows = await q(
      `select d.*, s.name as source_name from citadel.siem_dead_letter d
         join citadel.log_source s on s.id = d.source_id
        where d.tenant_id=$1 and d.reprocessed_at is null
          and ($2::uuid is null or d.source_id = $2::uuid)
        order by d.received_at desc limit $3`,
      [ctx.tenantId, query.source_id ?? null, Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  /* ────────────────────────────────────────────────────────── search ──── */

  route('POST', '/v1/siem/search', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'siem.search');
    const days = Math.min(Number(body.days ?? 7), 2555);
    const limit = Math.min(Number(body.limit ?? 200), 5000);
    const started = Date.now();

    // SIM-BR-04: tier is not part of the predicate, so hot and cold return the
    // same rows; only latency differs.
    let rows;
    if (body.expression) {
      rows = await q(
        `select ts, source_id, event_category, event_action, event_outcome,
                severity, src_ip, dst_ip, src_user, host_name, process_name,
                file_hash, bytes_out, left(raw, 500) raw, tier::text, fields
           from citadel.siem_event
          where tenant_id=$1 and ts > now() - ($2 || ' days')::interval
            and citadel.edr_eval($3::jsonb, to_jsonb(siem_event))
          order by ts desc limit $4`,
        [ctx.tenantId, String(days), JSON.stringify(body.expression), limit]);
    } else if (body.q) {
      rows = await q(
        `select ts, source_id, event_category, event_action, event_outcome,
                severity, src_ip, dst_ip, src_user, host_name, process_name,
                file_hash, bytes_out, left(raw, 500) raw, tier::text, fields
           from citadel.siem_event
          where tenant_id=$1 and ts > now() - ($2 || ' days')::interval
            and to_tsvector('simple', raw) @@ plainto_tsquery('simple', $3)
          order by ts desc limit $4`,
        [ctx.tenantId, String(days), body.q, limit]);
    } else {
      rows = await q(
        `select ts, source_id, event_category, event_action, event_outcome,
                severity, src_ip, dst_ip, src_user, host_name, process_name,
                file_hash, bytes_out, left(raw, 500) raw, tier::text, fields
           from citadel.siem_event
          where tenant_id=$1 and ts > now() - ($2 || ' days')::interval
            and ($3::text is null or event_category = $3)
            and ($4::text is null or src_user = $4)
            and ($5::text is null or host(src_ip) = $5)
            and ($6::uuid is null or source_id = $6::uuid)
          order by ts desc limit $7`,
        [ctx.tenantId, String(days), body.category ?? null, body.user ?? null,
         body.src_ip ?? null, body.source_id ?? null, limit]);
    }

    const elapsed = Date.now() - started;
    const tiers = rows.reduce((a, r) => (a[r.tier] = (a[r.tier] ?? 0) + 1, a), {});

    await emit(q, {
      tenantId: ctx.tenantId, category: 'siem', action: 'siem.query_executed',
      actor: actorOf(ctx),
      data: { days, results: rows.length, query_ms: elapsed,
              truncated: rows.length >= limit, tiers }
    });
    return {
      data: rows, count: rows.length,
      truncated: rows.length >= limit,
      window_days: days, query_ms: elapsed, tiers
    };
  });

  /* ───────────────────────────────────────────────────── correlation ──── */

  route('GET', '/v1/siem/rules', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'siem.search');
    const rows = await q(
      `select * from citadel.siem_correlation_rule where tenant_id=$1
        order by severity desc, name`, [ctx.tenantId]);
    return { data: rows };
  });

  route('POST', '/v1/siem/rules', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'siem.rule.write');
    if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');
    if (!body.condition) throw new HttpError(400, 'validation_error', 'condition is required');

    const rows = await q(
      `insert into citadel.siem_correlation_rule
         (tenant_id, name, description, severity, condition, group_by, threshold,
          window_minutes, mitre, enabled, created_by)
       values ($1,$2,$3,$4,$5::jsonb,$6,coalesce($7,1),coalesce($8,5),
               coalesce($9::text,'{}')::text[],coalesce($10,false),$11)
       returning *`,
      [ctx.tenantId, body.name, body.description ?? null, body.severity ?? 'medium',
       JSON.stringify(body.condition), body.group_by ?? null, body.threshold,
       body.window_minutes, body.mitre ? '{' + body.mitre.join(',') + '}' : null,
       body.enabled, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'siem', action: 'siem.rule_created',
      actor: actorOf(ctx),
      target: { kind: 'correlation_rule', id: rows[0].id, name: body.name },
      data: { severity: rows[0].severity, threshold: rows[0].threshold,
              window_minutes: rows[0].window_minutes }
    });
    return rows[0];
  });

  route('POST', '/v1/siem/rules/:id/evaluate', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'siem.rule.write');
    const rows = await q(`select citadel.siem_evaluate_rule($1) n`, [params.id]);
    if (rows[0].n > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'siem', action: 'siem.rule_fired',
        severity: 'warning', actor: actorOf(ctx),
        target: { kind: 'correlation_rule', id: params.id },
        data: { alerts: rows[0].n } });
    }
    return { alerts_raised: rows[0].n };
  });

  route('GET', '/v1/siem/alerts', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'siem.search');
    const rows = await q(
      `select a.*, r.name as rule_name, r.mitre as rule_mitre
         from citadel.siem_alert a
         left join citadel.siem_correlation_rule r on r.id = a.rule_id
        where a.tenant_id=$1 and ($2::text is null or a.state = $2)
        order by case a.severity when 'critical' then 0 when 'high' then 1
                                 when 'medium' then 2 else 3 end,
                 a.created_at desc limit $3`,
      [ctx.tenantId, query.state ?? null, Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  /* ─────────────────────────────────────────── retention & legal hold ──── */

  route('GET', '/v1/siem/retention', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'siem.search');
    const rows = await q(
      `select r.*, s.name as source_name from citadel.siem_retention r
         left join citadel.log_source s on s.id = r.source_id
        where r.tenant_id=$1`, [ctx.tenantId]);
    const holds = await q(
      `select * from citadel.legal_hold where tenant_id=$1 and released_at is null`,
      [ctx.tenantId]);
    const usage = await q(
      `select tier::text, count(*)::bigint events from citadel.siem_event
        where tenant_id=$1 group by tier`, [ctx.tenantId]);
    return { data: rows, active_holds: holds, usage_by_tier: usage };
  });

  route('PUT', '/v1/siem/retention', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'siem.retention.write');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'siem.retention.write', body, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Changing retention affects contractual commitments and requires a second approver.' };

    const rows = await q(
      `insert into citadel.siem_retention
         (tenant_id, source_id, hot_days, warm_days, cold_days, archive_target)
       values ($1,$2,coalesce($3,90),coalesce($4,275),coalesce($5,2555),$6)
       on conflict (tenant_id, source_id) do update
         set hot_days=excluded.hot_days, warm_days=excluded.warm_days,
             cold_days=excluded.cold_days, archive_target=excluded.archive_target
       returning *`,
      [ctx.tenantId, body.source_id ?? null, body.hot_days, body.warm_days,
       body.cold_days, body.archive_target ?? null]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'siem', action: 'siem.retention_changed',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'retention', id: rows[0].id },
      data: { hot_days: rows[0].hot_days, cold_days: rows[0].cold_days } });
    return rows[0];
  });

  /** SIM-BR-06: a hold beats retention, and holds are critical to apply. */
  route('POST', '/v1/siem/legal-hold', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'siem.legalhold');
    if (!body.reason) throw new HttpError(400, 'validation_error', 'reason is required');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'siem.legalhold', body, body.reason);
    if (approval) return { __status: 202, queued_for_approval: approval };

    const rows = await q(
      `insert into citadel.legal_hold
         (tenant_id, scope_kind, scope_id, query, reason, authorised_by)
       values ($1,coalesce($2,'tenant'),$3,$4,$5,$6) returning *`,
      [ctx.tenantId, body.scope_kind ?? null, body.scope_id ?? null,
       body.query ?? null, body.reason, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'siem', action: 'siem.legalhold_applied',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'legal_hold', id: rows[0].id },
      data: { scope: rows[0].scope_kind, reason: body.reason,
              overrides_retention: true } });
    return rows[0];
  });

  /** Retention expiry refuses to run while a hold is in force. */
  route('POST', '/v1/siem/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'siem.retention.write');
    const held = await q(`select citadel.siem_under_hold($1) h`, [ctx.tenantId]);
    const rows = await q(`select * from citadel.siem_expire($1)`, [ctx.tenantId]);
    const skipped = rows.some(r => /legal hold/.test(r.out_action));
    if (skipped) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'siem', action: 'siem.expiry_skipped',
        outcome: 'blocked', severity: 'notice', actor: actorOf(ctx),
        data: { reason: 'legal hold in force' }, durable: true });
    }
    return { under_legal_hold: held[0].h, skipped, results: rows };
  });

  route('POST', '/v1/siem/tier-migrate', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'siem.retention.write');
    const rows = await q(`select * from citadel.siem_tier_migrate($1)`, [ctx.tenantId]);
    return { migrations: rows };
  });
}
