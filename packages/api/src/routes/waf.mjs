import { emit, actorOf } from '../lib/audit.mjs';

/**
 * Web Application Firewall routes.
 *
 *   WAF-BR-01  detect-only before enforce, always
 *   WAF-BR-02  a block names the rule that blocked it
 *   WAF-BR-03  rate limits key on identity where identity exists
 *   WAF-BR-04  virtual patches expire
 */
export function registerWaf({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ───────────────────────────────────────────────────── applications ─── */

  route('GET', '/v1/waf/applications', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'waf.view');
    const rows = await q(
      `select a.*,
              case when a.requests_total = 0 then null
                   else round(100.0*a.blocked_total/a.requests_total, 3) end block_rate_pct,
              (select count(*) from citadel.waf_virtual_patch v
                where v.application_id = a.id and v.expired_at is null
                  and v.removed_at is null) as active_patches
         from citadel.waf_application a
        where a.tenant_id=$1 order by a.name`, [ctx.tenantId]);
    return {
      data: rows, count: rows.length,
      learning: rows.filter(r => r.mode === 'detect').length,
      enforcing: rows.filter(r => r.mode === 'enforce').length,
      // WAF-AC-04 is a claim; show the measurement behind it
      latency_ok: rows.every(r => r.latency_p95_ms === null
                                || Number(r.latency_p95_ms) < 10)
    };
  });

  route('POST', '/v1/waf/applications', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'waf.rule.write');
    if (!body.name || !body.hostname || !body.upstream)
      throw new HttpError(400, 'validation_error',
        'name, hostname and upstream are required');
    // WAF-BR-01 structurally: a new application cannot start in enforce
    if (body.mode === 'enforce')
      throw new HttpError(400, 'validation_error',
        'a new application starts in detect. Learn its traffic first, then '
        + 'promote it — a WAF that blocks on day one gets switched off by day three.');

    const rows = await q(
      `insert into citadel.waf_application
         (tenant_id, name, hostname, upstream, mode, paranoia_level, created_by)
       values ($1,$2,$3,$4,'detect',coalesce($5,1),$6) returning *`,
      [ctx.tenantId, body.name, body.hostname, body.upstream,
       body.paranoia_level, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'waf', action: 'waf.application_added',
      actor: actorOf(ctx),
      target: { kind: 'waf_application', id: rows[0].id, name: body.name },
      data: { hostname: body.hostname, mode: 'detect' } });
    return { ...rows[0],
      note: 'Started in detect mode. Review would-block events before enforcing.' };
  });

  /** Promotion to enforce is critical: it is the moment traffic starts dying. */
  route('POST', '/v1/waf/applications/:id/mode', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'waf.mode.enforce');

    const a = await q(`select * from citadel.waf_application
                        where id=$1 and tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!a.length) throw new HttpError(404, 'not_found', 'application');
    const want = body.mode;
    if (!['off', 'detect', 'enforce'].includes(want))
      throw new HttpError(400, 'validation_error', 'mode must be off, detect or enforce');

    // Refuse to enforce blind. Checked BEFORE four-eyes — asking a colleague to
    // approve a change we will reject anyway wastes their attention.
    if (want === 'enforce' && a[0].mode === 'detect') {
      const seen = await q(
        `select count(*)::int n from citadel.waf_event
          where application_id=$1 and occurred_at > now() - interval '7 days'`,
        [params.id]);
      if (seen[0].n === 0)
        throw new HttpError(409, 'no_baseline',
          'this application has produced no events in detect mode. Enforcing now '
          + 'would be guessing at its false-positive profile — leave it learning first.');
    }

    if (want === 'enforce') {
      const approval = await requireApprovalIfCritical(
        q, ctx, 'waf.mode.enforce', { application_id: params.id, mode: want },
        body.justification, body.approval_id);
      if (approval) return { __status: 202, queued_for_approval: approval,
        message: 'Switching to enforce starts blocking live traffic and requires a second approver.' };
    }

    const upd = await q(
      `update citadel.waf_application set mode=$2::citadel.waf_mode
        where id=$1 returning *`, [params.id, want]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'waf', action: 'waf.mode_changed',
      severity: want === 'enforce' ? 'warning' : 'notice', actor: actorOf(ctx),
      target: { kind: 'waf_application', id: params.id, name: a[0].name },
      data: { from: a[0].mode, to: want,
              would_blocks_seen: a[0].would_block_total } });
    return upd[0];
  });

  /* ─────────────────────────────────────────────────────────── rules ──── */

  route('GET', '/v1/waf/rules', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'waf.view');
    const rows = await q(
      `select r.*, s.name as ruleset_name, s.owasp as ruleset_owasp
         from citadel.waf_rule r
         left join citadel.waf_ruleset s on s.key = r.ruleset_key
        where (r.tenant_id is null or r.tenant_id=$1)
          and ($2::text is null or r.ruleset_key = $2)
        order by case r.severity when 'critical' then 0 when 'high' then 1
                                 when 'medium' then 2 else 3 end, r.rule_ref`,
      [ctx.tenantId, query.ruleset ?? null]);
    const sets = await q(`select * from citadel.waf_ruleset order by key`);
    return {
      data: rows, count: rows.length, rulesets: sets,
      // the ratio that says whether this deployment is still learning
      detect: rows.filter(r => r.mode === 'detect').length,
      enforcing: rows.filter(r => r.mode === 'enforce').length
    };
  });

  route('POST', '/v1/waf/rules', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'waf.rule.write');
    if (!body.name || !body.pattern || !body.target)
      throw new HttpError(400, 'validation_error',
        'name, pattern and target are required');

    // WAF-E-003: reject an uncompilable pattern at save, with the error
    if ((body.match_kind ?? 'regex') === 'regex') {
      const ok = await q(`select citadel.waf_regex_valid($1) v`, [body.pattern])
        .catch(() => [{ v: null }]);
      if (ok[0].v === false)
        throw new HttpError(400, 'rule_compile_error',
          `the pattern is not a valid regular expression: ${body.pattern}`);
    }

    const ref = body.rule_ref
      ?? `CUST-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;

    const rows = await q(
      `insert into citadel.waf_rule
         (tenant_id, ruleset_key, rule_ref, kind, name, description, severity,
          owasp, target, pattern, match_kind, action, mode, created_by)
       values ($1,$2,$3,'custom',$4,$5,coalesce($6,'medium'),$7,$8,$9,
               coalesce($10,'regex'),coalesce($11,'block')::citadel.waf_action,
               'detect',$12)
       returning *`,
      [ctx.tenantId, body.ruleset_key ?? null, ref, body.name,
       body.description ?? null, body.severity, body.owasp ?? null,
       body.target, body.pattern, body.match_kind, body.action, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'waf', action: 'waf.rule_created',
      actor: actorOf(ctx),
      target: { kind: 'waf_rule', id: rows[0].id, name: body.name },
      data: { rule_ref: ref, severity: rows[0].severity, mode: 'detect' } });
    return { ...rows[0],
      note: 'Created in detect mode. Watch its would-block events before enforcing it.' };
  });

  route('POST', '/v1/waf/rules/:id/mode', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'waf.mode.enforce');
    const r = await q(`select * from citadel.waf_rule where id=$1
                        and (tenant_id is null or tenant_id=$2)`,
      [params.id, ctx.tenantId]);
    if (!r.length) throw new HttpError(404, 'not_found', 'rule');

    const want = body.mode;
    if (!['off', 'detect', 'enforce'].includes(want))
      throw new HttpError(400, 'validation_error', 'mode must be off, detect or enforce');

    if (want === 'enforce') {
      const approval = await requireApprovalIfCritical(
        q, ctx, 'waf.mode.enforce', { rule_id: params.id },
        body.justification, body.approval_id);
      if (approval) return { __status: 202, queued_for_approval: approval,
        message: 'Enforcing a rule starts blocking live traffic and requires a second approver.' };
    }

    // a managed rule is global; the tenant's promotion becomes a tenant copy
    let target = r[0];
    if (r[0].tenant_id === null) {
      const copy = await q(
        `insert into citadel.waf_rule
           (tenant_id, ruleset_key, rule_ref, kind, name, description, severity,
            owasp, target, pattern, match_kind, action, mode, created_by)
         select $1, ruleset_key, rule_ref, kind, name, description, severity,
                owasp, target, pattern, match_kind, action, $2::citadel.waf_mode, $3
           from citadel.waf_rule where id=$4
         on conflict (tenant_id, rule_ref) do update
           set mode = excluded.mode
         returning *`, [ctx.tenantId, want, ctx.principalId, params.id]);
      target = copy[0];
    } else {
      const upd = await q(`update citadel.waf_rule set mode=$2::citadel.waf_mode
                            where id=$1 returning *`, [params.id, want]);
      target = upd[0];
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'waf', action: 'waf.mode_changed',
      severity: want === 'enforce' ? 'warning' : 'notice', actor: actorOf(ctx),
      target: { kind: 'waf_rule', id: target.id, name: target.name },
      data: { rule_ref: target.rule_ref, from: r[0].mode, to: want } });
    return target;
  });

  /* ────────────────────────────────────────────────────── inspection ──── */

  /**
   * The data plane. A gateway calls this per request.
   *
   * WAF-BR-02: the response names the rule, so a 403 page can carry a
   * reference the user quotes to support and support can find in one query.
   */
  route('POST', '/v1/waf/inspect', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'waf.view');
    if (!body.application_id || !body.uri)
      throw new HttpError(400, 'validation_error',
        'application_id and uri are required');

    const t0 = Date.now();
    const hits = await q(
      `select * from citadel.waf_inspect($1,$2,$3,$4,$5::jsonb,$6::inet,$7,$8)`,
      [body.application_id, body.method ?? 'GET', body.uri, body.body ?? null,
       JSON.stringify(body.headers ?? {}), body.source_ip ?? null,
       body.principal_id ?? null, body.identity ?? null]);

    const matched = hits.filter(h => h.out_rule_ref);
    const blocking = matched.find(h => h.out_action === 'block');
    const decision = blocking ?? matched[0] ?? hits[0];
    const ms = Date.now() - t0;

    await q(
      `select citadel.waf_record($1,$2,$3,$4::citadel.waf_action,$5,$6,$7,$8,$9,
                                 $10,$11,$12::inet,$13,$14,$15::citadel.bot_class,$16)`,
      [body.application_id, body.method ?? 'GET', body.uri,
       decision.out_action, decision.out_rule, decision.out_rule_ref,
       decision.out_would_block, decision.out_matched_on,
       decision.out_matched_value, decision.out_severity, decision.out_owasp,
       body.source_ip ?? null, body.principal_id ?? null, body.identity ?? null,
       body.bot ?? 'human', ms]);

    if (decision.out_action === 'block') {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'waf', action: 'waf.request_blocked',
        severity: decision.out_severity === 'critical' ? 'warning' : 'info',
        outcome: 'blocked', actor: { kind: 'client', display_name: body.identity ?? null },
        target: { kind: 'url', name: body.uri },
        data: { rule_ref: decision.out_rule_ref, owasp: decision.out_owasp,
                matched_on: decision.out_matched_on } });
    } else if (decision.out_would_block) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'waf', action: 'waf.would_block',
        severity: 'notice', actor: { kind: 'client' },
        target: { kind: 'url', name: body.uri },
        data: { rule_ref: decision.out_rule_ref,
                note: 'detect mode — the request was allowed through' } });
    }

    return {
      action: decision.out_action,
      allowed: decision.out_action !== 'block',
      would_block: decision.out_would_block,
      // WAF-BR-02
      rule_ref: decision.out_rule_ref,
      rule_id: decision.out_rule,
      matched_on: decision.out_matched_on,
      matched_value: decision.out_matched_value,
      severity: decision.out_severity,
      owasp: decision.out_owasp,
      all_matches: matched.map(m => ({ rule_ref: m.out_rule_ref,
                                       severity: m.out_severity })),
      latency_ms: ms
    };
  });

  /* ─────────────────────────────────────────────────── rate limiting ──── */

  route('GET', '/v1/waf/rate-limits', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'waf.view');
    const rows = await q(
      `select l.*, a.name as application_name from citadel.waf_rate_limit l
         left join citadel.waf_application a on a.id = l.application_id
        where l.tenant_id=$1 order by l.name`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             // WAF-BR-03 made checkable
             identity_keyed: rows.filter(r => r.key_by !== 'ip').length,
             ip_keyed: rows.filter(r => r.key_by === 'ip').length };
  });

  route('POST', '/v1/waf/rate-limits/check', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'waf.view');
    if (!body.limit_id)
      throw new HttpError(400, 'validation_error', 'limit_id is required');

    const r = await q(
      `select * from citadel.waf_rate_check($1,$2,$3::inet,$4)`,
      [body.limit_id, body.identity ?? null, body.source_ip ?? null,
       body.api_key ?? null]);

    if (r[0].out_limited) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'waf', action: 'waf.rate_limited',
        severity: 'notice', outcome: 'blocked',
        actor: { kind: 'client', display_name: r[0].out_subject },
        data: { keyed_by: r[0].out_key_by, hits: r[0].out_hits,
                limit: r[0].out_limit } });
    }

    return {
      limited: r[0].out_limited,
      subject: r[0].out_subject,
      // an operator needs to know whether a person or an address was limited
      keyed_by: r[0].out_key_by,
      hits: r[0].out_hits, limit: r[0].out_limit,
      retry_after: r[0].out_retry_after,
      ...(r[0].out_limited ? { __status: 429 } : {})
    };
  });

  /* ─────────────────────────────────────────────── virtual patches ────── */

  route('GET', '/v1/waf/virtual-patches', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'waf.view');
    const rows = await q(
      `select v.*, a.name as application_name, p.display_name as owner_name,
              r.rule_ref, (v.expires_on - current_date) as days_remaining
         from citadel.waf_virtual_patch v
         left join citadel.waf_application a on a.id = v.application_id
         left join citadel.principal p on p.id = v.owner_id
         left join citadel.waf_rule r on r.id = v.rule_id
        where v.tenant_id=$1 and v.removed_at is null
        order by v.expires_on`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             active: rows.filter(r => !r.expired_at).length,
             expiring_within_7_days: rows.filter(r =>
               !r.expired_at && Number(r.days_remaining) <= 7).length };
  });

  route('POST', '/v1/waf/virtual-patches', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'waf.virtualpatch');
    // WAF-BR-04: all three, or it is not a patch
    if (!body.description)
      throw new HttpError(400, 'validation_error', 'description is required');
    if (!body.expires_on)
      throw new HttpError(400, 'validation_error',
        'expires_on is required — a virtual patch without an expiry is an '
        + 'undocumented permanent control, and the real fix never ships');
    if (!body.fix_reference)
      throw new HttpError(400, 'validation_error',
        'fix_reference is required — name the ticket tracking the real fix');

    let ruleId = body.rule_id ?? null;
    if (!ruleId && body.pattern) {
      const ref = `VP-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
      const nr = await q(
        `insert into citadel.waf_rule
           (tenant_id, rule_ref, kind, name, description, severity, target,
            pattern, match_kind, action, mode, created_by)
         values ($1,$2,'virtual_patch',$3,$4,'critical',
                 coalesce($5,'any'),$6,'regex','block','enforce',$7)
         returning id`,
        [ctx.tenantId, ref, `Virtual patch — ${body.description.slice(0, 60)}`,
         body.description, body.target, body.pattern, ctx.principalId]);
      ruleId = nr[0].id;
    }

    const rows = await q(
      `insert into citadel.waf_virtual_patch
         (tenant_id, application_id, rule_id, cve_id, description, expires_on,
          fix_reference, owner_id, created_by)
       values ($1,$2,$3,$4,$5,$6::date,$7,$8,$9) returning *`,
      [ctx.tenantId, body.application_id ?? null, ruleId, body.cve_id ?? null,
       body.description, body.expires_on, body.fix_reference,
       body.owner_id ?? ctx.principalId, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'waf', action: 'waf.virtual_patch_created',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'waf_virtual_patch', id: rows[0].id },
      data: { cve_id: body.cve_id ?? null, expires_on: body.expires_on,
              fix_reference: body.fix_reference } });
    return rows[0];
  });

  /** WAF-AC-03: expiry removes the protection and notifies the owner. */
  route('POST', '/v1/waf/virtual-patches/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'waf.virtualpatch');
    const due = await q(
      `select v.id, v.owner_id, v.description, v.fix_reference
         from citadel.waf_virtual_patch v
        where v.tenant_id=$1 and v.expired_at is null and v.removed_at is null
          and v.expires_on < current_date`, [ctx.tenantId]);

    const r = await q(`select * from citadel.waf_expire_patches($1)`, [ctx.tenantId]);

    for (const p of due) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'waf', action: 'waf.virtual_patch_expired',
        severity: 'warning', actor: actorOf(ctx),
        target: { kind: 'waf_virtual_patch', id: p.id },
        data: { owner_id: p.owner_id, fix_reference: p.fix_reference,
                protection_removed: true } });
    }
    return { expired: r[0].out_expired, rules_disabled: r[0].out_rules_disabled,
             owners_notified: due.length };
  });

  /* ─────────────────────────────────────────────────────────  events ──── */

  route('GET', '/v1/waf/events', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'waf.view');
    const rows = await q(
      `select * from citadel.v_waf_event
        where tenant_id=$1
          and ($2::text is null or action = $2::citadel.waf_action)
          and ($3::boolean is null or would_block = $3)
        order by occurred_at desc limit $4`,
      [ctx.tenantId, query.action ?? null,
       query.would_block === undefined ? null : query.would_block === 'true',
       Number(query.limit ?? 100)]);
    const byRule = await q(
      `select rule_ref, count(*)::int n,
              count(*) filter (where would_block)::int would_blocks
         from citadel.waf_event where tenant_id=$1 and rule_ref is not null
        group by rule_ref order by n desc limit 10`, [ctx.tenantId]);
    return { data: rows, count: rows.length, top_rules: byRule,
             blocked: rows.filter(r => r.action === 'block').length,
             would_block: rows.filter(r => r.would_block).length,
             // WAF-BR-02, provable rather than asserted
             all_blocks_name_a_rule:
               rows.filter(r => r.action === 'block').every(r => !!r.rule_ref) };
  });

  route('GET', '/v1/waf/rule-health', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'waf.view');
    const rows = await q(`select * from citadel.waf_rule_health($1,$2)`,
      [ctx.tenantId, Number(query.days ?? 7)]);
    return { data: rows, count: rows.length,
             // a rule with a high false-positive rate should not be promoted
             unsafe_to_enforce: rows.filter(r =>
               r.fp_rate !== null && Number(r.fp_rate) > 5).map(r => r.rule_ref) };
  });

  /** WAF-E-001: one-click exception, scoped and time-bounded. */
  route('POST', '/v1/waf/exceptions', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'waf.rule.write');
    if (!body.rule_id || !body.reason || !body.expires_on)
      throw new HttpError(400, 'validation_error',
        'rule_id, reason and expires_on are required');

    const rows = await q(
      `insert into citadel.waf_exception
         (tenant_id, rule_id, application_id, path_pattern, reason, owner_id, expires_on)
       values ($1,$2,$3,$4,$5,$6,$7::date) returning *`,
      [ctx.tenantId, body.rule_id, body.application_id ?? null,
       body.path_pattern ?? null, body.reason,
       body.owner_id ?? ctx.principalId, body.expires_on]);

    await q(`update citadel.waf_rule
                set false_positives = false_positives + 1 where id=$1`,
      [body.rule_id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'waf', action: 'waf.exception_created',
      actor: actorOf(ctx), target: { kind: 'waf_rule', id: body.rule_id },
      data: { reason: body.reason, expires_on: body.expires_on,
              path_pattern: body.path_pattern ?? null } });
    return rows[0];
  });
}
