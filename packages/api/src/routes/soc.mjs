import { emit, actorOf } from '../lib/audit.mjs';

/**
 * SOC Operations routes — cases, SLA, handover, escalation, workload.
 *
 *   SOC-BR-01  exactly one accountable owner at all times
 *   SOC-BR-02  the SLA clock starts at creation
 *   SOC-BR-03  handover requires explicit acceptance
 *   SOC-BR-04  escalation is per severity and never one person
 *   SOC-BR-05  notes are append-only
 */
export function registerSoc({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ───────────────────────────────────────────────────────────── cases ─── */

  route('GET', '/v1/soc/cases', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    const mine = query.mine === 'true';
    const rows = await q(
      `select * from citadel.v_soc_case
        where tenant_id=$1
          and ($2::text is null or state = $2::citadel.case_state)
          and ($3::text is null or severity = $3)
          and ($4::uuid is null or owner_id = $4::uuid)
          and ($5::boolean is false or state not in ('closed','resolved'))
        order by case severity when 'critical' then 0 when 'high' then 1
                               when 'medium' then 2 else 3 end,
                 resolve_due_at nulls last
        limit $6`,
      [ctx.tenantId, query.state ?? null, query.severity ?? null,
       mine ? ctx.principalId : (query.owner ?? null),
       query.open !== 'false', Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/soc/cases/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    const c = await q(`select * from citadel.v_soc_case where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!c.length) throw new HttpError(404, 'not_found', 'case');

    const notes = await q(
      `select n.*, p.display_name as author
         from citadel.soc_case_note n
         left join citadel.principal p on p.id=n.author_id
        where n.case_id=$1 order by n.created_at`, [params.id]);
    const events = await q(
      `select e.*, p.display_name as actor
         from citadel.soc_case_event e
         left join citadel.principal p on p.id=e.actor_id
        where e.case_id=$1 order by e.at`, [params.id]);
    const risk = await q(
      `select * from citadel.soc_sla_risk($1) where case_id=$2`,
      [ctx.tenantId, params.id]);

    return { ...c[0], notes, timeline: events, sla: risk[0] ?? null };
  });

  route('POST', '/v1/soc/cases', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    if (!body.title) throw new HttpError(400, 'validation_error', 'title is required');
    const sev = body.severity ?? 'medium';
    if (!['low', 'medium', 'high', 'critical'].includes(sev))
      throw new HttpError(400, 'validation_error', 'severity must be low, medium, high or critical');

    const r = await q(`select * from citadel.soc_open_case($1,$2,$3,$4,$5,$6,$7)`,
      [ctx.tenantId, body.title, sev, body.source ?? 'manual',
       body.incident_id ?? null, body.owner_id ?? null, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.case_created',
      actor: actorOf(ctx),
      target: { kind: 'soc_case', id: r[0].out_case, name: r[0].out_reference },
      data: { severity: sev, source: body.source ?? 'manual',
              // SOC-BR-02 made explicit in the record
              sla_clock_started: 'creation',
              ack_due_at: r[0].out_ack_due, resolve_due_at: r[0].out_resolve_due,
              auto_assigned: r[0].out_auto_assigned } });

    return { case_id: r[0].out_case, reference: r[0].out_reference,
             ack_due_at: r[0].out_ack_due, resolve_due_at: r[0].out_resolve_due,
             auto_assigned: r[0].out_auto_assigned };
  });

  /** SOC-BR-01: assignment moves ownership; it never clears it. */
  route('POST', '/v1/soc/cases/:id/assign', async ({ q, ctx, params, body }) => {
    const target = body.owner_id ?? (body.take ? ctx.principalId : null);
    if (!target)
      throw new HttpError(400, 'validation_error',
        'owner_id is required, or set take:true to take ownership');
    await requirePerm(q, ctx,
      target === ctx.principalId ? 'soc.case.own' : 'soc.case.assign');

    const before = await q(`select owner_id, reference from citadel.soc_case
                             where id=$1 and tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!before.length) throw new HttpError(404, 'not_found', 'case');

    const p = await q(`select id from citadel.principal where id=$1 and tenant_id=$2`,
      [target, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'principal');

    const upd = await q(
      `update citadel.soc_case
          set owner_id=$2, owner_since=now(),
              state = case when state='new' then 'assigned'::citadel.case_state else state end,
              first_touch_at = coalesce(first_touch_at, now())
        where id=$1 and tenant_id=$3 returning *`,
      [params.id, target, ctx.tenantId]);

    await q(`insert into citadel.soc_case_event
               (case_id, tenant_id, kind, from_value, to_value, actor_id)
             values ($1,$2,'assigned',$3,$4,$5)`,
      [params.id, ctx.tenantId, before[0].owner_id, target, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.case_assigned',
      actor: actorOf(ctx),
      target: { kind: 'soc_case', id: params.id, name: before[0].reference },
      data: { from: before[0].owner_id, to: target } });
    return upd[0];
  });

  route('POST', '/v1/soc/cases/:id/ack', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'soc.case.own');
    const upd = await q(
      `update citadel.soc_case
          set acked_at = coalesce(acked_at, now()),
              first_touch_at = coalesce(first_touch_at, now()),
              state = case when state='new' then 'assigned'::citadel.case_state
                           when state='assigned' then 'investigating'::citadel.case_state
                           else state end
        where id=$1 and tenant_id=$2 returning *`, [params.id, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'case');
    return { reference: upd[0].reference, acked_at: upd[0].acked_at,
             state: upd[0].state, breach_ack: upd[0].breach_ack };
  });

  /** SOC-BR-05: notes append. A correction is a new note pointing at the old. */
  route('POST', '/v1/soc/cases/:id/notes', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    if (!body.body) throw new HttpError(400, 'validation_error', 'body is required');

    const c = await q(`select reference from citadel.soc_case where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!c.length) throw new HttpError(404, 'not_found', 'case');

    const kind = body.corrects ? 'correction' : (body.kind ?? 'note');
    if (body.corrects) {
      const o = await q(`select id from citadel.soc_case_note
                          where id=$1 and case_id=$2`, [body.corrects, params.id]);
      if (!o.length) throw new HttpError(404, 'not_found', 'note being corrected');
    }

    const rows = await q(
      `insert into citadel.soc_case_note (case_id, tenant_id, author_id, body, kind, corrects_id)
       values ($1,$2,$3,$4,$5,$6) returning *`,
      [params.id, ctx.tenantId, ctx.principalId, body.body, kind, body.corrects ?? null]);

    await q(`update citadel.soc_case set first_touch_at = coalesce(first_touch_at, now())
              where id=$1`, [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.case_note_added',
      actor: actorOf(ctx),
      target: { kind: 'soc_case', id: params.id, name: c[0].reference },
      data: { note_id: rows[0].id, kind, corrects: body.corrects ?? null,
              original_preserved: true } });
    return rows[0];
  });

  /** SOC-BR-04 / AC-05: escalation walks tiers, and a tier is never one person. */
  route('POST', '/v1/soc/cases/:id/escalate', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soc.case.assign');
    const c = await q(`select * from citadel.soc_case where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!c.length) throw new HttpError(404, 'not_found', 'case');

    const nextTier = (c[0].escalation_tier ?? 0) + 1;
    const esc = await q(
      `select * from citadel.soc_escalation
        where tenant_id=$1 and severity=$2 and tier=$3`,
      [ctx.tenantId, c[0].severity, nextTier]);
    if (!esc.length)
      throw new HttpError(409, 'conflict',
        `no tier ${nextTier} defined for ${c[0].severity}; this is the top of the matrix`);

    const members = parsePgArray(esc[0].members);
    const upd = await q(
      `update citadel.soc_case set escalation_tier=$2, state='escalated'
        where id=$1 returning *`, [params.id, nextTier]);

    await q(`insert into citadel.soc_case_event
               (case_id, tenant_id, kind, from_value, to_value, actor_id)
             values ($1,$2,'escalated',$3,$4,$5)`,
      [params.id, ctx.tenantId, String(c[0].escalation_tier), String(nextTier),
       ctx.principalId]);
    await q(`insert into citadel.soc_case_note (case_id, tenant_id, author_id, body, kind)
             values ($1,$2,$3,$4,'escalation')`,
      [params.id, ctx.tenantId, ctx.principalId,
       body.reason ?? `Escalated to tier ${nextTier}`]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.case_escalated',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'soc_case', id: params.id, name: c[0].reference },
      data: { tier: nextTier, notified: members, channel: esc[0].channel,
              ack_minutes: esc[0].ack_minutes,
              // SOC-BR-04 evidence
              single_point_of_failure: members.length < 2 } });

    return { reference: c[0].reference, tier: nextTier,
             notified: members, channel: esc[0].channel,
             ack_deadline_minutes: esc[0].ack_minutes, state: upd[0].state };
  });

  /** SOC-E-005: a close without a disposition is refused. */
  route('POST', '/v1/soc/cases/:id/close', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soc.case.close');
    const valid = ['true_positive', 'false_positive', 'benign', 'duplicate', 'no_action'];
    if (!body.disposition)
      throw new HttpError(400, 'validation_error',
        `disposition is required: ${valid.join(', ')}`);
    if (!valid.includes(body.disposition))
      throw new HttpError(400, 'validation_error',
        `disposition must be one of ${valid.join(', ')}`);

    const upd = await q(
      `update citadel.soc_case
          set state='closed', disposition=$2, resolved_at=coalesce(resolved_at, now()),
              closed_at=now()
        where id=$1 and tenant_id=$3 and state <> 'closed' returning *`,
      [params.id, body.disposition, ctx.tenantId]);
    if (!upd.length)
      throw new HttpError(409, 'conflict', 'case not found or already closed');

    if (body.note) {
      await q(`insert into citadel.soc_case_note (case_id, tenant_id, author_id, body, kind)
               values ($1,$2,$3,$4,'note')`,
        [params.id, ctx.tenantId, ctx.principalId, body.note]);
    }
    await q(`insert into citadel.soc_case_event
               (case_id, tenant_id, kind, to_value, actor_id)
             values ($1,$2,'closed',$3,$4)`,
      [params.id, ctx.tenantId, body.disposition, ctx.principalId]);

    const breached = upd[0].breach_resolve
      || (upd[0].resolve_due_at && new Date(upd[0].closed_at) > new Date(upd[0].resolve_due_at));

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.case_closed',
      actor: actorOf(ctx),
      target: { kind: 'soc_case', id: params.id, name: upd[0].reference },
      data: { disposition: body.disposition, sla_breached: breached,
              severity: upd[0].severity } });

    return { ...upd[0], sla_breached: breached };
  });

  /* ─────────────────────────────────────────────────────────── the SLA ─── */

  route('GET', '/v1/soc/sla', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    const defs = await q(`select * from citadel.soc_sla where tenant_id=$1
                           order by case severity when 'critical' then 0
                             when 'high' then 1 when 'medium' then 2 else 3 end`,
      [ctx.tenantId]);
    const risk = await q(`select * from citadel.soc_sla_risk($1)`, [ctx.tenantId]);
    const attainment = await q(
      `select severity,
              count(*)::int closed,
              count(*) filter (where not breach_resolve)::int within_sla,
              case when count(*)=0 then null else
                round(100.0 * count(*) filter (where not breach_resolve) / count(*), 1)
              end as attainment_pct
         from citadel.soc_case
        where tenant_id=$1 and state='closed' group by severity`, [ctx.tenantId]);
    return {
      definitions: defs, attainment,
      // SOC-AC-03: the warning list, before anything breaches
      at_risk: risk.filter(r => r.risk === 'at_risk'),
      breached: risk.filter(r => r.risk === 'breached'),
      on_track: risk.filter(r => r.risk === 'on_track').length
    };
  });

  route('PUT', '/v1/soc/sla', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soc.sla.write');
    if (!body.severity || !body.ack_minutes || !body.resolve_minutes)
      throw new HttpError(400, 'validation_error',
        'severity, ack_minutes and resolve_minutes are required');
    if (body.resolve_minutes <= body.ack_minutes)
      throw new HttpError(400, 'validation_error',
        'resolve_minutes must exceed ack_minutes');

    const rows = await q(
      `insert into citadel.soc_sla
         (tenant_id, severity, ack_minutes, resolve_minutes, warn_at_pct, updated_by)
       values ($1,$2,$3,$4,coalesce($5,80),$6)
       on conflict (tenant_id, severity) do update
         set ack_minutes=excluded.ack_minutes,
             resolve_minutes=excluded.resolve_minutes,
             warn_at_pct=excluded.warn_at_pct,
             updated_by=excluded.updated_by, updated_at=now()
       returning *`,
      [ctx.tenantId, body.severity, body.ack_minutes, body.resolve_minutes,
       body.warn_at_pct, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.sla_changed',
      actor: actorOf(ctx), target: { kind: 'soc_sla', name: body.severity },
      data: rows[0] });
    return {
      ...rows[0],
      note: 'Existing cases keep the deadlines computed when they were opened.'
    };
  });

  /** Runs the sweep and emits the warnings. Scheduled in production. */
  route('POST', '/v1/soc/sla/sweep', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    const before = await q(`select * from citadel.soc_sla_risk($1)`, [ctx.tenantId]);
    const s = await q(`select * from citadel.soc_sla_sweep($1)`, [ctx.tenantId]);

    for (const r of before.filter(x => x.risk === 'at_risk')) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'soc', action: 'soc.sla_warning',
        severity: 'warning', actor: actorOf(ctx),
        target: { kind: 'soc_case', id: r.case_id, name: r.reference },
        data: { consumed_pct: r.resolve_pct, minutes_remaining: r.minutes_remaining,
                owner_id: r.owner_id } });
    }
    for (const r of before.filter(x => x.risk === 'breached')) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'soc', action: 'soc.sla_breached',
        severity: 'critical', outcome: 'failure', actor: actorOf(ctx),
        target: { kind: 'soc_case', id: r.case_id, name: r.reference },
        data: { severity: r.severity, owner_id: r.owner_id,
                overdue_minutes: r.minutes_remaining } });
    }
    return { ack_breaches: s[0].out_warned, resolve_breaches: s[0].out_breached,
             warned: before.filter(x => x.risk === 'at_risk').length,
             breached: before.filter(x => x.risk === 'breached').length };
  });

  /* ──────────────────────────────────────────────────────────── shifts ─── */

  route('GET', '/v1/soc/shifts', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    const rows = await q(`select * from citadel.soc_shift where tenant_id=$1
                           order by starts_at desc limit 20`, [ctx.tenantId]);
    return { data: rows };
  });

  route('GET', '/v1/soc/handover', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soc.handover');
    const rows = await q(
      `select h.*, f.name as from_shift, t.name as to_shift,
              pf.display_name as from_user, pt.display_name as to_user,
              (h.expires_at < now()) as overdue
         from citadel.soc_handover h
         left join citadel.soc_shift f on f.id=h.from_shift_id
         left join citadel.soc_shift t on t.id=h.to_shift_id
         left join citadel.principal pf on pf.id=h.from_user_id
         left join citadel.principal pt on pt.id=h.to_user_id
        where h.tenant_id=$1 order by h.offered_at desc limit 20`, [ctx.tenantId]);
    return { data: rows, pending: rows.filter(r => r.state === 'offered').length };
  });

  route('POST', '/v1/soc/handover', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soc.handover');
    if (!body.summary)
      throw new HttpError(400, 'validation_error',
        'summary is required — a handover with no context is not a handover');
    if (!body.to_user_id && !body.to_shift_id)
      throw new HttpError(400, 'validation_error',
        'to_user_id or to_shift_id is required');

    const cases = body.case_ids ?? (await q(
      `select id from citadel.soc_case
        where tenant_id=$1 and owner_id=$2 and state not in ('closed','resolved')`,
      [ctx.tenantId, ctx.principalId])).map(r => r.id);

    const rows = await q(
      `insert into citadel.soc_handover
         (tenant_id, from_shift_id, to_shift_id, from_user_id, to_user_id,
          summary, case_ids, expires_at)
       values ($1,$2,$3,$4,$5,$6,$7::uuid[], now() + ($8 || ' minutes')::interval)
       returning *`,
      [ctx.tenantId, body.from_shift_id ?? null, body.to_shift_id ?? null,
       ctx.principalId, body.to_user_id ?? null, body.summary,
       '{' + cases.join(',') + '}', String(body.expires_minutes ?? 120)]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.handover_initiated',
      actor: actorOf(ctx), target: { kind: 'soc_handover', id: rows[0].id },
      data: { cases: cases.length, to_user: body.to_user_id ?? null,
              // SOC-AC-02
              accountability_transferred: false,
              expires_at: rows[0].expires_at } });

    return { ...rows[0], case_count: cases.length,
             accountability: 'remains with the outgoing owner until accepted' };
  });

  /** SOC-BR-03: acceptance is the moment ownership moves. */
  route('POST', '/v1/soc/handover/:id/accept', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soc.handover');
    const h = await q(`select * from citadel.soc_handover where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!h.length) throw new HttpError(404, 'not_found', 'handover');
    if (h[0].state !== 'offered')
      throw new HttpError(409, 'conflict', `handover is already ${h[0].state}`);
    if (new Date(h[0].expires_at) < new Date())
      throw new HttpError(409, 'handover_unaccepted',
        'this handover expired; accountability stayed with the outgoing owner');
    if (h[0].from_user_id === ctx.principalId)
      throw new HttpError(403, 'forbidden', 'a handover cannot be accepted by its author');

    if (body.accept === false) {
      await q(`update citadel.soc_handover
                  set state='rejected', rejected_reason=$2 where id=$1`,
        [params.id, body.reason ?? 'no reason given']);
      await emit(q, {
        tenantId: ctx.tenantId, category: 'soc', action: 'soc.handover_rejected',
        severity: 'warning', actor: actorOf(ctx),
        target: { kind: 'soc_handover', id: params.id },
        data: { reason: body.reason ?? null, accountability_transferred: false } });
      return { state: 'rejected',
               accountability: 'remains with the outgoing owner' };
    }

    const cases = parsePgArray(h[0].case_ids);
    let moved = 0;
    for (const cid of cases) {
      const r = await q(
        `update citadel.soc_case set owner_id=$2, owner_since=now()
          where id=$1 and tenant_id=$3 and state not in ('closed','resolved')
          returning id`, [cid, ctx.principalId, ctx.tenantId]);
      if (r.length) {
        moved++;
        await q(`insert into citadel.soc_case_event
                   (case_id, tenant_id, kind, from_value, to_value, actor_id)
                 values ($1,$2,'handover',$3,$4,$5)`,
          [cid, ctx.tenantId, h[0].from_user_id, ctx.principalId, ctx.principalId]);
        await q(`insert into citadel.soc_case_note
                   (case_id, tenant_id, author_id, body, kind)
                 values ($1,$2,$3,$4,'handover')`,
          [cid, ctx.tenantId, ctx.principalId,
           `Accepted at handover. Outgoing summary: ${h[0].summary}`]);
      }
    }

    const upd = await q(
      `update citadel.soc_handover
          set state='accepted', accepted_at=now(), accepted_by=$2
        where id=$1 returning *`, [params.id, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.handover_accepted',
      actor: actorOf(ctx), target: { kind: 'soc_handover', id: params.id },
      data: { cases_transferred: moved, from: h[0].from_user_id,
              accountability_transferred: true } });

    return { ...upd[0], cases_transferred: moved };
  });

  route('POST', '/v1/soc/handover/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soc.handover');
    const r = await q(`select citadel.soc_expire_handovers($1) n`, [ctx.tenantId]);
    if (r[0].n > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'soc', action: 'soc.handover_expired',
        severity: 'warning', actor: actorOf(ctx),
        data: { expired: r[0].n, accountability_transferred: false } });
    }
    return { expired: r[0].n,
             accountability: 'remains with each outgoing owner' };
  });

  route('GET', '/v1/soc/team', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    const w = await q(`select * from citadel.soc_workload($1)`, [ctx.tenantId]);
    const esc = await q(`select * from citadel.soc_escalation where tenant_id=$1
                          order by severity, tier`, [ctx.tenantId]);
    const unowned = w.filter(r => r.owner_id === null);
    return {
      workload: w.filter(r => r.owner_id !== null),
      unowned_cases: unowned.length ? Number(unowned[0].open_cases) : 0,
      escalation_matrix: esc.map(e => ({
        ...e, members: parsePgArray(e.members),
        single_point_of_failure: parsePgArray(e.members).length < 2 })),
      balanced: isBalanced(w.filter(r => r.owner_id !== null))
    };
  });
}

/** PG arrays arrive over the wire as '{a,b}' on one driver and as [] on another. */
function parsePgArray(v) {
  if (Array.isArray(v)) return v;
  if (typeof v !== 'string') return [];
  const inner = v.replace(/^\{|\}$/g, '');
  return inner ? inner.split(',').map(s => s.replace(/^"|"$/g, '')) : [];
}

/** A crude but honest measure: nobody carries more than twice the median. */
function isBalanced(rows) {
  if (rows.length < 2) return true;
  const counts = rows.map(r => Number(r.open_cases)).sort((a, b) => a - b);
  const median = counts[Math.floor(counts.length / 2)];
  return counts[counts.length - 1] <= Math.max(2, median * 2);
}
