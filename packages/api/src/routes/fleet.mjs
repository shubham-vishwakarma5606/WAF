import { emit, actorOf } from '../lib/audit.mjs';

/**
 * Agent Fleet — inventory of every machine running the CITADEL agent.
 *
 * This is the "which machines have we actually got?" question, which is
 * distinct from "are they protected?" (that is /v1/endpoints, which reads the
 * protection view). Keeping them apart matters: the protection view inner
 * joined endpoint_state and silently dropped freshly enrolled hosts. The fleet
 * view left joins, so it cannot.
 *
 * Business rules enforced here:
 *   FLT-BR-01  a host appears the moment it enrols, before it reports posture
 *   FLT-BR-02  connectivity is derived from heartbeat age, never trusted from
 *              a stored column — "healthy 3 days ago" is not healthy
 *   FLT-BR-03  retiring a host is critical and four-eyes; it revokes an agent
 *   FLT-BR-04  retirement is soft — the audit trail and the host row survive
 */
export function registerFleet({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* literal segments register before the ':id' pattern */

  route('GET', '/v1/fleet/summary', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'fleet.view');
    const rows = await q(`select * from citadel.agent_fleet_summary($1)`, [ctx.tenantId]);
    return rows[0];
  });

  /**
   * Agent version spread. Two machines on 4.1.9 when everything else is on
   * 4.2.1 is an upgrade backlog, and it is invisible in a flat list.
   */
  route('GET', '/v1/fleet/versions', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'fleet.view');
    const rows = await q(
      `select coalesce(agent_version,'(unreported)') as agent_version,
              count(*)::int as hosts,
              count(*) filter (where connectivity = 'online')::int as online,
              array_agg(distinct os_family::text order by os_family::text) as platforms,
              min(enrolled_at) as first_seen
         from citadel.v_agent_fleet
        where tenant_id = $1
        group by 1
        order by 2 desc, 1`,
      [ctx.tenantId]);
    return { data: rows, count: rows.length };
  });

  /**
   * The fleet list.
   *
   * Ordered by how much attention the machine needs, not alphabetically: a
   * console that sorts an at-risk host below a healthy one because of its
   * hostname is making the operator do the triage the product should do.
   */
  route('GET', '/v1/fleet', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'fleet.view');
    const rows = await q(
      `select * from citadel.v_agent_fleet
        where tenant_id = $1
          and ($2::text is null or os_family = $2::citadel.os_family)
          and ($3::text is null or connectivity = $3)
          and ($4::text is null or fleet_status = $4)
          and ($5::text is null or hostname ilike '%' || $5 || '%')
          and ($6::boolean is not true or not has_reported)
        order by
          case fleet_status
            when 'never_reported'  then 0
            when 'unreachable'     then 1
            when 'at_risk'         then 2
            when 'isolated'        then 3
            when 'awaiting_report' then 4
            when 'disabled'        then 5
            when 'stale'           then 6
            when 'degraded'        then 7
            else 8
          end,
          hostname
        limit $7`,
      [ctx.tenantId, query.os ?? null, query.connectivity ?? null,
       query.status ?? null, query.q ?? null, query.unreported === 'true',
       Math.min(Number(query.limit ?? 200), 500)]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/fleet/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'fleet.view');
    const rows = await q(
      `select * from citadel.v_agent_fleet where host_id = $1 and tenant_id = $2`,
      [params.id, ctx.tenantId]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'host');

    // What has this agent actually done? An inventory entry with no evidence
    // behind it is a claim, and this screen exists to check claims.
    const jobs = await q(
      `select id, operation, state, os_family, created_at, completed_at, last_error
         from citadel.provisioning_job
        where host_id = $1 order by created_at desc limit 10`, [params.id]);
    const tamper = await q(
      `select * from citadel.tamper_event where host_id = $1
        order by occurred_at desc limit 5`, [params.id]);
    const scans = await q(
      `select id, kind, state, started_at, completed_at, files_scanned, threats_found
         from citadel.scan_job where host_id = $1
        order by created_at desc limit 5`, [params.id]);
    // audit_event stores the target as JSONB, not a foreign key column — the
    // audit log is append-only and deliberately does not join to live rows.
    const events = await q(
      `select action, outcome, severity, ts as occurred_at
         from citadel.audit_event
        where tenant_id = $1 and target->>'id' = $2
        order by ts desc limit 15`, [ctx.tenantId, params.id]);

    return { ...rows[0], recent_jobs: jobs, recent_tamper: tamper,
             recent_scans: scans, recent_events: events };
  });

  /**
   * FLT-BR-03 / FLT-BR-04. Retire a host.
   *
   * Critical and four-eyes: this revokes an agent's ability to report, and an
   * attacker who can retire hosts can blind the fleet one machine at a time.
   *
   * Soft on purpose. The host row and every audit event survive — a machine
   * that was compromised and then decommissioned is exactly the one an
   * investigator comes looking for six months later.
   */
  route('POST', '/v1/fleet/:id/retire', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'fleet.retire');
    if (!body?.justification)
      throw new HttpError(400, 'validation_error', 'justification is required');

    const host = await q(
      `select id, hostname, os_family, state from citadel.host
        where id = $1 and tenant_id = $2`, [params.id, ctx.tenantId]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');
    if (host[0].state === 'offline' && body.force !== true)
      throw new HttpError(409, 'conflict', 'host is already retired');

    const approval = await requireApprovalIfCritical(
      q, ctx, 'fleet.retire',
      { host_id: params.id, hostname: host[0].hostname },
      body.justification, body.approval_id);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Retiring a host revokes its agent and requires a second approver.' };

    await q(`update citadel.host set state='offline' where id=$1`, [params.id]);
    await q(`update citadel.endpoint_state set state='disabled', updated_at=now()
              where host_id=$1`, [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'infra', action: 'fleet.host_retired',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'host', id: params.id, name: host[0].hostname },
      data: { justification: body.justification, os_family: host[0].os_family },
      durable: true
    });

    return { ok: true, host_id: params.id, hostname: host[0].hostname,
             state: 'offline',
             note: 'Soft retirement — the host record and its audit history are preserved.' };
  });
}
