import { emit, actorOf } from '../lib/audit.mjs';

export function registerAudit({ route, requirePerm, HttpError }) {

  route('GET', '/v1/audit/events', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'audit.read');
    const rows = await q(
      `select seq, id, ts, category, action, outcome, severity, actor, target,
              source, policy, data, prev_hash, hash
         from citadel.audit_event
        where tenant_id=$1
          and ($2::text is null or category=$2)
          and ($3::text is null or action like $3||'%')
          and ($4::timestamptz is null or ts >= $4::timestamptz)
        order by seq desc limit $5`,
      [ctx.tenantId, query.category ?? null, query.action ?? null,
       query.from ?? null, Number(query.limit ?? 100)]);
    // reading the audit log is itself an audited act
    await emit(q, { tenantId: ctx.tenantId, category: 'audit', action: 'audit.viewed',
      actor: actorOf(ctx), target: { kind: 'audit_log' },
      data: { filters: query, returned: rows.length }, durable: true });
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/audit/verify', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'audit.read');
    const rows = await q(`select * from citadel.audit_verify($1,$2)`,
      [ctx.tenantId, Number(query.from ?? 1)]);
    const r = rows[0];
    await emit(q, { tenantId: ctx.tenantId, category: 'audit',
      action: r.ok ? 'audit.chain_verified' : 'audit.chain_broken',
      outcome: r.ok ? 'success' : 'failure',
      severity: r.ok ? 'info' : 'critical', actor: actorOf(ctx), data: r });
    return r;
  });

  route('POST', '/v1/audit/anchor', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'audit.export');
    const range = await q(
      `select min(seq) lo, max(seq) hi, count(*)::int n from citadel.audit_event
        where tenant_id=$1`, [ctx.tenantId]);
    if (!range[0].hi) throw new HttpError(400, 'nothing_to_anchor', 'no events');
    const tip = await q(`select hash from citadel.audit_event
                          where tenant_id=$1 order by seq desc limit 1`, [ctx.tenantId]);
    const ins = await q(
      `insert into citadel.audit_anchor
         (tenant_id, sequence_start, sequence_end, chain_hash, event_count)
       values ($1,$2,$3,$4,$5) returning *`,
      [ctx.tenantId, range[0].lo, range[0].hi, tip[0].hash, range[0].n]);
    return ins[0];
  });

  route('GET', '/v1/audit/anchors', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'audit.read');
    const rows = await q(`select * from citadel.audit_anchor where tenant_id=$1
                           order by signed_at desc limit 50`, [ctx.tenantId]);
    return { data: rows };
  });
}
