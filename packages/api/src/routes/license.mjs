import { emit, actorOf } from '../lib/audit.mjs';
import crypto from 'node:crypto';

function genKey(edition) {
  const tag = { desktop:'DSKT', web_mobile:'WEBM', enterprise:'ENTP', ultimate:'ULTM' }[edition] ?? 'CTDL';
  const seg = () => Array.from(crypto.randomBytes(4),
    b => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32]).join('');
  return `CTDL-${tag}-${seg()}-${seg()}-${seg()}`;
}

export function registerLicense({ route, requirePerm, HttpError }) {

  route('GET', '/v1/licenses', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'license.manage');
    const rows = await q(
      `select l.*, t.display_name tenant_name,
              (select count(*) from citadel.license_activation a
                where a.license_id=l.id and a.released_at is null) activations
         from citadel.license l join citadel.tenant t on t.id = l.tenant_id
        where l.tenant_id = $1 or t.parent_id = $1
        order by l.issued_at desc`, [ctx.tenantId]);
    return { data: rows };
  });

  route('POST', '/v1/licenses', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'license.manage');
    const ed = await q(`select * from citadel.license_edition where key=$1`, [body.edition]);
    if (!ed.length) throw new HttpError(400, 'validation_error', 'unknown edition');

    let tenantId = ctx.tenantId;
    if (body.tenant) {
      const t = await q(`select id from citadel.tenant where display_name=$1 or slug=$1`, [body.tenant]);
      if (!t.length) throw new HttpError(404, 'not_found', 'tenant');
      tenantId = t[0].id;
    }

    const key = body.license_key ?? genKey(body.edition);
    const ins = await q(
      `insert into citadel.license
         (tenant_id, license_key, edition, model, seats, modules, valid_from,
          valid_until, support_until, state, enforcement, issued_by)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) returning *`,
      [tenantId, key, body.edition, body.model ?? 'subscription', body.seats ?? 10,
       body.modules ?? ed[0].modules, body.valid_from ?? new Date().toISOString().slice(0,10),
       body.valid_until ?? null, body.support_until ?? body.valid_until ?? null,
       body.model === 'trial' ? 'trial' : 'active', body.enforcement ?? 'soft', ctx.principalId]);

    await emit(q, { tenantId: ctx.tenantId, category: 'billing', action: 'license.issued',
      actor: actorOf(ctx), target: { kind: 'license', id: ins[0].id, name: key },
      data: { edition: body.edition, seats: body.seats, tenant: body.tenant ?? null } });
    return ins[0];
  });

  route('GET', '/v1/licenses/:id/usage', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'license.manage');
    const rows = await q(`select * from citadel.license_seat_usage($1)`, [params.id]);
    const acts = await q(
      `select a.*, h.hostname from citadel.license_activation a
         left join citadel.host h on h.id = a.host_id
        where a.license_id=$1 order by a.activated_at`, [params.id]);
    return { ...rows[0], activations: acts };
  });

  route('POST', '/v1/licenses/:id/renew', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'license.manage');
    const upd = await q(
      `update citadel.license l
          set valid_until = $2::date, support_until = $3::date, state='active'
        where l.id=$1 and (l.tenant_id=$4 or exists (
              select 1 from citadel.tenant t where t.id=l.tenant_id and t.parent_id=$4))
        returning *`,
      [params.id, body.valid_until ?? null, body.support_until ?? body.valid_until ?? null,
       ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'license');
    await emit(q, { tenantId: ctx.tenantId, category: 'billing', action: 'license.renewed',
      actor: actorOf(ctx), target: { kind:'license', id: params.id, name: upd[0].license_key },
      data: { valid_until: body.valid_until } });
    return upd[0];
  });

  route('POST', '/v1/licenses/:id/seats', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'license.manage');
    const upd = await q(
      `update citadel.license l set seats = l.seats + $2
        where l.id=$1 and (l.tenant_id=$3 or exists (
              select 1 from citadel.tenant t where t.id=l.tenant_id and t.parent_id=$3))
        returning *`,
      [params.id, Number(body.add ?? 0), ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'license');
    await emit(q, { tenantId: ctx.tenantId, category: 'billing', action: 'license.seats_added',
      actor: actorOf(ctx), target: { kind:'license', id: params.id },
      data: { added: body.add, total: upd[0].seats } });
    return upd[0];
  });

  route('DELETE', '/v1/licenses/:id', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'license.manage');
    const upd = await q(
      `update citadel.license l set state='revoked', revoked_at=now(), revoke_reason=$2
        where l.id=$1 and (l.tenant_id=$3 or exists (
              select 1 from citadel.tenant t where t.id=l.tenant_id and t.parent_id=$3))
        returning *`,
      [params.id, body.reason ?? 'revoked by admin', ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'license');
    await q(`update citadel.license_activation set released_at=now() where license_id=$1`, [params.id]);
    await emit(q, { tenantId: ctx.tenantId, category: 'billing', action: 'license.revoked',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind:'license', id: params.id, name: upd[0].license_key },
      data: { reason: body.reason } });
    return upd[0];
  });

  route('GET', '/v1/licenses/check', async ({ q, ctx, query }) => {
    const rows = await q(`select * from citadel.license_check($1,$2)`,
      [ctx.tenantId, query.module ?? 'access']);
    return rows[0];
  });

  /** Seat optimiser — right-size and spot upsell, from real concurrency. */
  route('GET', '/v1/licenses/optimise', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'license.manage');
    const rows = await q(
      `select l.id, l.license_key, l.edition, l.seats, t.display_name tenant_name,
              coalesce(max(u.concurrent_seats),
                (select count(distinct s.principal_id) from citadel.session s
                  where s.tenant_id = l.tenant_id and s.state='active')) peak
         from citadel.license l
         join citadel.tenant t on t.id = l.tenant_id
         left join citadel.license_usage u on u.license_id = l.id
        where (l.tenant_id=$1 or t.parent_id=$1) and l.state in ('active','trial')
        group by l.id, t.display_name`, [ctx.tenantId]);

    const recs = rows.map(r => {
      const idle = r.seats - Number(r.peak);
      const util = r.seats ? Number(r.peak) / r.seats : 0;
      return {
        license: r.license_key, tenant: r.tenant_name, edition: r.edition,
        seats: r.seats, peak_concurrent: Number(r.peak),
        utilisation_pct: Math.round(util * 100),
        recommendation: util >= 0.95 ? 'at capacity — upsell'
          : idle >= 20 ? `right-size: ${idle} seats idle`
          : 'right-sized'
      };
    });
    return { data: recs };
  });
}
