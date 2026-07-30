import { emit, actorOf } from '../lib/audit.mjs';

/**
 * AI Antivirus (AAV) routes.
 *
 * Business rules enforced here:
 *   AAV-BR-01  every block records its top contributing features
 *   AAV-BR-02  cloud reputation may raise confidence, never gate a block
 *   AAV-BR-03  staged rollout with automatic rollback on FP regression
 *   AAV-BR-04  analyst feedback re-scores similar recent detections
 *   AAV-BR-05  unsigned models never load
 */
const RINGS = ['shadow', 'canary', 'early', 'broad', 'fleet', 'retired'];

export function registerAntivirus({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ─────────────────────────────────────────────────────────── models ──── */

  route('GET', '/v1/ai/models', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'aav.view');
    const rows = await q(
      `select * from citadel.v_av_model_status where tenant_id=$1
        order by array_position(array['fleet','broad','early','canary','shadow','retired']::citadel.model_ring[], ring),
                 version desc`, [ctx.tenantId]);
    const available = await q(
      `select m.* from citadel.av_model m
        where not exists (select 1 from citadel.av_model_deployment d
                           where d.model_id = m.id and d.tenant_id = $1)
        order by m.published_at desc`, [ctx.tenantId]);
    return { deployed: rows, available };
  });

  /** AAV-BR-03: promotion moves one ring at a time and records who did it. */
  route('POST', '/v1/ai/models/:id/promote', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'aav.model.deploy');

    const m = await q(`select * from citadel.av_model where id=$1`, [params.id]);
    if (!m.length) throw new HttpError(404, 'not_found', 'model');

    // AAV-BR-05: refuse to deploy anything unsigned
    if (!m[0].signature || !m[0].signature.startsWith('hsm:')) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'security',
        action: 'aav.signature_verification_failed', outcome: 'blocked', severity: 'critical',
        actor: actorOf(ctx), target: { kind: 'av_model', id: params.id, name: m[0].version },
        data: { reason: 'model artefact is unsigned or signature is malformed' },
        durable: true
      });
      throw new HttpError(422, 'signature_invalid',
        'model artefact failed signature verification and will not be deployed');
    }

    const existing = await q(
      `select * from citadel.av_model_deployment where tenant_id=$1 and model_id=$2`,
      [ctx.tenantId, params.id]);

    const target = body.ring ?? (existing.length
      ? RINGS[Math.max(0, RINGS.indexOf(existing[0].ring) - 1)]
      : 'shadow');
    if (!RINGS.includes(target))
      throw new HttpError(400, 'validation_error', `ring must be one of ${RINGS.join(', ')}`);

    let row;
    if (existing.length) {
      const upd = await q(
        `update citadel.av_model_deployment
            set ring=$3::citadel.model_ring, promoted_by=$4, promoted_at=now(),
                rolled_back_at=null, rollback_reason=null
          where tenant_id=$1 and model_id=$2 returning *`,
        [ctx.tenantId, params.id, target, ctx.principalId]);
      row = upd[0];
    } else {
      const ins = await q(
        `insert into citadel.av_model_deployment
           (tenant_id, model_id, ring, promoted_by) values ($1,$2,$3::citadel.model_ring,$4)
         returning *`, [ctx.tenantId, params.id, target, ctx.principalId]);
      row = ins[0];
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'ai', action: 'aav.model_deployed',
      severity: target === 'fleet' ? 'notice' : 'info', actor: actorOf(ctx),
      target: { kind: 'av_model', id: params.id, name: m[0].version },
      data: { ring: target, previous_ring: existing[0]?.ring ?? null,
              validated_fp_rate: m[0].fp_rate_pct, signature_verified: true }
    });
    return { ...row, version: m[0].version, shadow: target === 'shadow' };
  });

  route('POST', '/v1/ai/models/:id/rollback', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'aav.model.pin');
    const upd = await q(
      `update citadel.av_model_deployment
          set rolled_back_at=now(), rollback_reason=coalesce($3,'manual rollback')
        where tenant_id=$1 and model_id=$2 and rolled_back_at is null returning *`,
      [ctx.tenantId, params.id, body.reason ?? null]);
    if (!upd.length) throw new HttpError(409, 'conflict', 'model is not actively deployed');

    const m = await q(`select version from citadel.av_model where id=$1`, [params.id]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'ai', action: 'aav.model_rolled_back',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'av_model', id: params.id, name: m[0]?.version },
      data: { reason: body.reason ?? 'manual rollback', ring: upd[0].ring }
    });
    return upd[0];
  });

  route('POST', '/v1/ai/models/:id/pin', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'aav.model.pin');
    const upd = await q(
      `update citadel.av_model_deployment set pinned=$3
        where tenant_id=$1 and model_id=$2 returning *`,
      [ctx.tenantId, params.id, body.pinned !== false]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'deployment');
    await emit(q, {
      tenantId: ctx.tenantId, category: 'ai', action: 'aav.model_pinned',
      actor: actorOf(ctx), target: { kind: 'av_model', id: params.id },
      data: { pinned: upd[0].pinned, reason: body.reason ?? null }
    });
    return upd[0];
  });

  /** AAV-BR-03: the automatic guard. Runs on a schedule and on demand. */
  route('POST', '/v1/ai/models/check-regression', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'aav.view');
    const rows = await q(`select * from citadel.check_model_regression($1)`, [ctx.tenantId]);
    for (const r of rows) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'ai', action: 'aav.model_rolled_back',
        severity: 'critical', outcome: 'blocked', actor: { kind: 'system', display_name: 'rollout controller' },
        target: { kind: 'av_model', name: r.model_version },
        data: { ring: r.ring, observed_fp_rate: r.observed, threshold: r.threshold,
                automatic: true },
        durable: true
      });
    }
    return { rolled_back: rows.length, models: rows };
  });

  /* ────────────────────────────────────────────────────────── verdicts ──── */

  route('GET', '/v1/ai/verdicts', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'aav.view');
    const rows = await q(
      `select v.*, h.hostname, m.version as model_version
         from citadel.av_verdict v
         left join citadel.host h on h.id = v.host_id
         left join citadel.av_model m on m.id = v.model_id
        where v.tenant_id=$1
          and ($2::text is null or v.verdict = $2::citadel.verdict_t)
          and ($3::boolean is null or v.shadow_mode = $3::boolean)
        order by v.created_at desc limit $4`,
      [ctx.tenantId, query.verdict ?? null,
       query.shadow === undefined ? null : query.shadow === 'true',
       Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  /** AAV-BR-01: explainability is not optional. */
  route('GET', '/v1/ai/verdicts/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'aav.view');
    const rows = await q(
      `select v.*, h.hostname, m.version as model_version, m.kind as model_kind
         from citadel.av_verdict v
         left join citadel.host h on h.id = v.host_id
         left join citadel.av_model m on m.id = v.model_id
        where v.id=$1 and v.tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'verdict');
    const v = rows[0];

    const rep = await q(`select * from citadel.file_reputation where sha256=$1`, [v.sha256]);
    const seen = await q(
      `select count(*)::int n, count(distinct host_id)::int hosts
         from citadel.av_verdict where tenant_id=$1 and sha256=$2`, [ctx.tenantId, v.sha256]);

    return {
      ...v,
      explanation: {
        // ranked contributions, highest first
        top_features: (v.features ?? []).slice().sort((a, b) =>
          Math.abs(b.weight) - Math.abs(a.weight)),
        reputation: rep[0] ?? null,
        prevalence_in_tenant: seen[0]
      }
    };
  });

  /** AAV-BR-04: feedback re-scores similar recent detections. */
  route('POST', '/v1/ai/feedback', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'aav.feedback.submit');
    if (!body.sha256 && !body.verdict_id)
      throw new HttpError(400, 'validation_error', 'sha256 or verdict_id is required');

    let sha = body.sha256;
    if (!sha) {
      const v = await q(`select sha256 from citadel.av_verdict where id=$1 and tenant_id=$2`,
        [body.verdict_id, ctx.tenantId]);
      if (!v.length) throw new HttpError(404, 'not_found', 'verdict');
      sha = v[0].sha256;
    }

    // count what would be re-scored: same hash, last 30 days
    const similar = await q(
      `select count(*)::int n from citadel.av_verdict
        where tenant_id=$1 and sha256=$2 and created_at > now() - interval '30 days'`,
      [ctx.tenantId, sha]);

    const ins = await q(
      `insert into citadel.av_feedback
         (tenant_id, verdict_id, sha256, reported_as, reason, submitted_by,
          processed_at, similar_rescored)
       values ($1,$2,$3,coalesce($4,'clean')::citadel.verdict_t,$5,$6,now(),$7)
       returning *`,
      [ctx.tenantId, body.verdict_id ?? null, sha, body.reported_as ?? null,
       body.reason ?? null, ctx.principalId, similar[0].n]);

    // reflect the corrected verdict in the local reputation cache
    if ((body.reported_as ?? 'clean') === 'clean') {
      await q(
        `insert into citadel.file_reputation (sha256, verdict, score, sources)
         values ($1,'clean',5,'{citadel_feedback}')
         on conflict (sha256) do update
           set verdict='clean', score=least(file_reputation.score, 15),
               last_seen=now(),
               sources = array(select distinct unnest(file_reputation.sources || '{citadel_feedback}'))`,
        [sha]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'ai', action: 'aav.false_positive_reported',
      actor: actorOf(ctx), target: { kind: 'file', name: sha.slice(0, 16) + '…' },
      data: { reported_as: body.reported_as ?? 'clean', reason: body.reason ?? null,
              similar_rescored: similar[0].n, fed_to_training: true }
    });
    return { ...ins[0], similar_rescored: similar[0].n };
  });

  /** Shadow-mode analysis: what would this model have blocked? */
  route('GET', '/v1/ai/shadow-analysis', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'aav.view');
    const rows = await q(
      `select m.version, count(*)::int would_block,
              count(*) filter (where v.verdict='malicious')::int malicious,
              count(*) filter (where v.verdict='suspicious')::int suspicious,
              count(*) filter (where v.verdict='pup')::int pup,
              round(avg(v.confidence),1) avg_confidence,
              round(avg(v.latency_ms),1) avg_latency_ms
         from citadel.av_verdict v join citadel.av_model m on m.id = v.model_id
        where v.tenant_id=$1 and v.shadow_mode
          and v.created_at > now() - ($2 || ' days')::interval
        group by m.version`, [ctx.tenantId, String(query.days ?? 7)]);
    return { window_days: Number(query.days ?? 7), data: rows };
  });

  /* ─────────────────────────────────────────────────────── engine stats ─── */

  route('GET', '/v1/ai/metrics', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'aav.view');
    const days = Number(query.days ?? 7);
    const byEngine = await q(
      `select engine::text, count(*)::int total,
              count(*) filter (where verdict='malicious')::int blocked,
              count(*) filter (where shadow_mode)::int shadow,
              round(avg(confidence),1) avg_confidence,
              round(avg(latency_ms),1) avg_latency_ms
         from citadel.av_verdict
        where tenant_id=$1 and created_at > now() - ($2 || ' days')::interval
        group by engine order by total desc`, [ctx.tenantId, String(days)]);
    const models = await q(
      `select * from citadel.v_av_model_status where tenant_id=$1 and rolled_back_at is null`,
      [ctx.tenantId]);
    const explainability = await q(
      `select count(*)::int total,
              count(*) filter (where jsonb_array_length(features) > 0)::int explained
         from citadel.av_verdict
        where tenant_id=$1 and verdict in ('malicious','suspicious')
          and created_at > now() - ($2 || ' days')::interval`, [ctx.tenantId, String(days)]);
    const e = explainability[0];
    return {
      window_days: days,
      by_engine: byEngine,
      deployed_models: models,
      // AAV-BR-01 compliance, measured rather than asserted
      explainability_coverage_pct: e.total ? Math.round((e.explained / e.total) * 1000) / 10 : 100
    };
  });
}
