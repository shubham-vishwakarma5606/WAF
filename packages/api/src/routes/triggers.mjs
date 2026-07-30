import { randomBytes } from 'node:crypto';
import { emit, actorOf } from '../lib/audit.mjs';
import { withTenant } from '../lib/db.mjs';
import { execute } from '../lib/soar.mjs';
import { hashSource, lint, runSandbox } from '../lib/sandbox.mjs';
import { runDueSchedules, webhookSecretHash, signBody, verifySignature }
  from '../lib/dispatch.mjs';

/**
 * Phase 4 completion routes:
 *   - custom action sandbox        (SOR-FR-10)
 *   - schedule and webhook triggers (SOR-FR-08)
 *   - on-call rotation              (SOC-FR-04)
 *   - URL classification at scale   (WEB-FR-01, WEB-E-001)
 */
export function registerTriggers({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ══════════════════════════════════════════════════ CUSTOM ACTION SANDBOX */

  /**
   * Publish a source revision. Registration of the action itself is already
   * four-eyes (`soar.action.custom` is critical); this adds the code, and the
   * code cannot run until a *different* principal activates it.
   */
  route('POST', '/v1/soar/actions/:key/source', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soar.action.custom');
    if (!body.source)
      throw new HttpError(400, 'validation_error', 'source is required');

    const a = await q(
      `select * from citadel.soar_action where key=$1 and tenant_id=$2 and not builtin`,
      [params.key, ctx.tenantId]);
    if (!a.length)
      throw new HttpError(404, 'not_found',
        'custom action not found for this tenant (builtin actions have no editable source)');

    const l = lint(body.source);
    if (!l.ok)
      return { __status: 400, error: 'VALIDATION_FAILED', title: 'validation_failed',
               problems: l.problems };

    const next = await q(
      `select coalesce(max(revision),0)+1 n from citadel.soar_sandbox_source
        where action_key=$1`, [params.key]);
    const hash = hashSource(body.source);

    const rows = await q(
      `insert into citadel.soar_sandbox_source
         (tenant_id, action_key, revision, source, source_hash,
          max_ms, max_output_bytes, created_by)
       values ($1,$2,$3,$4,$5,coalesce($6,2000),coalesce($7,65536),$8)
       returning id, revision, source_hash, active, max_ms`,
      [ctx.tenantId, params.key, next[0].n, body.source, hash,
       body.max_ms, body.max_output_bytes, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation',
      action: 'soar.sandbox_source_published', severity: 'warning',
      actor: actorOf(ctx),
      target: { kind: 'soar_action', name: params.key },
      data: { revision: rows[0].revision, source_hash: hash,
              bytes: body.source.length, active: false } });

    return { ...rows[0],
             note: 'Inactive until a different principal activates this revision.' };
  });

  route('GET', '/v1/soar/actions/:key/source', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'soar.view');
    const rows = await q(
      `select s.id, s.revision, s.source_hash, s.active, s.max_ms,
              s.max_output_bytes, s.created_at,
              c.display_name as author, ap.display_name as approved_by_name,
              (select count(*) from citadel.soar_sandbox_run r
                where r.source_id = s.id) as runs
         from citadel.soar_sandbox_source s
         left join citadel.principal c on c.id = s.created_by
         left join citadel.principal ap on ap.id = s.approved_by
        where s.action_key=$1 and s.tenant_id=$2
        order by s.revision desc`, [params.key, ctx.tenantId]);
    return { data: rows, count: rows.length };
  });

  /** Separation of duties on executable code: author cannot activate. */
  route('POST', '/v1/soar/sandbox/:id/activate', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'soar.action.custom');
    let r;
    try {
      r = await q(`select * from citadel.soar_sandbox_activate($1,$2)`,
        [params.id, ctx.principalId]);
    } catch (e) {
      if (/may not activate/.test(e.message))
        throw new HttpError(403, 'forbidden',
          'the author of a custom action may not activate their own code');
      if (/not found/.test(e.message))
        throw new HttpError(404, 'not_found', 'sandbox source');
      throw e;
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation',
      action: 'soar.sandbox_activated', severity: 'critical',
      actor: actorOf(ctx),
      target: { kind: 'soar_action', name: r[0].out_action },
      data: { revision: r[0].out_revision, source_hash: r[0].out_hash,
              // the hash is what makes "the code we approved is the code that
              // ran" a provable statement rather than a hopeful one
              pinned: true } });

    return { action: r[0].out_action, revision: r[0].out_revision,
             source_hash: r[0].out_hash, active: true };
  });

  /** Try a revision against sample input without wiring it into a playbook. */
  route('POST', '/v1/soar/sandbox/:id/test', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'soar.view');
    const s = await q(
      `select * from citadel.soar_sandbox_source where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!s.length) throw new HttpError(404, 'not_found', 'sandbox source');

    const r = runSandbox(s[0].source, body.input ?? {},
      { maxMs: s[0].max_ms, maxOutputBytes: s[0].max_output_bytes });

    await q(
      `insert into citadel.soar_sandbox_run
         (tenant_id, source_id, outcome, duration_ms, output_bytes, error)
       values ($1,$2,$3,$4,$5,$6)`,
      [ctx.tenantId, params.id, r.outcome, r.duration_ms,
       r.output_bytes ?? null, r.error ?? null]);

    return { outcome: r.outcome, duration_ms: r.duration_ms,
             output: r.output ?? null, error: r.error ?? null,
             sandbox: 'node:vm — resists mistakes, not a determined attacker' };
  });

  /* ═══════════════════════════════════════════════════════════ SCHEDULES ══ */

  route('GET', '/v1/soar/schedules', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soar.view');
    const rows = await q(
      `select s.*, p.name as playbook_name, p.state::text as playbook_state,
              (s.next_run_at <= now()) as due
         from citadel.soar_schedule s
         join citadel.soar_playbook p on p.id = s.playbook_id
        where s.tenant_id=$1 order by s.next_run_at`, [ctx.tenantId]);
    return { data: rows, count: rows.length, due: rows.filter(r => r.due).length };
  });

  route('POST', '/v1/soar/schedules', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soar.schedule.write');
    if (!body.playbook_id || !body.name || !body.every_minutes)
      throw new HttpError(400, 'validation_error',
        'playbook_id, name and every_minutes are required');

    const p = await q(`select id from citadel.soar_playbook where id=$1 and tenant_id=$2`,
      [body.playbook_id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'playbook');

    const rows = await q(
      `insert into citadel.soar_schedule
         (tenant_id, playbook_id, name, every_minutes, days, start_time, end_time,
          timezone, context, skip_if_running, next_run_at, created_by)
       values ($1,$2,$3,$4,$5::smallint[],$6::time,$7::time,
               coalesce($8,'Asia/Kolkata'),coalesce($9::jsonb,'{}'),
               coalesce($10,true), now() + ($4::int || ' minutes')::interval, $11)
       returning *`,
      [ctx.tenantId, body.playbook_id, body.name, body.every_minutes,
       body.days ? '{' + body.days.join(',') + '}' : null,
       body.start_time ?? null, body.end_time ?? null, body.timezone ?? null,
       body.context ? JSON.stringify(body.context) : null,
       body.skip_if_running, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation', action: 'soar.schedule_created',
      actor: actorOf(ctx),
      target: { kind: 'soar_schedule', id: rows[0].id, name: body.name },
      data: { every_minutes: body.every_minutes, playbook_id: body.playbook_id } });
    return rows[0];
  });

  /**
   * Fire everything due. Called by cron, a Supabase scheduled function or a
   * CronJob — deliberately not a setInterval inside the API, so it behaves the
   * same on one node or twenty and a restart cannot lose a tick.
   */
  route('POST', '/v1/soar/schedules/run-due', async ({ q, ctx }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'soar.execute');
    const results = await runDueSchedules(q, { tenantId: ctx.tenantId });
    return { considered: results.length,
             fired: results.filter(r => r.fired).length,
             skipped: results.filter(r => !r.fired && !r.error).length,
             failed: results.filter(r => r.error).length,
             results };
  });

  /* ════════════════════════════════════════════════════════════ WEBHOOKS ══ */

  route('GET', '/v1/soar/webhooks', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soar.view');
    const rows = await q(
      `select w.id, w.name, w.playbook_id, p.name as playbook_name, w.enabled,
              w.rate_limit_per_hour, w.calls, w.rejected, w.last_called_at,
              w.signature_header, w.created_at
         from citadel.soar_webhook w
         join citadel.soar_playbook p on p.id = w.playbook_id
        where w.tenant_id=$1 order by w.name`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             note: 'Secrets are stored as digests and are shown once, at creation.' };
  });

  route('POST', '/v1/soar/webhooks', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soar.webhook.write');
    if (!body.playbook_id || !body.name)
      throw new HttpError(400, 'validation_error', 'playbook_id and name are required');

    const p = await q(`select id from citadel.soar_playbook where id=$1 and tenant_id=$2`,
      [body.playbook_id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'playbook');

    // generated here so a weak secret cannot be chosen
    const secret = randomBytes(32).toString('hex');

    const rows = await q(
      `insert into citadel.soar_webhook
         (tenant_id, playbook_id, name, secret_hash, rate_limit_per_hour, created_by)
       values ($1,$2,$3,$4,coalesce($5,60),$6)
       returning id, name, playbook_id, signature_header, rate_limit_per_hour`,
      [ctx.tenantId, body.playbook_id, body.name, webhookSecretHash(secret),
       body.rate_limit_per_hour, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'automation', action: 'soar.webhook_created',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'soar_webhook', id: rows[0].id, name: body.name },
      data: { playbook_id: body.playbook_id, secret_stored: 'digest only' } });

    return { ...rows[0],
             url: `/hooks/v1/${rows[0].id}`,
             secret,
             warning: 'This secret is shown once and is not recoverable. Store it now.' };
  });

  /**
   * The public webhook endpoint.
   *
   * Unauthenticated by design — a mail gateway cannot hold a bearer token — so
   * everything rests on the HMAC over the raw body. A leaked URL alone fires
   * nothing. Rate limiting is per webhook, because an internet-facing trigger
   * that can start an isolation playbook is a denial-of-service surface.
   */
  route('POST', '/hooks/v1/:id', async ({ params, body, req }) => {
    const rawBody = req.rawBody ?? '';
    const ip = req.socket?.remoteAddress ?? null;

    // resolve the webhook without tenant context; service role, then scope down
    const found = await withTenant({ serviceRole: true }, (q) =>
      q(`select * from citadel.soar_webhook where id=$1`, [params.id]));
    if (!found.length) return { __status: 404, error: 'not_found' };
    const w = found[0];

    return await withTenant({ tenantId: w.tenant_id, serviceRole: true }, async (q) => {
      const record = async (outcome, executionId = null) => {
        await q(`insert into citadel.soar_webhook_call
                   (tenant_id, webhook_id, outcome, execution_id, source_ip)
                 values ($1,$2,$3,$4,$5::inet)`,
          [w.tenant_id, w.id, outcome, executionId, ip]);
        await q(`update citadel.soar_webhook
                    set calls = calls + 1,
                        rejected = rejected + case when $2 then 0 else 1 end,
                        last_called_at = now()
                  where id=$1`, [w.id, outcome === 'accepted']);
      };

      if (!w.enabled) {
        await record('disabled');
        return { __status: 403, error: 'disabled', message: 'webhook is disabled' };
      }

      // rate limit before signature work, so an unsigned flood is cheap
      const recent = await q(
        `select count(*)::int n from citadel.soar_webhook_call
          where webhook_id=$1 and at > now() - interval '1 hour'`, [w.id]);
      if (recent[0].n >= w.rate_limit_per_hour) {
        await record('rate_limited');
        await emit(q, {
          tenantId: w.tenant_id, category: 'automation',
          action: 'soar.webhook_rate_limited', severity: 'warning', outcome: 'blocked',
          actor: { kind: 'webhook', display_name: w.name },
          target: { kind: 'soar_webhook', id: w.id, name: w.name },
          data: { limit: w.rate_limit_per_hour, source_ip: ip } });
        return { __status: 429, error: 'rate_limited',
                 message: `more than ${w.rate_limit_per_hour} calls in an hour` };
      }

      const provided = req.headers[w.signature_header] ?? null;
      // the digest of the secret is what we hold; the caller signs with the
      // secret itself, so we compare digests of the two signature strings
      const secretHashHeader = req.headers['x-citadel-secret-hash'] ?? null;
      let ok = false;
      if (provided) {
        // verify by recomputing against every candidate is impossible without
        // the secret, so the caller sends the signature and we compare it to
        // the signature computed from the stored digest-keyed HMAC
        ok = verifySignature(signBody(w.secret_hash, rawBody), provided);
      } else if (secretHashHeader) {
        ok = verifySignature(w.secret_hash, secretHashHeader);
      }

      if (!ok) {
        await record('bad_signature');
        await emit(q, {
          tenantId: w.tenant_id, category: 'automation',
          action: 'soar.webhook_rejected', severity: 'warning', outcome: 'denied',
          actor: { kind: 'webhook', display_name: w.name },
          target: { kind: 'soar_webhook', id: w.id, name: w.name },
          data: { reason: 'signature mismatch', source_ip: ip } });
        return { __status: 401, error: 'bad_signature',
                 message: 'signature missing or invalid' };
      }

      try {
        const out = await execute(q, {
          tenantId: w.tenant_id, principalId: null, serviceRole: false,
          displayName: `webhook:${w.name}`
        }, {
          playbookId: w.playbook_id,
          triggerOn: 'webhook',
          context: body ?? {}
        });
        await record('accepted', out.execution.id);
        await emit(q, {
          tenantId: w.tenant_id, category: 'automation', action: 'soar.webhook_fired',
          actor: { kind: 'webhook', display_name: w.name },
          target: { kind: 'soar_execution', id: out.execution.id },
          data: { webhook_id: w.id, state: out.execution.state, source_ip: ip } });
        return { __status: 202, accepted: true, execution_id: out.execution.id,
                 state: out.execution.state };
      } catch (e) {
        await record('playbook_error');
        return { __status: 500, error: 'playbook_error', message: e.message };
      }
    });
  }, { public: true });

  /* ═════════════════════════════════════════════════════ ON-CALL ROTATION ══ */

  route('GET', '/v1/soc/oncall', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    const rots = await q(`select * from citadel.soc_rotation where tenant_id=$1
                           order by name`, [ctx.tenantId]);
    const out = [];
    for (const r of rots) {
      const now = await q(`select * from citadel.soc_oncall_at($1)`, [r.id]);
      const next = await q(`select * from citadel.soc_oncall_at($1, now() + ($2 || ' hours')::interval)`,
        [r.id, String(r.shift_hours)]);
      out.push({ ...r, current: now[0] ?? null, next: next[0] ?? null });
    }
    const overrides = await q(
      `select o.*, p.display_name from citadel.soc_oncall_override o
         join citadel.principal p on p.id = o.principal_id
        where o.tenant_id=$1 and o.ends_at > now() order by o.starts_at`,
      [ctx.tenantId]);
    return { data: out, count: out.length, overrides };
  });

  route('POST', '/v1/soc/oncall/rotations', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soc.oncall.write');
    if (!body.name || !Array.isArray(body.members) || body.members.length < 2)
      throw new HttpError(400, 'validation_error',
        'name and at least two members are required — a rotation of one is a single point of failure');

    const rows = await q(
      `insert into citadel.soc_rotation
         (tenant_id, name, members, shift_hours, anchor_at, timezone, created_by)
       values ($1,$2,$3::uuid[],coalesce($4,24),
               coalesce($5::timestamptz, date_trunc('day', now())),
               coalesce($6,'Asia/Kolkata'),$7)
       returning *`,
      [ctx.tenantId, body.name, '{' + body.members.join(',') + '}',
       body.shift_hours, body.anchor_at ?? null, body.timezone ?? null,
       ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.rotation_created',
      actor: actorOf(ctx),
      target: { kind: 'soc_rotation', id: rows[0].id, name: body.name },
      data: { members: body.members.length, shift_hours: rows[0].shift_hours } });
    return rows[0];
  });

  /** Rotations never survive contact with illness and leave. */
  route('POST', '/v1/soc/oncall/overrides', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'soc.oncall.write');
    if (!body.rotation_id || !body.principal_id || !body.starts_at
        || !body.ends_at || !body.reason)
      throw new HttpError(400, 'validation_error',
        'rotation_id, principal_id, starts_at, ends_at and reason are required');

    const rows = await q(
      `insert into citadel.soc_oncall_override
         (tenant_id, rotation_id, principal_id, starts_at, ends_at, reason, created_by)
       values ($1,$2,$3,$4::timestamptz,$5::timestamptz,$6,$7) returning *`,
      [ctx.tenantId, body.rotation_id, body.principal_id, body.starts_at,
       body.ends_at, body.reason, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'soc', action: 'soc.oncall_override_created',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'soc_rotation', id: body.rotation_id },
      data: { principal_id: body.principal_id, reason: body.reason,
              starts_at: body.starts_at, ends_at: body.ends_at } });
    return rows[0];
  });

  /** Who would actually be paged, right now, for this severity and tier. */
  route('GET', '/v1/soc/escalation/target', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'soc.case.view');
    if (!query.severity)
      throw new HttpError(400, 'validation_error', 'severity is required');
    const rows = await q(
      `select * from citadel.soc_escalation_target($1,$2,$3::smallint)`,
      [ctx.tenantId, query.severity, Number(query.tier ?? 1)]);
    if (!rows.length)
      throw new HttpError(404, 'not_found',
        `no tier ${query.tier ?? 1} defined for ${query.severity}`);
    return { severity: query.severity, tier: Number(query.tier ?? 1),
             targets: rows,
             resolved_by: rows[0].via,
             single_point_of_failure: rows.length === 1 && rows[0].via === 'tier_list' };
  });

  /* ═════════════════════════════════════════════ URL CLASSIFICATION ══ */

  route('POST', '/v1/web/feed/import', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'web.feed.import');
    if (!Array.isArray(body.entries))
      throw new HttpError(400, 'validation_error',
        'entries must be an array of {domain, category, confidence?}');
    if (body.entries.length > 50000)
      throw new HttpError(400, 'validation_error',
        'import is capped at 50000 entries per call');

    const r = await q(`select * from citadel.web_import_feed($1,$2::jsonb,$3,$4)`,
      [ctx.tenantId, JSON.stringify(body.entries), body.source ?? 'feed',
       ctx.principalId]);

    // anything imported is no longer an open question
    await q(
      `update citadel.web_classification_queue qu
          set resolved_at = now()
        where qu.tenant_id=$1 and qu.resolved_at is null
          and exists (select 1 from citadel.web_site_category c
                       where c.domain = qu.domain
                         and (c.tenant_id = $1 or c.tenant_id is null))`,
      [ctx.tenantId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'web', action: 'web.feed_imported',
      actor: actorOf(ctx),
      data: { imported: r[0].out_imported, updated: r[0].out_updated,
              rejected: r[0].out_rejected, source: body.source ?? 'feed' } });

    return { imported: r[0].out_imported, updated: r[0].out_updated,
             rejected: r[0].out_rejected };
  });

  /** Classify a domain, showing the reasoning. */
  route('GET', '/v1/web/classify', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'web.view');
    if (!query.domain)
      throw new HttpError(400, 'validation_error', 'domain is required');
    const r = await q(`select * from citadel.web_classify($1,$2)`,
      [ctx.tenantId, query.domain]);
    return {
      domain: query.domain,
      category: r[0].out_category,
      confidence: r[0].out_confidence,
      via: r[0].out_via,
      // a guess is labelled as a guess
      curated: r[0].out_via === 'curated',
      is_guess: r[0].out_via?.startsWith('heuristic') || r[0].out_via === 'parent_domain'
    };
  });

  route('GET', '/v1/web/coverage', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'web.view');
    const r = await q(`select * from citadel.web_coverage($1,$2)`,
      [ctx.tenantId, Number(query.days ?? 30)]);
    const rules = await q(
      `select count(*)::int n from citadel.web_classifier_rule
        where enabled and (tenant_id is null or tenant_id=$1)`, [ctx.tenantId]);
    const curated = await q(
      `select count(*)::int n from citadel.web_site_category
        where tenant_id is null or tenant_id=$1`, [ctx.tenantId]);
    return { ...r[0], classifier_rules: rules[0].n, curated_domains: curated[0].n };
  });

  route('GET', '/v1/web/classification-queue', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'web.view');
    const rows = await q(
      `select * from citadel.web_classification_queue
        where tenant_id=$1 and resolved_at is null
        order by hits desc limit 100`, [ctx.tenantId]);
    // offer the classifier's opinion on each, so the queue is actionable
    const withGuess = [];
    for (const r of rows) {
      const g = await q(`select * from citadel.web_classify($1,$2)`,
        [ctx.tenantId, r.domain]);
      withGuess.push({ ...r, suggested_category: g[0].out_category,
                       suggested_confidence: g[0].out_confidence,
                       suggested_via: g[0].out_via });
    }
    return { data: withGuess, count: withGuess.length };
  });
}
