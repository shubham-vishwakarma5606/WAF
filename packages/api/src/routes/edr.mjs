import { emit, actorOf } from '../lib/audit.mjs';
import crypto from 'node:crypto';
import { telemetry, driverName } from '../lib/telemetry.mjs';

/**
 * EDR routes — telemetry, hunting, detections, response.
 *
 * Business rules enforced here:
 *   EDR-BR-01  retention is licensed; downgrade never deletes paid-for data
 *   EDR-BR-02  remote shell is critical, always recorded, always visible
 *   EDR-BR-03  detections carry MITRE mapping or an explicit unmapped reason
 *   EDR-BR-04  containment preserves the management channel
 *   EDR-BR-05  evidence under legal hold survives retention expiry
 *   EDR-BR-06  rules are versioned and backtested before fleet enablement
 */
export function registerEdr({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ───────────────────────────────────────────────────────── telemetry ──── */

  route('GET', '/v1/edr/coverage', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'edr.view');
    const cov = await telemetry().coverage(q, ctx.tenantId);
    const gaps = await q(
      `select s.host_id, h.hostname, s.gaps_detected, s.last_gap_at, s.last_ts,
              (s.last_ts < now() - interval '15 minutes') as silent
         from citadel.telemetry_ingest_state s
         join citadel.host h on h.id = s.host_id
        where s.tenant_id=$1 order by s.gaps_detected desc, h.hostname`, [ctx.tenantId]);
    return { ...cov, driver: driverName(), per_host: gaps };
  });

  /** EDR-FR-02: structured search across telemetry. */
  route('POST', '/v1/edr/hunt', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'edr.hunt');
    const days = Math.min(Number(body.days ?? 7), 90);
    const limit = Math.min(Number(body.limit ?? 200), 2000);
    const started = Date.now();

    let rows;
    if (body.command_contains) {
      // command-line substring stays a direct query; the driver interface keeps
      // its filter surface small on purpose
      rows = await q(
        `select host_id, ts, kind::text, process_name, process_pid, parent_name,
                parent_pid, user_name, file_path, file_hash, remote_ip,
                remote_port, command_line
           from citadel.telemetry_event
          where tenant_id=$1 and ts > now() - ($2 || ' days')::interval
            and command_line ilike '%'||$3||'%'
          order by ts desc limit $4`,
        [ctx.tenantId, String(days), body.command_contains, limit]);
    } else {
      rows = await telemetry().search(q, {
        tenantId: ctx.tenantId, days, limit,
        expression: body.expression,
        filters: { kind: body.kind, process: body.process,
                   hash: body.hash, remote_ip: body.remote_ip }
      });
    }

    const elapsed = Date.now() - started;
    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'edr.hunt_query_executed',
      actor: actorOf(ctx), target: { kind: 'telemetry' },
      data: { days, results: rows.length, query_ms: elapsed,
              truncated: rows.length >= limit, driver: driverName() }
    });
    return {
      data: rows, count: rows.length,
      // never present a truncated result as complete
      truncated: rows.length >= limit,
      window_days: days, query_ms: elapsed, driver: driverName()
    };
  });

  /** EDR-FR-03: process ancestry reconstruction. */
  route('GET', '/v1/edr/process-tree', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'edr.view');
    if (!query.host || !query.pid)
      throw new HttpError(400, 'validation_error', 'host and pid are required');
    const rows = await telemetry().processTree(q, {
      tenantId: ctx.tenantId, hostId: query.host,
      pid: Number(query.pid), at: query.at ?? null });
    if (!rows.length)
      throw new HttpError(404, 'not_found', 'no process telemetry for that pid');
    return { data: rows, depth: rows.length, root: rows[0], leaf: rows[rows.length - 1] };
  });

  /* ───────────────────────────────────────────────────────────── rules ──── */

  route('GET', '/v1/edr/rules', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'edr.view');
    const rows = await q(
      `select r.*, p.display_name as author,
              (select count(*) from citadel.edr_detection d
                where d.rule_id = r.id
                  and d.detected_at > now() - interval '7 days') as hits_7d
         from citadel.edr_rule r
         left join citadel.principal p on p.id = r.created_by
        where r.tenant_id=$1 and ($2::text is null or r.state = $2::citadel.rule_state)
        order by r.severity desc, r.name`, [ctx.tenantId, query.state ?? null]);
    return { data: rows };
  });

  route('POST', '/v1/edr/rules', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'edr.rule.write');
    if (!body.name) throw new HttpError(400, 'validation_error', 'name is required');
    if (!body.expression) throw new HttpError(400, 'validation_error', 'expression is required');
    if (!body.mitre?.length && !body.unmapped_reason)
      throw new HttpError(400, 'validation_error',
        'mitre mapping or an explicit unmapped_reason is required');

    const rows = await q(
      `insert into citadel.edr_rule
         (tenant_id, name, description, severity, os_family, expression, mitre,
          state, created_by)
       values ($1,$2,$3,$4,coalesce($5::text,'{windows,linux,macos}')::citadel.os_family[],
               $6::jsonb,coalesce($7::text,'{}')::text[],'draft',$8)
       returning *`,
      [ctx.tenantId, body.name, body.description ?? null, body.severity ?? 'medium',
       body.os_family ? '{' + body.os_family.join(',') + '}' : null,
       JSON.stringify(body.expression),
       body.mitre ? '{' + body.mitre.join(',') + '}' : null, ctx.principalId]);

    await q(`insert into citadel.edr_rule_version
               (rule_id, version, expression, severity, changed_by)
             values ($1,1,$2::jsonb,$3,$4)`,
      [rows[0].id, JSON.stringify(body.expression), rows[0].severity, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'edr.rule_created',
      actor: actorOf(ctx), target: { kind: 'edr_rule', id: rows[0].id, name: body.name },
      data: { severity: rows[0].severity, mitre: body.mitre ?? [], state: 'draft' }
    });
    return rows[0];
  });

  /** EDR-FR-08: see the noise level before the fleet does. */
  route('POST', '/v1/edr/rules/backtest', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'edr.rule.write');
    const expr = body.expression ?? (body.rule_id
      ? (await q(`select expression from citadel.edr_rule where id=$1 and tenant_id=$2`,
          [body.rule_id, ctx.tenantId]))[0]?.expression
      : null);
    if (!expr) throw new HttpError(400, 'validation_error', 'expression or rule_id required');

    const days = Math.min(Number(body.days ?? 7), 90);
    const rows = await q(`select * from citadel.edr_backtest($1,$2::jsonb,$3)`,
      [ctx.tenantId, JSON.stringify(expr), days]);
    const r = rows[0];

    if (body.rule_id) {
      await q(
        `update citadel.edr_rule
            set backtested_at=now(), backtest_hits=$2, backtest_window_days=$3
          where id=$1`, [body.rule_id, r.hits, days]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'edr.rule_backtested',
      actor: actorOf(ctx),
      target: { kind: 'edr_rule', id: body.rule_id ?? null },
      data: { window_days: days, hits: r.hits, hosts: r.hosts }
    });
    return {
      hits: r.hits, hosts: r.hosts, window_days: days,
      first_hit: r.first_hit, last_hit: r.last_hit, sample: r.sample,
      // an honest projection rather than a bare count
      estimated_daily: days ? Math.round((r.hits / days) * 10) / 10 : 0
    };
  });

  /** EDR-BR-06: fleet enablement requires a backtest. */
  route('POST', '/v1/edr/rules/:id/state', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'edr.rule.write');
    const want = body.state;
    if (!['draft', 'testing', 'enabled', 'disabled'].includes(want))
      throw new HttpError(400, 'validation_error', 'invalid state');

    const r = await q(`select * from citadel.edr_rule where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!r.length) throw new HttpError(404, 'not_found', 'rule');

    if (want === 'enabled' && !r[0].backtested_at)
      throw new HttpError(422, 'backtest_required',
        'a rule must be backtested before fleet enablement');

    const upd = await q(
      `update citadel.edr_rule set state=$2::citadel.rule_state, updated_at=now()
        where id=$1 returning *`, [params.id, want]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection',
      action: want === 'enabled' ? 'edr.rule_enabled' : 'edr.rule_state_changed',
      severity: want === 'enabled' ? 'notice' : 'info', actor: actorOf(ctx),
      target: { kind: 'edr_rule', id: params.id, name: r[0].name },
      data: { from: r[0].state, to: want, backtest_hits: r[0].backtest_hits }
    });
    return upd[0];
  });

  route('POST', '/v1/edr/rules/evaluate', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'edr.rule.write');
    const rows = await q(
      `select citadel.edr_evaluate_rules($1, now() - ($2 || ' minutes')::interval) n`,
      [ctx.tenantId, String(body.minutes ?? 60)]);
    return { detections_raised: rows[0].n };
  });

  /* ──────────────────────────────────────────────────────── detections ──── */

  route('GET', '/v1/edr/detections', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'edr.view');
    const rows = await q(
      `select * from citadel.v_edr_detection
        where tenant_id=$1
          and ($2::text is null or state = $2::citadel.detection_state)
          and ($3::text is null or severity = $3)
        order by case severity when 'critical' then 0 when 'high' then 1
                               when 'medium' then 2 else 3 end,
                 detected_at desc
        limit $4`,
      [ctx.tenantId, query.state ?? null, query.severity ?? null,
       Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  route('GET', '/v1/edr/detections/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'edr.view');
    const rows = await q(
      `select * from citadel.v_edr_detection where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'detection');
    const d = rows[0];

    const responses = await q(
      `select * from citadel.edr_response where detection_id=$1 order by created_at`,
      [params.id]);
    const evidence = await q(
      `select id, kind, sha256, size_bytes, collected_at, legal_hold
         from citadel.edr_evidence where detection_id=$1`, [params.id]);

    let tree = [];
    if (d.host_id && d.process_pid) {
      tree = await q(`select * from citadel.edr_process_tree($1,$2,$3,$4)`,
        [ctx.tenantId, d.host_id, d.process_pid, d.detected_at]);
    }
    return { ...d, responses, evidence, process_tree: tree };
  });

  route('POST', '/v1/edr/detections/:id/triage', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'edr.view');
    const want = body.state;
    if (!['triaging', 'confirmed', 'contained', 'resolved', 'false_positive'].includes(want))
      throw new HttpError(400, 'validation_error', 'invalid state');
    if (['resolved', 'false_positive'].includes(want) && !body.disposition)
      throw new HttpError(400, 'validation_error', 'disposition is required to close');

    const upd = await q(
      `update citadel.edr_detection
          set state=$2::citadel.detection_state,
              assigned_to=coalesce($3::uuid, assigned_to),
              triaged_at=coalesce(triaged_at, now()),
              resolved_at=case when $2 in ('resolved','false_positive')
                               then now() else resolved_at end,
              resolved_by=case when $2 in ('resolved','false_positive')
                               then $4::uuid else resolved_by end,
              disposition=coalesce($5, disposition)
        where id=$1 and tenant_id=$6 returning *`,
      [params.id, want, body.assign_to ?? null, ctx.principalId,
       body.disposition ?? null, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'detection');

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection',
      action: ['resolved', 'false_positive'].includes(want)
        ? 'edr.detection_closed' : 'edr.detection_triaged',
      actor: actorOf(ctx),
      target: { kind: 'edr_detection', id: params.id, name: upd[0].title },
      data: { state: want, disposition: body.disposition ?? null }
    });
    return upd[0];
  });

  /* ───────────────────────────────────────────────────────── response ──── */

  route('POST', '/v1/edr/respond', async ({ q, ctx, body }) => {
    const action = body.action;
    const perm = action === 'kill_process' ? 'edr.respond.kill'
      : ['isolate_host', 'release_host'].includes(action) ? 'edr.respond.isolate'
      : action === 'collect_artifact' ? 'edr.view'
      : 'edr.respond.kill';
    await requirePerm(q, ctx, perm);

    if (!body.host_id) throw new HttpError(400, 'validation_error', 'host_id is required');
    const h = await q(`select id, hostname from citadel.host where id=$1 and tenant_id=$2`,
      [body.host_id, ctx.tenantId]);
    if (!h.length) throw new HttpError(404, 'not_found', 'host');

    const rows = await q(
      `insert into citadel.edr_response
         (tenant_id, detection_id, host_id, action, target, requested_by, state)
       values ($1,$2,$3,$4,$5,$6,'queued') returning *`,
      [ctx.tenantId, body.detection_id ?? null, body.host_id, action,
       body.target ?? null, ctx.principalId]);

    if (action === 'isolate_host' || action === 'release_host') {
      await q(
        `update citadel.endpoint_state
            set isolated=$2, isolated_at=case when $2 then now() else null end,
                isolated_by=case when $2 then $3::uuid else null end, updated_at=now()
          where host_id=$1`,
        [body.host_id, action === 'isolate_host', ctx.principalId]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection',
      action: action === 'kill_process' ? 'edr.process_killed'
        : action === 'isolate_host' ? 'edr.host_isolated'
        : action === 'release_host' ? 'edr.host_released'
        : 'edr.response_queued',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'host', id: body.host_id, name: h[0].hostname },
      data: { action, target: body.target ?? null,
              detection_id: body.detection_id ?? null,
              // EDR-BR-04
              management_channel_preserved: true }
    });
    return { ...rows[0], management_channel_preserved: true };
  });

  /* ──────────────────────────────────────────────────── shell (critical) ── */

  route('POST', '/v1/edr/shell', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'edr.shell');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'edr.shell', { host_id: body.host_id }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Opening a remote shell requires a second approver.' };

    const h = await q(`select id, hostname from citadel.host where id=$1 and tenant_id=$2`,
      [body.host_id, ctx.tenantId]);
    if (!h.length) throw new HttpError(404, 'not_found', 'host');

    const rows = await q(
      `insert into citadel.edr_shell_session (tenant_id, host_id, analyst_id)
       values ($1,$2,$3) returning *`, [ctx.tenantId, body.host_id, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'edr.shell_opened',
      severity: 'critical', actor: actorOf(ctx),
      target: { kind: 'host', id: body.host_id, name: h[0].hostname },
      data: { session_id: rows[0].id, all_commands_recorded: true,
              justification: body.justification }
    });
    return { ...rows[0], all_commands_recorded: true };
  });

  /** EDR-BR-02: every command captured. */
  route('POST', '/v1/edr/shell/:id/command', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'edr.shell');
    if (!body.command) throw new HttpError(400, 'validation_error', 'command is required');

    const s = await q(
      `select * from citadel.edr_shell_session where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!s.length) throw new HttpError(404, 'not_found', 'shell session');
    if (s[0].ended_at) throw new HttpError(409, 'conflict', 'session has ended');

    const seq = s[0].command_count + 1;
    const rows = await q(
      `insert into citadel.edr_shell_command
         (session_id, sequence, command, output, exit_code)
       values ($1,$2,$3,$4,$5) returning *`,
      [params.id, seq, body.command, body.output ?? null, body.exit_code ?? null]);
    await q(`update citadel.edr_shell_session set command_count=$2 where id=$1`,
      [params.id, seq]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'edr.shell_command',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'shell_session', id: params.id },
      data: { sequence: seq, command: body.command, exit_code: body.exit_code ?? null }
    });
    return rows[0];
  });

  route('GET', '/v1/edr/shell/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'edr.view');
    const s = await q(
      `select s.*, h.hostname, p.display_name as analyst
         from citadel.edr_shell_session s
         join citadel.host h on h.id = s.host_id
         left join citadel.principal p on p.id = s.analyst_id
        where s.id=$1 and s.tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!s.length) throw new HttpError(404, 'not_found', 'shell session');
    const cmds = await q(
      `select * from citadel.edr_shell_command where session_id=$1 order by sequence`,
      [params.id]);
    return { ...s[0], commands: cmds };
  });

  /* ───────────────────────────────────────────────────────── evidence ──── */

  route('POST', '/v1/edr/evidence', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'edr.view');
    const rows = await q(
      `insert into citadel.edr_evidence
         (tenant_id, detection_id, host_id, kind, storage_ref, sha256,
          size_bytes, collected_by, legal_hold, hold_by)
       values ($1,$2,$3,$4,$5,$6,$7,$8,coalesce($9,false),
               case when $9 then $8::uuid else null end)
       returning *`,
      [ctx.tenantId, body.detection_id ?? null, body.host_id ?? null,
       body.kind ?? 'file', body.storage_ref ?? `evidence://${crypto.randomUUID()}`,
       body.sha256 ?? null, body.size_bytes ?? null, ctx.principalId,
       body.legal_hold ?? false]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'edr.evidence_collected',
      actor: actorOf(ctx),
      target: { kind: 'evidence', id: rows[0].id },
      data: { kind: body.kind, legal_hold: !!body.legal_hold,
              detection_id: body.detection_id ?? null }
    });
    return rows[0];
  });

  /** EDR-BR-05: legal hold blocks deletion outright. */
  route('DELETE', '/v1/edr/evidence/:id', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'edr.evidence.delete');
    const e = await q(`select * from citadel.edr_evidence where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!e.length) throw new HttpError(404, 'not_found', 'evidence');
    if (e[0].legal_hold) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'detection', action: 'edr.evidence_delete_blocked',
        outcome: 'blocked', severity: 'warning', actor: actorOf(ctx),
        target: { kind: 'evidence', id: params.id },
        data: { reason: 'legal hold in force' }, durable: true });
      throw new HttpError(409, 'legal_hold',
        'evidence is under legal hold and cannot be deleted');
    }

    const approval = await requireApprovalIfCritical(
      q, ctx, 'edr.evidence.delete', { evidence_id: params.id }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval };

    await q(`delete from citadel.edr_evidence where id=$1`, [params.id]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'detection', action: 'edr.evidence_deleted',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'evidence', id: params.id }, data: { irreversible: true } });
    return { deleted: true };
  });

  /* ────────────────────────────────────────────────────────── metrics ──── */

  route('GET', '/v1/edr/metrics', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'edr.view');
    const days = Number(query.days ?? 30);
    const tactics = await q(
      `select unnest(mitre) as technique, count(*)::int as n
         from citadel.edr_detection
        where tenant_id=$1 and detected_at > now() - ($2 || ' days')::interval
        group by 1 order by n desc`, [ctx.tenantId, String(days)]);
    const timing = await q(
      `select round(avg(extract(epoch from (triaged_at - detected_at))))::int mttd_s,
              round(avg(extract(epoch from (resolved_at - detected_at))))::int mttr_s,
              count(*)::int total,
              count(*) filter (where state='false_positive')::int false_positives
         from citadel.edr_detection
        where tenant_id=$1 and detected_at > now() - ($2 || ' days')::interval`,
      [ctx.tenantId, String(days)]);
    const cov = await q(`select * from citadel.edr_coverage($1)`, [ctx.tenantId]);
    return { window_days: days, by_technique: tactics, ...timing[0], coverage: cov[0] };
  });
}
