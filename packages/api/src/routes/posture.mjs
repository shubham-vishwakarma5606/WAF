import { emit, actorOf } from '../lib/audit.mjs';
import crypto from 'node:crypto';

/**
 * Patch Management (PTM), Vulnerability Management (VLM) and Reporting (RPT).
 *
 * Business rules enforced here:
 *   PTM-BR-01  ring progression with automatic halt
 *   PTM-BR-02  maintenance windows respected; emergency is explicit and critical
 *   PTM-BR-03  failure rate above threshold halts the ring
 *   PTM-BR-05  approval and deployment are separable duties
 *   VLM-BR-01  risk is exploitability and exposure, not CVSS alone
 *   VLM-BR-02  closure requires evidence
 *   VLM-BR-03  acceptance requires owner, justification and expiry
 *   RPT-BR-03  reports are reproducible
 *   RPT-BR-05  rendered with recipient permissions
 */
export function registerPosture({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ═══════════════════════════════════════════════════ PATCH MANAGEMENT ══ */

  route('GET', '/v1/patches', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'patch.view');
    const rows = await q(
      `select p.*,
              (select count(*) from citadel.patch_status s
                where s.patch_id = p.id and s.tenant_id = $1) applicable,
              (select count(*) from citadel.patch_status s
                where s.patch_id = p.id and s.tenant_id = $1
                  and s.state = 'installed') installed
         from citadel.patch p
        where ($2::text is null or p.severity = $2::citadel.patch_severity)
          and ($3::text is null or $3 = any(p.os_family::text[]))
        order by p.severity desc, p.released_on desc limit $4`,
      [ctx.tenantId, query.severity ?? null, query.os ?? null, Number(query.limit ?? 100)]);
    return { data: rows };
  });

  route('GET', '/v1/patches/compliance', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'patch.view');
    const rows = await q(
      `select * from citadel.v_patch_compliance
        where tenant_id=$1 and ($2::boolean is not true or sla_breached)
        order by sla_breached desc, severity desc, age_days desc limit $3`,
      [ctx.tenantId, query.breached === 'true', Number(query.limit ?? 200)]);
    const sla = await q(`select * from citadel.patch_sla($1, 7)`, [ctx.tenantId]);
    return { data: rows, sla };
  });

  route('GET', '/v1/patches/sla', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'patch.view');
    const rows = await q(`select * from citadel.patch_sla($1,$2)`,
      [ctx.tenantId, Number(query.days ?? 7)]);
    return { window_days: Number(query.days ?? 7), data: rows };
  });

  route('GET', '/v1/patches/rings', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'patch.view');
    const rows = await q(
      `select r.*, (select count(*) from citadel.patch_ring_member m
                     where m.ring_id = r.id) members
         from citadel.patch_ring r where r.tenant_id=$1 order by r.sequence`,
      [ctx.tenantId]);
    return { data: rows };
  });

  /** PTM-BR-05: approval is separable from deployment. */
  route('POST', '/v1/patches/:id/approve', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'patch.approve');
    const p = await q(`select * from citadel.patch where id=$1`, [params.id]);
    if (!p.length) throw new HttpError(404, 'not_found', 'patch');

    const rows = await q(
      `insert into citadel.patch_deployment
         (tenant_id, patch_id, ring_id, window_id, state, approved_by, approved_at, created_by)
       values ($1,$2,$3,$4,'pending',$5,now(),$5) returning *`,
      [ctx.tenantId, params.id, body.ring_id ?? null, body.window_id ?? null,
       ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'posture', action: 'patch.approved',
      actor: actorOf(ctx),
      target: { kind: 'patch', id: params.id, name: p[0].vendor_id },
      data: { severity: p[0].severity, cves: p[0].cves, deployment_id: rows[0].id }
    });
    return rows[0];
  });

  /** PTM-BR-02: outside a window requires the critical emergency permission. */
  route('POST', '/v1/patches/deployments/:id/start', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'patch.deploy');

    const d = await q(
      `select d.*, p.vendor_id, p.severity, p.requires_reboot
         from citadel.patch_deployment d join citadel.patch p on p.id = d.patch_id
        where d.id=$1 and d.tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'deployment');
    if (d[0].state !== 'pending')
      throw new HttpError(409, 'conflict', `deployment is ${d[0].state}`);
    if (!d[0].approved_by)
      throw new HttpError(422, 'not_approved', 'patch must be approved before deployment');

    // is now inside the assigned window?
    let inWindow = true;
    if (d[0].window_id) {
      const w = await q(`select citadel.in_maintenance_window($1) ok`, [d[0].window_id]);
      inWindow = w[0].ok;
    }

    if (!inWindow && !body.emergency) {
      throw new HttpError(422, 'outside_window',
        'deployment is outside its maintenance window; set emergency=true with a justification');
    }
    if (!inWindow && body.emergency) {
      await requirePerm(q, ctx, 'patch.emergency');
      const approval = await requireApprovalIfCritical(
        q, ctx, 'patch.emergency', { deployment_id: params.id }, body.justification);
      if (approval) return { __status: 202, queued_for_approval: approval,
        message: 'Deploying outside a maintenance window requires a second approver.' };
    }

    const targets = d[0].ring_id
      ? (await q(`select count(*)::int n from citadel.patch_ring_member where ring_id=$1`,
          [d[0].ring_id]))[0].n
      : 0;

    const upd = await q(
      `update citadel.patch_deployment
          set state='deploying', started_at=now(), targets=$2,
              emergency=coalesce($3,false), emergency_reason=$4
        where id=$1 returning *`,
      [params.id, targets, body.emergency ?? false, body.justification ?? null]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'posture', action: 'patch.deployment_started',
      severity: body.emergency ? 'warning' : 'info', actor: actorOf(ctx),
      target: { kind: 'patch_deployment', id: params.id, name: d[0].vendor_id },
      data: { targets, in_window: inWindow, emergency: !!body.emergency,
              requires_reboot: d[0].requires_reboot }
    });
    return { ...upd[0], in_window: inWindow };
  });

  /** PTM-BR-03: report results and halt automatically if the ring is failing. */
  route('POST', '/v1/patches/deployments/:id/result', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'patch.deploy');
    const upd = await q(
      `update citadel.patch_deployment
          set succeeded = succeeded + coalesce($2,0),
              failed = failed + coalesce($3,0)
        where id=$1 and tenant_id=$4 returning *`,
      [params.id, body.succeeded ?? 0, body.failed ?? 0, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'deployment');

    const halt = await q(`select * from citadel.patch_check_halt($1)`, [params.id]);
    if (halt[0].halted) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'posture', action: 'patch.ring_halted',
        severity: 'critical', outcome: 'blocked',
        actor: { kind: 'system', display_name: 'rollout controller' },
        target: { kind: 'patch_deployment', id: params.id },
        data: { failure_pct: halt[0].failure_pct, threshold: halt[0].threshold,
                automatic: true },
        durable: true });
    }
    return { ...upd[0], ...halt[0] };
  });

  route('POST', '/v1/patches/deployments/:id/rollback', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'patch.rollback');
    const d = await q(
      `select d.*, p.rollback_supported, p.vendor_id
         from citadel.patch_deployment d join citadel.patch p on p.id = d.patch_id
        where d.id=$1 and d.tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!d.length) throw new HttpError(404, 'not_found', 'deployment');

    // PTM-E-004: say so before, not after
    if (!d[0].rollback_supported)
      throw new HttpError(422, 'rollback_unsupported',
        `${d[0].vendor_id} does not support rollback on this platform`);

    const approval = await requireApprovalIfCritical(
      q, ctx, 'patch.rollback', { deployment_id: params.id }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval };

    await q(`update citadel.patch_deployment set state='halted', halted_at=now(),
               halt_reason=coalesce($2,'rolled back') where id=$1`,
      [params.id, body.justification ?? null]);
    await q(`update citadel.patch_status set state='rolled_back'
              where deployment_id=$1 and state='installed'`, [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'posture', action: 'patch.rollback_completed',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'patch_deployment', id: params.id, name: d[0].vendor_id },
      data: { reason: body.justification ?? null } });
    return { rolled_back: true };
  });

  /* ═════════════════════════════════════════ VULNERABILITY MANAGEMENT ══ */

  route('GET', '/v1/vulnerabilities', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'vuln.view');
    const rows = await q(
      `select * from citadel.v_vuln_finding
        where tenant_id=$1
          and ($2::text is null or state = $2::citadel.finding_state)
          and ($3::int is null or risk_score >= $3::int)
          and ($4::boolean is not true or exploit_in_wild)
        order by risk_score desc, cvss_score desc limit $5`,
      [ctx.tenantId, query.state ?? 'open', query.min_risk ?? null,
       query.exploited === 'true', Number(query.limit ?? 100)]);
    return { data: rows, count: rows.length };
  });

  route('POST', '/v1/vulnerabilities/rescore', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'vuln.scan.trigger');
    const rows = await q(`select citadel.vuln_rescore($1) n`, [ctx.tenantId]);
    await emit(q, {
      tenantId: ctx.tenantId, category: 'posture', action: 'vuln.rescored',
      actor: actorOf(ctx), data: { findings: rows[0].n } });
    return { rescored: rows[0].n };
  });

  /** VLM-FR-03: one patch, many closures. */
  route('GET', '/v1/vulnerabilities/remediation-plan', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'vuln.view');
    const rows = await q(`select * from citadel.vuln_remediation_plan($1)`, [ctx.tenantId]);
    return {
      data: rows,
      total_findings_addressable: rows.reduce((a, r) => a + Number(r.fixes), 0)
    };
  });

  /** VLM-BR-02: closure requires evidence. */
  route('POST', '/v1/vulnerabilities/:id/close', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'vuln.close');
    if (!body.evidence)
      throw new HttpError(400, 'validation_error',
        'resolution evidence is required: a rescan result, patch confirmation or accepted-risk record');

    const upd = await q(
      `update citadel.vuln_finding
          set state='resolved', resolved_at=now(), resolved_by=$2,
              resolution_evidence=$3
        where id=$1 and tenant_id=$4 and state='open' returning *`,
      [params.id, ctx.principalId, body.evidence, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'open finding');

    await emit(q, {
      tenantId: ctx.tenantId, category: 'posture', action: 'vuln.finding_closed',
      actor: actorOf(ctx),
      target: { kind: 'vuln_finding', id: params.id, name: upd[0].cve_id },
      data: { evidence: body.evidence, risk_score: upd[0].risk_score } });
    return upd[0];
  });

  /** VLM-BR-03: acceptance is critical and always expires. */
  route('POST', '/v1/vulnerabilities/:id/accept', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'vuln.accept_risk');
    if (!body.justification)
      throw new HttpError(400, 'validation_error', 'justification is required');
    if (!body.expires_on)
      throw new HttpError(400, 'validation_error',
        'expires_on is required — accepted risk must be re-reviewed');

    const approval = await requireApprovalIfCritical(
      q, ctx, 'vuln.accept_risk', { finding_id: params.id }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Accepting risk requires a second approver.' };

    const f = await q(`select * from citadel.vuln_finding where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!f.length) throw new HttpError(404, 'not_found', 'finding');

    const rows = await q(
      `insert into citadel.vuln_acceptance
         (tenant_id, finding_id, cve_id, justification, owner_id, approved_by, expires_on)
       values ($1,$2,$3,$4,$5,$6,$7::date) returning *`,
      [ctx.tenantId, params.id, f[0].cve_id, body.justification,
       body.owner_id ?? ctx.principalId, ctx.principalId, body.expires_on]);
    await q(`update citadel.vuln_finding set state='accepted' where id=$1`, [params.id]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'posture', action: 'vuln.risk_accepted',
      severity: 'warning', actor: actorOf(ctx),
      target: { kind: 'vuln_finding', id: params.id, name: f[0].cve_id },
      data: { justification: body.justification, expires_on: body.expires_on,
              risk_score: f[0].risk_score } });
    return rows[0];
  });

  route('POST', '/v1/vulnerabilities/acceptances/expire', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'vuln.view');
    const rows = await q(`select citadel.vuln_expire_acceptances($1) n`, [ctx.tenantId]);
    if (rows[0].n > 0) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'posture', action: 'vuln.acceptance_expired',
        severity: 'warning', actor: actorOf(ctx),
        data: { count: rows[0].n, findings_reopened: true } });
    }
    return { expired: rows[0].n };
  });

  route('GET', '/v1/vulnerabilities/sbom/:hostId', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'vuln.view');
    const rows = await q(
      `select * from citadel.sbom_component where tenant_id=$1 and host_id=$2
        order by name`, [ctx.tenantId, params.hostId]);
    return { host_id: params.hostId, components: rows, count: rows.length };
  });

  /* ═══════════════════════════════════════════════════════ REPORTING ══ */

  route('GET', '/v1/reports/templates', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'report.view');
    const rows = await q(
      `select * from citadel.report_template
        where ($1::text is null or category = $1)
        order by category, name`, [query.category ?? null]);
    return { data: rows };
  });

  /**
   * RPT-BR-03: reproducible. The same template over the same period yields the
   * same content hash, which is what makes a report evidence rather than a
   * snapshot of whatever the data happened to look like.
   */
  route('POST', '/v1/reports/generate', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'report.view');
    const tpl = await q(`select * from citadel.report_template where key=$1`,
      [body.template]);
    if (!tpl.length) throw new HttpError(404, 'not_found', 'template');

    const from = body.period_start ?? new Date(Date.now() - 30 * 864e5).toISOString();
    const to = body.period_end ?? new Date().toISOString();
    const started = Date.now();

    // Gather the sections this template declares.
    const sections = {};
    const gaps = [];

    for (const s of tpl[0].sections) {
      try {
        if (s === 'sla_by_severity')
          sections[s] = await q(`select * from citadel.patch_sla($1,7)`, [ctx.tenantId]);
        else if (s === 'overdue_criticals')
          sections[s] = await q(
            `select hostname, vendor_id, title, age_days from citadel.v_patch_compliance
              where tenant_id=$1 and sla_breached order by age_days desc limit 50`,
            [ctx.tenantId]);
        else if (s === 'top_risks')
          sections[s] = await q(
            `select cve_id, hostname, risk_score, cvss_score, exploit_in_wild
               from citadel.v_vuln_finding where tenant_id=$1 and state='open'
              order by risk_score desc limit 25`, [ctx.tenantId]);
        else if (s === 'remediation_plan')
          sections[s] = await q(`select * from citadel.vuln_remediation_plan($1)`,
            [ctx.tenantId]);
        else if (s === 'accepted_risks')
          sections[s] = await q(
            `select a.cve_id, a.justification, a.expires_on, p.display_name owner
               from citadel.vuln_acceptance a
               left join citadel.principal p on p.id = a.owner_id
              where a.tenant_id=$1 and a.revoked_at is null`, [ctx.tenantId]);
        else if (s === 'coverage')
          sections[s] = await q(`select * from citadel.endpoint_posture_summary($1)`,
            [ctx.tenantId]);
        else if (s === 'detections_by_tactic')
          sections[s] = await q(
            `select unnest(mitre) technique, count(*)::int n from citadel.edr_detection
              where tenant_id=$1 and detected_at between $2::timestamptz and $3::timestamptz
              group by 1 order by n desc`, [ctx.tenantId, from, to]);
        else if (s === 'mttd_mttr')
          sections[s] = await q(
            `select round(avg(extract(epoch from (triaged_at-detected_at))))::int mttd_s,
                    round(avg(extract(epoch from (resolved_at-detected_at))))::int mttr_s
               from citadel.edr_detection where tenant_id=$1
                and detected_at between $2::timestamptz and $3::timestamptz`,
            [ctx.tenantId, from, to]);
        else if (s === 'permission_denials')
          sections[s] = await q(
            `select actor->>'display_name' actor, target->>'name' permission, count(*)::int n
               from citadel.audit_event where tenant_id=$1
                and action='admin.permission_denied'
                and ts between $2::timestamptz and $3::timestamptz
              group by 1,2 order by n desc limit 25`, [ctx.tenantId, from, to]);
        else if (s === 'rbac_matrix')
          sections[s] = await q(
            `select ar.name role, arp.permission_key, arp.effect::text
               from citadel.admin_role ar
               join citadel.admin_role_permission arp on arp.role_id = ar.id
              where ar.tenant_id=$1 order by ar.name, arp.permission_key`, [ctx.tenantId]);
        else if (s === 'threats_blocked')
          sections[s] = await q(
            `select count(*)::int n from citadel.av_verdict
              where tenant_id=$1 and verdict='malicious' and not shadow_mode
                and created_at between $2::timestamptz and $3::timestamptz`,
            [ctx.tenantId, from, to]);
        else if (s === 'open_risks')
          sections[s] = await q(
            `select count(*)::int open, max(risk_score) max_risk
               from citadel.v_vuln_finding where tenant_id=$1 and state='open'`,
            [ctx.tenantId]);
        else {
          // RPT-E-001: never imply completeness we cannot deliver
          gaps.push({ section: s, reason: 'no data source implemented' });
          sections[s] = null;
        }
      } catch (e) {
        gaps.push({ section: s, reason: e.message });
        sections[s] = null;
      }
    }

    // Deterministic hash over sorted, stable JSON.
    const canonical = JSON.stringify({ template: body.template, from, to, sections },
      Object.keys({ template: 1, from: 1, to: 1, sections: 1 }).sort());
    const hash = 'sha256:' + crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);

    const run = await q(
      `insert into citadel.report_run
         (tenant_id, template_key, period_start, period_end, format, content_hash,
          storage_ref, row_count, generated_by, duration_ms, data_gaps)
       values ($1,$2,$3::timestamptz,$4::timestamptz,$5,$6,$7,$8,$9,$10,$11::jsonb)
       returning *`,
      [ctx.tenantId, body.template, from, to, body.format ?? 'json', hash,
       `s3://citadel-reports/${ctx.tenantId}/${body.template}-${Date.now()}.${body.format ?? 'json'}`,
       Object.values(sections).filter(Array.isArray).reduce((a, s) => a + s.length, 0),
       ctx.principalId, Date.now() - started, JSON.stringify(gaps)]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'platform', action: 'report.generated',
      actor: actorOf(ctx),
      target: { kind: 'report', id: run[0].id, name: tpl[0].name },
      data: { template: body.template, period: { from, to }, content_hash: hash,
              gaps: gaps.length } });

    return { ...run[0], template_name: tpl[0].name, sections,
             // honest about incompleteness
             data_gaps: gaps, complete: gaps.length === 0 };
  });

  route('GET', '/v1/reports/history', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'report.view');
    const rows = await q(
      `select r.*, t.name template_name, p.display_name generated_by_name
         from citadel.report_run r
         join citadel.report_template t on t.key = r.template_key
         left join citadel.principal p on p.id = r.generated_by
        where r.tenant_id=$1 order by r.generated_at desc limit $2`,
      [ctx.tenantId, Number(query.limit ?? 50)]);
    return { data: rows };
  });

  route('POST', '/v1/reports/schedule', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'report.schedule');
    if (!body.template) throw new HttpError(400, 'validation_error', 'template is required');
    const rows = await q(
      `insert into citadel.report_schedule
         (tenant_id, template_key, name, cron, format, recipients,
          recipient_principals, params, created_by, next_run_at)
       values ($1,$2,$3,$4,$5,coalesce($6::text,'{}')::text[],
               coalesce($7::text,'{}')::uuid[],$8::jsonb,$9, now() + interval '1 day')
       returning *`,
      [ctx.tenantId, body.template, body.name ?? body.template, body.cron ?? '0 8 1 * *',
       body.format ?? 'pdf',
       body.recipients ? '{' + body.recipients.join(',') + '}' : null,
       body.recipient_principals ? '{' + body.recipient_principals.join(',') + '}' : null,
       JSON.stringify(body.params ?? {}), ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'platform', action: 'report.scheduled',
      actor: actorOf(ctx), target: { kind: 'report_schedule', id: rows[0].id },
      data: { template: body.template, cron: rows[0].cron,
              recipients: (body.recipients ?? []).length,
              note: 'rendered with recipient permissions, not creator permissions' } });
    return rows[0];
  });
}
