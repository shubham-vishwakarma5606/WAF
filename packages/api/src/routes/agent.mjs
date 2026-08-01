import { emit, actorOf } from '../lib/audit.mjs';
import { raw } from '../lib/db.mjs';
import { telemetry } from '../lib/telemetry.mjs';

/**
 * Host-agent endpoints. Agents authenticate with a service token + mTLS in
 * production; they enrol, heartbeat, poll for provisioning jobs and report back.
 * Identical contract on Windows, Linux and macOS.
 *
 * Also hosts the Bitdefender-style operations surface:
 *   Scan Host        POST /v1/agent/scan         — queues agent_job(kind=scan)
 *   Fetch Reports    GET  /v1/agent/reports      — what the agent uploaded
 *   Remote Uninstall POST /v1/agent/uninstall    — critical → four-eyes first
 *   Agent Jobs       GET  /v1/agent/jobs/queue   — console job monitor
 * and the agent-side fulfilment contract:
 *   GET  /v1/agent/tasks                — claim queued work
 *   POST /v1/agent/tasks/:id/start      — mark a job running
 *   POST /v1/agent/tasks/:id/result     — complete it, uploading reports
 *
 * Business rules enforced here:
 *   AGT-BR-01  console actions are never executed inline against a host —
 *              they are queued; the agent fulfils on its next poll and the
 *              job row is the full audit trail of who asked and what happened.
 *   AGT-BR-02  remote uninstall is critical: without a consumed four-eyes
 *              approval there is no job at all, and the approval ID is stored
 *              on the job so the grant that authorised it stays provable.
 *   AGT-BR-03  reports outlive their job: agent_report rows reference the
 *              job with ON DELETE SET NULL, so evidence survives cleanup.
 */
export function registerAgent({ route, requirePerm, requireApprovalIfCritical,
                                HttpError, resolveContext }) {
  /** Is `key` effectively enabled on this host right now?
      Locked is about WHO may flip, not whether it runs — the state decides. */
  async function moduleEnabled(q, hostId, key) {
    const r = await q(`select coalesce(s.state, case when m.default_on then 'enabled' else 'disabled' end) eff
                        from citadel.agent_module m
                        left join citadel.host_module_state s
                          on s.host_id = $1 and s.module_key = $2
                       where m.key = $2`, [hostId, key]);
    return r[0]?.eff === 'enabled';
  }


  route('POST', '/v1/agent/enroll', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    if (!body.hostname || !body.os_family)
      throw new HttpError(400, 'validation_error', 'hostname and os_family required');

    let poolId = null;
    if (body.pool) {
      const p = await q(`select id from citadel.host_pool where tenant_id=$1 and name=$2`,
        [ctx.tenantId, body.pool]);
      poolId = p[0]?.id ?? null;
    }

    const rows = await q(
      `insert into citadel.host
         (tenant_id, pool_id, hostname, fqdn, os_family, os_version, kernel, arch,
          distro, agent_version, capabilities, state, health_score, last_heartbeat)
       values ($1,$2,$3,$4,$5::citadel.os_family,$6,$7,$8,$9,$10,$11::jsonb,'healthy',100,now())
       on conflict (tenant_id, hostname) do update
         set os_version=excluded.os_version, kernel=excluded.kernel,
             arch=excluded.arch, distro=excluded.distro,
             agent_version=excluded.agent_version, capabilities=excluded.capabilities,
             state='healthy', last_heartbeat=now()
       returning *`,
      [ctx.tenantId, poolId, body.hostname, body.fqdn ?? null, body.os_family,
       body.os_version ?? null, body.kernel ?? null, body.arch ?? 'x86_64',
       body.distro ?? null, body.agent_version ?? null,
       JSON.stringify(body.capabilities ?? {})]);

    await emit(q, { tenantId: ctx.tenantId, category: 'infra', action: 'infra.host_registered',
      actor: { kind: 'agent', display_name: body.hostname },
      target: { kind: 'host', id: rows[0].id, name: body.hostname },
      data: { os_family: body.os_family, os_version: body.os_version,
              arch: body.arch, distro: body.distro } });
    return rows[0];
  });

  route('POST', '/v1/agent/heartbeat', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const rows = await q(
      `update citadel.host
          set last_heartbeat=now(), health_score=$3::smallint,
              state = case when $3::smallint < 70 then 'degraded'::citadel.host_state
                           else 'healthy'::citadel.host_state end
        where tenant_id=$1 and hostname=$2 returning id, state, health_score`,
      [ctx.tenantId, body.hostname, body.health_score ?? 100]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'host not enrolled');
    return { ok: true, ...rows[0] };
  });

  /** Agents poll here; jobs are already rendered for their platform. */
  route('GET', '/v1/agent/jobs', async ({ q, ctx, query }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const host = await q(`select id, os_family from citadel.host
                           where tenant_id=$1 and hostname=$2`, [ctx.tenantId, query.hostname]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');

    const jobs = await q(
      `update citadel.provisioning_job
          set state='dispatched', dispatched_at=now(), attempts=attempts+1
        where id in (select id from citadel.provisioning_job
                      where host_id=$1 and state='queued'
                      order by created_at limit $2)
        returning id, operation, os_family, plan, payload,
                  (select username from citadel.local_user lu where lu.id = local_user_id) username`,
      [host[0].id, Number(query.limit ?? 10)]);
    return { host: query.hostname, os_family: host[0].os_family, jobs };
  });

  route('POST', '/v1/agent/jobs/:id/result', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const ok = body.success !== false;
    const upd = await q(
      `update citadel.provisioning_job
          set state=$2, completed_at=now(), result=$3::jsonb, last_error=$4
        where id=$1 returning *`,
      [params.id, ok ? 'succeeded' : 'failed', JSON.stringify(body.result ?? {}),
       body.error ?? null]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'job');
    const job = upd[0];

    if (ok && job.local_user_id) {
      const next = job.operation === 'delete_user' ? 'deleted'
        : job.operation === 'disable_user' ? 'disabled'
        : job.operation === 'create_user' || job.operation === 'enable_user' ? 'enabled' : null;
      if (next) await q(`update citadel.local_user set state=$2, updated_at=now() where id=$1`,
        [job.local_user_id, next]);
    }

    await emit(q, { tenantId: ctx.tenantId, category: 'provisioning',
      action: `provisioning.${ok ? 'succeeded' : 'failed'}`,
      outcome: ok ? 'success' : 'failure', severity: ok ? 'info' : 'error',
      actor: { kind: 'agent' }, target: { kind: 'provisioning_job', id: params.id },
      data: { operation: job.operation, os_family: job.os_family, error: body.error ?? null } });
    return job;
  });

  /**
   * EDR telemetry stream. Agents spool locally and replay in order, so a
   * sequence gap here means genuine loss and is surfaced rather than tolerated.
   */
  route('POST', '/v1/agent/telemetry/events', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const host = await q(`select id, hostname from citadel.host
                           where tenant_id=$1 and hostname=$2`, [ctx.tenantId, body.hostname]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host not enrolled');
    if (!Array.isArray(body.events) || !body.events.length)
      return { accepted: 0, gap: null };

    const r = await telemetry().ingest(q, {
      tenantId: ctx.tenantId, hostId: host[0].id, events: body.events });

    if (r.gap) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'detection', action: 'edr.telemetry_gap',
        outcome: 'failure', severity: 'warning',
        actor: { kind: 'agent', display_name: body.hostname },
        target: { kind: 'host', id: host[0].id, name: body.hostname },
        data: { gap_from: r.gap.from, gap_to: r.gap.to,
                lost_events: r.gap.to - r.gap.from + 1,
                note: 'timeline for this window is incomplete' },
        durable: true });
    }

    // evaluate enabled rules against what just arrived
    let raised = 0;
    if (body.evaluate !== false) {
      const ev = await q(
        `select citadel.edr_evaluate_rules($1, now() - interval '5 minutes') n`,
        [ctx.tenantId]);
      raised = ev[0].n;
    }
    return { accepted: r.accepted, gap: r.gap, detections_raised: raised };
  });

  /** Telemetry + local security signals from the host. */
  route('POST', '/v1/agent/telemetry', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    for (const m of body.metrics ?? []) {
      await q(
        `insert into citadel.session_metric
           (session_id, ts, rtt_ms, fps, cpu_pct, ram_mb, bw_in_kbps, bw_out_kbps)
         values ($1,coalesce($2::timestamptz,now()),$3,$4,$5,$6,$7,$8)
         on conflict do nothing`,
        [m.session_id, m.ts ?? null, m.rtt_ms ?? null, m.fps ?? null, m.cpu_pct ?? null,
         m.ram_mb ?? null, m.bw_in_kbps ?? null, m.bw_out_kbps ?? null]);
    }

    const detections = [];
    for (const s of body.signals ?? []) {
      const res = await q(
        `select * from citadel.evaluate_threat($1,$2,$3,$4::inet,$5::jsonb)`,
        [ctx.tenantId, s.principal_id ?? null, s.session_id ?? null,
         s.source_ip ?? '0.0.0.0', JSON.stringify(s.signals ?? [])]);
      if (res[0].fused >= 45) detections.push({ ...res[0], subject: s.subject });
    }
    return { ok: true, metrics: (body.metrics ?? []).length, detections };
  });

  /* ══════════════════ BITDEFENDER-STYLE OPERATIONS ══════════════════ */

  async function hostFor(q, ctx, body) {
    const rows = await q(
      `select id, hostname, state from citadel.host
        where tenant_id=$1 and ($2::text is not null and hostname=$2
              or $3::text is not null and id::text=$3)`,
      [ctx.tenantId, body.hostname ?? body.host ?? null, body.host_id ?? null]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'host not found in this tenant');
    return rows[0];
  }

  /**
   * Scan Host. Queues a scan job; the agent picks it up on its next poll and
   * uploads a report. Nothing runs on the host because this API returned 201 —
   * AGT-BR-01. kind: quick | full | custom (custom requires payload.path).
   */
  route('POST', '/v1/agent/scan', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'agent.scan');
    const host = await hostFor(q, ctx, body);
    if (!(await moduleEnabled(q, host.id, 'av-engine')))
      throw new HttpError(409, 'module_disabled',
        'Anti-Malware is disabled on this host — enable it (CLI/panel/console) and retry');
    const kind = ['quick', 'full', 'custom'].includes(body.kind) ? body.kind : 'quick';
    if (kind === 'custom' && !body.path)
      throw new HttpError(400, 'validation_error', 'custom scans require a path');

    const rows = await q(
      `insert into citadel.agent_job
         (tenant_id, host_id, kind, payload, requested_by)
       values ($1,$2,'scan',$3::jsonb,$4) returning *`,
      [ctx.tenantId, host.id,
       JSON.stringify({ scan_kind: kind, path: body.path ?? null }), ctx.principalId]);

    await emit(q, { tenantId: ctx.tenantId, category: 'agent', action: 'agent.scan_requested',
      actor: actorOf(ctx), target: { kind: 'host', id: host.id, name: host.hostname },
      data: { job_id: rows[0].id, scan_kind: kind, path: body.path ?? null } });
    return { ...rows[0], hostname: host.hostname };
  });

  /** Agent Jobs — the console's job monitor. Newest first, counts included. */
  route('GET', '/v1/agent/jobs/queue', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'agent.reports');
    const rows = await q(
      `select j.*, h.hostname, p.display_name requested_by_name
         from citadel.agent_job j
         join citadel.host h on h.id = j.host_id
         left join citadel.principal p on p.id = j.requested_by
        where j.tenant_id=$1
          and ($2::text is null or h.hostname=$2)
          and ($3::text is null or j.state=$3)
          and ($4::text is null or j.kind=$4)
        order by j.created_at desc
        limit $5`,
      [ctx.tenantId, query.hostname ?? null, query.state ?? null,
       query.kind ?? null, Math.min(Number(query.limit ?? 100), 500)]);
    const counts = await q(
      `select state, count(*)::int n from citadel.agent_job
        where tenant_id=$1 group by state`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             by_state: Object.fromEntries(counts.map(c => [c.state, c.n])) };
  });

  /** Fetch Reports — scan and inventory output the agents uploaded. */
  route('GET', '/v1/agent/reports', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'agent.reports');
    const rows = await q(
      `select r.id, r.tenant_id, r.host_id, r.job_id, r.kind, r.engine, r.status,
              r.summary, r.created_at, h.hostname,
              jsonb_array_length(r.findings) findings
         from citadel.agent_report r join citadel.host h on h.id = r.host_id
        where r.tenant_id=$1
          and ($2::text is null or h.hostname=$2)
          and ($3::text is null or r.kind=$3)
          and ($4::text is null or r.status=$4)
        order by r.created_at desc
        limit $5`,
      [ctx.tenantId, query.hostname ?? null, query.kind ?? null,
       query.status ?? null, Math.min(Number(query.limit ?? 100), 500)]);
    return { data: rows, count: rows.length };
  });

  /** One report, with the full findings list. */
  route('GET', '/v1/agent/reports/:id', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'agent.reports');
    const rows = await q(
      `select r.*, h.hostname from citadel.agent_report r
         join citadel.host h on h.id = r.host_id
        where r.tenant_id=$1 and r.id=$2`, [ctx.tenantId, params.id]);
    if (!rows.length) throw new HttpError(404, 'not_found', 'report');
    return rows[0];
  });

  /**
   * Remote Uninstall. Critical: the first call queues four-eyes approval and
   * returns 202 (AGT-BR-02). Only once a second principal approves — and the
   * requester re-issues with approval_id — does the uninstall job exist.
   */
  route('POST', '/v1/agent/uninstall', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'agent.uninstall');
    const host = await hostFor(q, ctx, body);

    const approval = await requireApprovalIfCritical(q, ctx, 'agent.uninstall',
      { host_id: host.id, hostname: host.hostname, wipe_logs: body.wipe_logs === true },
      body.justification, body.approval_id ?? null);
    if (approval) return { __status: 202, ...approval, queued: 'approval',
      detail: 'Remote uninstall is critical: queued for four-eyes approval. '
            + 'A different administrator must approve, then re-issue this call with approval_id.' };

    const rows = await q(
      `insert into citadel.agent_job (tenant_id, host_id, kind, payload, requested_by, approval_id)
       values ($1,$2,'uninstall',$3::jsonb,$4,$5) returning *`,
      [ctx.tenantId, host.id,
       JSON.stringify({ wipe_logs: body.wipe_logs === true }),
       ctx.principalId, body.approval_id ?? null]);

    await emit(q, { tenantId: ctx.tenantId, category: 'agent',
      action: 'agent.uninstall_requested', severity: 'notice',
      actor: actorOf(ctx), target: { kind: 'host', id: host.id, name: host.hostname },
      data: { job_id: rows[0].id, approval_id: body.approval_id ?? null,
              wipe_logs: body.wipe_logs === true } });
    return { ...rows[0], hostname: host.hostname };
  });

  /* ═══════════════ agent-side fulfilment (service token) ═══════════════ */

  /** Agents poll here for queued operations; claiming is atomic per host. */
  route('GET', '/v1/agent/tasks', async ({ q, ctx, query }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const host = await q(`select id, os_family from citadel.host
                           where tenant_id=$1 and hostname=$2`, [ctx.tenantId, query.hostname]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');

    const jobs = await q(
      `update citadel.agent_job
          set state='dispatched', dispatched_at=now(), attempts=attempts+1
        where id in (select id from citadel.agent_job
                      where host_id=$1 and state='queued'
                      order by created_at limit $2)
        returning id, kind, payload, approval_id, created_at`,
      [host[0].id, Number(query.limit ?? 5)]);
    return { host: query.hostname, os_family: host[0].os_family, jobs };
  });

  /** Mark a claimed job running. */
  route('POST', '/v1/agent/tasks/:id/start', async ({ q, ctx, params }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const rows = await q(
      `update citadel.agent_job set state='running', started_at=now()
        where id=$1 and state in ('dispatched','queued') returning id, state`, [params.id]);
    if (!rows.length) throw new HttpError(409, 'conflict', 'job is not in a startable state');
    return rows[0];
  });

  /**
   * Complete a job. A `report` in the result body is persisted to
   * agent_report (AGT-BR-03); a successful uninstall flips the host offline,
   * which is what "agent gone" means from the console's point of view.
   */
  route('POST', '/v1/agent/tasks/:id/result', async ({ q, ctx, params, body }) => {
    if (!ctx.serviceRole) throw new HttpError(403, 'forbidden', 'service token required');
    const ok = body.success !== false;
    const upd = await q(
      `update citadel.agent_job
          set state=$2, completed_at=now(), result=$3::jsonb, last_error=$4
        where id=$1 returning *`,
      [params.id, ok ? 'succeeded' : 'failed',
       JSON.stringify(body.result ?? {}), body.error ?? null]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'job');
    const job = upd[0];

    let report = null;
    if (ok && body.report) {
      const r = await q(
        `insert into citadel.agent_report
           (tenant_id, host_id, job_id, kind, engine, status, summary, findings)
         values ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb) returning *`,
        [job.tenant_id, job.host_id, job.id,
         ['quick_scan','full_scan','custom_scan','inventory','uninstall']
           .includes(body.report.kind) ? body.report.kind : 'quick_scan',
         body.report.engine ?? 'citadel-agent',
         ['clean','threats_found','partial','error']
           .includes(body.report.status) ? body.report.status : 'clean',
         JSON.stringify(body.report.summary ?? {}),
         JSON.stringify(body.report.findings ?? [])]);
      report = r[0];
    }

    if (job.kind === 'uninstall' && ok)
      await q(`update citadel.host set state='offline', last_heartbeat=now() where id=$1`,
        [job.host_id]);

    await emit(q, { tenantId: ctx.tenantId, category: 'agent',
      action: `agent.${job.kind}_${ok ? 'completed' : 'failed'}`,
      outcome: ok ? 'success' : 'failure', severity: ok ? 'info' : 'error',
      actor: { kind: 'agent' }, target: { kind: 'agent_job', id: params.id },
      data: { host_id: job.host_id, report_id: report?.id ?? null,
              approval_id: job.approval_id, error: body.error ?? null } });
    return { ...job, report };
  });
  /* ─────────────── Deployment: module catalogue, installer packages, host
     module state (2800). Bitdefender-BEST-style: the admin composes the
     protection stack per OS, downloads a package, and the host enforces the
     manifest from first boot. Installer tokens are single-use identifiers
     (hashed at rest), never URLs that keep working after revocation. ── */

  /* Said out loud on both variants: what ships from here is the configured
     bootstrapper — the MSI/PKG/DEB container is a packaging-pipeline step.
     Implying otherwise on the Windows line only would be exactly the silent
     assumption this project exists to avoid. */
  const INSTALLER_COPY = {
    ps1: 'PowerShell bootstrapper for Windows — production MSI wrapping is a packaging-pipeline step; the payload and enrolment behaviour here are final',
    sh:  'POSIX shell bootstrapper for Linux (systemd unit) and macOS (LaunchDaemon) — production PKG/DEB wrapping is a packaging-pipeline step'
  };

  function moduleCatalogueSql() {
    return `select key, label, description, category, default_on, sort
              from citadel.agent_module order by sort`;
  }

  route('GET', '/v1/agent/modules', async ({ q, ctx }) => {
    // readable by anyone who can view hosts — the catalogue is documentation,
    // not a control surface
    await requirePerm(q, ctx, 'session.view');
    const modules = await q(moduleCatalogueSql());
    return { data: modules,
             can_build: ctx.serviceRole ||
               await q('select citadel.has_permission($1, \'agent.deploy\') ok',
                       [ctx.principalId]).then(r => r[0].ok) };
  });

  route('POST', '/v1/agent/packages', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'agent.deploy');
    if (!body.name || !body.os_family)
      throw new HttpError(400, 'validation_error', 'name and os_family required');
    if (!['windows', 'linux', 'macos'].includes(body.os_family))
      throw new HttpError(400, 'validation_error', 'os_family must be windows | linux | macos');
    const catalogue = (await q(moduleCatalogueSql())).map(m => m.key);
    const chosen = (body.modules ?? []).filter(m => catalogue.includes(m));
    if (!chosen.includes('core')) chosen.unshift('core');
    const unknown = (body.modules ?? []).filter(m => !catalogue.includes(m));
    if (unknown.length)
      throw new HttpError(400, 'validation_error',
        `unknown modules: ${unknown.join(', ')} — the catalogue lists what exists`);

    const crypto = await import('node:crypto');
    const token = 'ctdl_pkg_' + crypto.randomBytes(24).toString('base64url');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const installer = body.os_family === 'windows' ? 'ps1' : 'sh';

    const rows = await q(
      `insert into citadel.agent_package (tenant_id, name, os_family, modules, installer, token_hash, created_by)
       values ($1,$2,$3,$4::jsonb,$5,$6,$7)
       on conflict (tenant_id, name, os_family) do update
         set modules=excluded.modules, token_hash=excluded.token_hash,
             created_by=excluded.created_by, revoked_at=null, downloads=0, created_at=now()
       returning id, name, os_family, modules, installer, created_at`,
      [ctx.tenantId, body.name, body.os_family, JSON.stringify(chosen), installer,
       tokenHash, ctx.principalId]);

    await emit(q, { tenantId: ctx.tenantId, category: 'agent',
      action: 'agent.package_built', severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'agent_package', id: rows[0].id, name: body.name },
      data: { os_family: body.os_family, modules: chosen } });

    return { ...rows[0], download: {
      url: `/v1/agent/packages/${rows[0].id}/download`,
      token,   // shown ONCE. Hashed at rest; revocation and expiry apply.
      note: INSTALLER_COPY[installer] } };
  });

  route('GET', '/v1/agent/packages', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'agent.deploy');
    const rows = await q(
      `select p.id, p.name, p.os_family, p.modules, p.installer, p.downloads,
              p.created_at, p.expires_at, p.revoked_at, pr.display_name as created_by_name
         from citadel.agent_package p
         left join citadel.principal pr on pr.id = p.created_by
        where p.tenant_id = $1 order by p.created_at desc`, [ctx.tenantId]);
    return { data: rows };
  });

  /** Render the actual installer the way a packaging pipeline would:
      a self-contained script embedding config, module manifest and the
      enrolment token. The same renderer is exercised in tests, so what a
      download produces is what ships. */
  function renderInstaller(pkg, tenant) {
    const moduleJson = JSON.stringify(pkg.modules);
    const common = {
      tenant: tenant.id, slug: tenant.slug, name: pkg.name,
      token: pkg.plain_token ?? '', modules: moduleJson
    };
    if (pkg.installer === 'ps1') {
      return [
        '# CITADEL agent installer — ' + pkg.name + ' (windows)',
        '# ' + INSTALLER_COPY.ps1,
        '#Requires -RunAsAdministrator',
        '$ErrorActionPreference = "Stop"',
        '$cfg = @{',
        '  Api    = $env:CITADEL_API    ?? "http://127.0.0.1:8787"',
        '  Tenant = "' + common.tenant + '"',
        '  Token  = $env:CITADEL_TOKEN  ?? (Read-Host "agent service token")',
        '}',
        '$manifest = ConvertFrom-Json ' + "'" + moduleJson.replace(/'/g, "''") + "'",
        'Write-Host "CITADEL agent: installing modules $($manifest -join \", \")"',
        '# payload: write agent files, register the Windows Service, first-boot enrol',
        '& citadel-agent.exe enroll --tenant $cfg.Tenant | Out-Null',
        '& citadel-agent.exe modules apply-manifest $manifest',
        'Write-Host "CITADEL agent installed. Control panel: http://127.0.0.1:8890"',
        ''
      ].join('\n');
    }
    return [
      '#!/bin/sh',
      '# CITADEL agent installer — ' + pkg.name + ' (' + pkg.os_family + ')',
      '# ' + INSTALLER_COPY.sh,
      'set -eu',
      'CITADEL_API="${CITADEL_API:-http://127.0.0.1:8787}"',
      'CITADEL_TENANT="' + common.tenant + '"',
      'MANIFEST=' + "'" + moduleJson + "'",
      'echo "CITADEL agent: installing modules $MANIFEST"',
      '# payload: install agent files, register systemd unit / LaunchDaemon, enrol',
      'citadel-agent enroll --tenant "$CITADEL_TENANT"',
      'citadel-agent modules apply-manifest "$MANIFEST"',
      'echo "CITADEL agent installed. Control panel: http://127.0.0.1:8890"',
      ''
    ].join('\n');
  }

  route('GET', '/v1/agent/packages/:id/download', async ({ params, query, req }) => {
    /* Two ways in — resolved INSIDE the handler because the bootstrap path
       carries no session at all, so the route is public and self-authenticating
       (registering it normally would let resolveContext slam a 401 before the
       package token is ever looked at):
         1. console: bearer session + agent.deploy permission (operator download)
         2. bootstrap: the one-time download token shown at package creation,
            hashed at rest — a leaked URL is revocable, not forever */
    const hasBearer = !!(req.headers.authorization || '').startsWith('Bearer');
    let ctx = null;
    if (hasBearer) {
      ctx = await resolveContext(req);             // same credentials as any route
      await requirePerm(raw, ctx, 'agent.deploy'); // service role passes through
    }

    const crypto = await import('node:crypto');
    const rows = hasBearer
      ? await raw(`select * from citadel.agent_package where id = $1 and tenant_id = $2`,
                  [params.id, ctx.tenantId])
      : query.token
        ? await raw(`select * from citadel.agent_package
                      where id = $1 and token_hash = $2`,
                    [params.id,
                     crypto.createHash('sha256').update(String(query.token)).digest('hex')])
        : [];

    if (!rows.length) throw new HttpError(404, 'not_found', 'package or token');
    const pkg = rows[0];
    if (pkg.revoked_at) throw new HttpError(403, 'forbidden', 'this package has been revoked');
    if (new Date(pkg.expires_at) < new Date())
      throw new HttpError(410, 'gone', 'this package expired — build a fresh one');

    await raw(`update citadel.agent_package set downloads = downloads + 1 where id = $1`,
              [pkg.id]);
    await emit(raw, { tenantId: pkg.tenant_id, category: 'agent',
      action: 'agent.package_downloaded', severity: hasBearer ? 'info' : 'warning',
      actor: hasBearer ? actorOf(ctx) : { kind: 'service', display_name: 'installer bootstrap' },
      target: { kind: 'agent_package', id: pkg.id, name: pkg.name },
      data: { via: hasBearer ? 'console' : 'bootstrap-token' } });

    const tenant = (await raw('select id, slug from citadel.tenant where id=$1',
                              [pkg.tenant_id]))[0];
    const filename =
      `citadel-agent-${pkg.name.replace(/[^a-z0-9-]+/gi, '')}-${pkg.os_family}` +
      `.${pkg.installer === 'ps1' ? 'ps1' : 'sh'}`;
    const contentType = pkg.installer === 'ps1' ? 'text/plain' : 'application/x-sh';
    const script = renderInstaller(pkg, tenant);

    /* An installer is fetched by curl as often as by the console: the
       bootstrap-token path (always curl) and an explicit `?raw=1` stream the
       script as an attachment; the console's fetch receives JSON and builds
       the file itself. */
    if (!hasBearer || query.raw === '1')
      return { __raw: script, filename, content_type: contentType };
    return { __status: 200, filename, content_type: contentType, script };
  }, { public: true });

  route('POST', '/v1/agent/packages/:id/revoke', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'agent.deploy');
    const rows = await q(
      `update citadel.agent_package set revoked_at = now()
        where id = $1 and tenant_id = $2 and revoked_at is null
        returning id, name, os_family`, [params.id, ctx.tenantId]);
    if (!rows.length) throw new HttpError(409, 'conflict', 'already revoked or not found');
    await emit(q, { tenantId: ctx.tenantId, category: 'agent',
      action: 'agent.package_revoked', severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'agent_package', id: rows[0].id, name: rows[0].name } });
    return { ...rows[0], revoked: true };
  });

  /* ── host module state ─────────────────────────────────────────────────
     Resolution order, mirroring BEST: a server-side LOCK wins outright;
     otherwise the recorded state wins; otherwise the catalogue default. */
  const stateSql =
    `select m.key, m.label, m.category, m.default_on,
            s.state recorded, s.locked, s.source,
            case when s.state is null then (case when m.default_on then 'enabled' else 'disabled' end)
                 else s.state end as effective
       from citadel.agent_module m
       left join citadel.host_module_state s on s.module_key = m.key and s.host_id = $1
      order by m.sort`;

  route('GET', '/v1/hosts/:id/modules', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'session.view');
    const host = await q('select id from citadel.host where id = $1 and tenant_id = $2',
      [params.id, ctx.tenantId]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');
    return { data: await q(stateSql, [params.id]) };
  });

  route('POST', '/v1/agent/hosts/:id/modules', async ({ q, ctx, params, body }) => {
    /* Client (panel/CLI, service token) may toggle anything not locked by
       policy. A locked module yields only to an agent.deploy holder — the
       lock IS the point, it must be stronger than any local admin. */
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'agent.deploy');
    const host = await q('select id, hostname from citadel.host where id = $1 and tenant_id = $2',
      [params.id, ctx.tenantId]);
    if (!host.length) throw new HttpError(404, 'not_found', 'host');
    /* lock/unlock alone must work without a state change; state alone must
       be a real one */
    if (body.state !== undefined && body.state !== null && !['enabled', 'disabled'].includes(body.state))
      throw new HttpError(400, 'validation_error', 'state must be enabled | disabled');
    if ((body.state === undefined || body.state === null) && body.lock === undefined)
      throw new HttpError(400, 'validation_error', 'nothing to change: pass state and/or lock');

    let keys = body.all
      ? (await q(moduleCatalogueSql())).map(m => m.key)
      : [body.module];
    if (!keys[0]) throw new HttpError(400, 'validation_error', 'module required (or all: true)');

    // Locking/unlocking core is fine (it stays on either way). DISABLING it
    // never is: an explicit request refuses outright, and a bulk "disable
    // all" simply skips it — the big red button still leaves the host managed.
    if (keys.includes('core') && body.state === 'disabled') {
      if (!body.all) throw new HttpError(400, 'validation_error',
        'Agent Core cannot be disabled — an unmanaged host is worse than an unprotected one');
      keys = keys.filter(k => k !== 'core');
    }

    const states = await q(`select module_key, locked from citadel.host_module_state
                             where host_id = $1 and module_key = any($2::text[])`,
                           [params.id, keys]);
    const lockedKeys = states.filter(x => x.locked).map(x => x.module_key);
    if (lockedKeys.length && ctx.serviceRole) {
      throw new HttpError(403, 'module_locked',
        `${lockedKeys.join(', ')} locked by server policy — change from the console (agent.deploy)`);
    }

    for (const key of keys) {
      const known = await q('select 1 from citadel.agent_module where key = $1', [key]);
      if (!known.length) throw new HttpError(400, 'validation_error', `unknown module ${key}`);
      if (body.state !== undefined && body.state !== null)
        await q(`insert into citadel.host_module_state (host_id, module_key, state, source, changed_at)
                 values ($1,$2,$3,$4,now())
                 on conflict (host_id, module_key)
                   do update set state = excluded.state, source = excluded.source,
                                 changed_at = excluded.changed_at`,
          [params.id, key, body.state, ctx.serviceRole ? 'client' : 'policy']);
    }

    await emit(q, { tenantId: ctx.tenantId, category: 'agent',
      action: body.all ? 'agent.modules_bulk_changed' : 'agent.module_changed',
      severity: 'notice',
      actor: ctx.serviceRole ? { kind: 'agent', display_name: host[0].hostname } : actorOf(ctx),
      target: { kind: 'host', id: host[0].id, name: host[0].hostname },
      data: { modules: keys, state: body.state, lock: Boolean(body.lock) } });

    const lock = body.lock === true && !ctx.serviceRole;
    if (body.lock !== undefined && !ctx.serviceRole) {
      // administrative lock/unlock recorded distinctly — a DISABLE with a lock
      // and a mere disable are different security postures
      await q(`update citadel.host_module_state set locked = $3
                where host_id = $1 and module_key = any($2::text[])`,
              [params.id, keys, lock]);
    }
    // a command that returns the resulting state view — 200, not 201
    return { __status: 200, data: await q(stateSql, [params.id]) };
  });
}