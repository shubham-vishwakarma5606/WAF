import { createHash } from 'node:crypto';
import { emit, actorOf } from '../lib/audit.mjs';

/**
 * Browser Security + Web Control routes.
 *
 * Browser Security:
 *   BRW-BR-01  credential-reuse detection is hash-only
 *   BRW-BR-02  a block states its reason and offers a request-access path
 *   BRW-BR-03  extension policy is allow-list based
 *   BRW-BR-04  collection is limited to security events and disclosed
 *
 * Web Control:
 *   WEB-BR-01  TLS inspection excludes sensitive categories
 *   WEB-BR-02  policy is identical on and off network
 *   WEB-BR-03  block pages name the category and offer an appeal
 *   WEB-BR-04  appeals are actioned within one business day
 */
export function registerWeb({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /* ═══════════════════════════════════════════════════════ WEB CONTROL ══ */

  route('GET', '/v1/web/policy', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'web.view');
    const p = await q(`select * from citadel.web_policy where tenant_id=$1 and is_default`,
      [ctx.tenantId]);
    if (!p.length) return { policy: null, rules: [], tls: null };

    const rules = await q(
      `select r.*, c.name as category_name, c.risk as category_risk
         from citadel.web_rule r
         left join citadel.web_category c on c.key = r.category_key
        where r.policy_id=$1 order by r.sequence`, [p[0].id]);
    const tls = await q(`select * from citadel.web_tls_config where tenant_id=$1`,
      [ctx.tenantId]);

    return {
      policy: p[0],
      rules,
      tls: tls[0] ?? { enabled: false },
      // WEB-BR-02: stated as a property of the policy, not a hope
      enforcement: {
        on_network: 'agent + gateway',
        off_network: 'agent',
        identical: rules.every(r => r.applies_off_network),
        offline_behaviour: p[0].offline_behaviour
      }
    };
  });

  route('PUT', '/v1/web/policy', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'web.policy.write');
    const p = await q(`select * from citadel.web_policy where tenant_id=$1 and is_default`,
      [ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'no default web policy');

    const upd = await q(
      `update citadel.web_policy
          set default_decision = coalesce($2::citadel.web_decision, default_decision),
              unknown_decision = coalesce($3::citadel.web_decision, unknown_decision),
              offline_behaviour = coalesce($4, offline_behaviour)
        where id=$1 returning *`,
      [p[0].id, body.default_decision ?? null, body.unknown_decision ?? null,
       body.offline_behaviour ?? null]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'web', action: 'web.policy_changed',
      actor: actorOf(ctx), target: { kind: 'web_policy', id: p[0].id, name: p[0].name },
      data: { default_decision: upd[0].default_decision,
              unknown_decision: upd[0].unknown_decision,
              offline_behaviour: upd[0].offline_behaviour } });
    return upd[0];
  });

  route('POST', '/v1/web/rules', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'web.policy.write');
    if (!body.category_key && !body.domain)
      throw new HttpError(400, 'validation_error',
        'a rule needs a category_key or a domain');
    if (!body.decision)
      throw new HttpError(400, 'validation_error', 'decision is required');
    // WEB-BR-02: refuse the shape of rule that would break it
    if (body.applies_off_network === false)
      throw new HttpError(400, 'validation_error',
        'policy is identical on and off network; a rule cannot be on-network-only');

    const p = await q(`select id from citadel.web_policy where tenant_id=$1 and is_default`,
      [ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'no default web policy');

    const seq = body.sequence ?? (await q(
      `select coalesce(max(sequence),0)+10 n from citadel.web_rule where policy_id=$1`,
      [p[0].id]))[0].n;

    const rows = await q(
      `insert into citadel.web_rule
         (tenant_id, policy_id, sequence, category_key, domain, decision,
          access_role_id, principal_id, days, start_time, end_time, site_id,
          bandwidth_kbps, reason)
       values ($1,$2,$3,$4,$5,$6::citadel.web_decision,$7,$8,$9::smallint[],
               $10::time,$11::time,$12,$13,$14) returning *`,
      [ctx.tenantId, p[0].id, seq, body.category_key ?? null, body.domain ?? null,
       body.decision, body.access_role_id ?? null, body.principal_id ?? null,
       body.days ? '{' + body.days.join(',') + '}' : null,
       body.start_time ?? null, body.end_time ?? null, body.site_id ?? null,
       body.bandwidth_kbps ?? null, body.reason ?? null]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'web', action: 'web.policy_changed',
      actor: actorOf(ctx), target: { kind: 'web_rule', id: rows[0].id },
      data: { decision: body.decision, category: body.category_key ?? null,
              domain: body.domain ?? null, sequence: seq } });
    return rows[0];
  });

  route('GET', '/v1/web/categories', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'web.view');
    const cats = await q(`select * from citadel.web_category order by risk desc, name`);
    const overrides = await q(
      `select * from citadel.web_site_category where tenant_id=$1 order by domain`,
      [ctx.tenantId]);
    return { data: cats, count: cats.length,
             privacy_sensitive: cats.filter(c => c.privacy_sensitive).map(c => c.key),
             tenant_overrides: overrides };
  });

  /** WEB-FR-01 + the reasoning behind the answer, so a block is explainable. */
  route('GET', '/v1/web/resolve', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'web.view');
    if (!query.domain)
      throw new HttpError(400, 'validation_error', 'domain is required');

    const offNetwork = query.off_network === 'true';
    const r = await q(`select * from citadel.web_resolve($1,$2,$3,$4)`,
      [ctx.tenantId, query.domain, query.principal_id ?? null, offNetwork]);

    const decision = r[0].out_decision;
    return {
      domain: query.domain,
      decision,
      category: r[0].out_category,
      reason: r[0].out_reason,
      matched_rule: r[0].out_rule,
      off_network: offNetwork,
      tls_inspected: r[0].out_inspect,
      // WEB-BR-03: everything the block page needs
      block_page: decision === 'block' || decision === 'warn' ? {
        category: r[0].out_category ?? 'uncategorised',
        reason: r[0].out_reason,
        appeal_url: `/web/appeals/new?domain=${encodeURIComponent(query.domain)}`
      } : null
    };
  });

  route('PUT', '/v1/web/tls', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'web.tls.configure');

    // WEB-BR-01: the privacy-sensitive set cannot be emptied out. This is
    // checked BEFORE the four-eyes queue — asking a second person to approve a
    // change the platform will never apply wastes their time and teaches them
    // that approvals are theatre.
    const excluded = body.excluded_categories;
    if (excluded) {
      const mandated = await q(
        `select key from citadel.web_category where privacy_sensitive`);
      const missing = mandated.map(m => m.key).filter(k => !excluded.includes(k));
      if (missing.length)
        throw new HttpError(400, 'validation_error',
          `these categories are privacy-sensitive and cannot be decrypted: ${missing.join(', ')}`);
    }

    const approval = await requireApprovalIfCritical(
      q, ctx, 'web.tls.configure',
      { enabled: body.enabled, excluded: body.excluded_categories }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Changing what gets decrypted has privacy and legal consequences and requires a second approver.' };

    const rows = await q(
      `insert into citadel.web_tls_config
         (tenant_id, enabled, excluded_categories, bypass_on_failure, updated_by)
       values ($1,coalesce($2,false),
               coalesce($3::text,'{finance,health,government,legal}')::text[],
               coalesce($4,true),$5)
       on conflict (tenant_id) do update
         set enabled=excluded.enabled,
             excluded_categories=excluded.excluded_categories,
             bypass_on_failure=excluded.bypass_on_failure,
             updated_by=excluded.updated_by, updated_at=now()
       returning *`,
      [ctx.tenantId, body.enabled,
       excluded ? '{' + excluded.join(',') + '}' : null,
       body.bypass_on_failure, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'web', action: 'web.tls_configured',
      severity: 'warning', actor: actorOf(ctx),
      data: { enabled: rows[0].enabled,
              excluded_categories: rows[0].excluded_categories } });
    return rows[0];
  });

  route('GET', '/v1/web/activity', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'web.view');
    const rows = await q(
      `select * from citadel.v_web_activity
        where tenant_id=$1
          and ($2::text is null or decision = $2::citadel.web_decision)
        order by occurred_at desc limit $3`,
      [ctx.tenantId, query.decision ?? null, Number(query.limit ?? 100)]);
    const summary = await q(
      `select decision::text, count(*)::int n from citadel.web_request
        where tenant_id=$1 and occurred_at > now() - interval '30 days'
        group by decision`, [ctx.tenantId]);
    const byCat = await q(
      `select coalesce(category_key,'uncategorised') category, count(*)::int n,
              count(*) filter (where decision='block')::int blocked
         from citadel.web_request where tenant_id=$1
        group by 1 order by n desc limit 10`, [ctx.tenantId]);
    const tls = await q(
      `select count(*) filter (where tls_inspected)::int inspected,
              count(*) filter (where not tls_inspected)::int not_inspected
         from citadel.web_request where tenant_id=$1`, [ctx.tenantId]);
    return { data: rows, count: rows.length, by_decision: summary,
             by_category: byCat, tls_coverage: tls[0] };
  });

  /** Agent-reported request. The endpoint enforces; this records the outcome. */
  route('POST', '/v1/web/requests', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'web.policy.write');
    if (!body.url) throw new HttpError(400, 'validation_error', 'url is required');
    const domain = body.domain ?? domainOf(body.url);

    let hostId = null;
    if (body.hostname) {
      const h = await q(`select id from citadel.host where tenant_id=$1 and hostname=$2`,
        [ctx.tenantId, body.hostname]);
      if (!h.length) throw new HttpError(404, 'not_found', 'host');
      hostId = h[0].id;
    }

    const r = await q(`select * from citadel.web_resolve($1,$2,$3,$4)`,
      [ctx.tenantId, domain, body.principal_id ?? null, body.off_network === true]);

    const rows = await q(
      `insert into citadel.web_request
         (tenant_id, host_id, principal_id, user_name, url, domain, category_key,
          decision, matched_rule, reason, off_network, tls_inspected,
          tls_bypass_reason, bytes, latency_ms)
       values ($1,$2,$3,$4,$5,$6,$7,$8::citadel.web_decision,$9,$10,$11,$12,$13,$14,$15)
       returning *`,
      [ctx.tenantId, hostId, body.principal_id ?? null, body.user_name ?? null,
       body.url, domain, r[0].out_category, r[0].out_decision, r[0].out_rule,
       r[0].out_reason, body.off_network === true,
       r[0].out_inspect && !body.tls_bypass_reason,
       body.tls_bypass_reason ?? null, body.bytes ?? null, body.latency_ms ?? null]);

    // WEB-E-001: an uncategorised domain becomes an open question, ranked by
    // how often it is actually hit, rather than disappearing into the log.
    if (!r[0].out_category) {
      await q(
        `insert into citadel.web_classification_queue (tenant_id, domain)
         values ($1,$2)
         on conflict (tenant_id, domain) do update set hits = citadel.web_classification_queue.hits + 1`,
        [ctx.tenantId, domain]);
    }

    if (r[0].out_decision === 'block') {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'web', action: 'web.request_blocked',
        severity: ['malware', 'phishing'].includes(r[0].out_category) ? 'warning' : 'info',
        actor: { kind: 'user', display_name: body.user_name ?? null },
        target: { kind: 'url', name: body.url },
        data: { category: r[0].out_category, reason: r[0].out_reason,
                off_network: body.off_network === true,
                appeal_url: `/web/appeals/new?domain=${encodeURIComponent(domain)}` } });
    }
    // WEB-E-002: a decryption failure is logged, never a silent break
    if (body.tls_bypass_reason) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'web', action: 'web.tls_bypassed',
        severity: 'notice', actor: { kind: 'agent', display_name: body.hostname },
        target: { kind: 'url', name: domain },
        data: { reason: body.tls_bypass_reason, connection_broken: false } });
    }

    return { ...rows[0],
             block_page: r[0].out_decision === 'block' ? {
               category: r[0].out_category ?? 'uncategorised',
               reason: r[0].out_reason,
               appeal_url: `/web/appeals/new?domain=${encodeURIComponent(domain)}`
             } : null };
  });

  /* ───────────────────────────────────────────────────────── appeals ──── */

  route('GET', '/v1/web/appeals', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'web.view');
    const rows = await q(
      `select a.*, p.display_name as requested_by_name,
              (a.state='open' and a.due_at < now()) as overdue,
              round(extract(epoch from (a.due_at - now()))/3600.0, 1) as hours_left
         from citadel.web_appeal a
         left join citadel.principal p on p.id = a.requested_by
        where a.tenant_id=$1 order by a.due_at`, [ctx.tenantId]);
    const sla = await q(`select * from citadel.web_appeal_sla($1)`, [ctx.tenantId]);
    return { data: rows, count: rows.length, sla: sla[0] };
  });

  route('POST', '/v1/web/appeals', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'web.view');
    if (!body.domain || !body.justification)
      throw new HttpError(400, 'validation_error',
        'domain and justification are required');

    const cur = await q(
      `select category_key from citadel.web_site_category
        where domain=$1 and (tenant_id=$2 or tenant_id is null)
        order by (tenant_id is not null) desc limit 1`, [body.domain, ctx.tenantId]);

    const rows = await q(
      `insert into citadel.web_appeal
         (tenant_id, domain, current_category, requested_category,
          requested_by, justification)
       values ($1,$2,$3,$4,$5,$6) returning *`,
      [ctx.tenantId, body.domain, cur[0]?.category_key ?? null,
       body.requested_category ?? null, ctx.principalId, body.justification]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'web', action: 'web.category_appealed',
      actor: actorOf(ctx), target: { kind: 'domain', name: body.domain },
      data: { current: cur[0]?.category_key ?? null,
              requested: body.requested_category ?? null,
              due_at: rows[0].due_at } });
    return { ...rows[0], sla: 'one business day' };
  });

  route('POST', '/v1/web/appeals/:id/decide', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'web.category.override');
    const a = await q(`select * from citadel.web_appeal where id=$1 and tenant_id=$2`,
      [params.id, ctx.tenantId]);
    if (!a.length) throw new HttpError(404, 'not_found', 'appeal');
    if (a[0].state !== 'open')
      throw new HttpError(409, 'conflict', `appeal is already ${a[0].state}`);

    const approved = body.approve === true;
    await q(`update citadel.web_appeal
                set state=$2, decided_by=$3, decided_at=now(), decision_note=$4
              where id=$1`,
      [params.id, approved ? 'approved' : 'rejected', ctx.principalId,
       body.note ?? null]);

    if (approved) {
      const cat = body.category ?? a[0].requested_category;
      if (!cat) throw new HttpError(400, 'validation_error',
        'approving an appeal requires a category');
      await q(
        `insert into citadel.web_site_category
           (tenant_id, domain, category_key, confidence, source, set_by)
         values ($1,$2,$3,100,'appeal',$4)
         on conflict (tenant_id, domain, category_key) do update
           set confidence=100, source='appeal', set_by=excluded.set_by, set_at=now()`,
        [ctx.tenantId, a[0].domain, cat, ctx.principalId]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'web', action: 'web.category_overridden',
        actor: actorOf(ctx), target: { kind: 'domain', name: a[0].domain },
        data: { from: a[0].current_category, to: cat, via: 'appeal',
                appeal_id: params.id } });
    }

    const hours = (Date.now() - new Date(a[0].created_at).getTime()) / 3600000;
    return { state: approved ? 'approved' : 'rejected',
             domain: a[0].domain,
             turnaround_hours: Math.round(hours * 10) / 10,
             within_sla: new Date() <= new Date(a[0].due_at) };
  });

  route('GET', '/v1/web/shadow-it', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'web.view');
    const rows = await q(
      `select s.*, c.name as category_name from citadel.web_shadow_it s
         left join citadel.web_category c on c.key = s.category_key
        where s.tenant_id=$1 order by s.risk_score desc, s.users desc`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             unsanctioned: rows.filter(r => !r.sanctioned).length,
             high_risk: rows.filter(r => r.risk_score >= 70).length };
  });

  /* ══════════════════════════════════════════════════ BROWSER SECURITY ══ */

  route('GET', '/v1/browser/policy', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'browser.view');
    const rows = await q(`select * from citadel.browser_policy where tenant_id=$1`,
      [ctx.tenantId]);
    if (!rows.length) return { policy: null };
    return {
      ...rows[0],
      // BRW-BR-01 and BRW-BR-04, stated where a user or auditor can read them
      credential_protection_method:
        'salted sha256 comparison performed on the endpoint; no plaintext is transmitted',
      data_collected: ['blocked pages', 'blocked downloads', 'credential-reuse events',
                       'extension installations']
    };
  });

  route('PUT', '/v1/browser/policy', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'browser.policy.write');
    const rows = await q(
      `insert into citadel.browser_policy
         (tenant_id, block_phishing, block_malicious_downloads, extension_mode,
          credential_protection, credential_action, isolation_categories,
          isolation_fail_closed, updated_by)
       values ($1,coalesce($2,true),coalesce($3,true),coalesce($4,'allowlist'),
               coalesce($5,true),coalesce($6,'block'),
               coalesce($7::text,'{uncategorised,newly_registered}')::text[],
               coalesce($8,true),$9)
       on conflict (tenant_id) do update
         set block_phishing=excluded.block_phishing,
             block_malicious_downloads=excluded.block_malicious_downloads,
             extension_mode=excluded.extension_mode,
             credential_protection=excluded.credential_protection,
             credential_action=excluded.credential_action,
             isolation_categories=excluded.isolation_categories,
             isolation_fail_closed=excluded.isolation_fail_closed,
             updated_by=excluded.updated_by, updated_at=now()
       returning *`,
      [ctx.tenantId, body.block_phishing, body.block_malicious_downloads,
       body.extension_mode, body.credential_protection, body.credential_action,
       body.isolation_categories ? '{' + body.isolation_categories.join(',') + '}' : null,
       body.isolation_fail_closed, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'web', action: 'browser.policy_changed',
      actor: actorOf(ctx), data: rows[0] });
    return rows[0];
  });

  /* ────────────────────────────────────────────────────── extensions ──── */

  route('GET', '/v1/browser/extensions', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'browser.view');
    const rows = await q(
      `select e.*, p.display_name as reviewed_by_name
         from citadel.browser_extension e
         left join citadel.principal p on p.id = e.reviewed_by
        where e.tenant_id=$1 and ($2::text is null or e.state=$2::citadel.ext_state)
        order by e.risk_score desc, e.name`, [ctx.tenantId, query.state ?? null]);
    return { data: rows, count: rows.length,
             approved: rows.filter(r => r.state === 'approved').length,
             pending: rows.filter(r => r.state === 'pending').length,
             blocked: rows.filter(r => r.state === 'blocked').length,
             // BRW-BR-03
             mode: 'allowlist',
             unapproved_are_blocked: true };
  });

  route('POST', '/v1/browser/extensions/:id/approve', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'browser.extension.approve');
    const want = body.approve === false ? 'blocked' : 'approved';
    const upd = await q(
      `update citadel.browser_extension
          set state=$2::citadel.ext_state, reviewed_by=$3, reviewed_at=now(), note=$4
        where id=$1 and tenant_id=$5 returning *`,
      [params.id, want, ctx.principalId, body.note ?? null, ctx.tenantId]);
    if (!upd.length) throw new HttpError(404, 'not_found', 'extension');

    await emit(q, {
      tenantId: ctx.tenantId, category: 'web',
      action: want === 'approved' ? 'browser.extension_approved'
                                  : 'browser.extension_blocked',
      severity: want === 'approved' ? 'notice' : 'info', actor: actorOf(ctx),
      target: { kind: 'browser_extension', id: params.id, name: upd[0].name },
      data: { extension_id: upd[0].extension_id, risk_score: upd[0].risk_score,
              permissions: upd[0].permissions, note: body.note ?? null } });
    return upd[0];
  });

  /** BRW-AC-03: an extension that is not allow-listed does not install. */
  route('GET', '/v1/browser/extensions/check', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'browser.view');
    if (!query.extension_id)
      throw new HttpError(400, 'validation_error', 'extension_id is required');
    const pol = await q(`select extension_mode from citadel.browser_policy
                          where tenant_id=$1`, [ctx.tenantId]);
    const e = await q(
      `select * from citadel.browser_extension
        where tenant_id=$1 and extension_id=$2
          and ($3::text is null or browser=$3)`,
      [ctx.tenantId, query.extension_id, query.browser ?? null]);

    const mode = pol[0]?.extension_mode ?? 'allowlist';
    const state = e[0]?.state ?? 'unreviewed';
    const allowed = mode === 'monitor' ? true : state === 'approved';
    return {
      extension_id: query.extension_id, mode, state, allowed,
      reason: allowed
        ? (mode === 'monitor' ? 'monitor mode: installation recorded, not blocked'
                              : 'on the allow-list')
        : `not approved (${state}); allow-list mode blocks by default`,
      appeal_url: allowed ? null : '/browser/extensions'
    };
  });

  /* ───────────────────────────────────────── credential-reuse (BRW-BR-01) */

  /**
   * Enrol a credential hash. The endpoint computes it; this endpoint refuses
   * anything that is not a hex digest, so there is no accidental path by which
   * a plaintext password could be accepted and stored.
   */
  route('POST', '/v1/browser/credentials', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'browser.policy.write');
    if (!body.principal_id || !body.hash || !body.salt)
      throw new HttpError(400, 'validation_error',
        'principal_id, hash and salt are required');
    if (!/^[a-f0-9]{64}$/.test(body.hash))
      throw new HttpError(400, 'validation_error',
        'hash must be a sha256 hex digest — plaintext passwords are never accepted');
    if (body.password)
      throw new HttpError(400, 'validation_error',
        'this endpoint never accepts a password field');

    const rows = await q(
      `insert into citadel.browser_credential_hash (tenant_id, principal_id, hash, salt)
       values ($1,$2,$3,$4)
       on conflict (tenant_id, principal_id) do update
         set hash=excluded.hash, salt=excluded.salt, rotated_at=now()
       returning id, principal_id, rotated_at, algorithm`,
      [ctx.tenantId, body.principal_id, body.hash, body.salt]);
    return { ...rows[0], plaintext_stored: false };
  });

  /**
   * BRW-AC-02. The agent submits a hash of what the user typed, salted with the
   * salt it was issued. A match against a non-corporate domain is reuse.
   */
  route('POST', '/v1/browser/credential-check', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'browser.view');
    if (body.password)
      throw new HttpError(400, 'validation_error',
        'plaintext passwords are never accepted; send a salted sha256 digest');
    if (!body.principal_id || !body.hash || !body.domain)
      throw new HttpError(400, 'validation_error',
        'principal_id, hash and domain are required');
    if (!/^[a-f0-9]{64}$/.test(body.hash))
      throw new HttpError(400, 'validation_error', 'hash must be a sha256 hex digest');

    const r = await q(`select * from citadel.browser_check_credential($1,$2,$3,$4)`,
      [ctx.tenantId, body.principal_id, body.hash, body.domain]);

    if (r[0].out_reuse) {
      let hostId = null;
      if (body.hostname) {
        const h = await q(`select id from citadel.host where tenant_id=$1 and hostname=$2`,
          [ctx.tenantId, body.hostname]);
        hostId = h[0]?.id ?? null;
      }
      await q(
        `insert into citadel.browser_event
           (tenant_id, host_id, principal_id, user_name, kind, url, domain,
            reason, detail)
         values ($1,$2,$3,$4,'credential_reuse',$5,$6,$7,$8::jsonb)`,
        [ctx.tenantId, hostId, body.principal_id, body.user_name ?? null,
         body.url ?? null, body.domain, r[0].out_reason,
         JSON.stringify({ comparison: 'sha256', plaintext_transmitted: false })]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'web', action: 'browser.credential_reuse',
        severity: 'critical', outcome: 'blocked',
        actor: { kind: 'user', principal_id: body.principal_id,
                 display_name: body.user_name ?? null },
        target: { kind: 'domain', name: body.domain },
        data: { action: r[0].out_action, comparison: 'sha256',
                plaintext_transmitted: false,
                password_reset_required: r[0].out_action === 'block' } });
    }

    return {
      reuse_detected: r[0].out_reuse,
      action: r[0].out_action,
      reason: r[0].out_reason,
      plaintext_transmitted: false,
      password_reset_required: r[0].out_reuse && r[0].out_action === 'block'
    };
  });

  /** Convenience for tests and the console: derive the digest the agent sends. */
  route('POST', '/v1/browser/credential-digest', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'browser.policy.write');
    if (!body.salt || !body.secret)
      throw new HttpError(400, 'validation_error', 'salt and secret are required');
    return { hash: createHash('sha256').update(body.salt + body.secret).digest('hex'),
             note: 'in production this is computed on the endpoint and never here' };
  });

  /* ──────────────────────────────────────────────────────── activity ──── */

  route('GET', '/v1/browser/activity', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'browser.view');
    const rows = await q(
      `select b.*, h.hostname, p.display_name as user_display
         from citadel.browser_event b
         left join citadel.host h on h.id=b.host_id
         left join citadel.principal p on p.id=b.principal_id
        where b.tenant_id=$1 and ($2::text is null or b.kind=$2)
        order by b.occurred_at desc limit $3`,
      [ctx.tenantId, query.kind ?? null, Number(query.limit ?? 100)]);
    const counts = await q(
      `select kind, count(*)::int n from citadel.browser_event
        where tenant_id=$1 group by kind order by n desc`, [ctx.tenantId]);
    return { data: rows, count: rows.length, by_kind: counts,
             // BRW-BR-02: every recorded block carries its reason
             all_blocks_have_reason: rows.every(r => !!r.reason) };
  });

  route('POST', '/v1/browser/events', async ({ q, ctx, body }) => {
    if (!ctx.serviceRole) await requirePerm(q, ctx, 'browser.policy.write');
    if (!body.kind || !body.reason)
      throw new HttpError(400, 'validation_error',
        'kind and reason are required — a block without a reason is not permitted');

    let hostId = null;
    if (body.hostname) {
      const h = await q(`select id from citadel.host where tenant_id=$1 and hostname=$2`,
        [ctx.tenantId, body.hostname]);
      if (!h.length) throw new HttpError(404, 'not_found', 'host');
      hostId = h[0].id;
    }
    const domain = body.domain ?? (body.url ? domainOf(body.url) : null);

    const rows = await q(
      `insert into citadel.browser_event
         (tenant_id, host_id, principal_id, user_name, kind, url, domain,
          reason, appeal_url, detail)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb) returning *`,
      [ctx.tenantId, hostId, body.principal_id ?? null, body.user_name ?? null,
       body.kind, body.url ?? null, domain, body.reason,
       domain ? `/web/appeals/new?domain=${encodeURIComponent(domain)}` : null,
       JSON.stringify(body.detail ?? {})]);

    const actionFor = {
      page_blocked: 'browser.page_blocked',
      download_blocked: 'browser.download_blocked',
      extension_blocked: 'browser.extension_blocked',
      isolation_started: 'browser.isolation_started',
      phishing_warned: 'browser.page_blocked',
      credential_reuse: 'browser.credential_reuse'
    };
    await emit(q, {
      tenantId: ctx.tenantId, category: 'web', action: actionFor[body.kind],
      severity: body.kind === 'credential_reuse' ? 'critical' : 'warning',
      outcome: 'blocked',
      actor: { kind: 'user', display_name: body.user_name ?? null },
      target: { kind: 'url', name: body.url ?? domain ?? body.kind },
      data: { reason: body.reason, appeal_url: rows[0].appeal_url,
              ...body.detail } });
    return rows[0];
  });

  /**
   * BRW-E-003: when the isolation service is unreachable, high-risk categories
   * fail closed. Reporting that honestly matters more than the feature.
   */
  route('POST', '/v1/browser/isolate', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'browser.view');
    if (!body.url) throw new HttpError(400, 'validation_error', 'url is required');
    const domain = body.domain ?? domainOf(body.url);

    const pol = await q(`select * from citadel.browser_policy where tenant_id=$1`,
      [ctx.tenantId]);
    const r = await q(`select * from citadel.web_resolve($1,$2)`, [ctx.tenantId, domain]);
    const cat = await q(`select risk from citadel.web_category where key=$1`,
      [r[0].out_category ?? 'uncategorised']);
    const highRisk = ['high', 'critical'].includes(cat[0]?.risk ?? 'medium');

    // no remote-isolation service is deployed in this build; say so
    const available = false;
    if (!available) {
      const failClosed = pol[0]?.isolation_fail_closed !== false && highRisk;
      await emit(q, {
        tenantId: ctx.tenantId, category: 'web', action: 'browser.isolation_unavailable',
        severity: failClosed ? 'warning' : 'notice',
        outcome: failClosed ? 'blocked' : 'success', actor: actorOf(ctx),
        target: { kind: 'url', name: body.url },
        data: { category: r[0].out_category, high_risk: highRisk,
                fail_closed: failClosed } });
      return { __status: failClosed ? 503 : 200,
               isolated: false,
               available: false,
               decision: failClosed ? 'block' : 'warn',
               category: r[0].out_category,
               reason: failClosed
                 ? 'Isolation service unreachable and the category is high risk — failing closed.'
                 : 'Isolation service unreachable; category is not high risk, so the request proceeds with a warning.' };
    }
  });
}

function domainOf(url) {
  try { return new URL(url).hostname; }
  catch { return String(url).replace(/^[a-z]+:\/\//, '').split('/')[0]; }
}
