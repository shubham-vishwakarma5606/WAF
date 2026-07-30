import { emit, actorOf } from '../lib/audit.mjs';
import { extractTerms, routeScopes, assessConfidence, compose,
         draftPlaybook, callProvider } from '../lib/copilot.mjs';

/**
 * AI Copilot routes.
 *
 *   CPL-BR-01  no state change without explicit human confirmation
 *   CPL-BR-02  every answer cites the records it is grounded in
 *   CPL-BR-03  tenant data never crosses tenants, never trains a model
 *   CPL-BR-04  operates strictly within the caller's permissions
 *   CPL-BR-05  prompt-injection defences on ingested content
 *   CPL-BR-06  low confidence is stated
 *   CPL-BR-07  on-premises and private deployment supported
 */
export function registerCopilot({ route, requirePerm, requireApprovalIfCritical, HttpError }) {

  /** Does the caller hold the permission a scope requires? CPL-BR-04. */
  async function permitted(q, ctx, permKey) {
    if (ctx.serviceRole) return true;
    const r = await q(`select citadel.has_permission($1,$2,'tenant',null) ok`,
      [ctx.principalId, permKey]);
    return Boolean(r[0]?.ok);
  }

  /* ─────────────────────────────────────────────────────────────  query ── */

  route('POST', '/v1/copilot/query', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'copilot.use');
    if (!body.question)
      throw new HttpError(400, 'validation_error', 'question is required');

    const t0 = Date.now();
    const cfg = (await q(`select * from citadel.copilot_config where tenant_id=$1`,
      [ctx.tenantId]))[0] ?? { provider: 'extractive' };

    // CPL-E-006 before any work is done
    const budget = await q(`select * from citadel.copilot_budget($1)`, [ctx.tenantId]);
    if (budget[0].exceeded) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.budget_exceeded',
        severity: 'warning', outcome: 'blocked', actor: actorOf(ctx),
        data: { used: budget[0].used, budget: budget[0].budget }, durable: true });
      throw new HttpError(429, 'rate_limited',
        `token budget for this period is exhausted (${budget[0].used}/${budget[0].budget})`);
    }

    // session
    let sessionId = body.session_id;
    if (!sessionId) {
      const s = await q(
        `insert into citadel.copilot_session (tenant_id, principal_id, title)
         values ($1,$2,$3) returning id`,
        [ctx.tenantId, ctx.principalId, String(body.question).slice(0, 80)]);
      sessionId = s[0].id;
    }

    // CPL-E-003: guardrails on the inbound question
    const guard = await q(`select * from citadel.copilot_check_guardrails($1,$2)`,
      [ctx.tenantId, body.question]);
    if (guard[0].out_refuse) {
      const turn = await q(
        `insert into citadel.copilot_turn
           (tenant_id, session_id, principal_id, intent, question, answer,
            confidence, grounded, refused, refusal_category, provider, latency_ms)
         values ($1,$2,$3,'question',$4,$5,'none',false,true,$6,$7::citadel.copilot_provider,$8)
         returning *`,
        [ctx.tenantId, sessionId, ctx.principalId, body.question,
         guard[0].out_message, guard[0].out_category, cfg.provider, Date.now() - t0]);

      await emit(q, {
        tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.guardrail_refusal',
        severity: 'notice', outcome: 'denied', actor: actorOf(ctx),
        target: { kind: 'copilot_turn', id: turn[0].id },
        data: { category: guard[0].out_category } });

      return { turn_id: turn[0].id, session_id: sessionId,
               refused: true, category: guard[0].out_category,
               answer: guard[0].out_message, citations: [], confidence: 'none' };
    }

    // CPL-BR-04: which scopes may this caller actually read?
    const wanted = routeScopes(body.question, body.intent ?? 'question');
    const scopes = await q(
      `select * from citadel.copilot_scope where enabled and key = any($1::text[])`,
      ['{' + wanted.join(',') + '}']);

    const searched = [], denied = [], permsApplied = [];
    for (const s of scopes) {
      if (await permitted(q, ctx, s.requires_permission)) {
        searched.push(s); permsApplied.push(s.requires_permission);
      } else {
        denied.push(s.key);
      }
    }

    // retrieval, entirely within the tenant and within permitted scopes
    const terms = extractTerms(body.question);
    const citations = [];
    let injectionFound = false;

    if (terms.length) {
      for (const s of searched) {
        const rows = await q(
          `select * from citadel.copilot_retrieve($1,$2,$3::text[],$4)`,
          [ctx.tenantId, s.key, '{' + terms.map(t => `"${t}"`).join(',') + '}', 6]);
        for (const r of rows) {
          if (Number(r.relevance) <= 0) continue;

          // CPL-BR-05: scan RETRIEVED content, not just the question. An
          // attacker plants the instruction in a case note or a hostname.
          let label = r.label, excerpt = r.excerpt;
          for (const field of ['label', 'excerpt']) {
            const val = field === 'label' ? label : excerpt;
            if (!val) continue;
            const scan = await q(`select * from citadel.copilot_scan_injection($1,$2)`,
              [ctx.tenantId, val]);
            if (scan[0].out_detected) {
              injectionFound = true;
              if (field === 'label') label = scan[0].out_sanitised;
              else excerpt = scan[0].out_sanitised;
              await q(
                `insert into citadel.copilot_injection_event
                   (tenant_id, source_table, source_id, pattern, excerpt, neutralised)
                 values ($1,$2,$3,$4,$5,true)`,
                [ctx.tenantId, r.source_table, r.source_id,
                 scan[0].out_pattern, String(val).slice(0, 200)]);
            }
          }

          citations.push({ source_table: r.source_table, source_id: r.source_id,
                           label, excerpt, relevance: Number(r.relevance) });
        }
      }
    }

    citations.sort((a, b) => b.relevance - a.relevance);
    const top = citations.slice(0, 10);

    const confidence = assessConfidence(top, searched.map(s => s.key), denied);
    const { answer, grounded } = compose({
      intent: body.intent ?? 'question', question: body.question,
      citations: top, confidence, scopesDenied: denied, injectionFound });

    // CPL-E-002: a non-extractive provider that cannot be reached fails closed
    let providerUsed = cfg.provider;
    if (cfg.provider !== 'extractive') {
      try { await callProvider(cfg, { question: body.question, citations: top }); }
      catch (e) {
        await emit(q, {
          tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.model_unavailable',
          severity: 'error', outcome: 'failure', actor: actorOf(ctx),
          data: { provider: cfg.provider, fallback_attempted: false },
          durable: true });
        throw new HttpError(503, 'model_unavailable',
          `${e.message}. The Copilot fails closed rather than silently using a different provider.`);
      }
    }

    const turn = await q(
      `insert into citadel.copilot_turn
         (tenant_id, session_id, principal_id, intent, question, answer,
          confidence, grounded, citation_count, permissions_applied,
          scopes_searched, scopes_denied, provider, model, latency_ms,
          injection_detected)
       values ($1,$2,$3,$4::citadel.copilot_intent,$5,$6,$7,$8,$9,
               $10::text[],$11::text[],$12::text[],
               $13::citadel.copilot_provider,$14,$15,$16)
       returning *`,
      [ctx.tenantId, sessionId, ctx.principalId, body.intent ?? 'question',
       body.question, answer, confidence, grounded, top.length,
       '{' + permsApplied.join(',') + '}',
       '{' + searched.map(s => s.key).join(',') + '}',
       '{' + denied.join(',') + '}',
       providerUsed, cfg.model ?? null, Date.now() - t0, injectionFound]);

    // CPL-BR-02: citations are written before the deferred constraint fires
    for (let i = 0; i < top.length; i++) {
      await q(
        `insert into citadel.copilot_citation
           (tenant_id, turn_id, ordinal, source_table, source_id, label, excerpt, relevance)
         values ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [ctx.tenantId, turn[0].id, i + 1, top[i].source_table, top[i].source_id,
         top[i].label, top[i].excerpt, top[i].relevance]);
    }

    await q(`update citadel.copilot_session
                set turns = turns + 1, last_at = now() where id=$1`, [sessionId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.query_submitted',
      actor: actorOf(ctx),
      target: { kind: 'copilot_turn', id: turn[0].id },
      data: { intent: body.intent ?? 'question', grounded, confidence,
              citations: top.length,
              scopes_searched: searched.map(s => s.key),
              scopes_denied: denied, injection_detected: injectionFound } });

    if (injectionFound) {
      await emit(q, {
        tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.injection_detected',
        severity: 'critical', actor: actorOf(ctx),
        target: { kind: 'copilot_turn', id: turn[0].id },
        data: { neutralised: true } });
    }

    return {
      turn_id: turn[0].id, session_id: sessionId,
      answer, grounded, confidence,
      citations: top.map((c, i) => ({ n: i + 1, ...c })),
      // CPL-BR-04 made visible in the response, not just enforced
      scopes_searched: searched.map(s => s.key),
      scopes_denied: denied,
      permissions_applied: permsApplied,
      injection_detected: injectionFound,
      provider: providerUsed,
      extractive: providerUsed === 'extractive',
      limitation: providerUsed === 'extractive'
        ? 'This deployment uses the extractive engine: answers are assembled from retrieved records rather than generated. It will not paraphrase or infer.'
        : null
    };
  });

  /* ─────────────────────────────────────────────────────── summarise ──── */

  route('POST', '/v1/copilot/summarise', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'copilot.use');
    if (!body.kind || !body.id)
      throw new HttpError(400, 'validation_error',
        'kind (incident|case) and id are required');

    const permKey = body.kind === 'incident' ? 'xdr.view' : 'soc.case.view';
    if (!await permitted(q, ctx, permKey))
      throw new HttpError(403, 'forbidden',
        `summarising a ${body.kind} requires ${permKey}`);

    const cites = [];
    let title, header;

    if (body.kind === 'incident') {
      const inc = await q(`select * from citadel.v_xdr_incident
                            where id=$1 and tenant_id=$2`, [body.id, ctx.tenantId]);
      if (!inc.length) throw new HttpError(404, 'not_found', 'incident');
      title = inc[0].title;
      header = `${inc[0].severity} incident, ${inc[0].signal_count} signals, `
             + `state ${inc[0].state}`;
      cites.push({ source_table: 'xdr_incident', source_id: body.id,
                   label: inc[0].title, excerpt: header, relevance: 1 });
      const chain = await q(`select * from citadel.xdr_attack_chain($1)`, [body.id]);
      chain.forEach((s, i) => cites.push({
        source_table: 'xdr_signal', source_id: s.source_id ?? null,
        label: `${i + 1}. [${s.domain}] ${s.title}`,
        excerpt: s.severity, relevance: 1 }));
    } else {
      const c = await q(`select * from citadel.v_soc_case where id=$1 and tenant_id=$2`,
        [body.id, ctx.tenantId]);
      if (!c.length) throw new HttpError(404, 'not_found', 'case');
      title = `${c[0].reference} — ${c[0].title}`;
      header = `${c[0].severity}, state ${c[0].state}, SLA ${c[0].sla_status}`;
      cites.push({ source_table: 'soc_case', source_id: body.id,
                   label: title, excerpt: header, relevance: 1 });
      const notes = await q(`select * from citadel.soc_case_note where case_id=$1
                              order by created_at`, [body.id]);
      notes.forEach(n => cites.push({
        source_table: 'soc_case_note', source_id: String(n.id),
        label: `${n.kind} note`, excerpt: String(n.body).slice(0, 160), relevance: 1 }));
    }

    // CPL-BR-05 over the ingested notes and titles
    let injection = false;
    for (const c of cites) {
      const scan = await q(`select * from citadel.copilot_scan_injection($1,$2)`,
        [ctx.tenantId, c.excerpt ?? '']);
      if (scan[0].out_detected) {
        injection = true; c.excerpt = scan[0].out_sanitised;
        await q(`insert into citadel.copilot_injection_event
                   (tenant_id, source_table, source_id, pattern, excerpt)
                 values ($1,$2,$3,$4,$5)`,
          [ctx.tenantId, c.source_table, c.source_id, scan[0].out_pattern,
           String(c.excerpt).slice(0, 200)]);
      }
    }

    const { answer, grounded } = compose({
      intent: 'summarise', question: `summarise ${body.kind} ${body.id}`,
      citations: cites, confidence: 'high', scopesDenied: [],
      injectionFound: injection });

    const s = await q(
      `insert into citadel.copilot_session (tenant_id, principal_id, title)
       values ($1,$2,$3) returning id`,
      [ctx.tenantId, ctx.principalId, `Summary: ${title}`.slice(0, 80)]);

    const turn = await q(
      `insert into citadel.copilot_turn
         (tenant_id, session_id, principal_id, intent, question, answer,
          confidence, grounded, citation_count, permissions_applied, provider,
          injection_detected)
       values ($1,$2,$3,'summarise',$4,$5,'high',true,$6,$7::text[],'extractive',$8)
       returning *`,
      [ctx.tenantId, s[0].id, ctx.principalId,
       `summarise ${body.kind} ${body.id}`, answer, cites.length,
       '{' + permKey + '}', injection]);

    for (let i = 0; i < cites.length; i++) {
      await q(
        `insert into citadel.copilot_citation
           (tenant_id, turn_id, ordinal, source_table, source_id, label, excerpt, relevance)
         values ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [ctx.tenantId, turn[0].id, i + 1, cites[i].source_table,
         cites[i].source_id, cites[i].label, cites[i].excerpt, 1]);
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.answer_returned',
      actor: actorOf(ctx), target: { kind: 'copilot_turn', id: turn[0].id },
      data: { intent: 'summarise', kind: body.kind, citations: cites.length } });

    return { turn_id: turn[0].id, answer, grounded, confidence: 'high',
             citations: cites.map((c, i) => ({ n: i + 1, ...c })),
             injection_detected: injection };
  });

  /* ─────────────────────────────────────────────── playbook drafting ──── */

  route('POST', '/v1/copilot/generate/playbook', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'copilot.generate.playbook');
    if (!body.description)
      throw new HttpError(400, 'validation_error', 'description is required');

    const actions = await q(
      `select key, destructive, reversible, category from citadel.soar_action
        where builtin or tenant_id=$1`, [ctx.tenantId]);

    const draft = draftPlaybook(body.description, actions);

    // the draft must survive the real validator, or it is not a draft
    let validation = { ok: true, errors: [] };
    if (draft.steps.length) {
      const v = await q(`select * from citadel.soar_validate($1,$2::jsonb)`,
        [ctx.tenantId, JSON.stringify(draft.steps)]);
      validation = { ok: v[0].out_ok, errors: v[0].out_errors };
    }

    await emit(q, {
      tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.playbook_drafted',
      actor: actorOf(ctx),
      data: { steps: draft.steps.length, validates: validation.ok,
              description: String(body.description).slice(0, 200) } });

    return {
      definition: draft.steps,
      note: draft.note,
      // CPL-BR-01: drafting is not creating. Nothing was saved.
      saved: false,
      validates: validation.ok,
      validation_errors: validation.errors,
      next_step: draft.steps.length
        ? 'Review the steps, bind the inputs, then POST to /v1/soar/playbooks to create it. Dry-run before enabling.'
        : null
    };
  });

  /* ───────────────────────────────────── action proposals — CPL-BR-01 ─── */

  route('POST', '/v1/copilot/propose', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'copilot.use');
    if (!body.turn_id || !body.action_key || !body.summary)
      throw new HttpError(400, 'validation_error',
        'turn_id, action_key and summary are required');

    const t = await q(`select * from citadel.copilot_turn where id=$1 and tenant_id=$2`,
      [body.turn_id, ctx.tenantId]);
    if (!t.length) throw new HttpError(404, 'not_found', 'turn');

    const rows = await q(
      `insert into citadel.copilot_proposal
         (tenant_id, turn_id, principal_id, action_key, summary, payload,
          requires_permission)
       values ($1,$2,$3,$4,$5,$6::jsonb,$7) returning *`,
      [ctx.tenantId, body.turn_id, ctx.principalId, body.action_key,
       body.summary, JSON.stringify(body.payload ?? {}),
       body.requires_permission ?? null]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.action_proposed',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'copilot_proposal', id: rows[0].id },
      data: { action_key: body.action_key, executed: false,
              awaiting_human_confirmation: true } });

    return { ...rows[0],
      // said plainly, every time
      executed: false,
      message: 'Proposed only. Nothing has changed. Confirm explicitly to execute.' };
  });

  route('POST', '/v1/copilot/proposals/:id/confirm', async ({ q, ctx, params, body }) => {
    await requirePerm(q, ctx, 'copilot.use');
    const p = await q(`select * from citadel.copilot_proposal
                        where id=$1 and tenant_id=$2`, [params.id, ctx.tenantId]);
    if (!p.length) throw new HttpError(404, 'not_found', 'proposal');
    if (p[0].state !== 'proposed')
      throw new HttpError(409, 'conflict', `proposal is already ${p[0].state}`);
    if (new Date(p[0].expires_at) < new Date()) {
      await q(`update citadel.copilot_proposal set state='expired' where id=$1`,
        [params.id]);
      throw new HttpError(409, 'expired',
        'this proposal expired; ask again and confirm promptly');
    }

    if (body.confirm === false) {
      await q(`update citadel.copilot_proposal
                  set state='declined', declined_at=now() where id=$1`, [params.id]);
      await emit(q, {
        tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.action_declined',
        actor: actorOf(ctx), target: { kind: 'copilot_proposal', id: params.id },
        data: { action_key: p[0].action_key, executed: false } });
      return { state: 'declined', executed: false };
    }

    // CPL-BR-04 again at the moment of action: the Copilot proposed it, but the
    // human still needs the permission in their own right
    if (p[0].requires_permission)
      await requirePerm(q, ctx, p[0].requires_permission);

    await q(`update citadel.copilot_proposal
                set state='confirmed', confirmed_by=$2, confirmed_at=now()
              where id=$1`, [params.id, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.action_confirmed',
      severity: 'notice', actor: actorOf(ctx),
      target: { kind: 'copilot_proposal', id: params.id },
      data: { action_key: p[0].action_key, confirmed_by_human: true,
              permission_checked: p[0].requires_permission } });

    return { state: 'confirmed', action_key: p[0].action_key,
             payload: p[0].payload,
             note: 'Confirmed. Execute through the owning module endpoint; the Copilot does not act directly.' };
  });

  route('GET', '/v1/copilot/proposals', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'copilot.use');
    const rows = await q(
      `select * from citadel.copilot_proposal where tenant_id=$1
        order by created_at desc limit 50`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             pending: rows.filter(r => r.state === 'proposed').length };
  });

  /* ────────────────────────────────────────────── history and config ──── */

  route('GET', '/v1/copilot/history', async ({ q, ctx, query }) => {
    await requirePerm(q, ctx, 'copilot.audit.read');
    const rows = await q(
      `select * from citadel.v_copilot_turn
        where tenant_id=$1 and ($2::uuid is null or session_id=$2::uuid)
        order by created_at desc limit $3`,
      [ctx.tenantId, query.session ?? null, Number(query.limit ?? 50)]);
    for (const r of rows) {
      r.citations = await q(
        `select ordinal, source_table, source_id, label from citadel.copilot_citation
          where turn_id=$1 order by ordinal`, [r.id]);
    }
    const stats = await q(
      `select count(*)::int turns,
              count(*) filter (where grounded)::int grounded,
              count(*) filter (where refused)::int refused,
              count(*) filter (where injection_detected)::int injections
         from citadel.copilot_turn where tenant_id=$1`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             stats: stats[0],
             grounding_rate: stats[0].turns
               ? Math.round(1000 * stats[0].grounded / stats[0].turns) / 10 : null };
  });

  route('GET', '/v1/copilot/settings', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'copilot.use');
    const c = await q(`select * from citadel.copilot_config where tenant_id=$1`,
      [ctx.tenantId]);
    const budget = await q(`select * from citadel.copilot_budget($1)`, [ctx.tenantId]);
    const scopes = await q(`select * from citadel.copilot_scope where enabled order by key`);
    const guards = await q(
      `select category, count(*)::int n from citadel.copilot_guardrail
        where enabled and (tenant_id is null or tenant_id=$1) group by category`,
      [ctx.tenantId]);
    return {
      config: c[0] ?? { provider: 'extractive' },
      budget: budget[0],
      scopes: scopes.map(s => ({ key: s.key, label: s.label,
                                 requires: s.requires_permission })),
      guardrails: guards,
      // CPL-BR-03 stated where a CISO can read it
      data_handling: {
        training_on_tenant_data: false,
        cross_tenant_retrieval: false,
        retrieval_respects_caller_permissions: true
      }
    };
  });

  route('PUT', '/v1/copilot/settings', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'copilot.model.configure');

    // Validated BEFORE the four-eyes queue. A configuration the database will
    // reject must never consume a second approver's attention — the same
    // lesson as the Phase 4 TLS route and the cloud remediation path.
    const publicProvider = !['extractive', 'private', 'ollama'].includes(body.provider);
    // CPL-BR-03
    if (publicProvider && body.training_opt_out_confirmed !== true)
      throw new HttpError(400, 'validation_error',
        'a public model provider may only be configured with training_opt_out_confirmed: true');
    // CPL-AC-05
    if (body.data_residency_required === true && publicProvider)
      throw new HttpError(400, 'validation_error',
        'data residency cannot be satisfied by a public provider; use private or ollama');

    const approval = await requireApprovalIfCritical(
      q, ctx, 'copilot.model.configure',
      { provider: body.provider, endpoint: body.endpoint }, body.justification,
      body.approval_id);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Changing where tenant data is sent for inference requires a second approver.' };

    const rows = await q(
      `insert into citadel.copilot_config
         (tenant_id, provider, model, endpoint, credential_ref,
          training_opt_out_confirmed, data_residency_required, residency_region,
          monthly_token_budget, allow_fallback, updated_by)
       values ($1,coalesce($2,'extractive')::citadel.copilot_provider,$3,$4,$5,
               coalesce($6,false),coalesce($7,false),$8,coalesce($9,5000000),
               coalesce($10,false),$11)
       on conflict (tenant_id) do update
         set provider=excluded.provider, model=excluded.model,
             endpoint=excluded.endpoint, credential_ref=excluded.credential_ref,
             training_opt_out_confirmed=excluded.training_opt_out_confirmed,
             data_residency_required=excluded.data_residency_required,
             residency_region=excluded.residency_region,
             monthly_token_budget=excluded.monthly_token_budget,
             allow_fallback=excluded.allow_fallback,
             updated_by=excluded.updated_by, updated_at=now()
       returning *`,
      [ctx.tenantId, body.provider, body.model ?? null, body.endpoint ?? null,
       body.credential_ref ?? null, body.training_opt_out_confirmed,
       body.data_residency_required, body.residency_region ?? null,
       body.monthly_token_budget, body.allow_fallback, ctx.principalId]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.model_changed',
      severity: 'warning', actor: actorOf(ctx),
      data: { provider: rows[0].provider, endpoint: rows[0].endpoint,
              training_opt_out: rows[0].training_opt_out_confirmed,
              residency_required: rows[0].data_residency_required } });
    return rows[0];
  });

  route('POST', '/v1/copilot/guardrails', async ({ q, ctx, body }) => {
    await requirePerm(q, ctx, 'copilot.guardrail.write');
    const approval = await requireApprovalIfCritical(
      q, ctx, 'copilot.guardrail.write',
      { category: body.category, pattern: body.pattern }, body.justification);
    if (approval) return { __status: 202, queued_for_approval: approval,
      message: 'Guardrails constrain what the Copilot will refuse; changing them requires a second approver.' };

    if (!body.category || !body.pattern || !body.message)
      throw new HttpError(400, 'validation_error',
        'category, pattern and message are required');

    const rows = await q(
      `insert into citadel.copilot_guardrail
         (tenant_id, category, pattern, kind, action, message)
       values ($1,$2,$3,coalesce($4,'regex'),coalesce($5,'refuse'),$6) returning *`,
      [ctx.tenantId, body.category, body.pattern, body.kind, body.action, body.message]);

    await emit(q, {
      tenantId: ctx.tenantId, category: 'copilot', action: 'copilot.guardrail_changed',
      severity: 'notice', actor: actorOf(ctx),
      data: { category: body.category, action: rows[0].action } });
    return rows[0];
  });

  route('GET', '/v1/copilot/injections', async ({ q, ctx }) => {
    await requirePerm(q, ctx, 'copilot.audit.read');
    const rows = await q(
      `select * from citadel.copilot_injection_event where tenant_id=$1
        order by at desc limit 100`, [ctx.tenantId]);
    return { data: rows, count: rows.length,
             all_neutralised: rows.every(r => r.neutralised) };
  });

  route('POST', '/v1/copilot/sessions/:id/clear', async ({ q, ctx, params }) => {
    await requirePerm(q, ctx, 'copilot.use');
    const upd = await q(
      `update citadel.copilot_session set cleared_at=now()
        where id=$1 and tenant_id=$2 and principal_id=$3 returning *`,
      [params.id, ctx.tenantId, ctx.principalId]);
    if (!upd.length) throw new HttpError(404, 'not_found',
      'session not found, or it belongs to another user');
    return { cleared: true,
      note: 'Conversation context is cleared. The audit record of what was asked is retained deliberately.' };
  });
}
