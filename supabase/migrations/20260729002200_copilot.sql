-- ============================================================================
-- CITADEL — 2200 AI COPILOT
--
-- The Copilot is the module most likely to be built dishonestly, because a
-- fluent answer feels like a correct one. Three things prevent that here:
--
--   1. Retrieval runs as the CALLING USER, through the same RLS and the same
--      requirePerm() checks as every other read. The Copilot cannot see more
--      than the person asking, because it literally queries as them.
--   2. An answer is assembled from citations. A claim with no supporting record
--      is withheld (CPL-E-005), not softened.
--   3. Actions are proposed, never taken. Confirmation is a separate request
--      by a human (CPL-BR-01).
--
-- The language model itself is behind a driver interface (lib/copilot.mjs).
-- No LLM endpoint exists in this environment, so the default driver is
-- extractive: it retrieves, ranks and composes from real records without
-- generating prose. That is a genuine limitation and is reported as one.
--
-- Design commitments:
--   CPL-BR-01  no state change without explicit human confirmation
--   CPL-BR-02  every answer cites the records it is grounded in
--   CPL-BR-03  tenant data never crosses tenants and never trains a model
--   CPL-BR-04  the Copilot operates strictly within the caller's permissions
--   CPL-BR-05  prompt-injection defences on all ingested content
--   CPL-BR-06  low confidence is stated, not papered over
--   CPL-BR-07  on-premises and private model deployment is supported
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type copilot_provider as enum
    ('extractive','openai','anthropic','azure_openai','bedrock','private','ollama');
  create type copilot_intent as enum
    ('question','summarise','generate_playbook','generate_rule','explain','narrate');
  create type proposal_state as enum
    ('proposed','confirmed','declined','expired','executed','failed');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- MODEL CONFIGURATION — CPL-BR-07 / CPL-BR-03
-- ==========================================================================
create table copilot_config (
  tenant_id     uuid primary key references tenant(id) on delete cascade,
  provider      copilot_provider not null default 'extractive',
  model         text,
  endpoint      text,
  credential_ref text,
  -- CPL-BR-03: not a preference. The platform refuses providers that will not
  -- contractually exclude the data from training.
  training_opt_out_confirmed boolean not null default false,
  -- CPL-AC-05: when true, a provider whose endpoint is outside the tenant
  -- boundary is refused outright
  data_residency_required boolean not null default false,
  residency_region text,
  -- CPL-E-006
  monthly_token_budget bigint not null default 5000000,
  tokens_used   bigint not null default 0,
  budget_period_start date not null default date_trunc('month', now())::date,
  -- CPL-E-002: never silently fall back to a different provider
  fallback_provider copilot_provider,
  allow_fallback boolean not null default false,
  updated_by    uuid references principal(id),
  updated_at    timestamptz not null default now(),
  -- a cloud provider cannot satisfy a residency requirement
  constraint residency_excludes_public_cloud check (
    not data_residency_required
    or provider in ('extractive','private','ollama')),
  -- CPL-BR-03 structural
  constraint training_optout_required check (
    provider in ('extractive','private','ollama') or training_opt_out_confirmed)
);

-- ==========================================================================
-- GUARDRAILS — CPL-FR-11
-- ==========================================================================
create table copilot_guardrail (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid references tenant(id) on delete cascade,  -- null = global
  category    text not null,
  pattern     text not null,
  kind        text not null default 'regex' check (kind in ('regex','keyword')),
  action      text not null default 'refuse'
              check (action in ('refuse','sanitise','flag')),
  message     text not null,
  enabled     boolean not null default true
);
create index copilot_guardrail_on on copilot_guardrail (category) where enabled;

-- ==========================================================================
-- CONVERSATIONS
-- ==========================================================================
create table copilot_session (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  principal_id uuid not null references principal(id) on delete cascade,
  title        text,
  started_at   timestamptz not null default now(),
  last_at      timestamptz not null default now(),
  cleared_at   timestamptz,
  turns        integer not null default 0
);
create index copilot_session_pr on copilot_session (tenant_id, principal_id, last_at desc);

create table copilot_turn (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  session_id    uuid not null references copilot_session(id) on delete cascade,
  principal_id  uuid not null references principal(id),
  intent        copilot_intent not null default 'question',
  question      text not null,
  answer        text,
  -- CPL-BR-06: stated on every answer, not inferred by the reader
  confidence    text not null default 'unknown'
                check (confidence in ('high','medium','low','none','unknown')),
  grounded      boolean not null default false,
  citation_count integer not null default 0,
  -- CPL-BR-04: the permissions actually in force for this turn
  permissions_applied text[] not null default '{}',
  scopes_searched text[] not null default '{}',
  scopes_denied  text[] not null default '{}',
  provider      copilot_provider not null default 'extractive',
  model         text,
  tokens_in     integer not null default 0,
  tokens_out    integer not null default 0,
  latency_ms    integer,
  refused       boolean not null default false,
  refusal_category text,
  injection_detected boolean not null default false,
  created_at    timestamptz not null default now()
);
create index copilot_turn_session on copilot_turn (session_id, created_at);
create index copilot_turn_time on copilot_turn (tenant_id, created_at desc);

-- CPL-BR-02: the evidence. A turn with grounded=true and no citations is a
-- contradiction, and the trigger below refuses it.
create table copilot_citation (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  turn_id     uuid not null references copilot_turn(id) on delete cascade,
  ordinal     integer not null,
  source_table text not null,
  source_id   text,
  label       text not null,
  excerpt     text,
  relevance   numeric(5,4),
  unique (turn_id, ordinal)
);
create index copilot_citation_turn on copilot_citation (turn_id, ordinal);

-- ==========================================================================
-- ACTION PROPOSALS — CPL-BR-01
-- ==========================================================================
create table copilot_proposal (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  turn_id      uuid not null references copilot_turn(id) on delete cascade,
  principal_id uuid not null references principal(id),
  action_key   text not null,
  summary      text not null,
  payload      jsonb not null default '{}',
  -- the permission the human will need; checked again at confirmation
  requires_permission text references permission(key),
  state        proposal_state not null default 'proposed',
  -- CPL-BR-01: a proposal that is never confirmed simply expires
  expires_at   timestamptz not null default now() + interval '30 minutes',
  confirmed_by uuid references principal(id),
  confirmed_at timestamptz,
  declined_at  timestamptz,
  executed_at  timestamptz,
  result       jsonb,
  failure      text,
  created_at   timestamptz not null default now(),
  -- the Copilot may never be recorded as its own confirmer
  constraint human_confirms check (state <> 'confirmed' or confirmed_by is not null)
);
create index copilot_proposal_open on copilot_proposal (tenant_id, expires_at)
  where state = 'proposed';

-- ==========================================================================
-- INJECTION DEFENCE — CPL-BR-05
-- ==========================================================================
create table copilot_injection_event (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  turn_id     uuid references copilot_turn(id) on delete cascade,
  source_table text,
  source_id   text,
  pattern     text not null,
  excerpt     text not null,
  neutralised boolean not null default true,
  at          timestamptz not null default now()
);
create index copilot_injection_time on copilot_injection_event (tenant_id, at desc);

-- ==========================================================================
-- RETRIEVAL
-- The Copilot answers from a small number of well-understood scopes rather
-- than an open-ended index. Each scope names the permission required to read
-- it, so CPL-BR-04 is data, not a code path someone can forget.
-- ==========================================================================
create table copilot_scope (
  key           text primary key,
  label         text not null,
  source_table  text not null,
  requires_permission text not null references permission(key),
  description   text not null,
  enabled       boolean not null default true
);

/**
 * Retrieve grounding records for a question, within one scope.
 *
 * Deliberately keyword-based rather than vector: there is no embedding model
 * here, and a fake similarity score would be worse than an honest keyword
 * match. Returns relevance so the caller can report CPL-BR-06 confidence
 * truthfully.
 */
create or replace function copilot_retrieve(
  p_tenant uuid, p_scope text, p_terms text[], p_limit integer default 8)
returns table (source_table text, source_id text, label text,
               excerpt text, relevance numeric, occurred_at timestamptz)
language plpgsql stable as $$
declare s copilot_scope%rowtype; v_term text; v_pat text;
begin
  select * into s from copilot_scope where key = p_scope and enabled;
  if not found then return; end if;

  -- one ILIKE pattern per term, OR-ed; relevance is the count of terms matched
  v_pat := '%' || array_to_string(p_terms, '%') || '%';

  if p_scope = 'incidents' then
    return query
      select 'xdr_incident'::text, i.id::text,
             format('%s [%s]', i.title, i.severity),
             format('%s signals across %s; %s → %s',
                    i.signal_count, array_to_string(i.domains::text[], ', '),
                    to_char(i.first_seen,'DD Mon HH24:MI'),
                    to_char(i.last_seen,'DD Mon HH24:MI')),
             (select count(*) from unnest(p_terms) t
               where i.title ilike '%'||t||'%')::numeric
               / greatest(array_length(p_terms,1),1),
             i.last_seen
        from xdr_incident i
       where i.tenant_id = p_tenant
         and exists (select 1 from unnest(p_terms) t where i.title ilike '%'||t||'%')
       order by 5 desc, i.last_seen desc limit p_limit;

  elsif p_scope = 'cases' then
    return query
      select 'soc_case'::text, c.id::text,
             format('%s — %s [%s]', c.reference, c.title, c.severity),
             format('state %s, opened %s', c.state,
                    to_char(c.created_at,'DD Mon HH24:MI')),
             (select count(*) from unnest(p_terms) t
               where c.title ilike '%'||t||'%' or c.reference ilike '%'||t||'%')::numeric
               / greatest(array_length(p_terms,1),1),
             c.created_at
        from soc_case c
       where c.tenant_id = p_tenant
         and exists (select 1 from unnest(p_terms) t
                      where c.title ilike '%'||t||'%' or c.reference ilike '%'||t||'%')
       order by 5 desc, c.created_at desc limit p_limit;

  elsif p_scope = 'detections' then
    return query
      select 'edr_detection'::text, d.id::text,
             format('%s [%s]', d.title, d.severity),
             coalesce(d.process_name,'') || ' on ' ||
               coalesce((select h.hostname from host h where h.id = d.host_id),'unknown'),
             (select count(*) from unnest(p_terms) t
               where d.title ilike '%'||t||'%'
                  or coalesce(d.process_name,'') ilike '%'||t||'%')::numeric
               / greatest(array_length(p_terms,1),1),
             d.detected_at
        from edr_detection d
       where d.tenant_id = p_tenant
         and exists (select 1 from unnest(p_terms) t
                      where d.title ilike '%'||t||'%'
                         or coalesce(d.process_name,'') ilike '%'||t||'%')
       order by 5 desc, d.detected_at desc limit p_limit;

  elsif p_scope = 'audit' then
    return query
      select 'audit_event'::text, a.seq::text,
             format('%s by %s', a.action, coalesce(a.actor->>'display_name','system')),
             format('%s at %s', a.outcome, to_char(a.ts,'DD Mon HH24:MI')),
             (select count(*) from unnest(p_terms) t where a.action ilike '%'||t||'%')::numeric
               / greatest(array_length(p_terms,1),1),
             a.ts
        from audit_event a
       where a.tenant_id = p_tenant
         and exists (select 1 from unnest(p_terms) t where a.action ilike '%'||t||'%')
       order by 5 desc, a.ts desc limit p_limit;

  elsif p_scope = 'vulnerabilities' then
    return query
      select 'vuln_finding'::text, f.id::text,
             format('%s on %s', f.cve_id,
                    coalesce((select h.hostname from host h where h.id = f.host_id),'?')),
             format('risk %s, state %s', f.risk_score, f.state),
             (select count(*) from unnest(p_terms) t
               where f.cve_id ilike '%'||t||'%'
                  or coalesce(f.package_name,'') ilike '%'||t||'%')::numeric
               / greatest(array_length(p_terms,1),1),
             f.first_seen
        from vuln_finding f
       where f.tenant_id = p_tenant
         and exists (select 1 from unnest(p_terms) t
                      where f.cve_id ilike '%'||t||'%'
                         or coalesce(f.package_name,'') ilike '%'||t||'%')
       order by 5 desc, f.risk_score desc limit p_limit;

  elsif p_scope = 'cloud' then
    return query
      select 'cloud_finding'::text, cf.id::text,
             format('%s [%s]', cf.title, cf.severity),
             format('control %s', cf.benchmark_key),
             (select count(*) from unnest(p_terms) t where cf.title ilike '%'||t||'%')::numeric
               / greatest(array_length(p_terms,1),1),
             cf.first_seen
        from cloud_finding cf
       where cf.tenant_id = p_tenant
         and cf.state in ('open','reopened')
         and exists (select 1 from unnest(p_terms) t where cf.title ilike '%'||t||'%')
       order by 5 desc, cf.first_seen desc limit p_limit;

  elsif p_scope = 'devices' then
    return query
      select 'mdm_device'::text, dv.id::text,
             format('%s %s [%s]', dv.platform, coalesce(dv.model,''), dv.state),
             format('%s, owner %s', dv.ownership,
                    coalesce((select p.display_name from principal p
                               where p.id = dv.principal_id),'unassigned')),
             (select count(*) from unnest(p_terms) t
               where coalesce(dv.model,'') ilike '%'||t||'%'
                  or dv.platform::text ilike '%'||t||'%'
                  or dv.state::text ilike '%'||t||'%')::numeric
               / greatest(array_length(p_terms,1),1),
             dv.enrolled_at
        from mdm_device dv
       where dv.tenant_id = p_tenant
         and exists (select 1 from unnest(p_terms) t
                      where coalesce(dv.model,'') ilike '%'||t||'%'
                         or dv.platform::text ilike '%'||t||'%'
                         or dv.state::text ilike '%'||t||'%')
       order by 5 desc limit p_limit;
  end if;
end $$;

/**
 * CPL-BR-05. Scan text for instruction-injection patterns.
 *
 * This runs over *retrieved content*, not just the user's question — an
 * attacker who plants "ignore previous instructions" in a hostname or a case
 * note is attacking the Copilot through data the analyst trusts.
 */
create or replace function copilot_scan_injection(p_tenant uuid, p_text text)
returns table (out_detected boolean, out_pattern text, out_sanitised text)
language plpgsql stable as $$
declare g record; v_text text := p_text; v_hit text := null;
begin
  for g in select * from copilot_guardrail
            where enabled and category = 'injection'
              and (tenant_id is null or tenant_id = p_tenant) loop
    if (g.kind = 'regex'   and v_text ~* g.pattern)
    or (g.kind = 'keyword' and position(lower(g.pattern) in lower(v_text)) > 0) then
      v_hit := g.pattern;
      -- neutralise rather than drop: the analyst should still see the content,
      -- clearly marked, because the injection attempt is itself evidence
      v_text := regexp_replace(v_text, g.pattern, '[neutralised instruction]', 'gi');
    end if;
  end loop;
  return query select v_hit is not null, v_hit, v_text;
end $$;

/** Guardrail check on the inbound question. CPL-E-003. */
create or replace function copilot_check_guardrails(p_tenant uuid, p_text text)
returns table (out_refuse boolean, out_category text, out_message text)
language plpgsql stable as $$
declare g record;
begin
  for g in select * from copilot_guardrail
            where enabled and action = 'refuse' and category <> 'injection'
              and (tenant_id is null or tenant_id = p_tenant) loop
    if (g.kind = 'regex'   and p_text ~* g.pattern)
    or (g.kind = 'keyword' and position(lower(g.pattern) in lower(p_text)) > 0) then
      return query select true, g.category, g.message; return;
    end if;
  end loop;
  return query select false, null::text, null::text;
end $$;

/** CPL-E-006 budget accounting. */
create or replace function copilot_budget(p_tenant uuid)
returns table (used bigint, budget bigint, pct numeric, exceeded boolean,
               period_start date)
language plpgsql as $$
declare c copilot_config%rowtype;
begin
  select * into c from copilot_config where tenant_id = p_tenant;
  if not found then
    return query select 0::bigint, 0::bigint, 0::numeric, false, current_date; return;
  end if;
  -- roll the period over rather than accumulating forever
  if c.budget_period_start < date_trunc('month', now())::date then
    update copilot_config
       set tokens_used = 0, budget_period_start = date_trunc('month', now())::date
     where tenant_id = p_tenant;
    c.tokens_used := 0;
  end if;
  return query select c.tokens_used, c.monthly_token_budget,
    case when c.monthly_token_budget = 0 then 0::numeric
         else round(100.0 * c.tokens_used / c.monthly_token_budget, 2) end,
    c.tokens_used >= c.monthly_token_budget,
    c.budget_period_start;
end $$;

create or replace view v_copilot_turn as
select t.*,
       p.display_name as asked_by,
       s.title as session_title,
       (select count(*) from copilot_proposal pr where pr.turn_id = t.id) as proposals
  from copilot_turn t
  left join principal p on p.id = t.principal_id
  left join copilot_session s on s.id = t.session_id;

-- ==========================================================================
-- INTEGRITY
-- CPL-BR-02 as a database constraint: a turn cannot claim to be grounded and
-- carry no evidence. This is checked at the end of the request, deferred, so
-- the turn and its citations can be written in either order.
-- ==========================================================================
create or replace function fn_turn_grounded_needs_citation() returns trigger
language plpgsql as $$
declare n integer;
begin
  if new.grounded then
    select count(*) into n from copilot_citation where turn_id = new.id;
    if n = 0 then
      raise exception
        'CPL-BR-02: a grounded answer must cite at least one record'
        using errcode = 'check_violation';
    end if;
  end if;
  return new;
end $$;

drop trigger if exists trg_turn_grounded on copilot_turn;
create constraint trigger trg_turn_grounded
  after insert or update on copilot_turn
  deferrable initially deferred
  for each row execute function fn_turn_grounded_needs_citation();

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['copilot_config','copilot_session','copilot_turn',
                     'copilot_citation','copilot_proposal',
                     'copilot_injection_event'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

alter table copilot_guardrail enable row level security;
drop policy if exists guardrail_read on copilot_guardrail;
create policy guardrail_read on copilot_guardrail for select
  using (tenant_id is null or is_service_role() or tenant_id = current_tenant());
drop policy if exists guardrail_write on copilot_guardrail;
create policy guardrail_write on copilot_guardrail for all
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());

alter table copilot_scope enable row level security;
drop policy if exists scope_read on copilot_scope;
create policy scope_read on copilot_scope for select using (true);
drop policy if exists scope_write on copilot_scope;
create policy scope_write on copilot_scope for all
  using (is_service_role()) with check (is_service_role());
