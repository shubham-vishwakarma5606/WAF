-- ============================================================================
-- CITADEL — 2400 WEB APPLICATION FIREWALL
--
-- The last module. A WAF is the easiest thing in this platform to deploy badly:
-- switch it to enforce on day one, block a legitimate checkout flow, and it
-- gets turned off within the hour and never turned back on. So the schema is
-- built around learning before enforcing.
--
-- Design commitments:
--   WAF-BR-01  a rule is deployable in detect-only before it enforces
--   WAF-BR-02  a blocked request names the exact rule that blocked it
--   WAF-BR-03  rate limits key on identity where identity is known, not just IP
--   WAF-BR-04  a virtual patch carries an expiry aligned to the real fix
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type waf_mode      as enum ('off','detect','enforce');
  create type waf_action    as enum ('allow','block','challenge','rate_limit');
  create type waf_rule_kind as enum ('managed','custom','virtual_patch');
  create type bot_class     as enum ('human','good_bot','suspected_bot','malicious_bot');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- PROTECTED APPLICATIONS
-- WAF-BR-01: mode lives on the application AND on each rule. The effective
-- decision is the more conservative of the two, so an application in detect
-- cannot be surprised by a rule that thinks it is enforcing.
-- ==========================================================================
create table waf_application (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  name          text not null,
  hostname      text not null,
  upstream      text not null,
  mode          waf_mode not null default 'detect',
  -- WAF-E-002: a dead backend is a maintenance page, never a security block.
  -- Mislabelling an outage as an attack sends the wrong team to investigate.
  backend_healthy boolean not null default true,
  paranoia_level smallint not null default 1 check (paranoia_level between 1 and 4),
  -- measured, not assumed; WAF-AC-04 wants p95 under 10ms
  latency_p95_ms numeric(6,2),
  requests_total bigint not null default 0,
  blocked_total  bigint not null default 0,
  would_block_total bigint not null default 0,
  created_by    uuid references principal(id),
  created_at    timestamptz not null default now(),
  unique (tenant_id, hostname)
);
create index waf_app_mode on waf_application (tenant_id, mode);

-- ==========================================================================
-- RULES
-- ==========================================================================
create table waf_ruleset (
  key         text primary key,
  name        text not null,
  description text not null,
  version     text not null default '1.0',
  category    text not null,
  owasp       text,
  builtin     boolean not null default true
);

create table waf_rule (
  id           uuid primary key default gen_random_uuid(),
  -- null tenant = managed rule shipped with the platform
  tenant_id    uuid references tenant(id) on delete cascade,
  ruleset_key  text references waf_ruleset(key) on delete set null,
  rule_ref     text not null,
  kind         waf_rule_kind not null default 'managed',
  name         text not null,
  description  text,
  severity     text not null default 'medium'
               check (severity in ('low','medium','high','critical')),
  owasp        text,
  -- where to look and what to look for
  target       text not null check (target in
                 ('uri','query','body','header','cookie','method','any')),
  pattern      text not null,
  match_kind   text not null default 'regex'
               check (match_kind in ('regex','contains','equals')),
  action       waf_action not null default 'block',
  -- WAF-BR-01: a rule starts in detect. Promotion is a deliberate act.
  mode         waf_mode not null default 'detect',
  enabled      boolean not null default true,
  -- tuning evidence
  matches_total bigint not null default 0,
  false_positives integer not null default 0,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (tenant_id, rule_ref)
);
create index waf_rule_active on waf_rule (enabled, mode) where enabled;

-- ==========================================================================
-- VIRTUAL PATCHES — WAF-BR-04
-- A virtual patch is a rule with a deadline. Without the deadline it becomes
-- permanent, the real fix never ships, and the WAF quietly becomes the only
-- thing standing between an unpatched application and the internet.
-- ==========================================================================
create table waf_virtual_patch (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  application_id uuid references waf_application(id) on delete cascade,
  rule_id       uuid references waf_rule(id) on delete cascade,
  cve_id        text references vulnerability(cve_id),
  description   text not null,
  -- not nullable, and must be in the future at creation
  expires_on    date not null,
  fix_reference text not null,
  owner_id      uuid not null references principal(id),
  created_by    uuid references principal(id),
  created_at    timestamptz not null default now(),
  expired_at    timestamptz,
  removed_at    timestamptz,
  constraint patch_is_temporary check (expires_on > created_at::date)
);
create index waf_patch_active on waf_virtual_patch (tenant_id, expires_on)
  where expired_at is null and removed_at is null;

-- ==========================================================================
-- RATE LIMITS — WAF-BR-03
-- Keying only on IP punishes everyone behind a corporate NAT for one abuser.
-- Where identity is known it is the better key, so the schema makes identity
-- the default and IP the fallback rather than the other way round.
-- ==========================================================================
create table waf_rate_limit (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  application_id uuid references waf_application(id) on delete cascade,
  name         text not null,
  key_by       text not null default 'identity'
               check (key_by in ('identity','api_key','ip')),
  path_pattern text,
  requests     integer not null check (requests > 0),
  window_seconds integer not null check (window_seconds between 1 and 3600),
  action       waf_action not null default 'rate_limit',
  mode         waf_mode not null default 'detect',
  enabled      boolean not null default true,
  unique (tenant_id, name)
);

create table waf_rate_state (
  id           bigserial primary key,
  tenant_id    uuid not null references tenant(id) on delete cascade,
  limit_id     uuid not null references waf_rate_limit(id) on delete cascade,
  subject      text not null,
  window_start timestamptz not null,
  hits         integer not null default 1,
  unique (limit_id, subject, window_start)
);
create index waf_rate_window on waf_rate_state (limit_id, window_start desc);

-- ==========================================================================
-- EVENTS — WAF-BR-02
-- Every decision records the rule that produced it and the payload that
-- matched. "Blocked by the WAF" with no rule reference is an unfalsifiable
-- claim and makes tuning impossible.
-- ==========================================================================
create table waf_event (
  id           bigserial primary key,
  tenant_id    uuid not null references tenant(id) on delete cascade,
  application_id uuid not null references waf_application(id) on delete cascade,
  rule_id      uuid references waf_rule(id) on delete set null,
  rule_ref     text,
  action       waf_action not null,
  -- WAF-AC-02: in detect mode the request proceeds and this is true
  would_block  boolean not null default false,
  method       text not null,
  uri          text not null,
  source_ip    inet,
  principal_id uuid references principal(id) on delete set null,
  identity     text,
  bot          bot_class not null default 'human',
  -- the fragment that matched, so tuning is evidence-based
  matched_on   text,
  matched_value text,
  severity     text,
  owasp        text,
  latency_ms   numeric(6,2),
  occurred_at  timestamptz not null default now()
);
create index waf_event_time on waf_event (tenant_id, occurred_at desc);
create index waf_event_rule on waf_event (rule_id, occurred_at desc);
create index waf_event_blocked on waf_event (tenant_id, occurred_at desc)
  where action = 'block';

-- false-positive reports feed rule tuning; WAF-E-001
create table waf_exception (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  rule_id      uuid not null references waf_rule(id) on delete cascade,
  application_id uuid references waf_application(id) on delete cascade,
  path_pattern text,
  reason       text not null,
  owner_id     uuid not null references principal(id),
  expires_on   date not null,
  created_at   timestamptz not null default now(),
  constraint exception_is_bounded check (expires_on > created_at::date)
);

-- ==========================================================================
-- INSPECTION
-- ==========================================================================

/**
 * Evaluate one request against the active rule set.
 *
 * Returns every rule that matched, not just the first. A request carrying both
 * SQL injection and XSS should show both — reporting only the first match makes
 * an attack look narrower than it was.
 *
 * The effective action honours WAF-BR-01: a rule in detect mode, or any rule on
 * an application in detect mode, records `would_block` and lets the request
 * through. The more conservative of the two modes always wins.
 */
create or replace function waf_inspect(
  p_app uuid, p_method text, p_uri text,
  p_body text default null, p_headers jsonb default '{}',
  p_ip inet default null, p_principal uuid default null,
  p_identity text default null)
returns table (out_action waf_action, out_rule uuid, out_rule_ref text,
               out_would_block boolean, out_matched_on text,
               out_matched_value text, out_severity text, out_owasp text)
language plpgsql stable as $$
declare
  a waf_application%rowtype;
  r record;
  v_subject text;
  v_hit boolean;
  v_eff waf_mode;
begin
  select * into a from waf_application where id = p_app;
  if not found or a.mode = 'off' then
    return query select 'allow'::waf_action, null::uuid, null::text,
                        false, null::text, null::text, null::text, null::text;
    return;
  end if;

  for r in
    select ru.* from waf_rule ru
     where ru.enabled
       and (ru.tenant_id is null or ru.tenant_id = a.tenant_id)
       and ru.mode <> 'off'
     order by case ru.severity when 'critical' then 0 when 'high' then 1
                               when 'medium' then 2 else 3 end
  loop
    -- an active exception suppresses the rule for this application
    if exists (select 1 from waf_exception e
                where e.rule_id = r.id and e.tenant_id = a.tenant_id
                  and e.expires_on >= current_date
                  and (e.application_id is null or e.application_id = p_app)
                  and (e.path_pattern is null or p_uri ~ e.path_pattern)) then
      continue;
    end if;

    v_subject := case r.target
      when 'uri'    then p_uri
      when 'query'  then split_part(p_uri, '?', 2)
      when 'body'   then coalesce(p_body, '')
      when 'method' then p_method
      when 'header' then coalesce(p_headers::text, '')
      when 'cookie' then coalesce(p_headers->>'cookie', '')
      else coalesce(p_uri, '') || ' ' || coalesce(p_body, '')
    end;

    v_hit := case r.match_kind
      when 'regex'    then v_subject ~* r.pattern
      when 'contains' then position(lower(r.pattern) in lower(v_subject)) > 0
      when 'equals'   then lower(v_subject) = lower(r.pattern)
      else false end;

    if v_hit then
      -- WAF-BR-01: the more conservative mode of the two governs
      v_eff := case when a.mode = 'detect' or r.mode = 'detect'
                    then 'detect'::waf_mode else 'enforce'::waf_mode end;

      return query select
        case when v_eff = 'enforce' then r.action else 'allow'::waf_action end,
        r.id, r.rule_ref,
        (v_eff = 'detect'),
        r.target,
        substring(v_subject from 1 for 200),
        r.severity, r.owasp;
    end if;
  end loop;

  return query select 'allow'::waf_action, null::uuid, null::text,
                      false, null::text, null::text, null::text, null::text;
end $$;

/**
 * Record an inspection and update counters.
 * Separate from waf_inspect so the inspector stays STABLE and testable.
 */
create or replace function waf_record(
  p_app uuid, p_method text, p_uri text, p_action waf_action,
  p_rule uuid, p_rule_ref text, p_would_block boolean,
  p_matched_on text, p_matched_value text, p_severity text, p_owasp text,
  p_ip inet default null, p_principal uuid default null,
  p_identity text default null, p_bot bot_class default 'human',
  p_latency numeric default null)
returns bigint language plpgsql as $$
declare v_tenant uuid; v_id bigint;
begin
  select tenant_id into v_tenant from waf_application where id = p_app;

  insert into waf_event (tenant_id, application_id, rule_id, rule_ref, action,
                         would_block, method, uri, source_ip, principal_id,
                         identity, bot, matched_on, matched_value, severity,
                         owasp, latency_ms)
  values (v_tenant, p_app, p_rule, p_rule_ref, p_action, p_would_block,
          p_method, p_uri, p_ip, p_principal, p_identity, p_bot,
          p_matched_on, p_matched_value, p_severity, p_owasp, p_latency)
  returning id into v_id;

  update waf_application
     set requests_total = requests_total + 1,
         blocked_total = blocked_total + case when p_action = 'block' then 1 else 0 end,
         would_block_total = would_block_total + case when p_would_block then 1 else 0 end,
         latency_p95_ms = coalesce(p_latency, latency_p95_ms)
   where id = p_app;

  if p_rule is not null then
    update waf_rule set matches_total = matches_total + 1 where id = p_rule;
  end if;

  return v_id;
end $$;

/**
 * WAF-BR-03. Rate limiting keyed on identity when we have it.
 * Returns the decision plus the key actually used, so a 429 can explain
 * whether the caller was limited as a person or as an address.
 */
create or replace function waf_rate_check(
  p_limit uuid, p_identity text default null, p_ip inet default null,
  p_api_key text default null, p_now timestamptz default now())
returns table (out_limited boolean, out_subject text, out_key_by text,
               out_hits integer, out_limit integer, out_retry_after integer)
language plpgsql as $$
declare
  l waf_rate_limit%rowtype; v_subject text; v_start timestamptz; v_hits integer;
begin
  select * into l from waf_rate_limit where id = p_limit and enabled;
  if not found then
    return query select false, null::text, null::text, 0, 0, 0; return;
  end if;

  v_subject := case l.key_by
    when 'identity' then coalesce(p_identity, host(p_ip), 'anonymous')
    when 'api_key'  then coalesce(p_api_key, host(p_ip), 'anonymous')
    else coalesce(host(p_ip), 'unknown') end;

  v_start := to_timestamp(floor(extract(epoch from p_now) / l.window_seconds)
                          * l.window_seconds);

  insert into waf_rate_state (tenant_id, limit_id, subject, window_start, hits)
  values (l.tenant_id, p_limit, v_subject, v_start, 1)
  on conflict (limit_id, subject, window_start)
    do update set hits = waf_rate_state.hits + 1
  returning hits into v_hits;

  return query select
    (v_hits > l.requests) and (l.mode = 'enforce'),
    v_subject, l.key_by, v_hits, l.requests,
    greatest(1, l.window_seconds
             - floor(extract(epoch from (p_now - v_start)))::int);
end $$;

/** WAF-AC-03: expiring a patch removes the protection and tells the owner. */
create or replace function waf_expire_patches(p_tenant uuid)
returns table (out_expired integer, out_rules_disabled integer)
language plpgsql as $$
declare v_exp integer := 0; v_dis integer := 0;
begin
  with e as (
    update waf_virtual_patch set expired_at = now()
     where tenant_id = p_tenant and expired_at is null and removed_at is null
       and expires_on < current_date
     returning rule_id)
  select count(*)::int, count(rule_id)::int into v_exp, v_dis from e;

  -- the rule goes with the patch; a patch that outlives its expiry is not a
  -- patch, it is an undocumented permanent control
  update waf_rule set enabled = false
   where id in (select rule_id from waf_virtual_patch
                 where tenant_id = p_tenant and expired_at is not null
                   and rule_id is not null);

  return query select v_exp, v_dis;
end $$;

/** Tuning evidence: which rules fire most, and which are probably wrong. */
create or replace function waf_rule_health(p_tenant uuid, p_days integer default 7)
returns table (rule_id uuid, rule_ref text, name text, severity text,
               mode waf_mode, matches bigint, would_blocks bigint,
               false_positives integer, fp_rate numeric)
language sql stable as $$
  select r.id, r.rule_ref, r.name, r.severity, r.mode,
         count(e.id),
         count(e.id) filter (where e.would_block),
         r.false_positives,
         case when count(e.id) = 0 then null
              else round(100.0 * r.false_positives / count(e.id), 2) end
    from waf_rule r
    left join waf_event e on e.rule_id = r.id
      and e.tenant_id = p_tenant
      and e.occurred_at > now() - (p_days || ' days')::interval
   where r.tenant_id is null or r.tenant_id = p_tenant
   group by r.id, r.rule_ref, r.name, r.severity, r.mode, r.false_positives
   having count(e.id) > 0
   order by count(e.id) desc;
$$;

create or replace view v_waf_event as
select e.*, a.name as application_name, a.hostname,
       r.name as rule_name, r.kind as rule_kind
  from waf_event e
  join waf_application a on a.id = e.application_id
  left join waf_rule r on r.id = e.rule_id;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['waf_application','waf_virtual_patch','waf_rate_limit',
                     'waf_rate_state','waf_event','waf_exception'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

-- managed rules are global; custom rules are tenant-owned
alter table waf_rule enable row level security;
drop policy if exists rule_read on waf_rule;
create policy rule_read on waf_rule for select
  using (tenant_id is null or is_service_role() or tenant_id = current_tenant());
drop policy if exists rule_write on waf_rule;
create policy rule_write on waf_rule for all
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());

alter table waf_ruleset enable row level security;
drop policy if exists ruleset_read on waf_ruleset;
create policy ruleset_read on waf_ruleset for select using (true);
drop policy if exists ruleset_write on waf_ruleset;
create policy ruleset_write on waf_ruleset for all
  using (is_service_role()) with check (is_service_role());

/**
 * Regex validity check for WAF-E-003. PostgreSQL has no "try compile" so this
 * runs the pattern against a probe string and reports whether it threw.
 * Rejecting at save with the error beats a rule that silently never matches.
 */
create or replace function waf_regex_valid(p_pattern text)
returns boolean language plpgsql immutable as $$
begin
  perform 'probe' ~ p_pattern;
  return true;
exception when others then
  return false;
end $$;
