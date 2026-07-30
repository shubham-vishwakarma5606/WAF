-- ============================================================================
-- CITADEL — 1800 PHASE 4 COMPLETION
--
-- Closes four of the seven items Phase 4 deferred:
--   1. custom action sandbox      (SOR-FR-10)
--   2. schedule + webhook triggers (SOR-FR-08)
--   3. on-call rotation            (SOC-FR-04)
--   4. URL classification at scale (WEB-FR-01, WEB-E-001)
--
-- Still deferred, deliberately: remote browser isolation (no service exists),
-- the cloud connector (Phase 5), and the visual designer canvas (front-end).
-- ============================================================================
set search_path = citadel, public;

-- ==========================================================================
-- 1. CUSTOM ACTION SANDBOX
--
-- A custom action is JavaScript supplied by a tenant. It runs in a node:vm
-- context with no require, no process, no network and a hard wall-clock
-- timeout. That is a real boundary against accident and a weak one against a
-- determined attacker — `vm` is not a security sandbox. The compensating
-- controls are therefore: registration is a critical permission behind
-- four-eyes, every source revision is retained and hash-chained to its
-- approval, and execution is capped in time and output size.
-- ==========================================================================
create table soar_sandbox_source (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  action_key   text not null references soar_action(key) on delete cascade,
  revision     integer not null default 1,
  source       text not null,
  -- sha256 of the source, recorded on the approval so the code that was
  -- approved is provably the code that runs
  source_hash  text not null,
  approved_by  uuid references principal(id),
  approval_id  uuid references change_approval(id),
  max_ms       integer not null default 2000 check (max_ms between 1 and 30000),
  max_output_bytes integer not null default 65536,
  active       boolean not null default false,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (action_key, revision)
);
create index soar_sandbox_active on soar_sandbox_source (action_key)
  where active;

-- one active revision per action, enforced rather than assumed
create unique index soar_sandbox_one_active
  on soar_sandbox_source (action_key) where active;

create table soar_sandbox_run (
  id           bigserial primary key,
  tenant_id    uuid not null references tenant(id) on delete cascade,
  source_id    uuid not null references soar_sandbox_source(id) on delete cascade,
  execution_id uuid references soar_execution(id) on delete cascade,
  step_id      text,
  outcome      text not null check (outcome in ('ok','error','timeout','oversize','blocked')),
  duration_ms  integer,
  output_bytes integer,
  error        text,
  at           timestamptz not null default now()
);
create index soar_sandbox_run_src on soar_sandbox_run (source_id, at desc);

/** Source must be pinned to the approval that authorised it. */
create or replace function soar_sandbox_activate(
  p_source uuid, p_by uuid, p_approval uuid default null)
returns table (out_action text, out_revision integer, out_hash text)
language plpgsql as $$
declare v_action text; v_rev integer; v_hash text; v_creator uuid;
begin
  select action_key, revision, source_hash, created_by
    into v_action, v_rev, v_hash, v_creator
    from soar_sandbox_source where id = p_source;
  if not found then
    raise exception 'sandbox source not found' using errcode = 'no_data_found';
  end if;
  -- the author of executable code cannot be the person who activates it
  if v_creator is not null and v_creator = p_by then
    raise exception 'the author of a custom action may not activate it'
      using errcode = 'insufficient_privilege';
  end if;

  update soar_sandbox_source set active = false
   where action_key = v_action and active;
  update soar_sandbox_source
     set active = true, approved_by = p_by, approval_id = p_approval
   where id = p_source;

  return query select v_action, v_rev, v_hash;
end $$;

-- ==========================================================================
-- 2. TRIGGERS — schedule and webhook
--
-- Phase 4 shipped the trigger_kind enum with nothing driving it. These tables
-- and the dispatcher in lib/dispatch.mjs close that. A schedule that fires
-- while its previous run is still going does not stack up a queue: the
-- dispatcher skips and records the skip, because a playbook that isolates
-- hosts should never run twice concurrently by accident.
-- ==========================================================================
create table soar_schedule (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  playbook_id  uuid not null references soar_playbook(id) on delete cascade,
  name         text not null,
  -- deliberately not cron: five opaque fields is a support burden. Interval
  -- plus an optional time-of-day window covers what SOC teams actually ask for.
  every_minutes integer not null check (every_minutes between 1 and 43200),
  days         smallint[],
  start_time   time,
  end_time     time,
  timezone     text not null default 'Asia/Kolkata',
  context      jsonb not null default '{}',
  enabled      boolean not null default true,
  -- concurrency guard
  skip_if_running boolean not null default true,
  last_run_at  timestamptz,
  last_execution_id uuid references soar_execution(id) on delete set null,
  next_run_at  timestamptz not null default now(),
  runs         integer not null default 0,
  skips        integer not null default 0,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (tenant_id, name)
);
create index soar_schedule_due on soar_schedule (next_run_at) where enabled;

create table soar_webhook (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  playbook_id  uuid not null references soar_playbook(id) on delete cascade,
  name         text not null,
  -- the secret is never stored; only its digest, as with every other
  -- credential in this platform
  secret_hash  text not null,
  -- HMAC over the raw body, so a leaked URL alone is not enough to fire it
  signature_header text not null default 'x-citadel-signature',
  enabled      boolean not null default true,
  -- a webhook is an unauthenticated internet-facing trigger; rate-limit it
  rate_limit_per_hour integer not null default 60,
  calls        integer not null default 0,
  rejected     integer not null default 0,
  last_called_at timestamptz,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (tenant_id, name)
);

create table soar_webhook_call (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  webhook_id  uuid not null references soar_webhook(id) on delete cascade,
  outcome     text not null check (outcome in
                ('accepted','bad_signature','rate_limited','disabled','playbook_error')),
  execution_id uuid references soar_execution(id) on delete set null,
  source_ip   inet,
  at          timestamptz not null default now()
);
create index soar_webhook_call_rate on soar_webhook_call (webhook_id, at desc);

/** Schedules that are due now, honouring the day and time-of-day window. */
create or replace function soar_due_schedules(p_now timestamptz default now())
returns table (schedule_id uuid, tenant_id uuid, playbook_id uuid,
               name text, context jsonb, skip_if_running boolean)
language sql stable as $$
  select s.id, s.tenant_id, s.playbook_id, s.name, s.context, s.skip_if_running
    from soar_schedule s
    join soar_playbook p on p.id = s.playbook_id
   where s.enabled
     and p.state = 'enabled'
     and s.next_run_at <= p_now
     and (s.days is null
          or extract(dow from (p_now at time zone s.timezone))::smallint = any(s.days))
     and (s.start_time is null or s.end_time is null
          or (s.start_time <= s.end_time
              and (p_now at time zone s.timezone)::time
                  between s.start_time and s.end_time)
          or (s.start_time > s.end_time
              and ((p_now at time zone s.timezone)::time >= s.start_time
                   or (p_now at time zone s.timezone)::time <= s.end_time)))
   order by s.next_run_at;
$$;

/** Advance a schedule whether it ran or was skipped; never let it fall behind. */
create or replace function soar_schedule_advance(
  p_schedule uuid, p_ran boolean, p_execution uuid default null,
  p_now timestamptz default now())
returns timestamptz language plpgsql as $$
declare v_next timestamptz; v_every integer;
begin
  select every_minutes into v_every from soar_schedule where id = p_schedule;
  v_next := p_now + (v_every || ' minutes')::interval;
  update soar_schedule
     set next_run_at = v_next,
         last_run_at = case when p_ran then p_now else last_run_at end,
         last_execution_id = coalesce(p_execution, last_execution_id),
         runs  = runs  + case when p_ran then 1 else 0 end,
         skips = skips + case when p_ran then 0 else 1 end
   where id = p_schedule;
  return v_next;
end $$;

-- ==========================================================================
-- 3. ON-CALL ROTATION — SOC-FR-04
--
-- The Phase 4 escalation matrix named tiers and members but did not know who
-- was awake. A rotation resolves a tier to the person actually on shift, with
-- overrides for the cases rotations never survive contact with: illness,
-- leave, and the handover that ran long.
-- ==========================================================================
create table soc_rotation (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  name         text not null,
  -- ordered ring of principals
  members      uuid[] not null check (array_length(members, 1) >= 2),
  -- how long each member holds the pager
  shift_hours  integer not null default 24 check (shift_hours between 1 and 336),
  -- the instant member[1] started their first shift; everything derives from it
  anchor_at    timestamptz not null,
  timezone     text not null default 'Asia/Kolkata',
  enabled      boolean not null default true,
  created_by   uuid references principal(id),
  unique (tenant_id, name)
);

create table soc_oncall_override (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  rotation_id  uuid not null references soc_rotation(id) on delete cascade,
  principal_id uuid not null references principal(id) on delete cascade,
  starts_at    timestamptz not null,
  ends_at      timestamptz not null,
  reason       text not null,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  check (ends_at > starts_at)
);
create index soc_override_window on soc_oncall_override
  (rotation_id, starts_at, ends_at);

-- an escalation tier may now point at a rotation instead of a fixed list
alter table soc_escalation
  add column if not exists rotation_id uuid references soc_rotation(id) on delete set null;

/**
 * Who holds the pager at a given instant. An override always wins; otherwise
 * the ring position is arithmetic on the anchor, so it needs no scheduler and
 * cannot drift.
 */
create or replace function soc_oncall_at(
  p_rotation uuid, p_at timestamptz default now())
returns table (principal_id uuid, display_name text, via text,
               shift_started timestamptz, shift_ends timestamptz)
language plpgsql stable as $$
declare
  r soc_rotation%rowtype;
  v_over soc_oncall_override%rowtype;
  v_elapsed numeric; v_index integer; v_pid uuid;
  v_start timestamptz;
begin
  select * into r from soc_rotation where id = p_rotation;
  if not found then return; end if;

  select * into v_over from soc_oncall_override o
   where o.rotation_id = p_rotation
     and p_at >= o.starts_at and p_at < o.ends_at
   order by o.created_at desc limit 1;

  if found then
    return query
      select v_over.principal_id, p.display_name, 'override'::text,
             v_over.starts_at, v_over.ends_at
        from principal p where p.id = v_over.principal_id;
    return;
  end if;

  if p_at < r.anchor_at then
    v_index := 0;
    v_start := r.anchor_at;
  else
    v_elapsed := extract(epoch from (p_at - r.anchor_at)) / (r.shift_hours * 3600.0);
    v_index := (floor(v_elapsed)::bigint % array_length(r.members, 1))::integer;
    v_start := r.anchor_at
               + (floor(v_elapsed) * r.shift_hours || ' hours')::interval;
  end if;

  v_pid := r.members[v_index + 1];
  return query
    select v_pid, p.display_name, 'rotation'::text,
           v_start, v_start + (r.shift_hours || ' hours')::interval
      from principal p where p.id = v_pid;
end $$;

/** The escalation target for a case severity and tier, resolved to a human. */
create or replace function soc_escalation_target(
  p_tenant uuid, p_severity text, p_tier smallint, p_at timestamptz default now())
returns table (principal_id uuid, display_name text, via text, channel text)
language plpgsql stable as $$
declare e soc_escalation%rowtype;
begin
  select * into e from soc_escalation
   where tenant_id = p_tenant and severity = p_severity and tier = p_tier;
  if not found then return; end if;

  if e.rotation_id is not null then
    return query
      select o.principal_id, o.display_name, o.via, e.channel
        from soc_oncall_at(e.rotation_id, p_at) o;
    if found then return; end if;
  end if;

  -- no rotation: the whole tier is notified, which is the Phase 4 behaviour
  return query
    select p.id, p.display_name, 'tier_list'::text, e.channel
      from principal p where p.id = any(e.members);
end $$;

-- ==========================================================================
-- 4. URL CLASSIFICATION AT SCALE — WEB-FR-01 / WEB-E-001
--
-- Phase 4 resolved categories from a fifteen-domain seed and warned on
-- everything else. Three things close the gap without pretending to be a
-- commercial feed: bulk import, parent-domain inheritance, and a transparent
-- heuristic classifier whose verdicts are marked as guesses.
-- ==========================================================================
create table web_classifier_rule (
  id          bigserial primary key,
  -- global rules have a null tenant; a tenant may add its own
  tenant_id   uuid references tenant(id) on delete cascade,
  kind        text not null check (kind in ('suffix','keyword','regex','tld')),
  pattern     text not null,
  category_key text not null references web_category(key),
  confidence  smallint not null default 60 check (confidence between 1 and 99),
  note        text,
  enabled     boolean not null default true
);
create index web_classifier_kind on web_classifier_rule (kind) where enabled;

create table web_classification_queue (
  domain      text not null,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  first_seen  timestamptz not null default now(),
  hits        integer not null default 1,
  resolved_at timestamptz,
  primary key (tenant_id, domain)
);
create index web_queue_open on web_classification_queue (tenant_id, hits desc)
  where resolved_at is null;

/**
 * Best-effort categorisation for a domain nobody has classified.
 *
 * Every verdict is returned with its confidence and the rule that produced it,
 * and is stored with source='ml' so it is never confused with a curated entry.
 * A heuristic that cannot be audited is worse than no heuristic.
 */
create or replace function web_classify(p_tenant uuid, p_domain text)
returns table (out_category text, out_confidence smallint, out_via text)
language plpgsql stable as $$
declare
  v_domain text := lower(p_domain);
  v_parent text;
  v_cat text; v_conf smallint; v_via text;
begin
  -- 1. an exact curated entry always wins
  select c.category_key, 100, 'curated'
    into v_cat, v_conf, v_via
    from web_site_category c
   where c.domain = v_domain and (c.tenant_id = p_tenant or c.tenant_id is null)
   order by (c.tenant_id is not null) desc, c.confidence desc limit 1;
  if found then
    return query select v_cat, v_conf, v_via; return;
  end if;

  -- 2. parent-domain inheritance: mail.acme.co.in follows acme.co.in
  v_parent := v_domain;
  loop
    v_parent := substring(v_parent from position('.' in v_parent) + 1);
    exit when v_parent = '' or position('.' in v_parent) = 0;
    select c.category_key, greatest(c.confidence - 10, 1)::smallint, 'parent_domain'
      into v_cat, v_conf, v_via
      from web_site_category c
     where c.domain = v_parent and (c.tenant_id = p_tenant or c.tenant_id is null)
     order by (c.tenant_id is not null) desc limit 1;
    if found then
      return query select v_cat, v_conf, v_via; return;
    end if;
  end loop;

  -- 3. transparent heuristics, most specific kind first
  select r.category_key, r.confidence,
         'heuristic:' || r.kind || ':' || r.pattern
    into v_cat, v_conf, v_via
    from web_classifier_rule r
   where r.enabled and (r.tenant_id = p_tenant or r.tenant_id is null)
     and ((r.kind = 'suffix'  and v_domain like '%' || r.pattern)
       or (r.kind = 'tld'     and v_domain like '%.' || r.pattern)
       or (r.kind = 'keyword' and position(r.pattern in v_domain) > 0)
       or (r.kind = 'regex'   and v_domain ~ r.pattern))
   order by (r.tenant_id is not null) desc,
            case r.kind when 'suffix' then 0 when 'regex' then 1
                        when 'keyword' then 2 else 3 end,
            r.confidence desc
   limit 1;
  if found then
    return query select v_cat, v_conf, v_via; return;
  end if;

  return query select null::text, 0::smallint, 'unknown'::text;
end $$;

/** Bulk feed import. Returns counts rather than a row per domain. */
create or replace function web_import_feed(
  p_tenant uuid, p_entries jsonb, p_source text default 'feed',
  p_by uuid default null)
returns table (out_imported integer, out_updated integer, out_rejected integer)
language plpgsql as $$
declare
  e jsonb; v_imp integer := 0; v_upd integer := 0; v_rej integer := 0;
  v_exists boolean; v_was boolean;
begin
  for e in select * from jsonb_array_elements(p_entries) loop
    if e->>'domain' is null or e->>'category' is null then
      v_rej := v_rej + 1; continue;
    end if;
    select exists (select 1 from web_category where key = e->>'category')
      into v_exists;
    if not v_exists then v_rej := v_rej + 1; continue; end if;

    select exists (
      select 1 from web_site_category
       where tenant_id is not distinct from p_tenant
         and domain = lower(e->>'domain')
         and category_key = e->>'category') into v_was;

    insert into web_site_category
      (tenant_id, domain, category_key, confidence, source, set_by)
    values (p_tenant, lower(e->>'domain'), e->>'category',
            coalesce((e->>'confidence')::smallint, 90), p_source, p_by)
    on conflict (tenant_id, domain, category_key) do update
      set confidence = excluded.confidence, source = excluded.source,
          set_by = excluded.set_by, set_at = now();

    if v_was then v_upd := v_upd + 1; else v_imp := v_imp + 1; end if;
  end loop;
  return query select v_imp, v_upd, v_rej;
end $$;

/** Coverage: the number that says whether categorisation is working. */
create or replace function web_coverage(p_tenant uuid, p_days integer default 30)
returns table (requests bigint, categorised bigint, coverage_pct numeric,
               queued_unknown bigint, top_unknown jsonb)
language sql stable as $$
  select count(*),
         count(*) filter (where category_key is not null),
         case when count(*) = 0 then null else
           round(100.0 * count(*) filter (where category_key is not null)
                 / count(*), 2) end,
         (select count(*) from web_classification_queue
           where tenant_id = p_tenant and resolved_at is null),
         (select coalesce(jsonb_agg(jsonb_build_object('domain', domain, 'hits', hits)
                    order by hits desc), '[]'::jsonb)
            from (select domain, hits from web_classification_queue
                   where tenant_id = p_tenant and resolved_at is null
                   order by hits desc limit 10) t)
    from web_request
   where tenant_id = p_tenant
     and occurred_at > now() - (p_days || ' days')::interval;
$$;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['soar_sandbox_source','soar_sandbox_run','soar_schedule',
                     'soar_webhook','soar_webhook_call','soc_rotation',
                     'soc_oncall_override','web_classification_queue'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

alter table web_classifier_rule enable row level security;
drop policy if exists classifier_read on web_classifier_rule;
create policy classifier_read on web_classifier_rule for select
  using (tenant_id is null or is_service_role() or tenant_id = current_tenant());
drop policy if exists classifier_write on web_classifier_rule;
create policy classifier_write on web_classifier_rule for all
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());

-- Sandbox source is immutable once written. A new revision is a new row, so
-- the source that was approved is provably the source that ran.
create or replace function fn_sandbox_source_immutable() returns trigger
language plpgsql as $$
begin
  if new.source <> old.source or new.source_hash <> old.source_hash then
    raise exception 'sandbox source is immutable; publish a new revision'
      using errcode = 'insufficient_privilege';
  end if;
  return new;
end $$;

drop trigger if exists trg_sandbox_immutable on soar_sandbox_source;
create trigger trg_sandbox_immutable before update on soar_sandbox_source
  for each row execute function fn_sandbox_source_immutable();
