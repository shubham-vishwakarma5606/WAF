-- ============================================================================
-- CITADEL — 0800 TELEMETRY PIPELINE
--
-- The substrate EDR, SIEM and XDR are built on. Deliberately separated from the
-- audit ledger: audit is small, immutable and kept for years; telemetry is huge,
-- downsampled and kept for days. Mixing them means either paying audit-grade
-- durability for telemetry volume, or accepting telemetry-grade loss for audit.
--
-- Production runs ClickHouse behind the same interface (see lib/telemetry.mjs).
-- This PostgreSQL implementation is the reference and the test target.
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type telemetry_kind as enum
    ('process','file','registry','network','module','auth','dns','script');
  create type rollup_grain   as enum ('raw','minute','hour','day');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- RAW TELEMETRY — partitioned by day so expiry is a DETACH, not a DELETE
-- ==========================================================================
create table telemetry_event (
  tenant_id   uuid not null,
  host_id     uuid not null,
  ts          timestamptz not null default now(),
  kind        telemetry_kind not null,
  seq         bigint not null,
  -- common dimensions, promoted out of the payload so they can be indexed
  process_name text,
  process_pid  integer,
  parent_name  text,
  parent_pid   integer,
  user_name    text,
  file_path    text,
  file_hash    text,
  remote_ip    inet,
  remote_port  integer,
  direction    text,
  command_line text,
  payload      jsonb not null default '{}',
  -- ingestion bookkeeping
  ingested_at  timestamptz not null default now(),
  primary key (tenant_id, ts, host_id, seq)
) partition by range (ts);

create index telemetry_host_ts   on telemetry_event (host_id, ts desc);
create index telemetry_hash      on telemetry_event (tenant_id, file_hash) where file_hash is not null;
create index telemetry_remote_ip on telemetry_event (tenant_id, remote_ip) where remote_ip is not null;
create index telemetry_process   on telemetry_event (tenant_id, process_name, ts desc);
create index telemetry_payload   on telemetry_event using gin (payload jsonb_path_ops);

-- Partition management. Retention expiry detaches and drops a whole day in
-- milliseconds; a DELETE over a billion rows would not finish.
create or replace function telemetry_ensure_partition(p_day date)
returns text language plpgsql as $$
declare name text;
begin
  name := format('telemetry_event_%s', to_char(p_day, 'YYYYMMDD'));
  if not exists (select 1 from pg_class where relname = name) then
    execute format(
      'create table %I partition of telemetry_event for values from (%L) to (%L)',
      name, p_day, p_day + 1);
  end if;
  return name;
end $$;

create or replace function telemetry_provision(p_days_ahead integer default 3)
returns integer language plpgsql as $$
declare i integer; n integer := 0;
begin
  for i in 0 .. p_days_ahead loop
    perform telemetry_ensure_partition((current_date + i)::date);
    n := n + 1;
  end loop;
  return n;
end $$;

create or replace function telemetry_expire(p_retain_days integer default 7)
returns table (dropped text) language plpgsql as $$
declare r record; cutoff date := current_date - p_retain_days;
begin
  for r in
    select c.relname from pg_class c
      join pg_inherits i on i.inhrelid = c.oid
      join pg_class p on p.oid = i.inhparent
     where p.relname = 'telemetry_event'
       and c.relname ~ '^telemetry_event_\d{8}$'
       and to_date(right(c.relname, 8), 'YYYYMMDD') < cutoff
  loop
    execute format('drop table if exists %I', r.relname);
    dropped := r.relname; return next;
  end loop;
end $$;

select telemetry_provision(3);

-- ==========================================================================
-- ROLLUPS — raw 7d, minute 30d, hour 90d. Queries pick the coarsest grain
-- that satisfies the requested window.
-- ==========================================================================
create table telemetry_rollup (
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid not null,
  bucket      timestamptz not null,
  grain       rollup_grain not null,
  kind        telemetry_kind not null,
  event_count bigint not null default 0,
  unique_processes integer not null default 0,
  unique_files integer not null default 0,
  unique_remotes integer not null default 0,
  bytes_out   bigint not null default 0,
  bytes_in    bigint not null default 0,
  primary key (tenant_id, host_id, grain, bucket, kind)
);
create index telemetry_rollup_time on telemetry_rollup (tenant_id, grain, bucket desc);

create or replace function telemetry_rollup_build(
  p_tenant uuid, p_grain rollup_grain, p_from timestamptz, p_to timestamptz)
returns integer language plpgsql as $$
declare n integer; unit text;
begin
  unit := case p_grain when 'minute' then 'minute'
                       when 'hour'   then 'hour'
                       else 'day' end;
  insert into telemetry_rollup
    (tenant_id, host_id, bucket, grain, kind, event_count,
     unique_processes, unique_files, unique_remotes, bytes_out, bytes_in)
  select tenant_id, host_id, date_trunc(unit, ts), p_grain, kind, count(*),
         count(distinct process_name), count(distinct file_hash),
         count(distinct remote_ip),
         coalesce(sum((payload->>'bytes_out')::bigint), 0),
         coalesce(sum((payload->>'bytes_in')::bigint), 0)
    from telemetry_event
   where tenant_id = p_tenant and ts >= p_from and ts < p_to
   group by tenant_id, host_id, date_trunc(unit, ts), kind
  on conflict (tenant_id, host_id, grain, bucket, kind) do update
    set event_count = excluded.event_count,
        unique_processes = excluded.unique_processes,
        unique_files = excluded.unique_files,
        unique_remotes = excluded.unique_remotes,
        bytes_out = excluded.bytes_out,
        bytes_in = excluded.bytes_in;
  get diagnostics n = row_count;
  return n;
end $$;

-- Ingestion health. A pipeline that drops events silently is worthless, so the
-- gap detector is part of the schema rather than an afterthought.
create table telemetry_ingest_state (
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid not null references host(id) on delete cascade,
  last_seq    bigint not null default 0,
  last_ts     timestamptz,
  events_total bigint not null default 0,
  gaps_detected integer not null default 0,
  last_gap_at timestamptz,
  spool_replays integer not null default 0,
  primary key (tenant_id, host_id)
);

/**
 * Ingest a batch. Returns accepted count and any sequence gap observed.
 * Agents spool locally and replay in order, so a gap means genuine loss and
 * must be surfaced — never silently tolerated.
 */
create or replace function telemetry_ingest(
  p_tenant uuid, p_host uuid, p_events jsonb)
returns table (accepted integer, gap_from bigint, gap_to bigint)
language plpgsql as $$
declare
  v_last bigint; v_min bigint; v_max bigint; v_n integer := 0; e jsonb;
begin
  select last_seq into v_last from telemetry_ingest_state
   where tenant_id = p_tenant and host_id = p_host;
  if v_last is null then
    insert into telemetry_ingest_state (tenant_id, host_id) values (p_tenant, p_host);
    v_last := 0;
  end if;

  select min((x->>'seq')::bigint), max((x->>'seq')::bigint)
    into v_min, v_max from jsonb_array_elements(p_events) x;
  if v_min is null then
    return query select 0, null::bigint, null::bigint; return;
  end if;

  perform telemetry_ensure_partition(current_date);

  for e in select * from jsonb_array_elements(p_events) loop
    insert into telemetry_event
      (tenant_id, host_id, ts, kind, seq, process_name, process_pid,
       parent_name, parent_pid, user_name, file_path, file_hash,
       remote_ip, remote_port, direction, command_line, payload)
    values (p_tenant, p_host,
            coalesce((e->>'ts')::timestamptz, now()),
            (e->>'kind')::telemetry_kind,
            (e->>'seq')::bigint,
            e->>'process_name', (e->>'process_pid')::integer,
            e->>'parent_name', (e->>'parent_pid')::integer,
            e->>'user_name', e->>'file_path', e->>'file_hash',
            (e->>'remote_ip')::inet, (e->>'remote_port')::integer,
            e->>'direction', e->>'command_line',
            coalesce(e->'payload', '{}'::jsonb))
    on conflict do nothing;
    v_n := v_n + 1;
  end loop;

  update telemetry_ingest_state
     set last_seq = greatest(last_seq, v_max),
         last_ts = now(),
         events_total = events_total + v_n,
         gaps_detected = gaps_detected + case when v_min > v_last + 1 then 1 else 0 end,
         last_gap_at = case when v_min > v_last + 1 then now() else last_gap_at end
   where tenant_id = p_tenant and host_id = p_host;

  return query select v_n,
    case when v_min > v_last + 1 then v_last + 1 else null end,
    case when v_min > v_last + 1 then v_min - 1 else null end;
end $$;

-- ==========================================================================
-- EDR
-- ==========================================================================
do $$ begin
  create type detection_state as enum
    ('new','triaging','confirmed','contained','resolved','false_positive');
  create type rule_state      as enum ('draft','testing','enabled','disabled');
exception when duplicate_object then null; end $$;

create table edr_rule (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  name         text not null,
  description  text,
  severity     text not null check (severity in ('low','medium','high','critical')),
  os_family    os_family[] not null default '{windows,linux,macos}',
  -- {"all":[{"field":"process_name","op":"eq","value":"mimikatz.exe"}]}
  expression   jsonb not null,
  mitre        text[] not null default '{}',
  state        rule_state not null default 'draft',
  version      integer not null default 1,
  -- EDR-BR-06: rules must be backtested before fleet enablement
  backtested_at timestamptz,
  backtest_hits integer,
  backtest_window_days integer,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  unique (tenant_id, name)
);
create index edr_rule_active on edr_rule (tenant_id, state) where state = 'enabled';

create table edr_rule_version (
  id          bigserial primary key,
  rule_id     uuid not null references edr_rule(id) on delete cascade,
  version     integer not null,
  expression  jsonb not null,
  severity    text not null,
  changed_by  uuid references principal(id),
  changed_at  timestamptz not null default now(),
  unique (rule_id, version)
);

create table edr_detection (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  host_id      uuid references host(id) on delete set null,
  rule_id      uuid references edr_rule(id) on delete set null,
  rule_version integer,
  severity     text not null check (severity in ('low','medium','high','critical')),
  title        text not null,
  -- EDR-BR-03: MITRE mapping or an explicit unmapped justification
  mitre        text[] not null default '{}',
  unmapped_reason text,
  process_name text,
  process_pid  integer,
  command_line text,
  file_hash    text,
  remote_ip    inet,
  user_name    text,
  evidence     jsonb not null default '{}',
  state        detection_state not null default 'new',
  assigned_to  uuid references principal(id),
  detected_at  timestamptz not null default now(),
  triaged_at   timestamptz,
  resolved_at  timestamptz,
  resolved_by  uuid references principal(id),
  disposition  text,
  constraint mitre_or_reason check
    (array_length(mitre,1) > 0 or unmapped_reason is not null)
);
create index edr_detection_time on edr_detection (tenant_id, detected_at desc);
create index edr_detection_open on edr_detection (tenant_id, state)
  where state in ('new','triaging','confirmed');
create index edr_detection_host on edr_detection (host_id, detected_at desc);

create table edr_response (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  detection_id uuid references edr_detection(id) on delete set null,
  host_id      uuid not null references host(id) on delete cascade,
  action       text not null check (action in
                 ('kill_process','quarantine_file','isolate_host','release_host',
                  'delete_persistence','collect_artifact','open_shell','shell_command')),
  target       text,
  -- EDR-BR-04: containment must preserve the management channel
  preserves_management boolean not null default true,
  requested_by uuid references principal(id),
  state        text not null default 'queued'
               check (state in ('queued','dispatched','succeeded','failed')),
  result       jsonb,
  error        text,
  created_at   timestamptz not null default now(),
  completed_at timestamptz
);
create index edr_response_host on edr_response (host_id, created_at desc);

-- EDR-BR-05: evidence under legal hold survives retention expiry
create table edr_evidence (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  detection_id uuid references edr_detection(id) on delete set null,
  host_id      uuid references host(id) on delete set null,
  kind         text not null check (kind in
                 ('file','memory','process_list','network_state','registry','log','timeline')),
  storage_ref  text not null,
  sha256       text,
  size_bytes   bigint,
  collected_by uuid references principal(id),
  collected_at timestamptz not null default now(),
  legal_hold   boolean not null default false,
  hold_by      uuid references principal(id),
  expires_at   timestamptz
);
create index edr_evidence_detection on edr_evidence (detection_id);

-- Shell sessions are recorded in full; EDR-BR-02.
create table edr_shell_session (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  host_id      uuid not null references host(id) on delete cascade,
  analyst_id   uuid references principal(id),
  started_at   timestamptz not null default now(),
  ended_at     timestamptz,
  command_count integer not null default 0
);

create table edr_shell_command (
  id          bigserial primary key,
  session_id  uuid not null references edr_shell_session(id) on delete cascade,
  sequence    integer not null,
  command     text not null,
  output      text,
  exit_code   integer,
  executed_at timestamptz not null default now(),
  unique (session_id, sequence)
);

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['telemetry_rollup','telemetry_ingest_state','edr_rule',
                     'edr_detection','edr_response','edr_evidence','edr_shell_session'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

-- telemetry_event is partitioned; policy applies to the parent
alter table telemetry_event enable row level security;
drop policy if exists tenant_isolation on telemetry_event;
create policy tenant_isolation on telemetry_event
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());

do $$
declare i int;
  child text[][] := array[
    array['edr_rule_version','edr_rule','rule_id'],
    array['edr_shell_command','edr_shell_session','session_id']
  ];
begin
  for i in 1 .. array_length(child,1) loop
    execute format('alter table %I enable row level security', child[i][1]);
    execute format('drop policy if exists tenant_isolation on %I', child[i][1]);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or exists (
        select 1 from %I p where p.id = %I.%I and p.tenant_id = current_tenant()))
      with check (is_service_role() or exists (
        select 1 from %I p where p.id = %I.%I and p.tenant_id = current_tenant()))$f$,
      child[i][1], child[i][2], child[i][1], child[i][3],
      child[i][2], child[i][1], child[i][3]);
  end loop;
end $$;

-- ==========================================================================
-- FUNCTIONS
-- ==========================================================================

/** Rule expression evaluator, reusing the same JSON grammar as access rules. */
create or replace function edr_eval(expr jsonb, ev jsonb)
returns boolean language sql immutable as $$
  select case
    when expr is null then false
    when expr ? 'all' then not exists (
      select 1 from jsonb_array_elements(expr->'all') c where not edr_eval(c, ev))
    when expr ? 'any' then exists (
      select 1 from jsonb_array_elements(expr->'any') c where edr_eval(c, ev))
    when expr ? 'not' then not edr_eval(expr->'not', ev)
    when expr->>'op' = 'eq'       then lower(ev->>(expr->>'field')) = lower(expr->>'value')
    when expr->>'op' = 'ne'       then lower(ev->>(expr->>'field')) is distinct from lower(expr->>'value')
    when expr->>'op' = 'contains' then position(lower(expr->>'value') in lower(coalesce(ev->>(expr->>'field'),''))) > 0
    when expr->>'op' = 'regex'    then coalesce(ev->>(expr->>'field'),'') ~* (expr->>'value')
    when expr->>'op' = 'in'       then lower(ev->>(expr->>'field')) in (
                                        select lower(jsonb_array_elements_text(expr->'value')))
    when expr->>'op' = 'exists'   then ev ? (expr->>'field')
    when expr->>'op' = 'gt'       then (ev->>(expr->>'field'))::numeric > (expr->>'value')::numeric
    else false
  end;
$$;

/**
 * EDR-FR-08: backtest a rule against history before enabling it.
 * Returns the hits it would have produced, so the analyst sees the noise level
 * BEFORE the fleet does.
 */
create or replace function edr_backtest(
  p_tenant uuid, p_expression jsonb, p_days integer default 7)
returns table (hits integer, sample jsonb, hosts integer, first_hit timestamptz,
               last_hit timestamptz)
language sql stable as $$
  with matched as (
    select t.host_id, t.ts, to_jsonb(t) - 'payload' as ev
      from telemetry_event t
     where t.tenant_id = p_tenant
       and t.ts > now() - (p_days || ' days')::interval
       and edr_eval(p_expression, to_jsonb(t))
     limit 5000)
  select count(*)::int,
         coalesce(jsonb_agg(ev order by ts desc)
                  filter (where ev is not null), '[]'::jsonb) -> 0,
         count(distinct host_id)::int,
         min(ts), max(ts)
    from matched;
$$;

/** Run enabled rules over a window and raise detections. */
create or replace function edr_evaluate_rules(
  p_tenant uuid, p_since timestamptz default now() - interval '5 minutes')
returns integer language plpgsql as $$
declare r record; t record; n integer := 0;
begin
  for r in select * from edr_rule
            where tenant_id = p_tenant and state = 'enabled'
  loop
    for t in select * from telemetry_event
              where tenant_id = p_tenant and ts >= p_since
                and edr_eval(r.expression, to_jsonb(telemetry_event))
              limit 500
    loop
      -- do not re-raise the same rule for the same process instance
      if exists (select 1 from edr_detection d
                  where d.tenant_id = p_tenant and d.rule_id = r.id
                    and d.host_id = t.host_id and d.process_pid = t.process_pid
                    and d.detected_at > p_since) then
        continue;
      end if;
      insert into edr_detection
        (tenant_id, host_id, rule_id, rule_version, severity, title, mitre,
         process_name, process_pid, command_line, file_hash, remote_ip,
         user_name, evidence, detected_at)
      values (p_tenant, t.host_id, r.id, r.version, r.severity, r.name, r.mitre,
              t.process_name, t.process_pid, t.command_line, t.file_hash,
              t.remote_ip, t.user_name,
              jsonb_build_object('telemetry_seq', t.seq, 'kind', t.kind,
                                 'parent_name', t.parent_name,
                                 'parent_pid', t.parent_pid),
              t.ts);
      n := n + 1;
    end loop;
  end loop;
  return n;
end $$;

/**
 * EDR-FR-03: reconstruct process ancestry from telemetry.
 * Walks parent links upward from the detected process.
 */
create or replace function edr_process_tree(
  p_tenant uuid, p_host uuid, p_pid integer, p_at timestamptz default now())
returns table (depth integer, pid integer, name text, parent_pid integer,
               command_line text, user_name text, ts timestamptz)
language sql stable as $$
  with recursive seed as (
    select t.process_pid as pid, t.process_name as name, t.parent_pid,
           t.command_line, t.user_name, t.ts
      from telemetry_event t
     where t.tenant_id = p_tenant and t.host_id = p_host
       and t.process_pid = p_pid and t.kind = 'process'
       and t.ts <= p_at
     order by t.ts desc limit 1
  ), proc as (
    select 0 as depth, pid, name, parent_pid, command_line, user_name, ts
      from seed
    union all
    select p.depth + 1, t.process_pid, t.process_name, t.parent_pid,
           t.command_line, t.user_name, t.ts
      from proc p
      join lateral (
        select * from telemetry_event t2
         where t2.tenant_id = p_tenant and t2.host_id = p_host
           and t2.process_pid = p.parent_pid and t2.kind = 'process'
           and t2.ts <= p_at
         order by t2.ts desc limit 1) t on true
     where p.depth < 12 and p.parent_pid is not null
  )
  select * from proc order by depth desc;
$$;

/** Telemetry coverage and gaps, so a clean timeline is never mistaken for silence. */
create or replace function edr_coverage(p_tenant uuid)
returns table (hosts integer, reporting integer, gaps integer,
               events_24h bigint, oldest_event timestamptz)
language sql stable as $$
  select (select count(*)::int from host where tenant_id = p_tenant),
         (select count(*)::int from telemetry_ingest_state
           where tenant_id = p_tenant and last_ts > now() - interval '15 minutes'),
         (select coalesce(sum(gaps_detected),0)::int from telemetry_ingest_state
           where tenant_id = p_tenant),
         (select count(*) from telemetry_event
           where tenant_id = p_tenant and ts > now() - interval '24 hours'),
         (select min(ts) from telemetry_event where tenant_id = p_tenant);
$$;

create or replace view v_edr_detection as
select d.*, h.hostname, h.os_family, r.name as rule_name, r.mitre as rule_mitre,
       p.display_name as assigned_name,
       extract(epoch from (coalesce(d.triaged_at, now()) - d.detected_at))::int as time_to_triage_s,
       extract(epoch from (coalesce(d.resolved_at, now()) - d.detected_at))::int as time_to_resolve_s
  from edr_detection d
  left join host h on h.id = d.host_id
  left join edr_rule r on r.id = d.rule_id
  left join principal p on p.id = d.assigned_to;
