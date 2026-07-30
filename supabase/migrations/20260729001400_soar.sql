-- ============================================================================
-- CITADEL — 1400 SOAR (Security Orchestration, Automation and Response)
--
-- SOAR exists because the first ten minutes of every incident are the same ten
-- minutes, done by hand, badly, at 3am. Automating them is only acceptable if
-- automation carries the same accountability as a human — hence versioning,
-- dry-run and mandatory approval on destructive work.
--
-- Design commitments:
--   SOR-BR-01  a destructive, irreversible step requires human approval, always
--   SOR-BR-02  playbooks are versioned; a running execution stays on its version
--   SOR-BR-03  every playbook is executable in dry-run with no side effects
--   SOR-BR-04  automated actions are audited with the playbook as actor
--   SOR-BR-05  a mid-execution failure leaves a documented state
--   SOR-BR-06  loops and external calls carry hard timeouts and iteration caps
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type playbook_state  as enum ('draft','testing','enabled','disabled','archived');
  create type execution_state as enum
    ('queued','running','waiting_approval','succeeded','failed','halted','cancelled');
  create type step_state      as enum
    ('pending','running','succeeded','failed','skipped','awaiting_approval','timed_out');
  create type trigger_kind    as enum ('manual','incident','detection','schedule','webhook');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- ACTION LIBRARY
-- The set of things a playbook may do. `destructive` and `reversible` are
-- declared here, not decided at runtime, so validation can be static.
-- ==========================================================================
create table soar_action (
  key            text primary key,
  category       text not null
                 check (category in ('endpoint','identity','network','cloud',
                                     'ticketing','notify','enrich','control')),
  description    text not null,
  -- SOR-BR-01 inputs: static properties drive save-time validation
  destructive    boolean not null default false,
  reversible     boolean not null default true,
  requires_permission text references permission(key),
  input_schema   jsonb not null default '{}',
  timeout_seconds integer not null default 60 check (timeout_seconds between 1 and 3600),
  builtin        boolean not null default true,
  tenant_id      uuid references tenant(id) on delete cascade,
  -- SOR-FR-10: custom actions carry a sandbox reference, never inline code
  sandbox_ref    text,
  created_by     uuid references principal(id),
  created_at     timestamptz not null default now()
);
create index soar_action_cat on soar_action (category);

-- ==========================================================================
-- PLAYBOOKS AND VERSIONS
-- SOR-BR-02: the playbook row is a pointer; the definition lives in versions.
-- ==========================================================================
create table soar_playbook (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenant(id) on delete cascade,
  name           text not null,
  description    text,
  state          playbook_state not null default 'draft',
  trigger_on     trigger_kind not null default 'manual',
  trigger_filter jsonb not null default '{}',
  current_version integer not null default 0,
  -- SOR-BR-06: caps live on the playbook so no execution can be unbounded
  max_runtime_seconds integer not null default 900
                 check (max_runtime_seconds between 10 and 86400),
  max_iterations integer not null default 25 check (max_iterations between 1 and 1000),
  enabled_by     uuid references principal(id),
  enabled_at     timestamptz,
  created_by     uuid references principal(id),
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  unique (tenant_id, name)
);
create index soar_playbook_trigger on soar_playbook (tenant_id, trigger_on)
  where state = 'enabled';

create table soar_playbook_version (
  playbook_id  uuid not null references soar_playbook(id) on delete cascade,
  version      integer not null,
  definition   jsonb not null,
  notes        text,
  published_by uuid references principal(id),
  published_at timestamptz not null default now(),
  primary key (playbook_id, version)
);

-- ==========================================================================
-- EXECUTIONS
-- ==========================================================================
create table soar_execution (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  playbook_id  uuid not null references soar_playbook(id) on delete cascade,
  -- SOR-BR-02: the version is copied at launch and never re-read
  version      integer not null,
  state        execution_state not null default 'queued',
  dry_run      boolean not null default false,
  trigger_on   trigger_kind not null default 'manual',
  trigger_ref  uuid,
  triggered_by uuid references principal(id),
  context      jsonb not null default '{}',
  -- SOR-BR-03: the full planned action list, dry-run or not
  planned      jsonb not null default '[]',
  steps_total  integer not null default 0,
  steps_done   integer not null default 0,
  iterations   integer not null default 0,
  started_at   timestamptz not null default now(),
  finished_at  timestamptz,
  duration_ms  integer,
  -- SOR-BR-05: a failure records where it stopped and what to do about it
  error        text,
  halt_reason  text,
  remediation  text,
  foreign key (playbook_id, version)
    references soar_playbook_version (playbook_id, version)
);
create index soar_exec_playbook on soar_execution (playbook_id, started_at desc);
create index soar_exec_state on soar_execution (tenant_id, state)
  where state in ('running','waiting_approval','queued');

create table soar_step_run (
  id           bigserial primary key,
  execution_id uuid not null references soar_execution(id) on delete cascade,
  tenant_id    uuid not null references tenant(id) on delete cascade,
  step_index   integer not null,
  step_id      text not null,
  action_key   text not null,
  state        step_state not null default 'pending',
  iteration    integer not null default 0,
  input        jsonb not null default '{}',
  output       jsonb not null default '{}',
  error        text,
  started_at   timestamptz,
  finished_at  timestamptz,
  duration_ms  integer
);
create index soar_step_exec on soar_step_run (execution_id, step_index, iteration);

-- ==========================================================================
-- APPROVAL GATES
-- Separation of duties applies to automation exactly as it does to people.
-- ==========================================================================
create table soar_approval (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  execution_id uuid not null references soar_execution(id) on delete cascade,
  step_run_id  bigint references soar_step_run(id) on delete cascade,
  step_id      text not null,
  action_key   text not null,
  prompt       text not null,
  requested_by uuid references principal(id),
  requested_at timestamptz not null default now(),
  expires_at   timestamptz not null,
  state        text not null default 'pending'
               check (state in ('pending','approved','rejected','expired')),
  decided_by   uuid references principal(id),
  decided_at   timestamptz,
  note         text,
  -- SOR-E-002: expiry escalates; it never auto-approves
  escalate_to  uuid references principal(id),
  escalated_at timestamptz,
  constraint approval_no_self
    check (decided_by is null or requested_by is null or decided_by <> requested_by)
);
create index soar_approval_pending on soar_approval (tenant_id, expires_at)
  where state = 'pending';

-- ==========================================================================
-- VALIDATION — SOR-AC-01: a destructive step without approval fails at SAVE
-- time, not at run time. Runtime rejection is too late; the playbook is
-- already enabled and the operator already believes it is safe.
-- ==========================================================================
create or replace function soar_validate(p_tenant uuid, p_definition jsonb)
returns table (out_ok boolean, out_errors jsonb)
language plpgsql stable as $$
declare
  v_errors jsonb := '[]'::jsonb;
  v_ids    text[] := '{}';
  v_step   jsonb;
  v_idx    integer := 0;
  v_key    text;
  v_destructive boolean;
  v_reversible  boolean;
  v_found  boolean;
begin
  if jsonb_typeof(p_definition) <> 'array' then
    return query select false,
      jsonb_build_array(jsonb_build_object(
        'code','VALIDATION_FAILED','step',null,
        'message','definition must be an array of steps'));
    return;
  end if;

  if jsonb_array_length(p_definition) = 0 then
    v_errors := v_errors || jsonb_build_object(
      'code','VALIDATION_FAILED','step',null,
      'message','a playbook must contain at least one step');
  end if;

  for v_step in select * from jsonb_array_elements(p_definition) loop
    v_idx := v_idx + 1;
    v_key := v_step->>'action';

    if v_step->>'id' is null then
      v_errors := v_errors || jsonb_build_object(
        'code','VALIDATION_FAILED','step',v_idx,
        'message','every step requires an id');
    elsif (v_step->>'id') = any(v_ids) then
      v_errors := v_errors || jsonb_build_object(
        'code','VALIDATION_FAILED','step',v_step->>'id',
        'message','duplicate step id');
    else
      v_ids := v_ids || (v_step->>'id');
    end if;

    if v_key is null then
      v_errors := v_errors || jsonb_build_object(
        'code','VALIDATION_FAILED','step',coalesce(v_step->>'id', v_idx::text),
        'message','every step requires an action');
      continue;
    end if;

    select a.destructive, a.reversible into v_destructive, v_reversible
      from soar_action a
     where a.key = v_key and (a.builtin or a.tenant_id = p_tenant);
    v_found := found;

    if not v_found then
      v_errors := v_errors || jsonb_build_object(
        'code','ACTION_UNAVAILABLE','step',v_step->>'id',
        'message', format('unknown action %s', v_key));
      continue;
    end if;

    -- SOR-BR-01
    if v_destructive and not v_reversible
       and coalesce((v_step->'approval'->>'required')::boolean, false) = false then
      v_errors := v_errors || jsonb_build_object(
        'code','VALIDATION_FAILED','step',v_step->>'id',
        'message', format(
          'action %s is destructive and irreversible; approval.required must be true',
          v_key));
    end if;

    -- SOR-BR-06
    if v_step ? 'loop' then
      if (v_step->'loop'->>'max') is null then
        v_errors := v_errors || jsonb_build_object(
          'code','LOOP_CAP_EXCEEDED','step',v_step->>'id',
          'message','a loop step must declare loop.max');
      elsif (v_step->'loop'->>'max')::int > 1000 then
        v_errors := v_errors || jsonb_build_object(
          'code','LOOP_CAP_EXCEEDED','step',v_step->>'id',
          'message','loop.max may not exceed 1000');
      end if;
    end if;

    if coalesce((v_step->'approval'->>'required')::boolean, false)
       and coalesce((v_step->'approval'->>'timeout_minutes')::int, 0) <= 0 then
      v_errors := v_errors || jsonb_build_object(
        'code','VALIDATION_FAILED','step',v_step->>'id',
        'message','an approval step requires approval.timeout_minutes > 0');
    end if;
  end loop;

  return query select jsonb_array_length(v_errors) = 0, v_errors;
end $$;

/**
 * Publish a new version. Returns the version number. The playbook row's
 * current_version moves; running executions do not — they hold their own
 * version column and the FK guarantees the definition survives.
 */
create or replace function soar_publish(
  p_playbook uuid, p_definition jsonb, p_notes text, p_by uuid)
returns integer language plpgsql as $$
declare v_next integer; v_tenant uuid; v_ok boolean; v_err jsonb;
begin
  select tenant_id, current_version + 1 into v_tenant, v_next
    from soar_playbook where id = p_playbook;
  if not found then raise exception 'playbook not found' using errcode = 'no_data_found'; end if;

  select out_ok, out_errors into v_ok, v_err from soar_validate(v_tenant, p_definition);
  if not v_ok then
    raise exception 'playbook validation failed: %', v_err::text
      using errcode = 'check_violation';
  end if;

  insert into soar_playbook_version (playbook_id, version, definition, notes, published_by)
  values (p_playbook, v_next, p_definition, p_notes, p_by);

  update soar_playbook
     set current_version = v_next, updated_at = now(),
         -- an edit to an enabled playbook drops it back to testing: the new
         -- version has not been dry-run and must not fire on live incidents
         state = case when state = 'enabled' then 'testing' else state end
   where id = p_playbook;
  return v_next;
end $$;

/** Expire approvals that were never actioned. SOR-E-002: escalate, never grant. */
create or replace function soar_expire_approvals(p_tenant uuid)
returns table (out_expired integer, out_escalated integer)
language plpgsql as $$
declare v_exp integer := 0; v_esc integer := 0;
begin
  with e as (
    update soar_approval
       set state = 'expired',
           escalated_at = case when escalate_to is not null then now() else null end
     where tenant_id = p_tenant and state = 'pending' and expires_at < now()
     returning id, execution_id, escalate_to)
  select count(*)::int, count(escalate_to)::int into v_exp, v_esc from e;

  -- the execution halts in a documented state; it does not proceed
  update soar_execution
     set state = 'halted', finished_at = now(),
         halt_reason = 'approval expired',
         remediation = 'Re-run the playbook after obtaining approval, '
                       || 'or complete the remaining steps manually.'
   where tenant_id = p_tenant and state = 'waiting_approval'
     and id in (select execution_id from soar_approval
                 where tenant_id = p_tenant and state = 'expired');

  return query select v_exp, v_esc;
end $$;

/** Automation coverage and time saved — the numbers that justify the module. */
create or replace function soar_metrics(p_tenant uuid, p_days integer default 30)
returns table (executions bigint, succeeded bigint, failed bigint, halted bigint,
               dry_runs bigint, success_rate numeric, avg_duration_ms numeric,
               manual_minutes_saved numeric, approvals_pending bigint,
               approval_latency_p50_seconds numeric)
language sql stable as $$
  with x as (
    select * from soar_execution
     where tenant_id = p_tenant and started_at > now() - (p_days || ' days')::interval),
  live as (select * from x where not dry_run)
  select (select count(*) from x),
         (select count(*) from live where state = 'succeeded'),
         (select count(*) from live where state = 'failed'),
         (select count(*) from live where state = 'halted'),
         (select count(*) from x where dry_run),
         case when (select count(*) from live) = 0 then null
              else round(100.0 * (select count(*) from live where state='succeeded')
                         / (select count(*) from live), 2) end,
         (select round(avg(duration_ms), 1) from live where duration_ms is not null),
         -- each automated step replaces a conservative two minutes of console work
         (select coalesce(sum(steps_done), 0) * 2.0 from live where state = 'succeeded'),
         (select count(*) from soar_approval
           where tenant_id = p_tenant and state = 'pending'),
         (select round(percentile_cont(0.5) within group (
                   order by extract(epoch from (decided_at - requested_at)))::numeric, 1)
            from soar_approval
           where tenant_id = p_tenant and decided_at is not null)
$$;

create or replace view v_soar_playbook as
select p.*,
       (select count(*) from soar_playbook_version v where v.playbook_id = p.id) as versions,
       (select count(*) from soar_execution e
         where e.playbook_id = p.id and not e.dry_run) as executions,
       (select count(*) from soar_execution e
         where e.playbook_id = p.id and e.state = 'succeeded' and not e.dry_run) as successes,
       (select max(started_at) from soar_execution e where e.playbook_id = p.id) as last_run_at,
       (select count(*) from jsonb_array_elements(v.definition)) as steps
  from soar_playbook p
  left join soar_playbook_version v
    on v.playbook_id = p.id and v.version = p.current_version;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['soar_playbook','soar_execution','soar_step_run','soar_approval'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

alter table soar_playbook_version enable row level security;
drop policy if exists tenant_isolation on soar_playbook_version;
create policy tenant_isolation on soar_playbook_version
  using (is_service_role() or exists (
    select 1 from soar_playbook p
     where p.id = soar_playbook_version.playbook_id and p.tenant_id = current_tenant()))
  with check (is_service_role() or exists (
    select 1 from soar_playbook p
     where p.id = soar_playbook_version.playbook_id and p.tenant_id = current_tenant()));

-- the action library is builtin (tenant_id null) or tenant-owned
alter table soar_action enable row level security;
drop policy if exists action_read on soar_action;
create policy action_read on soar_action for select
  using (builtin or is_service_role() or tenant_id = current_tenant());
drop policy if exists action_write on soar_action;
create policy action_write on soar_action for all
  using (is_service_role() or (tenant_id = current_tenant() and not builtin))
  with check (is_service_role() or (tenant_id = current_tenant() and not builtin));

-- A published version is immutable. Editing a definition in place would let a
-- running execution's behaviour change underneath it — the exact thing
-- SOR-BR-02 forbids.
create or replace function fn_version_immutable() returns trigger
language plpgsql as $$
begin
  raise exception 'playbook versions are immutable; publish a new version (attempted %)', tg_op
    using errcode = 'insufficient_privilege';
end $$;

-- UPDATE only: DELETE must stay possible so that dropping a tenant or a
-- playbook can cascade. Nothing in the API exposes a version delete.
drop trigger if exists trg_version_immutable on soar_playbook_version;
create trigger trg_version_immutable before update on soar_playbook_version
  for each row execute function fn_version_immutable();
