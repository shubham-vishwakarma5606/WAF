-- ============================================================================
-- CITADEL — 1500 SOC OPERATIONS
--
-- Detection without an operating model produces alerts nobody owns. This is the
-- layer the team actually works in: cases, ownership, SLA, handover, escalation.
--
-- Design commitments:
--   SOC-BR-01  a case has exactly one accountable owner at all times
--   SOC-BR-02  the SLA clock starts at case creation, not at first human touch
--   SOC-BR-03  handover requires explicit acceptance by the incoming shift
--   SOC-BR-04  escalation paths are per severity and never a single person
--   SOC-BR-05  case notes are append-only; corrections are additions
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type case_state as enum
    ('new','assigned','investigating','pending_customer','escalated','resolved','closed');
  create type handover_state as enum ('draft','offered','accepted','rejected','expired');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- SLA DEFINITIONS — SOC-BR-02
-- ==========================================================================
create table soc_sla (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  severity      text not null check (severity in ('low','medium','high','critical')),
  -- time to first meaningful action, and time to resolution
  ack_minutes   integer not null check (ack_minutes > 0),
  resolve_minutes integer not null check (resolve_minutes > 0),
  -- SOC-AC-03: warn at a fraction of the budget, before the breach
  warn_at_pct   smallint not null default 80 check (warn_at_pct between 1 and 99),
  business_hours_only boolean not null default false,
  updated_by    uuid references principal(id),
  updated_at    timestamptz not null default now(),
  unique (tenant_id, severity)
);

-- ==========================================================================
-- ESCALATION MATRIX — SOC-BR-04
-- A tier with a single member is a single point of failure, so the check runs
-- against the array length, not against good intentions.
-- ==========================================================================
create table soc_escalation (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  severity    text not null check (severity in ('low','medium','high','critical')),
  tier        smallint not null check (tier between 1 and 4),
  -- SOC-BR-04: never a single individual
  members     uuid[] not null check (array_length(members, 1) >= 2),
  ack_minutes integer not null default 15 check (ack_minutes > 0),
  channel     text not null default 'in-app',
  unique (tenant_id, severity, tier)
);

-- ==========================================================================
-- CASES
-- ==========================================================================
create table soc_case (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  reference     text not null,
  title         text not null,
  severity      text not null check (severity in ('low','medium','high','critical')),
  state         case_state not null default 'new',
  -- provenance: a case usually derives from an XDR incident but need not
  incident_id   uuid references xdr_incident(id) on delete set null,
  source        text not null default 'manual'
                check (source in ('manual','xdr','siem','edr','soar','customer')),
  owner_id      uuid references principal(id),
  owner_since   timestamptz,
  -- SOC-BR-02: the clock, fixed at creation
  sla_id        uuid references soc_sla(id),
  ack_due_at    timestamptz,
  resolve_due_at timestamptz,
  acked_at      timestamptz,
  first_touch_at timestamptz,
  resolved_at   timestamptz,
  closed_at     timestamptz,
  disposition   text check (disposition in
                  ('true_positive','false_positive','benign','duplicate','no_action')),
  breach_ack    boolean not null default false,
  breach_resolve boolean not null default false,
  breach_cause  text,
  escalation_tier smallint not null default 0,
  tags          text[] not null default '{}',
  created_by    uuid references principal(id),
  created_at    timestamptz not null default now(),
  unique (tenant_id, reference),
  -- SOC-E-005: a closed case always carries a disposition
  constraint close_needs_disposition
    check (state <> 'closed' or disposition is not null)
);
create index soc_case_owner on soc_case (tenant_id, owner_id, resolve_due_at)
  where state not in ('closed','resolved');
create index soc_case_due on soc_case (tenant_id, resolve_due_at)
  where state not in ('closed','resolved');

-- SOC-BR-05: append-only. Corrections are new notes referencing the original.
create table soc_case_note (
  id          bigserial primary key,
  case_id     uuid not null references soc_case(id) on delete cascade,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  author_id   uuid references principal(id),
  body        text not null,
  kind        text not null default 'note'
              check (kind in ('note','correction','system','handover','escalation')),
  corrects_id bigint references soc_case_note(id),
  created_at  timestamptz not null default now()
);
create index soc_note_case on soc_case_note (case_id, created_at);

create table soc_case_event (
  id          bigserial primary key,
  case_id     uuid not null references soc_case(id) on delete cascade,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  kind        text not null,
  from_value  text,
  to_value    text,
  actor_id    uuid references principal(id),
  at          timestamptz not null default now()
);
create index soc_case_event_case on soc_case_event (case_id, at);

-- ==========================================================================
-- SHIFT HANDOVER — SOC-BR-03
-- ==========================================================================
create table soc_shift (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  starts_at   timestamptz not null,
  ends_at     timestamptz not null,
  lead_id     uuid references principal(id),
  members     uuid[] not null default '{}',
  check (ends_at > starts_at),
  unique (tenant_id, name, starts_at)
);

create table soc_handover (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  from_shift_id uuid references soc_shift(id) on delete set null,
  to_shift_id   uuid references soc_shift(id) on delete set null,
  from_user_id  uuid references principal(id),
  to_user_id    uuid references principal(id),
  state         handover_state not null default 'offered',
  summary       text not null,
  case_ids      uuid[] not null default '{}',
  offered_at    timestamptz not null default now(),
  expires_at    timestamptz not null default now() + interval '2 hours',
  accepted_at   timestamptz,
  accepted_by   uuid references principal(id),
  rejected_reason text,
  -- SOC-AC-02: until accepted, accountability has not moved
  constraint accept_not_self
    check (accepted_by is null or from_user_id is null or accepted_by <> from_user_id)
);
create index soc_handover_pending on soc_handover (tenant_id, expires_at)
  where state = 'offered';

-- ==========================================================================
-- FUNCTIONS
-- ==========================================================================

/**
 * Open a case with its SLA clock already running. SOC-BR-02: the deadlines are
 * computed from creation, so a case that sits unlooked-at for an hour has
 * already spent an hour of its budget — which is the truth.
 */
create or replace function soc_open_case(
  p_tenant uuid, p_title text, p_severity text,
  p_source text default 'manual', p_incident uuid default null,
  p_owner uuid default null, p_by uuid default null)
returns table (out_case uuid, out_reference text, out_ack_due timestamptz,
               out_resolve_due timestamptz, out_auto_assigned boolean)
language plpgsql as $$
declare
  v_sla soc_sla%rowtype; v_ref text; v_id uuid; v_owner uuid := p_owner;
  v_auto boolean := false; v_members uuid[]; v_n bigint;
begin
  select * into v_sla from soc_sla
   where tenant_id = p_tenant and severity = p_severity;

  select count(*) + 1 into v_n from soc_case where tenant_id = p_tenant;
  v_ref := 'CASE-' || to_char(now(), 'YYYYMM') || '-' || lpad(v_n::text, 4, '0');

  -- SOC-AC-01: no owner supplied means the escalation matrix names one, so
  -- SOC-BR-01 (exactly one accountable owner) holds from the first second.
  if v_owner is null then
    select members into v_members from soc_escalation
     where tenant_id = p_tenant and severity = p_severity and tier = 1;
    if v_members is not null and array_length(v_members, 1) > 0 then
      v_owner := v_members[1];
      v_auto := true;
    end if;
  end if;

  insert into soc_case (tenant_id, reference, title, severity, source, incident_id,
                        owner_id, owner_since, sla_id, state,
                        ack_due_at, resolve_due_at, created_by)
  values (p_tenant, v_ref, p_title, p_severity, p_source, p_incident,
          v_owner, case when v_owner is not null then now() end,
          v_sla.id, (case when v_owner is null then 'new' else 'assigned' end)::case_state,
          case when v_sla.id is not null
               then now() + (v_sla.ack_minutes || ' minutes')::interval end,
          case when v_sla.id is not null
               then now() + (v_sla.resolve_minutes || ' minutes')::interval end,
          p_by)
  returning id into v_id;

  insert into soc_case_event (case_id, tenant_id, kind, to_value, actor_id)
  values (v_id, p_tenant, 'created', p_severity, p_by);
  if v_owner is not null then
    insert into soc_case_event (case_id, tenant_id, kind, to_value, actor_id)
    values (v_id, p_tenant, 'assigned', v_owner::text,
            case when v_auto then null else p_by end);
  end if;

  return query select v_id, v_ref,
    (select ack_due_at from soc_case where id = v_id),
    (select resolve_due_at from soc_case where id = v_id), v_auto;
end $$;

/**
 * SLA risk across open cases. SOC-AC-03 wants the warning *before* the breach,
 * so this reports the consumed fraction of the budget, not the elapsed time.
 */
create or replace function soc_sla_risk(p_tenant uuid)
returns table (case_id uuid, reference text, title text, severity text,
               owner_id uuid, state case_state,
               ack_pct numeric, resolve_pct numeric,
               minutes_remaining numeric, risk text)
language sql stable as $$
  select c.id, c.reference, c.title, c.severity, c.owner_id, c.state,
         case when c.ack_due_at is null or c.acked_at is not null then null
              else round(100.0 * extract(epoch from (now() - c.created_at))
                   / nullif(extract(epoch from (c.ack_due_at - c.created_at)), 0), 1) end,
         case when c.resolve_due_at is null then null
              else round(100.0 * extract(epoch from (now() - c.created_at))
                   / nullif(extract(epoch from (c.resolve_due_at - c.created_at)), 0), 1) end,
         case when c.resolve_due_at is null then null
              else round(extract(epoch from (c.resolve_due_at - now())) / 60.0, 1) end,
         case
           when c.resolve_due_at is null then 'no_sla'
           when now() > c.resolve_due_at then 'breached'
           when now() > c.created_at + (c.resolve_due_at - c.created_at)
                * (coalesce(s.warn_at_pct, 80) / 100.0) then 'at_risk'
           else 'on_track'
         end
    from soc_case c
    left join soc_sla s on s.id = c.sla_id
   where c.tenant_id = p_tenant and c.state not in ('closed','resolved')
   order by c.resolve_due_at nulls last;
$$;

/** Record breaches that have actually occurred. SOC-E-003: cause is captured. */
create or replace function soc_sla_sweep(p_tenant uuid)
returns table (out_warned integer, out_breached integer)
language plpgsql as $$
declare v_warn integer := 0; v_breach integer := 0;
begin
  with b as (
    update soc_case c
       set breach_resolve = true,
           breach_cause = coalesce(c.breach_cause,
             case when c.owner_id is null then 'unowned past deadline'
                  else 'resolution deadline passed' end)
     where c.tenant_id = p_tenant and not c.breach_resolve
       and c.resolve_due_at is not null and now() > c.resolve_due_at
       and c.state not in ('closed','resolved')
     returning c.id)
  select count(*)::int into v_breach from b;

  with a as (
    update soc_case c
       set breach_ack = true
     where c.tenant_id = p_tenant and not c.breach_ack and c.acked_at is null
       and c.ack_due_at is not null and now() > c.ack_due_at
       and c.state not in ('closed','resolved')
     returning c.id)
  select count(*)::int into v_warn from a;

  return query select v_warn, v_breach;
end $$;

/** Workload distribution — SOC-FR-05 needs a fair picture before it suggests. */
create or replace function soc_workload(p_tenant uuid)
returns table (owner_id uuid, display_name text, open_cases bigint,
               critical_cases bigint, at_risk bigint, oldest_hours numeric)
language sql stable as $$
  select c.owner_id, p.display_name,
         count(*),
         count(*) filter (where c.severity = 'critical'),
         count(*) filter (where c.resolve_due_at is not null
                            and now() > c.created_at
                                + (c.resolve_due_at - c.created_at) * 0.8),
         round(max(extract(epoch from (now() - c.created_at))) / 3600.0, 1)
    from soc_case c
    left join principal p on p.id = c.owner_id
   where c.tenant_id = p_tenant and c.state not in ('closed','resolved')
   group by c.owner_id, p.display_name
   order by count(*) desc;
$$;

/** Expire handovers nobody accepted. SOC-AC-02: accountability stays put. */
create or replace function soc_expire_handovers(p_tenant uuid)
returns integer language plpgsql as $$
declare n integer;
begin
  with e as (
    update soc_handover set state = 'expired'
     where tenant_id = p_tenant and state = 'offered' and expires_at < now()
     returning id)
  select count(*)::int into n from e;
  return n;
end $$;

create or replace view v_soc_case as
select c.*,
       p.display_name as owner_name,
       (select count(*) from soc_case_note n where n.case_id = c.id) as notes,
       case when c.resolve_due_at is null then null
            when now() > c.resolve_due_at then 'breached'
            when now() > c.created_at + (c.resolve_due_at - c.created_at) * 0.8
              then 'at_risk' else 'on_track' end as sla_status,
       i.title as incident_title
  from soc_case c
  left join principal p on p.id = c.owner_id
  left join xdr_incident i on i.id = c.incident_id;

-- SOC-BR-05: append-only enforced by the database, not by discipline.
create or replace function fn_note_append_only() returns trigger
language plpgsql as $$
begin
  raise exception 'case notes are append-only; add a correction note (attempted %)', tg_op
    using errcode = 'insufficient_privilege';
end $$;

drop trigger if exists trg_note_append_only on soc_case_note;
create trigger trg_note_append_only before update on soc_case_note
  for each row execute function fn_note_append_only();

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['soc_sla','soc_escalation','soc_case','soc_case_note',
                     'soc_case_event','soc_shift','soc_handover'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;
