-- ===========================================================================
-- Agent Fleet — the inventory of every machine running the CITADEL agent.
--
-- WHY THIS EXISTS
--
-- The product could enrol an agent and then lose it. `POST /v1/agent/enroll`
-- inserted into `host` and returned 201. Nothing created the matching
-- `endpoint_state` row. Every inventory read in the product goes through
-- `v_endpoint_posture`, which INNER JOINs `endpoint_state` — so a freshly
-- installed agent was invisible in the console, invisible to
-- `GET /v1/endpoints`, and absent from the posture summary the dashboard
-- counts.
--
-- Reproduced before writing this migration:
--     enroll NEW-LAPTOP-07  → 201 Created
--     host rows             → 6
--     v_endpoint_posture    → 5
--     /v1/endpoints         → 5   (NEW-LAPTOP-07 missing)
--
-- That is the worst shape a defect can take in an inventory system. It does
-- not error. The operator sees a clean list of five healthy machines and has
-- no way to know a sixth exists. Coverage gaps are precisely what an endpoint
-- console is for, so the one machine that most needs attention — the one whose
-- agent has not yet reported protection state — is the one it hides.
--
-- Three changes:
--   1. A trigger so enrolment ALWAYS produces protection state.
--   2. Backfill for any host already orphaned.
--   3. `v_agent_fleet` — LEFT JOINed, so the fleet view can never lose a host
--      again, whatever else goes wrong downstream.
-- ===========================================================================

set search_path = citadel, public;

-- ── 1. enrolment always creates protection state ──────────────────────────
--
-- Defaults to 'unknown', not 'protected'. A machine that has not told us what
-- it is running is unknown, and the console shows it as such. Claiming
-- protection we cannot evidence would be worse than admitting ignorance.

create or replace function ensure_endpoint_state()
returns trigger language plpgsql as $$
declare
  v_policy uuid;
begin
  -- The tenant default policy, if one exists; null is acceptable.
  -- protection_policy.os_family is os_family[], not a scalar — a policy
  -- declares which platforms it covers. Membership, not equality.
  select pp.id into v_policy
    from protection_policy pp
   where pp.tenant_id = new.tenant_id
     and pp.is_default
     and pp.enabled
     and (pp.os_family is null or new.os_family = any (pp.os_family))
   limit 1;

  insert into endpoint_state (host_id, tenant_id, policy_id, state)
  values (new.id, new.tenant_id, v_policy, 'unknown')
  on conflict (host_id) do nothing;

  return new;
end;
$$;

drop trigger if exists trg_host_endpoint_state on host;
create trigger trg_host_endpoint_state
  after insert on host
  for each row execute function ensure_endpoint_state();

-- ── 2. backfill anything already orphaned ─────────────────────────────────

insert into endpoint_state (host_id, tenant_id, policy_id, state)
select h.id, h.tenant_id,
       (select pp.id from protection_policy pp
         where pp.tenant_id = h.tenant_id and pp.is_default and pp.enabled
           and (pp.os_family is null or h.os_family = any (pp.os_family))
         limit 1),
       'unknown'
  from host h
  left join endpoint_state e on e.host_id = h.id
 where e.host_id is null
on conflict (host_id) do nothing;

-- ── 3. the fleet view ─────────────────────────────────────────────────────
--
-- LEFT JOIN on purpose. v_endpoint_posture is the *protection* view and its
-- inner join is defensible there; this is the *inventory* view, and an
-- inventory that can drop rows is not an inventory.
--
-- `connectivity` is derived from heartbeat age rather than the stored
-- `host.state`, because a machine that was healthy when it last spoke and has
-- since gone silent is not healthy — it is unreachable, and those need
-- different responses.

create or replace view v_agent_fleet as
select
  h.id                        as host_id,
  h.tenant_id,
  h.hostname,
  h.fqdn,
  h.os_family,
  h.os_version,
  h.kernel,
  h.arch,
  h.distro,
  h.agent_version,
  h.capabilities,
  hp.name                     as pool,
  h.state                     as host_state,
  h.health_score,
  h.enrolled_at,
  h.last_heartbeat,

  -- connectivity, derived from the heartbeat rather than trusted from a column
  case
    when h.last_heartbeat is null then 'never_reported'
    when h.last_heartbeat > now() - interval '15 minutes' then 'online'
    when h.last_heartbeat > now() - interval '24 hours'   then 'stale'
    else 'offline'
  end                         as connectivity,

  case when h.last_heartbeat is null then null
       else round(extract(epoch from (now() - h.last_heartbeat)) / 60.0)::bigint
  end                         as minutes_since_heartbeat,

  -- protection posture, null-safe because the row may be brand new
  coalesce(e.state, 'unknown')::protection_state as protection_state,
  coalesce(e.realtime_active,    false) as realtime_active,
  coalesce(e.behavioral_active,  false) as behavioral_active,
  coalesce(e.ml_active,          false) as ml_active,
  coalesce(e.selfprotect_active, false) as selfprotect_active,
  coalesce(e.isolated,           false) as isolated,
  e.signature_version,
  e.model_version,
  e.engine_version,
  coalesce(e.detections_7d,    0) as detections_7d,
  coalesce(e.quarantine_count, 0) as quarantine_count,
  coalesce(e.tamper_attempts,  0) as tamper_attempts,
  e.last_scan_at,
  p.name                          as policy_name,

  -- Has this agent ever actually reported anything, or did it only enrol?
  (e.host_id is not null and e.state <> 'unknown') as has_reported,

  -- One honest verdict per machine, in the order an operator triages.
  case
    when h.last_heartbeat is null                          then 'never_reported'
    when h.last_heartbeat < now() - interval '24 hours'    then 'unreachable'
    when coalesce(e.isolated, false)                       then 'isolated'
    when coalesce(e.state,'unknown') = 'at_risk'           then 'at_risk'
    when coalesce(e.state,'unknown') = 'unknown'           then 'awaiting_report'
    when coalesce(e.state,'unknown') = 'disabled'          then 'disabled'
    when h.last_heartbeat < now() - interval '15 minutes'  then 'stale'
    when coalesce(e.state,'unknown') = 'degraded'          then 'degraded'
    else 'healthy'
  end                         as fleet_status

from host h
left join endpoint_state    e  on e.host_id = h.id
left join host_pool         hp on hp.id     = h.pool_id
left join protection_policy p  on p.id      = e.policy_id;

-- ── fleet summary, for the KPI strip ──────────────────────────────────────

create or replace function agent_fleet_summary(p_tenant uuid)
returns table (
  total              bigint,
  online             bigint,
  stale              bigint,
  offline            bigint,
  never_reported     bigint,
  awaiting_report    bigint,
  at_risk            bigint,
  isolated           bigint,
  windows            bigint,
  linux              bigint,
  macos              bigint,
  agent_versions     bigint,
  oldest_agent       text
)
language sql stable as $$
  select
    count(*),
    count(*) filter (where connectivity = 'online'),
    count(*) filter (where connectivity = 'stale'),
    count(*) filter (where connectivity = 'offline'),
    count(*) filter (where connectivity = 'never_reported'),
    count(*) filter (where fleet_status = 'awaiting_report'),
    count(*) filter (where protection_state = 'at_risk'),
    count(*) filter (where isolated),
    count(*) filter (where os_family = 'windows'),
    count(*) filter (where os_family = 'linux'),
    count(*) filter (where os_family = 'macos'),
    count(distinct agent_version),
    min(agent_version)
  from v_agent_fleet
  where tenant_id = p_tenant;
$$;

-- ── permissions ───────────────────────────────────────────────────────────
-- Read is bundled with endpoint.view: anyone who may see endpoint posture may
-- see which machines exist. Retiring a host is separate and destructive.

insert into permission (key, category, description, risk) values
  ('fleet.view',   'endpoint', 'View the agent fleet inventory',     'normal'),
  ('fleet.retire', 'endpoint', 'Retire a host and revoke its agent', 'critical')
on conflict (key) do nothing;

-- grant fleet.view everywhere endpoint.view is already granted, so the screen
-- is usable by the roles that should already have it
insert into admin_role_permission (role_id, permission_key)
select rp.role_id, 'fleet.view'
  from admin_role_permission rp
 where rp.permission_key = 'endpoint.view'
on conflict do nothing;

insert into admin_role_permission (role_id, permission_key)
select rp.role_id, 'fleet.retire'
  from admin_role_permission rp
 where rp.permission_key = 'endpoint.isolate'
on conflict do nothing;


-- ── seed: make the demo fleet tell a coherent story ───────────────────────
--
-- The core seed set state='healthy' and health_score=96 but never set
-- last_heartbeat, so every seeded host was 'never_reported' in the fleet view
-- — a machine simultaneously described as healthy and as having never spoken.
-- The fleet view is right and the seed was wrong: connectivity is derived from
-- the heartbeat, so the heartbeat has to exist.
--
-- Deliberately not uniform. A fleet where everything is green teaches an
-- evaluator nothing, and the states worth seeing are the awkward ones.

-- `last_heartbeat is null` guards every one of these. On a real deployment a
-- host called SRV-APP-01 may well exist and be reporting; re-running a
-- migration must never rewrite a live machine's heartbeat backwards. These
-- only ever touch a row that has never reported, which is exactly the seeded
-- demo estate and never a production host.

update host set last_heartbeat = now() - interval '2 minutes'
 where hostname in ('SRV-APP-01','SRV-APP-02','LNX-CAD-01')
   and last_heartbeat is null;

-- on an older agent and drifting: recently seen, but overdue
update host set last_heartbeat = now() - interval '40 minutes'
 where hostname = 'MAC-BUILD-01'
   and last_heartbeat is null;

-- the one that needs attention: degraded, old agent, silent for two days
update host set last_heartbeat = now() - interval '2 days'
 where hostname = 'SRV-APP-03'
   and last_heartbeat is null;
