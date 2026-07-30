-- ============================================================================
-- CITADEL — 0100 CORE
-- Tenancy, identity, RBAC (both axes), policy engine, estate, sessions.
-- Target: Supabase / PostgreSQL 15+
-- ============================================================================

create extension if not exists pgcrypto;
create extension if not exists citext;

create schema if not exists citadel;
set search_path = citadel, public;

-- ---------------------------------------------------------------- enums ----
do $$ begin
  create type os_family     as enum ('windows','linux','macos');
  create type host_state    as enum ('unknown','healthy','degraded','draining','maintenance','offline');
  create type principal_kind as enum ('user','group','service_account');
  create type session_state as enum ('connecting','active','disconnected','ended');
  create type scope_kind    as enum ('system','access_role','group','user','device','network','host_pool');
  create type effect_t      as enum ('allow','deny');
  create type risk_t        as enum ('normal','sensitive','critical');
  create type merge_t       as enum ('override','most_restrictive','union','intersection');
exception when duplicate_object then null; end $$;

-- --------------------------------------------------------------- tenancy ---
create table tenant (
  id            uuid primary key default gen_random_uuid(),
  slug          text not null unique,
  display_name  text not null,
  parent_id     uuid references tenant(id),
  branding      jsonb not null default '{}',
  status        text not null default 'active'
                check (status in ('active','trial','suspended','archived')),
  created_at    timestamptz not null default now()
);

-- Every request sets this; RLS reads it.
create or replace function current_tenant() returns uuid language sql stable as $$
  select nullif(current_setting('citadel.tenant_id', true), '')::uuid;
$$;

create or replace function current_principal() returns uuid language sql stable as $$
  select nullif(current_setting('citadel.principal_id', true), '')::uuid;
$$;

create or replace function is_service_role() returns boolean language sql stable as $$
  select coalesce(current_setting('citadel.service_role', true) = 'on', false);
$$;

-- -------------------------------------------------------------- identity ---
create table directory_source (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenant(id) on delete cascade,
  kind           text not null check (kind in
                   ('local','active_directory','entra_id','okta','ldap','saml','oidc','google')),
  name           text not null,
  config         jsonb not null default '{}',
  secret_ref     text,
  sync_enabled   boolean not null default true,
  last_sync_at   timestamptz,
  unique (tenant_id, name)
);

create table principal (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  source_id     uuid references directory_source(id) on delete set null,
  kind          principal_kind not null default 'user',
  external_id   text,
  upn           citext,
  sam_account   text,
  display_name  text not null,
  email         citext,
  attributes    jsonb not null default '{}',
  enabled       boolean not null default true,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);
create unique index principal_ext_idx on principal (tenant_id, source_id, external_id)
  where external_id is not null;
create index principal_attr_gin on principal using gin (attributes jsonb_path_ops);
create index principal_upn_idx  on principal (tenant_id, upn);

create table principal_membership (
  member_id uuid not null references principal(id) on delete cascade,
  group_id  uuid not null references principal(id) on delete cascade,
  primary key (member_id, group_id),
  check (member_id <> group_id)
);

create table mfa_enrollment (
  id           uuid primary key default gen_random_uuid(),
  principal_id uuid not null references principal(id) on delete cascade,
  method       text not null check (method in ('totp','sms','email','webauthn','push')),
  label        text,
  secret_ref   text not null,
  confirmed_at timestamptz,
  revoked_at   timestamptz
);

-- ------------------------------------------------- RBAC axis A: end users --
create table access_role (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  description text,
  parent_id   uuid references access_role(id),
  priority    integer not null default 100,
  is_builtin  boolean not null default false,
  enabled     boolean not null default true,
  created_at  timestamptz not null default now(),
  unique (tenant_id, name)
);

create table access_role_assignment (
  id            uuid primary key default gen_random_uuid(),
  role_id       uuid not null references access_role(id) on delete cascade,
  principal_id  uuid not null references principal(id) on delete cascade,
  valid_from    timestamptz not null default now(),
  valid_until   timestamptz,
  granted_by    uuid references principal(id),
  justification text,
  unique (role_id, principal_id, valid_from)
);
create index ara_principal_idx on access_role_assignment (principal_id);

create table access_role_rule (
  id         uuid primary key default gen_random_uuid(),
  role_id    uuid not null references access_role(id) on delete cascade,
  expression jsonb not null,
  enabled    boolean not null default true
);

-- ------------------------------------------------- RBAC axis B: admins -----
create table permission (
  key         text primary key,
  category    text not null,
  description text not null,
  risk        risk_t not null default 'normal'
);

create table admin_role (
  id         uuid primary key default gen_random_uuid(),
  tenant_id  uuid not null references tenant(id) on delete cascade,
  name       text not null,
  description text,
  is_builtin boolean not null default false,
  unique (tenant_id, name)
);

create table admin_role_permission (
  role_id        uuid not null references admin_role(id) on delete cascade,
  permission_key text not null references permission(key) on delete cascade,
  effect         effect_t not null default 'allow',
  primary key (role_id, permission_key)
);

create table admin_role_assignment (
  id           uuid primary key default gen_random_uuid(),
  role_id      uuid not null references admin_role(id) on delete cascade,
  principal_id uuid not null references principal(id) on delete cascade,
  scope_kind   text not null default 'tenant'
               check (scope_kind in ('tenant','site','host_pool','ou','access_role')),
  scope_id     uuid,
  valid_from   timestamptz not null default now(),
  valid_until  timestamptz,
  granted_by   uuid references principal(id)
);
create index adm_assign_idx on admin_role_assignment (principal_id);

create table change_approval (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenant(id) on delete cascade,
  requested_by   uuid not null references principal(id),
  permission_key text not null references permission(key),
  payload        jsonb not null,
  justification  text not null,
  state          text not null default 'pending'
                 check (state in ('pending','approved','rejected','expired','applied')),
  decided_by     uuid references principal(id),
  decided_at     timestamptz,
  decision_note  text,
  expires_at     timestamptz not null default now() + interval '24 hours',
  created_at     timestamptz not null default now(),
  -- separation of duties, enforced by the database
  constraint no_self_approval check (decided_by is null or decided_by <> requested_by)
);

-- ---------------------------------------------------- config / policy ------
create table setting_definition (
  key            text primary key,
  category       text not null,
  data_type      text not null check (data_type in
                   ('bool','int','string','enum','duration','list','json')),
  default_value  jsonb not null,
  constraints    jsonb not null default '{}',
  merge_strategy merge_t not null default 'override',
  description    text not null,
  os_scope       os_family[] not null default '{windows,linux,macos}'
);

create table setting_binding (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  setting_key text not null references setting_definition(key) on delete cascade,
  scope_kind  scope_kind not null,
  scope_id    uuid,
  value       jsonb not null,
  locked      boolean not null default false,
  condition   jsonb,
  set_by      uuid references principal(id),
  reason      text,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  constraint scope_id_required check (scope_kind = 'system' or scope_id is not null)
);
create unique index setting_binding_uq
  on setting_binding (tenant_id, setting_key, scope_kind, coalesce(scope_id,'00000000-0000-0000-0000-000000000000'::uuid));
create index setting_binding_lookup on setting_binding (tenant_id, scope_kind, scope_id);

create table setting_binding_history (
  id          bigserial primary key,
  binding_id  uuid,
  tenant_id   uuid not null,
  setting_key text not null,
  scope_kind  scope_kind not null,
  scope_id    uuid,
  old_value   jsonb,
  new_value   jsonb,
  operation   text not null check (operation in ('create','update','delete')),
  changed_by  uuid,
  reason      text,
  changed_at  timestamptz not null default now()
);
create index sbh_time_idx on setting_binding_history (tenant_id, changed_at desc);

create or replace function fn_binding_history() returns trigger
language plpgsql as $$
begin
  insert into setting_binding_history
    (binding_id, tenant_id, setting_key, scope_kind, scope_id,
     old_value, new_value, operation, changed_by, reason)
  values (coalesce(new.id, old.id),
          coalesce(new.tenant_id, old.tenant_id),
          coalesce(new.setting_key, old.setting_key),
          coalesce(new.scope_kind, old.scope_kind),
          coalesce(new.scope_id, old.scope_id),
          case when tg_op = 'INSERT' then null else old.value end,
          case when tg_op = 'DELETE' then null else new.value end,
          case tg_op when 'INSERT' then 'create'
                     when 'UPDATE' then 'update'
                     else 'delete' end,
          coalesce(new.set_by, old.set_by),
          coalesce(new.reason, old.reason));
  return coalesce(new, old);
end $$;

create trigger trg_binding_history
  after insert or update or delete on setting_binding
  for each row execute function fn_binding_history();

create table policy_snapshot (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  version      integer not null,
  label        text,
  payload      jsonb not null,
  content_hash text not null,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (tenant_id, version)
);

-- ----------------------------------------------------------- estate --------
create table site (
  id        uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references tenant(id) on delete cascade,
  name      text not null,
  region    text,
  unique (tenant_id, name)
);

create table host_pool (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  site_id     uuid references site(id) on delete set null,
  name        text not null,
  lb_strategy text not null default 'least_loaded'
              check (lb_strategy in ('least_loaded','round_robin','weighted','affinity')),
  autoscale   jsonb not null default '{}',
  drain_mode  boolean not null default false,
  unique (tenant_id, name)
);

create table host (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenant(id) on delete cascade,
  pool_id        uuid references host_pool(id) on delete set null,
  hostname       text not null,
  fqdn           text,
  os_family      os_family not null default 'windows',
  os_version     text,
  -- platform detail powering cross-OS support
  kernel         text,
  arch           text default 'x86_64',
  distro         text,
  agent_version  text,
  capabilities   jsonb not null default '{}',
  state          host_state not null default 'unknown',
  health_score   smallint check (health_score between 0 and 100),
  last_heartbeat timestamptz,
  enrolled_at    timestamptz not null default now(),
  unique (tenant_id, hostname)
);
create index host_pool_state_idx on host (pool_id, state);
create index host_os_idx on host (tenant_id, os_family);

create table application (
  id         uuid primary key default gen_random_uuid(),
  tenant_id  uuid not null references tenant(id) on delete cascade,
  name       text not null,
  kind       text not null default 'desktop_app'
             check (kind in ('desktop_app','full_desktop','web_app','browser_isolated')),
  os_family  os_family not null default 'windows',
  path       text,
  arguments  text,
  working_dir text,
  icon_ref   text,
  version    text,
  pool_id    uuid references host_pool(id) on delete set null,
  enabled    boolean not null default true,
  unique (tenant_id, name)
);

create table application_grant (
  id             uuid primary key default gen_random_uuid(),
  application_id uuid not null references application(id) on delete cascade,
  subject_kind   text not null check (subject_kind in ('access_role','principal')),
  subject_id     uuid not null,
  effect         effect_t not null default 'allow',
  valid_until    timestamptz,
  unique (application_id, subject_kind, subject_id)
);

create table device (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  fingerprint  text not null,
  friendly_name text,
  platform     text,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz,
  trust_state  text not null default 'unknown'
               check (trust_state in ('unknown','trusted','blocked')),
  enrolled_by  uuid references principal(id),
  unique (tenant_id, fingerprint)
);

create table device_binding (
  device_id    uuid not null references device(id) on delete cascade,
  principal_id uuid not null references principal(id) on delete cascade,
  primary key (device_id, principal_id)
);

-- ---------------------------------------------------------- sessions -------
create table session (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenant(id) on delete cascade,
  principal_id   uuid not null references principal(id),
  host_id        uuid references host(id),
  pool_id        uuid references host_pool(id),
  device_id      uuid references device(id),
  client_kind    text not null check (client_kind in
                   ('html5','rdp','native_win','native_mac','native_linux','ios','android','webapp','api','ssh','vnc')),
  client_version text,
  protocol       text,
  source_ip      inet not null,
  source_asn     integer,
  source_isp     text,
  geo_country    char(2),
  geo_region     text,
  geo_city       text,
  effective_config jsonb not null default '{}',
  applied_roles  uuid[] not null default '{}',
  risk_score     smallint,
  mfa_method     text,
  started_at     timestamptz not null default now(),
  ended_at       timestamptz,
  end_reason     text check (end_reason in
                   ('logoff','disconnect','idle_timeout','max_duration','admin_kill',
                    'policy_violation','host_failure','network_loss')),
  state          session_state not null default 'active',
  reconnect_count integer not null default 0,
  recording_ref  text
);
create index session_live_idx on session (tenant_id, state) where state in ('active','disconnected');
create index session_user_time on session (principal_id, started_at desc);
create index session_host_time on session (host_id, started_at desc);

create table session_summary (
  session_id    uuid primary key references session(id) on delete cascade,
  duration_s    integer, active_s integer, idle_s integer,
  bytes_in bigint, bytes_out bigint,
  avg_rtt_ms numeric(8,2), p95_rtt_ms numeric(8,2),
  avg_fps numeric(5,2), freeze_events integer,
  peak_cpu_pct numeric(5,2), peak_ram_mb integer,
  logon_duration_ms integer, dex_score smallint,
  apps_launched integer, files_in integer, files_out integer,
  print_jobs integer, pages_printed integer
);

create table session_metric (
  session_id uuid not null references session(id) on delete cascade,
  ts         timestamptz not null default now(),
  rtt_ms     numeric(8,2), fps numeric(5,2),
  cpu_pct    numeric(5,2), ram_mb integer,
  bw_in_kbps integer, bw_out_kbps integer,
  primary key (session_id, ts)
);

create table session_application (
  id             bigserial primary key,
  session_id     uuid not null references session(id) on delete cascade,
  application_id uuid references application(id),
  process_name   text,
  launched_at    timestamptz not null default now(),
  exited_at      timestamptz,
  exit_code      integer
);
create index session_app_idx on session_application (session_id);
