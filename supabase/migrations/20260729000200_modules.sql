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
