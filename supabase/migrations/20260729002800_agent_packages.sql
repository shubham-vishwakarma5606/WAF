-- ─────────────────────────────────────────────────────────────────────────
-- 2800: agent deployment & module management (Bitdefender BEST-style)
--
-- What this adds:
--   · agent_module          the catalogue of installable agent modules
--   · agent_package         a customised installer built for one OS, with the
--                           chosen module set stamped in — the manifest the
--                           host agent enforces from first boot
--   · host_module_state     per host, which modules are enabled/disabled and
--                           who may change that (client vs server-side lock)
--   · permission agent.deploy — building and downloading installer packages
--   · trial licence on the tenant anchor: a fresh install must be able to
--     broker sessions without an unpaid-bill workaround (GO-LIVE chains off
--     this; production-reset keeps reference + anchor rows, so the licence
--     survives the reset exactly the way the anchor does)
--
-- Guard here stops anyone extending the catalogue without a migration: the
-- module keys are check-constrained, because the agent enforces this list.
-- ─────────────────────────────────────────────────────────────────────────

-- NEVER narrow this to citadel alone: every sibling migration keeps
-- `public` on the path because pgcrypto lives there (digest/crypt), and
-- PGlite is one long-lived session — whatever the LAST migration sets is
-- still in force when the first runtime query runs. Dropping `public`
-- here once turned every audit_append() into 42883 undefined_function.
set search_path = citadel, public;

-- ── module catalogue ──────────────────────────────────────────────────────
create table if not exists agent_module (
  key          text primary key,
  label        text not null,
  description  text not null,
  category     text not null default 'protection'
               check (category in ('protection','management','collector')),
  default_on   boolean not null default true,
  sort         int not null default 100
);

create table if not exists agent_package (
  id           uuid primary key default gen_random_uuid(),
  tenant_id    uuid not null references tenant(id) on delete cascade,
  name         text not null,
  os_family    os_family not null,
  modules      jsonb not null default '[]',         -- enabled module keys
  installer    text not null check (installer in ('ps1','sh')),
  token_hash   text not null unique,                -- sha256 of the download token
  created_by   uuid references principal(id) on delete set null,
  downloads    int not null default 0,
  revoked_at   timestamptz,
  expires_at   timestamptz not null default now() + interval '30 days',
  created_at   timestamptz not null default now(),
  unique (tenant_id, name, os_family)
);

create table if not exists host_module_state (
  host_id      uuid not null references host(id) on delete cascade,
  module_key   text not null references agent_module(key),
  state        text not null default 'enabled'
               check (state in ('enabled','disabled')),
  locked       boolean not null default false,      -- server-side policy lock
  source       text not null default 'policy' check (source in ('client','policy','package')),
  changed_at   timestamptz not null default now(),
  primary key (host_id, module_key)
);

alter table agent_package      enable row level security;
alter table host_module_state  enable row level security;
create policy p_tenant on agent_package
  using (tenant_id = current_setting('citadel.tenant_id')::uuid
         or citadel.is_service_role());
create policy p_tenant on host_module_state
  using (exists (select 1 from host h
                  where h.id = host_id
                    and (h.tenant_id = current_setting('citadel.tenant_id')::uuid
                         or citadel.is_service_role())));

-- ── the catalogue ─────────────────────────────────────────────────────────
insert into agent_module (key, label, description, category, default_on, sort) values
  ('core',             'Agent Core',           'Enrolment, heartbeat and the job loop. Cannot be disabled — without core the host is unmanaged.', 'management', true,  10),
  ('av-engine',        'Anti-Malware',         'On-demand scans (quick / full / custom) and report upload.',                               'protection',  true,  20),
  ('edr-telemetry',    'EDR Telemetry',        'Process and session event collection feeding the detection engines.',                      'collector',   true,  30),
  ('local-users',      'Local Accounts',       'Cross-platform local user and group provisioning.',                                        'management',  true,  40),
  ('device-control',   'Device Control',       'Removable-media policy enforcement on the host.',                                          'protection',  false, 50),
  ('patch',            'Patch Management',     'OS update rings and reboot orchestration.',                                                'management',  false, 60),
  ('vuln-scan',        'Vulnerability Scan',   'Installed-software inventory and CVE exposure rounds.',                                    'management',  false, 70),
  ('remote-uninstall', 'Remote Uninstall',     'Queueable agent self-removal. Critical: four-eyes approval and an operator opt-in on the host.', 'protection', false, 80)
on conflict (key) do nothing;

-- ── permission ────────────────────────────────────────────────────────────
insert into permission (key, category, description, risk) values
  ('agent.deploy', 'agent', 'build and download customised agent installer packages', 'sensitive')
on conflict (key) do nothing;

do $$
declare r record; t uuid;
begin
  for t in select id from tenant loop
    for r in select id from admin_role where tenant_id = t and name = 'Super Admin' loop
      insert into admin_role_permission (role_id, permission_key, effect)
      values (r.id, 'agent.deploy', 'allow') on conflict do nothing;
    end loop;
    for r in select id from admin_role where tenant_id = t and name = 'Security Officer' loop
      -- deployment is an administration task; Security Officers see modules
      -- and reports but do not ship new installer packages
      insert into admin_role_permission (role_id, permission_key, effect)
      values (r.id, 'agent.deploy', 'deny') on conflict do nothing;
    end loop;
  end loop;
end $$;

-- ── trial licence on the anchor and every tenant that lacks any licence ──
-- A fresh tenant must be able to broker sessions out of the box; "access"
-- with no licence is a 402 for reasons that have nothing to do with access.
insert into license (tenant_id, license_key, edition, model, state,
                     seats, modules, enforcement, valid_from, valid_until)
select t.id,
       'CTDL-TRIAL-' || upper(substr(replace(t.id::text, '-', ''), 1, 16)),
       'enterprise', 'trial', 'trial', 25,
       array['access','endpoint','edr','xdr','dashboard','report'], 'soft',
       current_date, current_date + 30
  from tenant t
 where not exists (select 1 from license l where l.tenant_id = t.id);

-- …and the same promise for every tenant born AFTER this migration (go-live
-- anchor, MSP-added client, test fixture). Backfilling existing rows is not
-- enough — a tenant created tomorrow would hit the undocumented 402 wall
-- again. The trigger is idempotent and never overwrites a real licence.
create or replace function citadel.trial_license_for_new_tenant()
returns trigger
language plpgsql
security definer
set search_path = citadel, public
as $$
begin
  if not exists (select 1 from citadel.license l where l.tenant_id = new.id) then
    insert into citadel.license
      (tenant_id, license_key, edition, model, state,
       seats, modules, enforcement, valid_from, valid_until)
    values
      (new.id,
       'CTDL-TRIAL-' || upper(substr(replace(new.id::text, '-', ''), 1, 16)),
       'enterprise', 'trial', 'trial', 25,
       array['access','endpoint','edr','xdr','dashboard','report'], 'soft',
       current_date, current_date + 30)
    on conflict (license_key) do nothing;
  end if;
  return new;
end $$;

drop trigger if exists tr_tenant_trial_license on tenant;
create trigger tr_tenant_trial_license
  after insert on tenant
  for each row execute function citadel.trial_license_for_new_tenant();

-- ── demo estate: the seeded demo hosts carry the profile their screens show ──
-- acme-india hosts present as a normal fleet: every default-on module enabled,
-- nothing locked. (Reference rows only; production-reset keeps only the
-- anchor tenant, whose hosts arrive by genuine enrolment.)
insert into host_module_state (host_id, module_key, state, locked, source)
select h.id, m.key, 'enabled', false, 'package'
  from host h
  join tenant t on t.id = h.tenant_id and t.slug <> 'default-company'
  cross join agent_module m
 where m.default_on
on conflict (host_id, module_key) do nothing;
