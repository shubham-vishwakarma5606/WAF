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
