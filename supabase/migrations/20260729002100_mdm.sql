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
