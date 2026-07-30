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
-- SIGNAL EMISSION FROM OWNING MODULES
--
-- Without this, XDR only correlates signals posted from outside, which would
-- make the module decorative. Detections raised by EDR, the AI engines and
-- SIEM correlation must flow in automatically — while the originals stay
-- exactly where they are (XDR-BR-02).
-- ==========================================================================

create or replace function xdr_emit_from_edr() returns trigger
language plpgsql as $$
declare v_host text;
begin
  select hostname into v_host from host where id = new.host_id;
  insert into xdr_signal (tenant_id, domain, source_table, source_id, severity,
                          title, occurred_at, entities, mitre, detail)
  values (new.tenant_id, 'endpoint', 'edr_detection', new.id, new.severity,
          new.title, new.detected_at,
          (select coalesce(jsonb_agg(e), '[]'::jsonb) from (
             select jsonb_build_object('kind','host','value',v_host,'role','target') e
              where v_host is not null
             union all
             select jsonb_build_object('kind','user','value',new.user_name,'role','actor')
              where new.user_name is not null
             union all
             select jsonb_build_object('kind','process','value',new.process_name,'role','actor')
              where new.process_name is not null
             union all
             select jsonb_build_object('kind','file','value',new.file_hash,'role','target')
              where new.file_hash is not null
             union all
             select jsonb_build_object('kind','ip','value',host(new.remote_ip),'role','infrastructure')
              where new.remote_ip is not null) x),
          new.mitre,
          jsonb_build_object('pid', new.process_pid, 'rule_id', new.rule_id));
  return new;
end $$;

drop trigger if exists trg_xdr_from_edr on edr_detection;
create trigger trg_xdr_from_edr after insert on edr_detection
  for each row execute function xdr_emit_from_edr();

create or replace function xdr_emit_from_threat() returns trigger
language plpgsql as $$
declare v_host text; v_user text;
begin
  -- only fused verdicts worth correlating; low-severity noise stays out
  if new.severity in ('low') then return new; end if;
  select hostname into v_host from host where id = new.host_id;
  select display_name into v_user from principal where id = new.principal_id;

  insert into xdr_signal (tenant_id, domain, source_table, source_id, severity,
                          title, occurred_at, entities, mitre, detail)
  values (new.tenant_id, 'endpoint', 'threat_detection', new.id, new.severity,
          new.name, new.detected_at,
          (select coalesce(jsonb_agg(e), '[]'::jsonb) from (
             select jsonb_build_object('kind','host','value',v_host,'role','target') e
              where v_host is not null
             union all
             select jsonb_build_object('kind','user','value',v_user,'role','actor')
              where v_user is not null
             union all
             select jsonb_build_object('kind','ip','value',host(new.source_ip),'role','actor')
              where new.source_ip is not null) x),
          new.mitre,
          jsonb_build_object('engine', new.engine, 'fused_score', new.fused_score));
  return new;
end $$;

drop trigger if exists trg_xdr_from_threat on threat_detection;
create trigger trg_xdr_from_threat after insert on threat_detection
  for each row execute function xdr_emit_from_threat();

create or replace function xdr_emit_from_siem() returns trigger
language plpgsql as $$
declare v_kind entity_kind; v_val text;
begin
  -- the grouping key tells us what entity this alert is about
  if new.group_value is null then
    v_kind := null;
  elsif new.group_value ~ '^\d{1,3}(\.\d{1,3}){3}' then
    v_kind := 'ip'; v_val := split_part(new.group_value, '/', 1);
  else
    v_kind := 'user'; v_val := new.group_value;
  end if;

  insert into xdr_signal (tenant_id, domain, source_table, source_id, severity,
                          title, occurred_at, entities, mitre, detail)
  values (new.tenant_id, 'siem', 'siem_alert', new.id, new.severity,
          new.title, new.created_at,
          case when v_kind is null then '[]'::jsonb
               else jsonb_build_array(jsonb_build_object(
                      'kind', v_kind::text, 'value', v_val, 'role', 'actor')) end,
          new.mitre,
          jsonb_build_object('match_count', new.match_count,
                             'window_start', new.window_start));
  return new;
end $$;

drop trigger if exists trg_xdr_from_siem on siem_alert;
create trigger trg_xdr_from_siem after insert on siem_alert
  for each row execute function xdr_emit_from_siem();
