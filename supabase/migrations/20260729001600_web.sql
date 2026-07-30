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
