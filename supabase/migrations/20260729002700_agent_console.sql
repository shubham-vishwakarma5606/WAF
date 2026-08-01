-- ============================================================================
-- CITADEL — 2700 PRODUCTION CONSOLE: agent jobs, console auth, clean tenant
--
-- Three things, all of them additive and idempotent:
--
--   1. Bitdefender-style agent operations. Scan, fetch-reports and remote
--      uninstall run as QUEUED JOBS (agent_job), not inline calls: a console
--      action is a request, the agent fulfils it on its next poll, and the
--      outcome lands in agent_report. agent.uninstall is critical — the
--      console gets a 202 and a second administrator must approve before the
--      job exists at all.
--
--   2. Local console authentication. The console now signs in against the
--      API itself (scrypt password credentials, TOTP second factor, session
--      tokens). Password hashes live in tables a tenant principal can never
--      read: RLS allows the service role only, and the login path is the
--      single piece of code that runs with it.
--
--   3. A clean production anchor. Every database gets exactly one guaranteed
--      tenant — "Default Company" — and one guaranteed super admin, `shubam`,
--      so a fresh install has no demo estate and is operable from first boot.
--      The demo estate (Acme & friends) only ever comes from the *_seed.sql
--      files' DEMO sections, which go-live already strips in production;
--      scripts/production-reset.mjs removes it from a database that has it.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('agent.scan','agent','Trigger Bitdefender-style on-demand scans on a host','sensitive'),
 ('agent.reports','agent','View agent job status and scan reports','normal'),
 ('agent.uninstall','agent','Remotely uninstall the CITADEL agent from a host','critical')
on conflict (key) do nothing;

-- ------------------------------------------------------------- agent jobs --
create table if not exists agent_job (
  id            uuid primary key default gen_random_uuid(),
  tenant_id     uuid not null references tenant(id) on delete cascade,
  host_id       uuid not null references host(id) on delete cascade,
  kind          text not null check (kind in ('scan','fetch_reports','uninstall')),
  state         text not null default 'queued'
                check (state in ('queued','dispatched','running','succeeded','failed','cancelled')),
  payload       jsonb not null default '{}',
  result        jsonb,
  -- the four-eyes grant that authorised this job, when the action is critical.
  -- Kept so months later you can prove *which* approval ran the uninstall.
  approval_id   uuid references change_approval(id) on delete set null,
  requested_by  uuid references principal(id) on delete set null,
  attempts      int not null default 0,
  last_error    text,
  created_at    timestamptz not null default now(),
  dispatched_at timestamptz,
  started_at    timestamptz,
  completed_at  timestamptz
);
create index if not exists agent_job_host_idx on agent_job (host_id, created_at desc);
create index if not exists agent_job_claim_idx on agent_job (host_id, state, created_at);
create index if not exists agent_job_tenant_idx on agent_job (tenant_id, state, created_at desc);

-- Scan / inventory output the agent uploads. Reports outlive their job row.
create table if not exists agent_report (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null references tenant(id) on delete cascade,
  host_id     uuid not null references host(id) on delete cascade,
  job_id      uuid references agent_job(id) on delete set null,
  kind        text not null default 'quick_scan'
              check (kind in ('quick_scan','full_scan','custom_scan','inventory','uninstall')),
  engine      text not null default 'citadel-agent',
  status      text not null default 'clean'
              check (status in ('clean','threats_found','partial','error')),
  summary     jsonb not null default '{}',
  findings    jsonb not null default '[]',
  created_at  timestamptz not null default now()
);
create index if not exists agent_report_host_idx on agent_report (host_id, created_at desc);
create index if not exists agent_report_tenant_idx on agent_report (tenant_id, created_at desc);

-- ----------------------------------------------------- console credentials --
-- One credential per principal. The hash is scrypt in PHC-ish form:
--   scrypt:N:r:p$<salt b64>$<derived key b64>
-- verified with crypto.timingSafeEqual. No reversible material anywhere.
create table if not exists auth_credential (
  principal_id    uuid primary key references principal(id) on delete cascade,
  password_hash   text not null,
  algo            text not null default 'scrypt',
  failed_attempts int not null default 0,
  locked_until    timestamptz,
  must_rotate     boolean not null default false,
  password_set_at timestamptz not null default now()
);

-- Console sessions. Only the sha256 of the bearer is stored; losing the table
-- loses nothing usable. Sessions are revocable and expire on their own.
create table if not exists auth_session (
  token_hash   text primary key,
  principal_id uuid not null references principal(id) on delete cascade,
  tenant_id    uuid not null references tenant(id) on delete cascade,
  ip           inet,
  user_agent   text,
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null default now() + interval '12 hours',
  revoked_at   timestamptz
);
create index if not exists auth_session_principal_idx on auth_session (principal_id);

-- Single-use, short-lived challenges: the second factor of a login, and
-- password resets. Hashed at rest for the same reason sessions are.
create table if not exists auth_challenge (
  token_hash   text primary key,
  principal_id uuid not null references principal(id) on delete cascade,
  purpose      text not null check (purpose in ('mfa','password_reset')),
  payload      jsonb not null default '{}',
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null default now() + interval '5 minutes',
  consumed_at  timestamptz
);
create index if not exists auth_challenge_principal_idx on auth_challenge (principal_id);

-- ------------------------------------------------------------ row security --
do $$
declare t text;
begin
  foreach t in array array['agent_job','agent_report'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format($f$
      create policy tenant_isolation on %I
        using (is_service_role() or tenant_id = current_tenant())
        with check (is_service_role() or tenant_id = current_tenant())
    $f$, t);
  end loop;

  -- Credential material is never tenant-readable. A tenant context — even a
  -- Super Admin's — must not be able to SELECT a password hash, a session
  -- bearer or a live challenge out of the database; only the service role
  -- (the API itself) touches these tables.
  foreach t in array array['auth_credential','auth_session','auth_challenge'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists service_only on %I', t);
    execute format($f$
      create policy service_only on %I
        using (is_service_role())
        with check (is_service_role())
    $f$, t);
  end loop;
end $$;

-- ============================================================================
-- PRODUCTION ANCHOR — one tenant, one administrator.
-- ============================================================================
do $$
declare
  t uuid; ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid; p uuid;
begin
  select id into t from tenant where slug='default-company';
  if t is null then
    insert into tenant (slug, display_name, status)
    values ('default-company','Default Company','active') returning id into t;
  end if;

  -- The same four built-in roles go-live creates, in the same shape.
  insert into admin_role (tenant_id, name, description, is_builtin) values
   (t,'Super Admin','Full administrative control. Critical actions still require a second approver.',true),
   (t,'Security Officer','Day-to-day security operations. Denied destructive and evidence-deleting actions.',true),
   (t,'Helpdesk L1','First-line support. Read-mostly, no policy changes.',true),
   (t,'Auditor','Read-only across everything, including the audit chain.',true)
  on conflict (tenant_id, name) do nothing;

  select id into ar_super from admin_role where tenant_id=t and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t and name='Auditor';

  -- Super Admin: everything. Four-eyes restrains it at the point of use, not
  -- by withholding grants — a first administrator who cannot grant anything
  -- is useless.
  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
    on conflict do nothing;

  -- Security Officer: everything non-critical (this quietly includes
  -- agent.scan and agent.reports, the Bitdefender-style day-to-day work).
  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_sec, key, 'allow' from permission
     where risk in ('normal','sensitive')
    on conflict do nothing;

  -- Helpdesk L1: read-only plus benign actions.
  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_l1, key, 'allow' from permission
     where (key like '%.view' or key like '%.read'
            or key in ('session.shadow','endpoint.scan.trigger','agent.reports'))
       and risk = 'normal'
    on conflict do nothing;

  -- Auditor: every read.
  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_audit, key, 'allow' from permission
     where key like '%.view' or key like '%.read' or key like 'audit.%'
    on conflict do nothing;

  -- shubam — the one guaranteed account. Super Admin, tenant scope.
  select id into p from principal where tenant_id=t and upn='shubam';
  if p is null then
    insert into principal (tenant_id, kind, upn, display_name, email, attributes)
    values (t,'user','shubam','Shubham','shubam@default.company',
            '{"title":"Super Administrator"}') returning id into p;

    insert into admin_role_assignment (role_id, principal_id, scope_kind)
    values (ar_super, p, 'tenant') on conflict do nothing;
  end if;

  -- Console credential. Default password "Citadel#2026", flagged must_rotate
  -- so the console pushes a change on first login. scrypt hash generated once;
  -- the plaintext only exists in this comment, never at rest.
  insert into auth_credential (principal_id, password_hash, algo, must_rotate)
  values (p,
    'scrypt:16384:8:1$Dnzc/efp34VZ47l4mIBDaQ==$xmwAvaDFWXHa4haojIY4SkXZheDE8co1MydcAXHmCBA=',
    'scrypt', true)
  on conflict (principal_id) do nothing;

  perform audit_append(t,'system','system.bootstrap','success','notice',
    jsonb_build_object('kind','system','display_name','citadel'),
    jsonb_build_object('kind','tenant','id',t,'name','Default Company'));
exception
  -- audit_append fails on a partially-migrated database; the anchor itself
  -- must still succeed. Everything else in this block is idempotent anyway.
  when others then
    raise notice 'default tenant bootstrap note: %', sqlerrm;
end $$;

-- Existing Super Admin roles (e.g. the demo tenant's, and any tenant created
-- before this migration) also pick up the new agent permissions.
insert into admin_role_permission (role_id, permission_key, effect)
  select r.id, p.key, 'allow'
    from admin_role r cross join permission p
   where r.name='Super Admin' and p.key like 'agent.%'
on conflict do nothing;

-- ============================================================================
-- DEMO TENANT WIRING (go-live strips everything below this marker in
-- production). Lets the demo Security Officer exercise scan/reports while
-- uninstall stays Super-Admin-only — the two-tier story the console shows.
-- ============================================================================
do $$
declare t_acme uuid; ar_sec uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  if t_acme is not null then
    select id into ar_sec from admin_role
     where tenant_id=t_acme and name='Security Officer';
    if ar_sec is not null then
      insert into admin_role_permission (role_id, permission_key, effect) values
        (ar_sec,'agent.scan','allow'),(ar_sec,'agent.reports','allow')
      on conflict do nothing;
    end if;
  end if;
end $$;
