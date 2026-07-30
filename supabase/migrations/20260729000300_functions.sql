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

create or replace function license_check(p_tenant uuid, p_module text default 'access')
returns table (allowed boolean, reason text, license_id uuid)
language plpgsql stable as $$
declare l record; v_used integer;
begin
  select * into l from license
   where tenant_id = p_tenant and state in ('active','trial')
     and (valid_until is null or valid_until >= current_date)
     and p_module = any(modules)
   order by seats desc limit 1;

  if l is null then
    return query select false, 'no active licence covering module ' || p_module, null::uuid;
    return;
  end if;

  select count(distinct principal_id) into v_used from session
   where tenant_id = p_tenant and state in ('active','connecting');

  if l.enforcement = 'hard' and v_used >= l.seats then
    return query select false, 'seat limit reached', l.id;
  elsif l.enforcement = 'soft' and v_used >= l.seats * 1.1 then
    return query select false, 'seat limit exceeded by more than 10%', l.id;
  else
    return query select true, 'ok', l.id;
  end if;
end $$;

-- ==========================================================================
-- Live sessions view
-- ==========================================================================
create or replace view v_live_session as
select s.id as session_id, s.tenant_id, p.display_name as user_name, p.upn,
       s.state, s.client_kind, s.source_ip, s.geo_country, s.geo_city, s.source_isp,
       d.friendly_name as device_name, d.trust_state,
       h.hostname as host, h.os_family, hp.name as pool,
       s.started_at,
       extract(epoch from (now() - s.started_at))::int as duration_s,
       s.risk_score, s.mfa_method, s.reconnect_count,
       (select array_agg(ar.name) from access_role ar where ar.id = any(s.applied_roles)) as roles,
       (select sa.process_name from session_application sa
         where sa.session_id = s.id and sa.exited_at is null
         order by sa.launched_at desc limit 1) as foreground_app
  from session s
  join principal p on p.id = s.principal_id
  left join host h on h.id = s.host_id
  left join host_pool hp on hp.id = s.pool_id
  left join device d on d.id = s.device_id
 where s.state in ('connecting','active','disconnected');

create or replace view v_local_user_status as
select lu.*, h.hostname, h.os_family as host_os,
       local_user_password_age_days(lu) as password_age_days,
       (local_user_password_age_days(lu) > lu.rotate_days) as rotation_overdue,
       (lu.expires_on is not null and lu.expires_on < current_date) as expired,
       ar.name as access_role_name
  from local_user lu
  left join host h on h.id = lu.host_id
  left join access_role ar on ar.id = lu.access_role_id
 where lu.state <> 'deleted';
