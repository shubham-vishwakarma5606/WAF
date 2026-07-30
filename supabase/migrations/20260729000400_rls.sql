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
