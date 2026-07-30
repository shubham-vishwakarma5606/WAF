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
