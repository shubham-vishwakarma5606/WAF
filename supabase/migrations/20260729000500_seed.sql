-- ============================================================================
-- CITADEL — 0500 SEED
-- Reference data + a working demo tenant matching the portal.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('session.view','sessions','View live and historical sessions','normal'),
 ('session.shadow','sessions','Shadow a live session','sensitive'),
 ('session.control','sessions','Take input control','sensitive'),
 ('session.disconnect','sessions','Disconnect or log off','normal'),
 ('recording.view','sessions','Play back recordings','sensitive'),
 ('recording.delete','sessions','Delete recordings','critical'),
 ('localuser.create','provisioning','Create local server users','sensitive'),
 ('localuser.delete','provisioning','Delete local server users','sensitive'),
 ('localuser.admin_group','provisioning','Add a local user to an admin group','critical'),
 ('app.publish','publishing','Create or edit published applications','normal'),
 ('host.manage','infrastructure','Add, drain, patch, remove hosts','sensitive'),
 ('ai.tune','security','Tune AI detection thresholds','sensitive'),
 ('ai.disable_engine','security','Disable a detection engine','critical'),
 ('policy.read','policy','Read policy','normal'),
 ('policy.write','policy','Modify policy','sensitive'),
 ('policy.mfa_exempt','policy','Grant MFA exemptions','critical'),
 ('policy.geo_open','policy','Open additional countries','critical'),
 ('rbac.read','rbac','View roles and assignments','normal'),
 ('rbac.write','rbac','Create roles and assign users','sensitive'),
 ('rbac.delegate','rbac','Grant admin roles to others','critical'),
 ('audit.read','audit','Read the audit log','sensitive'),
 ('audit.export','audit','Export audit data','sensitive'),
 ('audit.retention','audit','Change retention or legal hold','critical'),
 ('license.manage','billing','Manage licences','sensitive'),
 ('tenant.manage','billing','Create or suspend tenants','critical')
on conflict (key) do nothing;

-- --------------------------------------------------------------- editions --
insert into license_edition (key, name, rank, modules, list_price_usd) values
 ('desktop','Desktop',1,'{access}',180),
 ('web_mobile','Web Mobile',2,'{access}',250),
 ('enterprise','Enterprise',3,'{access,security,monitor}',290),
 ('ultimate','Ultimate',4,'{access,security,support,monitor,ai,msp}',600)
on conflict (key) do nothing;

-- ------------------------------------------------------ setting catalogue --
insert into setting_definition (key, category, data_type, default_value, merge_strategy, description, os_scope) values
 ('session.idle_timeout_min','session','int','30','most_restrictive','Idle minutes before disconnect','{windows,linux,macos}'),
 ('session.max_duration_min','session','int','720','most_restrictive','Hard session length cap','{windows,linux,macos}'),
 ('session.max_concurrent','session','int','2','most_restrictive','Concurrent sessions per user','{windows,linux,macos}'),
 ('session.high_fps','session','bool','false','override','Enable high frame-rate mode','{windows,linux,macos}'),
 ('redirect.clipboard_in','redirection','bool','true','most_restrictive','Clipboard client to host','{windows,linux,macos}'),
 ('redirect.clipboard_out','redirection','bool','true','most_restrictive','Clipboard host to client','{windows,linux,macos}'),
 ('redirect.drives','redirection','bool','false','most_restrictive','Local drive mapping','{windows,linux,macos}'),
 ('redirect.usb_classes','redirection','list','[]','intersection','Permitted USB device classes','{windows,linux}'),
 ('redirect.printers','redirection','bool','true','most_restrictive','Printer redirection','{windows,linux,macos}'),
 ('security.mfa_required','security','bool','true','most_restrictive','Require MFA at logon','{windows,linux,macos}'),
 ('security.allowed_countries','security','list','[]','intersection','ISO country allow-list; empty means all','{windows,linux,macos}'),
 ('security.allowed_hours','security','json','{}','intersection','Weekly permitted logon windows','{windows,linux,macos}'),
 ('security.trusted_devices_only','security','bool','false','most_restrictive','Only enrolled devices','{windows,linux,macos}'),
 ('dlp.watermark_enabled','dlp','bool','false','override','Overlay user, IP and time watermark','{windows,linux,macos}'),
 ('dlp.file_upload','dlp','bool','true','most_restrictive','Allow client to host transfer','{windows,linux,macos}'),
 ('dlp.file_download','dlp','bool','true','most_restrictive','Allow host to client transfer','{windows,linux,macos}'),
 ('resource.cpu_pct_cap','resource','int','100','most_restrictive','Per-session CPU ceiling','{windows,linux,macos}'),
 ('resource.ram_mb_cap','resource','int','0','most_restrictive','Per-session RAM ceiling, 0 unlimited','{windows,linux,macos}'),
 ('ux.default_landing','ux','string','"portal"','override','portal, desktop or app id','{windows,linux,macos}'),
 ('print.quota_pages_month','print','int','0','most_restrictive','Monthly page quota, 0 unlimited','{windows,linux,macos}'),
 ('linux.allow_sudo','platform','bool','false','most_restrictive','Permit sudo inside published Linux sessions','{linux}'),
 ('linux.x11_forwarding','platform','bool','true','override','Enable X11/Wayland forwarding','{linux}'),
 ('macos.screen_recording_consent','platform','bool','true','most_restrictive','Require TCC consent for screen capture','{macos}'),
 ('macos.fda_required','platform','bool','true','most_restrictive','Agent requires Full Disk Access','{macos}')
on conflict (key) do nothing;

-- -------------------------------------------------------- threat signatures --
insert into threat_signature (sig_id, name, category, os_family, severity, pattern, mitre, source) values
 ('SIG-4471','Mimikatz LSASS access pattern','credential_theft','{windows}','critical',
  '{"parent":"rundll32.exe","target":"lsass.exe","access_mask":"0x1010"}','{T1003.001}','citadel'),
 ('SIG-0912','Ransomware canary file modified','ransomware','{windows,linux,macos}','critical',
  '{"canary_path":"__citadel_canary__","entropy_delta":0.85,"rate_per_sec":40}','{T1486}','citadel'),
 ('SIG-2210','Suspicious LOLBin chain (certutil decode)','lolbin','{windows}','high',
  '{"process":"certutil.exe","cmdline_regex":"-decode|-urlcache"}','{T1140,T1105}','citadel'),
 ('SIG-3301','Linux reverse shell via bash tcp','webshell','{linux}','critical',
  '{"cmdline_regex":"bash -i >& /dev/tcp/"}','{T1059.004}','citadel'),
 ('SIG-3302','Linux persistence via cron injection','persistence','{linux}','high',
  '{"path_regex":"/etc/cron\\\\.(d|daily)/","writer_not_in":["root","puppet"]}','{T1053.003}','citadel'),
 ('SIG-3303','macOS TCC database tampering','defense_evasion','{macos}','critical',
  '{"path":"/Library/Application Support/com.apple.TCC/TCC.db","op":"write"}','{T1548.006}','citadel'),
 ('SIG-3304','macOS unsigned LaunchDaemon installed','persistence','{macos}','high',
  '{"path_regex":"/Library/LaunchDaemons/","codesign":"invalid"}','{T1543.004}','citadel'),
 ('SIG-5150','Impossible-travel credential reuse','credential_theft','{windows,linux,macos}','high',
  '{"geo_velocity_kmh":900}','{T1078}','citadel')
on conflict (sig_id) do nothing;

-- --------------------------------------------------------- ip reputation ----
insert into ip_reputation (cidr, score, categories, source) values
 ('185.220.101.0/24', 100, '{tor,botnet_c2}', 'tor_exit'),
 ('45.155.205.0/24',   82, '{scanner}',       'shodan'),
 ('89.64.12.0/24',     91, '{bruteforce}',    'abuseipdb'),
 ('45.83.220.0/24',    74, '{datacenter,vpn}','citadel_telemetry'),
 ('193.32.162.0/24',   96, '{botnet_c2}',     'spamhaus')
on conflict (cidr, source) do nothing;

-- ============================================================================
-- DEMO TENANT — mirrors the portal
-- ============================================================================
do $$
declare
  t_acme uuid; t_nova uuid; t_pixel uuid; t_harbour uuid; t_meridian uuid;
  p_ravi uuid; p_priya uuid; p_arun uuid; p_dev uuid;
  r_base uuid; r_fin uuid; r_sales uuid; r_contract uuid; r_dba uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  pool_fin uuid; pool_sales uuid; pool_design uuid;
  h1 uuid; h2 uuid; h3 uuid; h4 uuid; h5 uuid;
  lic uuid;
begin
  insert into tenant (slug, display_name, status) values
    ('acme-india','Acme India','active') returning id into t_acme;
  insert into tenant (slug, display_name, status, parent_id) values
    ('nova-textiles','Nova Textiles','active', t_acme) returning id into t_nova;
  insert into tenant (slug, display_name, status, parent_id) values
    ('pixel-labs','Pixel Labs','active', t_acme) returning id into t_pixel;
  insert into tenant (slug, display_name, status, parent_id) values
    ('harbour-freight','Harbour Freight Co','trial', t_acme) returning id into t_harbour;
  insert into tenant (slug, display_name, status, parent_id) values
    ('meridian-clinics','Meridian Clinics','suspended', t_acme) returning id into t_meridian;

  -- principals
  insert into principal (tenant_id, kind, upn, display_name, email, attributes) values
   (t_acme,'user','ravi.menon@acme.co.in','Ravi Menon','ravi.menon@acme.co.in',
     '{"department":"IT","office":"Mumbai","employee_type":"staff"}'),
   (t_acme,'user','priya.nair@acme.co.in','Priya Nair','priya.nair@acme.co.in',
     '{"department":"Finance","office":"Mumbai","employee_type":"staff"}'),
   (t_acme,'user','arun.kulkarni@acme.co.in','Arun Kulkarni','arun.kulkarni@acme.co.in',
     '{"department":"Finance","office":"Pune","employee_type":"staff"}'),
   (t_acme,'user','dev.varma@acme.co.in','Dev Varma','dev.varma@acme.co.in',
     '{"department":"Design","office":"Mumbai","employee_type":"staff"}'),
   (t_acme,'service_account',null,'svc-integration',null,'{"department":"IT"}');

  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into p_arun  from principal where upn='arun.kulkarni@acme.co.in';
  select id into p_dev   from principal where upn='dev.varma@acme.co.in';

  -- end-user roles
  insert into access_role (tenant_id, name, priority, is_builtin) values
    (t_acme,'Base-User',100,true) returning id into r_base;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'Finance',r_base,200) returning id into r_fin;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'Field-Sales',r_base,150) returning id into r_sales;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'Contractors',r_base,200) returning id into r_contract;
  insert into access_role (tenant_id, name, parent_id, priority) values
    (t_acme,'DBA-Elevated',r_contract,400) returning id into r_dba;

  -- dynamic membership: department = Finance
  insert into access_role_rule (role_id, expression) values
    (r_fin, '{"all":[{"attr":"department","op":"eq","value":"Finance"}]}'),
    (r_contract, '{"all":[{"attr":"employee_type","op":"eq","value":"contractor"}]}');

  insert into access_role_assignment (role_id, principal_id) values
    (r_base, p_ravi), (r_base, p_priya), (r_base, p_arun), (r_base, p_dev);

  -- admin roles
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Super Admin',true) returning id into ar_super;
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Security Officer',true) returning id into ar_sec;
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Helpdesk L1',true) returning id into ar_l1;
  insert into admin_role (tenant_id, name, is_builtin) values
    (t_acme,'Auditor',true) returning id into ar_audit;

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission;

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'session.view','allow'),(ar_sec,'session.shadow','allow'),
    (ar_sec,'session.disconnect','allow'),(ar_sec,'recording.view','allow'),
    (ar_sec,'policy.read','allow'),(ar_sec,'policy.write','allow'),
    (ar_sec,'ai.tune','allow'),(ar_sec,'audit.read','allow'),
    (ar_sec,'audit.export','allow'),(ar_sec,'localuser.create','allow'),
    (ar_sec,'localuser.delete','allow'),(ar_sec,'rbac.read','allow'),
    (ar_sec,'license.manage','allow'),
    -- separation of duties: cannot delegate to self
    (ar_sec,'rbac.delegate','deny'),(ar_sec,'recording.delete','deny'),
    (ar_sec,'tenant.manage','deny');

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_l1,'session.view','allow'),(ar_l1,'session.disconnect','allow');

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_audit,'audit.read','allow'),(ar_audit,'audit.export','allow'),
    (ar_audit,'recording.view','allow'),(ar_audit,'session.view','allow'),
    (ar_audit,'audit.retention','deny'),(ar_audit,'recording.delete','deny');

  insert into admin_role_assignment (role_id, principal_id, scope_kind)
    values (ar_sec, p_ravi, 'tenant');

  -- estate
  insert into host_pool (tenant_id, name) values (t_acme,'Finance-Pool') returning id into pool_fin;
  insert into host_pool (tenant_id, name) values (t_acme,'Sales-Pool')   returning id into pool_sales;
  insert into host_pool (tenant_id, name) values (t_acme,'Design-Pool')  returning id into pool_design;

  insert into host (tenant_id,pool_id,hostname,os_family,os_version,arch,state,health_score,agent_version)
   values (t_acme,pool_fin,'SRV-APP-01','windows','Windows Server 2025','x86_64','healthy',96,'4.2.1')
   returning id into h1;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,arch,state,health_score,agent_version)
   values (t_acme,pool_fin,'SRV-APP-02','windows','Windows Server 2025','x86_64','healthy',91,'4.2.1')
   returning id into h2;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,arch,state,health_score,agent_version)
   values (t_acme,pool_sales,'SRV-APP-03','windows','Windows Server 2022','x86_64','degraded',63,'4.1.9')
   returning id into h3;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,distro,kernel,arch,state,health_score,agent_version)
   values (t_acme,pool_design,'LNX-CAD-01','linux','24.04','Ubuntu','6.8.0-41-generic','x86_64','healthy',99,'4.2.1')
   returning id into h4;
  insert into host (tenant_id,pool_id,hostname,os_family,os_version,kernel,arch,state,health_score,agent_version)
   values (t_acme,pool_design,'MAC-BUILD-01','macos','15.5','Darwin 24.5.0','arm64','healthy',97,'4.2.1')
   returning id into h5;

  -- policy bindings that reproduce the portal's provenance chains
  insert into setting_binding (tenant_id,setting_key,scope_kind,scope_id,value,locked,reason) values
   (t_acme,'session.idle_timeout_min','system',null,'30',false,'baseline'),
   (t_acme,'session.idle_timeout_min','access_role',r_base,'30',false,'baseline'),
   (t_acme,'session.idle_timeout_min','access_role',r_fin,'15',false,'finance tightening'),
   (t_acme,'redirect.clipboard_out','system',null,'true',false,'baseline'),
   (t_acme,'redirect.clipboard_out','user',p_priya,'false',true,'DLP — payroll access'),
   (t_acme,'security.allowed_countries','access_role',r_base,'["IN","AE","SG","GB"]',false,'corporate'),
   (t_acme,'security.allowed_countries','access_role',r_fin,'["IN","AE"]',false,'finance restriction'),
   (t_acme,'redirect.drives','system',null,'false',true,'locked estate-wide'),
   (t_acme,'dlp.watermark_enabled','access_role',r_fin,'true',false,'finance'),
   (t_acme,'linux.allow_sudo','access_role',r_contract,'false',true,'contractors never sudo'),
   (t_acme,'macos.fda_required','system',null,'true',false,'agent requirement');

  -- licences
  insert into license (tenant_id,license_key,edition,model,seats,modules,valid_from,valid_until,support_until,state)
   values (t_acme,'CTDL-ULTM-8H2K-9QX4-MN71','ultimate','subscription',250,
           '{access,security,support,monitor,ai,msp}','2026-01-01','2026-12-31','2026-12-31','active')
   returning id into lic;
  insert into license (tenant_id,license_key,edition,model,seats,modules,valid_from,support_until,state) values
   (t_acme,'CTDL-ENTP-4B7C-2LK9-PQ33','enterprise','perpetual',100,
    '{access,security,monitor}','2025-06-14','2026-06-14','support-expiring'),
   (t_nova,'CTDL-WEBM-1F5D-8ZT2-VV08','web_mobile','subscription',50,
    '{access}','2026-04-01','2027-03-31','active'),
   (t_pixel,'CTDL-DSKT-7C3A-0RM6-HH92','desktop','perpetual',25,
    '{access}','2024-11-02','2025-11-02','unsupported'),
   (t_harbour,'CTDL-TRIA-9K1P-5WD3-XY45','ultimate','trial',5,
    '{access,security,support,monitor,ai}','2026-07-20','2026-08-04','trial');

  insert into license_activation (license_id, host_id, fingerprint) values
   (lic, h1, 'sha256:a1b2c3d4'), (lic, h2, 'sha256:e5f6a7b8'), (lic, h4, 'sha256:c9d0e1f2');

  insert into subscription_plan (tenant_id, edition, seats, unit_price_usd, renews_on, state) values
   (t_acme,'ultimate',350,7.00,'2026-12-31','active'),
   (t_nova,'web_mobile',50,4.20,'2027-03-31','active'),
   (t_harbour,'ultimate',5,0,'2026-08-04','trial'),
   (t_meridian,'enterprise',120,7.83,'2026-10-15','past_due');

  -- threat engines
  insert into threat_engine (tenant_id, kind, enabled, threshold, action_at_threshold, model_version) values
   (t_acme,'signature',true,80,'terminate','sig-1.24M'),
   (t_acme,'iprep',true,75,'terminate','feeds-7'),
   (t_acme,'behavioral',true,65,'stepup_mfa','v9'),
   (t_acme,'autoresponse',true,70,'terminate',null);

  insert into behavior_baseline (principal_id, tenant_id, samples, logon_hour_mean, logon_hour_std,
                                 countries, app_mix, session_minutes_mean, egress_bytes_p95, model_version)
   values (p_priya, t_acme, 84, 9.0, 0.37, '{"IN":0.96,"AE":0.04}',
           '{"Excel":0.61,"ERP":0.28,"Outlook":0.11}', 192, 18874368, 'v9');

  -- provisioning template
  insert into provisioning_template (tenant_id, name) values (t_acme,'default');

  -- local users across all three platforms
  insert into local_user (tenant_id,host_id,os_family,username,full_name,primary_group,
                          access_role_id,mfa_required,state,rotate_days,password_set_at,expires_on,login_shell)
   values
   (t_acme,h2,'windows','svc_erp_batch','ERP Batch Service','Users',null,false,'enabled',90,now()-interval '12 days',null,null),
   (t_acme,h1,'windows','kiosk_recep','Reception Kiosk','Remote Desktop Users',r_base,false,'enabled',90,now()-interval '88 days','2026-12-31',null),
   (t_acme,h3,'windows','vendor_bpo01','BPO Vendor 01','Remote Desktop Users',r_contract,true,'enabled',90,now()-interval '4 days','2026-09-30',null),
   (t_acme,h1,'windows','audit_ro','Auditor Read-Only','Users',null,true,'disabled',90,now()-interval '210 days',null,null),
   (t_acme,h4,'linux','tmp_engineer','Temp Field Engineer','citadel-users',r_contract,true,'locked',90,now()-interval '31 days','2026-08-05','/bin/bash'),
   (t_acme,h4,'linux','svc_render','Render Farm Service','render',null,false,'enabled',180,now()-interval '9 days',null,'/usr/sbin/nologin'),
   (t_acme,h5,'macos','build_agent','CI Build Agent','staff',null,false,'enabled',90,now()-interval '15 days',null,'/bin/zsh');

  -- support estate
  insert into support_computer (tenant_id,name,group_name,os_family,mode,state,wol_enabled) values
   (t_acme,'Pune-Reception-PC','Branch-Offices','windows','unattended','asleep',true),
   (t_acme,'Nikhil Desai laptop','Field-Sales','macos','attended','online',false),
   (t_acme,'SRV-BACKUP-01','Infrastructure','linux','unattended','online',true);

  -- retention
  insert into retention_policy (tenant_id,stream,retain_days,archive_target) values
   (t_acme,'audit',2555,'s3://citadel-audit-archive/acme'),
   (t_acme,'telemetry',90,null),
   (t_acme,'recording',365,'s3://citadel-recordings/acme');

  -- genesis audit events (chained)
  perform audit_append(t_acme,'system','system.bootstrap','success','notice',
    jsonb_build_object('kind','system','display_name','citadel'),
    jsonb_build_object('kind','tenant','name','Acme India'));
  perform audit_append(t_acme,'policy','policy.snapshot_created','success','info',
    jsonb_build_object('kind','system','display_name','citadel'),
    jsonb_build_object('kind','policy','name','v1 baseline'));
end $$;
