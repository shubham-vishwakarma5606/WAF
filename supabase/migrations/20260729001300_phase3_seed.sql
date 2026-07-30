-- ============================================================================
-- CITADEL — 1300 PHASE 3 SEED
-- Permissions, parsers, sources, correlation rules, a cross-domain attack
-- chain, and device-control policy.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('siem.search','siem','Run searches over ingested data','normal'),
 ('siem.source.write','siem','Onboard or modify log sources','sensitive'),
 ('siem.parser.write','siem','Create or edit parsers','sensitive'),
 ('siem.rule.write','siem','Create or edit correlation rules','sensitive'),
 ('siem.retention.write','siem','Change retention configuration','critical'),
 ('siem.legalhold','siem','Apply or release a legal hold','critical'),
 ('siem.export','siem','Export search results','sensitive'),
 ('xdr.view','detection','View incidents and attack chains','normal'),
 ('xdr.triage','detection','Assign, comment and change incident state','normal'),
 ('xdr.close','detection','Close an incident with a disposition','normal'),
 ('xdr.respond.crossdomain','detection','Execute a cross-domain containment','critical'),
 ('xdr.correlation.write','detection','Modify correlation rules','sensitive'),
 ('devctl.view','endpoint','View device control policy and activity','normal'),
 ('devctl.policy.write','endpoint','Modify device control policy','sensitive'),
 ('devctl.allowlist','endpoint','Add a device to the allow-list','sensitive'),
 ('devctl.exception','endpoint','Grant a temporary device exception','sensitive')
on conflict (key) do nothing;

-- --------------------------------------------------------- builtin parsers --
insert into log_parser (tenant_id, name, kind, rules, field_map, builtin, samples) values
 (null,'syslog-rfc5424','syslog',
  '[{"type":"regex","pattern":"^<(\\d+)>\\d+ (\\S+) (\\S+) (\\S+) (\\S+) (\\S+) (.*)$","groups":["pri","ts","host","app","procid","msgid","msg"]},{"type":"kv"}]',
  '{"host_name":"host","process_name":"app","severity":"pri"}', true,
  '["<134>1 2026-07-29T09:00:00Z fw01 sshd 1234 - user=admin src_ip=10.0.0.5 outcome=failure"]'),
 (null,'cef','cef',
  '[{"type":"regex","pattern":"^CEF:\\d\\|([^|]*)\\|([^|]*)\\|([^|]*)\\|([^|]*)\\|([^|]*)\\|(\\d+)\\|(.*)$","groups":["vendor","product","version","sig","name","sev","ext"]},{"type":"kv"}]',
  '{"event_action":"name","severity":"sev","src_ip":"src","dst_ip":"dst","src_user":"suser"}', true,
  '["CEF:0|Acme|FW|1.0|100|Blocked connection|7|src=10.0.0.5 dst=185.220.101.44 spt=443"]'),
 (null,'json-generic','json',
  '[{"type":"json"}]',
  '{"event_category":"category","event_action":"action","event_outcome":"outcome","src_ip":"src_ip","src_user":"user","host_name":"host"}',
  true, '["{\"category\":\"authentication\",\"action\":\"logon\",\"outcome\":\"failure\",\"user\":\"priya\",\"src_ip\":\"89.64.12.7\"}"]'),
 (null,'winevent','winevent',
  '[{"type":"kv"}]',
  '{"event_action":"EventID","src_user":"TargetUserName","host_name":"Computer","src_ip":"IpAddress","event_outcome":"Status"}',
  true, '["EventID=4625 TargetUserName=administrator Computer=SRV-APP-03 IpAddress=89.64.12.7 Status=failure"]')
on conflict do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  h1 uuid; h3 uuid; h4 uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  ps_win uuid; ps_json uuid; ps_cef uuid;
  src_win uuid; src_fw uuid; src_app uuid;
  cr_brute uuid; cr_exfil uuid;
  dp_std uuid;
  s1 uuid; s2 uuid; s3 uuid; s4 uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into h1 from host where hostname='SRV-APP-01';
  select id into h3 from host where hostname='SRV-APP-03';
  select id into h4 from host where hostname='LNX-CAD-01';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';
  select id into ps_win  from log_parser where name='winevent';
  select id into ps_json from log_parser where name='json-generic';
  select id into ps_cef  from log_parser where name='cef';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'siem.%' or key like 'xdr.%' or key like 'devctl.%'
    on conflict do nothing;

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'siem.search','allow'),(ar_sec,'siem.source.write','allow'),
    (ar_sec,'siem.parser.write','allow'),(ar_sec,'siem.rule.write','allow'),
    (ar_sec,'siem.export','allow'),
    (ar_sec,'siem.retention.write','deny'),(ar_sec,'siem.legalhold','deny'),
    (ar_sec,'xdr.view','allow'),(ar_sec,'xdr.triage','allow'),
    (ar_sec,'xdr.close','allow'),(ar_sec,'xdr.correlation.write','allow'),
    (ar_sec,'xdr.respond.crossdomain','deny'),
    (ar_sec,'devctl.view','allow'),(ar_sec,'devctl.policy.write','allow'),
    (ar_sec,'devctl.allowlist','allow'),(ar_sec,'devctl.exception','allow'),
    (ar_l1,'siem.search','allow'),(ar_l1,'xdr.view','allow'),
    (ar_l1,'devctl.view','allow'),
    (ar_audit,'siem.search','allow'),(ar_audit,'siem.export','allow'),
    (ar_audit,'xdr.view','allow')
    on conflict do nothing;

  -- ---------------------------------------------------------- log sources --
  insert into log_source (tenant_id,name,kind,credential_ref,parser_id,rate_limit_eps,created_by)
   values (t_acme,'Windows Security Events','winevent','vault://acme/siem/winevent',ps_win,50000,p_ravi)
   returning id into src_win;
  insert into log_source (tenant_id,name,kind,credential_ref,parser_id,rate_limit_eps,created_by)
   values (t_acme,'Perimeter Firewall','cef','vault://acme/siem/fw',ps_cef,100000,p_ravi)
   returning id into src_fw;
  insert into log_source (tenant_id,name,kind,credential_ref,parser_id,created_by)
   values (t_acme,'Application Audit','json','vault://acme/siem/app',ps_json,p_ravi)
   returning id into src_app;

  insert into siem_retention (tenant_id,source_id,hot_days,warm_days,cold_days,archive_target)
   values (t_acme,src_win,90,275,2555,'s3://citadel-archive/acme/winevent'),
          (t_acme,src_fw,30,90,365,'s3://citadel-archive/acme/fw'),
          (t_acme,src_app,90,275,2555,null);

  -- ------------------------------------------------------ ingest real logs --
  perform siem_ensure_partition(current_date);

  -- brute force burst from a known-hostile address
  perform siem_ingest(t_acme, src_win, (
    select jsonb_agg(jsonb_build_object(
      'raw', format('EventID=4625 TargetUserName=administrator Computer=SRV-APP-03 IpAddress=89.64.12.7 Status=failure Attempt=%s', g),
      'ts', (now() - ((12 - g) || ' minutes')::interval)::text))
    from generate_series(1,12) g));

  -- the successful logon that follows
  perform siem_ingest(t_acme, src_win, jsonb_build_array(
    jsonb_build_object('raw',
      'EventID=4624 TargetUserName=administrator Computer=SRV-APP-03 IpAddress=89.64.12.7 Status=success',
      'ts', (now() - interval '9 minutes')::text)));

  -- firewall egress to the same infrastructure
  perform siem_ingest(t_acme, src_fw, jsonb_build_array(
    jsonb_build_object('raw',
      'CEF:0|Acme|FW|1.0|100|Allowed connection|5|src=10.20.4.31 dst=185.220.101.44 spt=49221 dpt=443 out=412000000',
      'ts', (now() - interval '5 minutes')::text),
    jsonb_build_object('raw',
      'CEF:0|Acme|FW|1.0|100|Blocked connection|7|src=10.20.4.31 dst=193.32.162.10 spt=49222 dpt=8080',
      'ts', (now() - interval '4 minutes')::text)));

  -- an unparseable line, so the dead-letter path has real content
  perform siem_ingest(t_acme, src_app, jsonb_build_array(
    jsonb_build_object('raw','<<< corrupted frame 0x00 not json >>>')));

  -- ------------------------------------------------------ correlation rules --
  insert into siem_correlation_rule
    (tenant_id,name,description,severity,condition,group_by,threshold,window_minutes,mitre,enabled,created_by)
   values (t_acme,'Windows brute force',
     'Ten or more failed logons from one source address within fifteen minutes',
     'high',
     '{"all":[{"field":"event_action","op":"eq","value":"4625"}]}'::jsonb,
     'src_ip', 10, 15, '{T1110}', true, p_ravi)
   returning id into cr_brute;

  insert into siem_correlation_rule
    (tenant_id,name,description,severity,condition,group_by,threshold,window_minutes,mitre,enabled,created_by)
   values (t_acme,'Large outbound transfer',
     'Egress volume above 100 MB in a single connection',
     'medium',
     '{"all":[{"field":"event_action","op":"contains","value":"Allowed"}]}'::jsonb,
     'src_ip', 1, 60, '{T1567}', true, p_ravi)
   returning id into cr_exfil;

  perform siem_evaluate_all(t_acme);

  -- ==========================================================================
  -- A CROSS-DOMAIN ATTACK CHAIN
  -- identity → endpoint → network → cloud, all sharing entities, so the
  -- correlator has something real to stitch together.
  -- ==========================================================================
  insert into xdr_correlation_config (tenant_id, window_hours, min_signals)
   values (t_acme, 168, 2) on conflict (tenant_id) do nothing;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'identity','siem_alert','high',
     'Brute force succeeded against administrator', now()-interval '9 minutes',
     '[{"kind":"user","value":"administrator","role":"target"},
       {"kind":"ip","value":"89.64.12.7","role":"actor"},
       {"kind":"host","value":"SRV-APP-03","role":"target"}]'::jsonb,
     '{T1110}', '{"failed_attempts":12,"succeeded_at":"T-9m"}'::jsonb)
   returning id into s1;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'endpoint','edr_detection','critical',
     'LSASS credential dump via comsvcs', now()-interval '7 minutes',
     '[{"kind":"host","value":"SRV-APP-03","role":"target"},
       {"kind":"user","value":"administrator","role":"actor"},
       {"kind":"process","value":"rundll32.exe","role":"actor"}]'::jsonb,
     '{T1003.001}', '{"parent":"winword.exe","pid":7712}'::jsonb)
   returning id into s2;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'network','siem_event','high',
     '412 MB egress to known C2 infrastructure', now()-interval '5 minutes',
     '[{"kind":"host","value":"SRV-APP-03","role":"actor"},
       {"kind":"ip","value":"185.220.101.44","role":"infrastructure"}]'::jsonb,
     '{T1567}', '{"bytes_out":412000000,"reputation":100}'::jsonb)
   returning id into s3;

  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre,detail)
   values (t_acme,'cloud','cloud_finding','medium',
     'Storage bucket policy changed to public', now()-interval '3 minutes',
     '[{"kind":"user","value":"administrator","role":"actor"},
       {"kind":"account","value":"acme-prod-s3","role":"target"}]'::jsonb,
     '{T1530}', '{"bucket":"acme-prod-backups"}'::jsonb)
   returning id into s4;

  -- an unrelated signal that must NOT be pulled into the incident
  insert into xdr_signal (tenant_id,domain,source_table,severity,title,occurred_at,entities,mitre)
   values (t_acme,'endpoint','av_verdict','low',
     'PUP quarantined on a build machine', now()-interval '2 hours',
     '[{"kind":"host","value":"MAC-BUILD-01","role":"target"}]'::jsonb, '{}');

  perform xdr_correlate(t_acme);

  -- ------------------------------------------------------- device control --
  insert into device_policy (tenant_id,name,is_default,require_encryption,created_by)
   values (t_acme,'Standard Device Policy',true,true,p_ravi)
   returning id into dp_std;

  insert into device_allowlist (tenant_id,vendor_id,product_id,serial,class,access,label,added_by)
   values (t_acme,'0x0951','0x1666','4C530001120523107455','mass_storage','read_only',
           'Kingston DataTraveler — Finance approved',p_ravi),
          (t_acme,'0x1058',null,null,'mass_storage','read_only',
           'Western Digital encrypted drives',p_ravi);

  insert into device_exception (tenant_id,host_id,class,access,justification,owner_id,
                                approved_by,expires_on)
   values (t_acme,h4,'mass_storage','full',
     'CAD deliverables to client on physical media — CHG-5510',p_ravi,p_ravi,
     current_date + 14),
   -- one already lapsed, for the sweep
          (t_acme,h1,'optical','full',
     'One-off software install from disc',p_ravi,p_ravi, current_date - 2);

  insert into device_event (tenant_id,host_id,class,vendor_id,product_id,serial,
                            action,access_granted,reason,user_name,occurred_at)
   values (t_acme,h3,'mass_storage','0x0781','0x5583','AA010203','blocked',null,
           'not allow-listed; policy default deny','ACME\priya',now()-interval '3 hours'),
          (t_acme,h4,'mass_storage','0x0951','0x1666','4C530001120523107455','allowed',
           'full','host exception CHG-5510','deploy',now()-interval '1 hour');

  insert into device_event (tenant_id,host_id,class,action,file_name,file_size,file_hash,
                            user_name,occurred_at)
   values (t_acme,h4,'mass_storage','write','client-deliverable.zip',284117000,
           '9d1c4f8a2b3e5d7c1a0f6e8b4d2c9a7f3e5b1d8c6a4f2e0b9d7c5a3f1e8b6d4c',
           'deploy',now()-interval '55 minutes');
end $$;
