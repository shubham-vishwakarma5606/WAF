-- ============================================================================
-- CITADEL — 1700 PHASE 4 SEED
-- Permissions, SOAR action library, web category taxonomy, and demo wiring.
-- ============================================================================
set search_path = citadel, public;

-- ------------------------------------------------------------ permissions --
insert into permission (key, category, description, risk) values
 ('soar.view','automation','View playbooks and executions','normal'),
 ('soar.playbook.write','automation','Create or edit playbooks','sensitive'),
 ('soar.playbook.enable','automation','Enable a playbook for live triggering','sensitive'),
 ('soar.execute','automation','Manually execute a playbook','sensitive'),
 ('soar.approve','automation','Approve a paused playbook step','sensitive'),
 ('soar.action.custom','automation','Register a custom action with code execution','critical'),
 ('soc.case.view','soc','View cases','normal'),
 ('soc.case.own','soc','Take ownership of a case','normal'),
 ('soc.case.assign','soc','Assign cases to others','sensitive'),
 ('soc.case.close','soc','Close a case with a disposition','normal'),
 ('soc.sla.write','soc','Configure SLA definitions','sensitive'),
 ('soc.handover','soc','Perform or accept a shift handover','normal'),
 ('soc.quality.review','soc','Perform quality review on closed cases','sensitive'),
 ('browser.view','web','View browser policy and activity','normal'),
 ('browser.policy.write','web','Modify browser policy','sensitive'),
 ('browser.extension.approve','web','Approve a browser extension','sensitive'),
 ('browser.isolation.config','web','Configure isolation rules','sensitive'),
 ('web.view','web','View web policy and activity','normal'),
 ('web.policy.write','web','Modify web policy','sensitive'),
 ('web.tls.configure','web','Configure TLS inspection scope','critical'),
 ('web.category.override','web','Override a category assignment','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- SOAR ACTION LIBRARY — SOR-FR-05
-- `destructive` and `reversible` are the two flags that drive SOR-BR-01, so
-- they are set with care: "reversible" means the platform itself can undo it,
-- not that a human could eventually put things back.
-- ==========================================================================
insert into soar_action
 (key, category, description, destructive, reversible, requires_permission,
  input_schema, timeout_seconds) values
 -- endpoint
 ('endpoint.isolate','endpoint','Isolate a host, preserving the management channel',
   true, true, 'edr.respond.isolate', '{"host_id":"uuid"}', 60),
 ('endpoint.release','endpoint','Release a host from isolation',
   false, true, 'edr.respond.isolate', '{"host_id":"uuid"}', 60),
 ('endpoint.kill_process','endpoint','Terminate a process by pid',
   true, false, 'edr.respond.kill', '{"host_id":"uuid","pid":"integer"}', 30),
 ('endpoint.quarantine_file','endpoint','Quarantine a file by path',
   true, true, 'endpoint.quarantine.restore', '{"host_id":"uuid","path":"string"}', 60),
 ('endpoint.collect_artifact','endpoint','Collect a forensic artifact',
   false, true, 'edr.view', '{"host_id":"uuid","artifact":"string"}', 300),
 ('endpoint.scan','endpoint','Trigger an on-demand scan',
   false, true, 'endpoint.scan.trigger', '{"host_id":"uuid","kind":"string"}', 1800),
 -- identity
 ('identity.disable_account','identity','Disable a principal',
   true, true, 'rbac.write', '{"principal_id":"uuid"}', 30),
 ('identity.force_logoff','identity','End every active session for a principal',
   true, false, 'session.disconnect', '{"principal_id":"uuid"}', 30),
 ('identity.require_mfa','identity','Force MFA re-enrolment at next logon',
   false, true, 'rbac.write', '{"principal_id":"uuid"}', 30),
 ('identity.reset_password','identity','Force a password reset',
   true, false, 'rbac.write', '{"principal_id":"uuid"}', 60),
 -- network
 ('network.block_ip','network','Add an address to the blocklist',
   true, true, 'policy.write', '{"cidr":"string","reason":"string"}', 30),
 ('network.unblock_ip','network','Remove an address from the blocklist',
   false, true, 'policy.write', '{"cidr":"string"}', 30),
 ('web.block_domain','network','Block a domain in web policy',
   true, true, 'web.policy.write', '{"domain":"string","reason":"string"}', 30),
 -- cloud
 ('cloud.revoke_key','cloud','Revoke a cloud access key',
   true, false, 'rbac.write', '{"key_id":"string"}', 60),
 -- enrichment (never destructive)
 ('enrich.ip_reputation','enrich','Look up address reputation',
   false, true, null, '{"ip":"string"}', 15),
 ('enrich.file_reputation','enrich','Look up file hash reputation',
   false, true, null, '{"sha256":"string"}', 15),
 ('enrich.entity_timeline','enrich','Fetch an entity timeline from XDR',
   false, true, 'xdr.view', '{"kind":"string","value":"string"}', 30),
 ('enrich.process_tree','enrich','Fetch the process tree around a detection',
   false, true, 'edr.view', '{"host_id":"uuid","pid":"integer"}', 30),
 -- case / ticketing
 ('case.open','ticketing','Open a SOC case',
   false, true, 'soc.case.view', '{"title":"string","severity":"string"}', 30),
 ('case.add_note','ticketing','Append a note to a case',
   false, false, 'soc.case.view', '{"case_id":"uuid","body":"string"}', 30),
 ('case.escalate','ticketing','Escalate a case to the next tier',
   false, true, 'soc.case.assign', '{"case_id":"uuid"}', 30),
 -- notification
 ('notify.analyst','notify','Notify an analyst in-app',
   false, false, null, '{"principal_id":"uuid","message":"string"}', 15),
 ('notify.email','notify','Send an email notification',
   false, false, null, '{"to":"string","subject":"string"}', 30),
 -- control flow
 ('control.wait','control','Pause for a fixed interval',
   false, true, null, '{"seconds":"integer"}', 3600),
 ('control.condition','control','Branch on an expression',
   false, true, null, '{"expression":"object"}', 15)
on conflict (key) do nothing;

-- ==========================================================================
-- WEB CATEGORY TAXONOMY — WEB-FR-01
-- ==========================================================================
insert into web_category (key, name, risk, privacy_sensitive, default_decision, description) values
 ('malware','Malware & C2','critical',false,'block','Known malicious infrastructure'),
 ('phishing','Phishing','critical',false,'block','Credential harvesting pages'),
 ('newly_registered','Newly Registered Domains','high',false,'warn','Registered within 30 days'),
 ('uncategorised','Uncategorised','medium',false,'warn','No classification available'),
 ('anonymiser','Anonymisers & Proxies','high',false,'block','Traffic that evades inspection'),
 ('cryptomining','Cryptomining','high',false,'block','Mining pools and in-page miners'),
 ('adult','Adult Content','medium',false,'block','Not permitted on corporate devices'),
 ('gambling','Gambling','medium',false,'block','Regulatory and productivity risk'),
 ('social','Social Media','low',false,'allow','Time-boxed by policy in most tenants'),
 ('streaming','Streaming Media','low',false,'allow','Bandwidth-controlled'),
 ('filesharing','File Sharing','high',false,'warn','Common exfiltration route'),
 ('cloud_storage','Cloud Storage','medium',false,'allow','Sanctioned and unsanctioned both appear here'),
 ('genai','Generative AI','medium',false,'warn','Data-leakage surface'),
 ('finance','Banking & Finance','low',true,'allow','Never decrypted'),
 ('health','Health & Medical','low',true,'allow','Never decrypted'),
 ('government','Government','low',true,'allow','Never decrypted'),
 ('legal','Legal Services','low',true,'allow','Never decrypted'),
 ('corporate','Corporate','low',false,'allow','Tenant-owned properties'),
 ('business','Business & Technology','low',false,'allow','General work sites'),
 ('news','News','low',false,'allow','General reading')
on conflict (key) do nothing;

-- global categorisation feed
insert into web_site_category (tenant_id, domain, category_key, confidence, source) values
 (null,'login-microsoft-verify.com','phishing',99,'feed'),
 (null,'secure-acme-portal.co','phishing',97,'feed'),
 (null,'185-220-101-44.nip.io','malware',100,'feed'),
 (null,'coinhive-proxy.net','cryptomining',95,'feed'),
 (null,'anon-relay.to','anonymiser',92,'feed'),
 (null,'wetransfer.com','filesharing',100,'feed'),
 (null,'dropbox.com','cloud_storage',100,'feed'),
 (null,'chat.openai.com','genai',100,'feed'),
 (null,'facebook.com','social',100,'feed'),
 (null,'youtube.com','streaming',100,'feed'),
 (null,'hdfcbank.com','finance',100,'feed'),
 (null,'apollohospitals.com','health',100,'feed'),
 (null,'incometax.gov.in','government',100,'feed'),
 (null,'github.com','business',100,'feed'),
 (null,'thehindu.com','news',100,'feed')
on conflict do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid; p_arun uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  h1 uuid; h3 uuid; h4 uuid;
  pb_phish uuid; pb_contain uuid; v1 integer; v2 integer;
  wp uuid; inc uuid;
  c1 uuid; c1ref text; sh_night uuid; sh_day uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into p_arun  from principal where upn='arun.kumar@acme.co.in';
  if p_arun is null then select id into p_arun from principal
     where tenant_id=t_acme and id <> p_ravi and id <> p_priya limit 1; end if;
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';
  select id into h1 from host where hostname='SRV-APP-01';
  select id into h3 from host where hostname='SRV-APP-03';
  select id into h4 from host where hostname='LNX-CAD-01';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'soar.%' or key like 'soc.%'
        or key like 'browser.%' or key like 'web.%'
    on conflict do nothing;

  -- Security Officer gets the working set but not the two critical keys:
  -- registering executable custom actions, and changing what gets decrypted.
  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'soar.view','allow'),(ar_sec,'soar.playbook.write','allow'),
    (ar_sec,'soar.playbook.enable','allow'),(ar_sec,'soar.execute','allow'),
    (ar_sec,'soar.approve','allow'),
    (ar_sec,'soar.action.custom','deny'),
    (ar_sec,'soc.case.view','allow'),(ar_sec,'soc.case.own','allow'),
    (ar_sec,'soc.case.assign','allow'),(ar_sec,'soc.case.close','allow'),
    (ar_sec,'soc.sla.write','allow'),(ar_sec,'soc.handover','allow'),
    (ar_sec,'soc.quality.review','allow'),
    (ar_sec,'browser.view','allow'),(ar_sec,'browser.policy.write','allow'),
    (ar_sec,'browser.extension.approve','allow'),
    (ar_sec,'browser.isolation.config','allow'),
    (ar_sec,'web.view','allow'),(ar_sec,'web.policy.write','allow'),
    (ar_sec,'web.category.override','allow'),
    (ar_sec,'web.tls.configure','deny'),
    (ar_l1,'soar.view','allow'),(ar_l1,'soc.case.view','allow'),
    (ar_l1,'soc.case.own','allow'),(ar_l1,'soc.handover','allow'),
    (ar_l1,'browser.view','allow'),(ar_l1,'web.view','allow'),
    (ar_audit,'soar.view','allow'),(ar_audit,'soc.case.view','allow'),
    (ar_audit,'browser.view','allow'),(ar_audit,'web.view','allow')
    on conflict do nothing;

  -- ==================================================================== SOAR
  insert into soar_playbook (tenant_id, name, description, trigger_on,
                             trigger_filter, max_runtime_seconds, max_iterations, created_by)
   values (t_acme,'Phishing Triage',
     'Enrich a reported phishing email, categorise the domain and open a case.',
     'incident','{"severity":["medium","high","critical"]}'::jsonb, 600, 25, p_ravi)
   returning id into pb_phish;

  v1 := soar_publish(pb_phish, '[
    {"id":"lookup_domain","action":"enrich.ip_reputation","input":{"ip":"{{signal.ip}}"}},
    {"id":"timeline","action":"enrich.entity_timeline",
     "input":{"kind":"user","value":"{{incident.user}}"}},
    {"id":"block_domain","action":"web.block_domain",
     "input":{"domain":"{{signal.domain}}","reason":"phishing playbook"}},
    {"id":"open_case","action":"case.open",
     "input":{"title":"Phishing: {{incident.title}}","severity":"high"}},
    {"id":"tell_analyst","action":"notify.analyst",
     "input":{"principal_id":"{{owner}}","message":"Phishing case opened"}}
  ]'::jsonb, 'initial version', p_ravi);

  update soar_playbook set state='enabled', enabled_by=p_ravi, enabled_at=now()
   where id = pb_phish;

  -- a containment playbook whose destructive steps are gated, per SOR-BR-01
  insert into soar_playbook (tenant_id, name, description, trigger_on, created_by)
   values (t_acme,'Credential Theft Containment',
     'Isolate the host, gate the account disable behind a human, collect evidence.',
     'manual', p_ravi)
   returning id into pb_contain;

  v2 := soar_publish(pb_contain, '[
    {"id":"tree","action":"enrich.process_tree","input":{"host_id":"{{host}}","pid":"{{pid}}"}},
    {"id":"isolate","action":"endpoint.isolate","input":{"host_id":"{{host}}"}},
    {"id":"collect","action":"endpoint.collect_artifact",
     "input":{"host_id":"{{host}}","artifact":"memory"}},
    {"id":"kill","action":"endpoint.kill_process",
     "input":{"host_id":"{{host}}","pid":"{{pid}}"},
     "approval":{"required":true,"timeout_minutes":30}},
    {"id":"disable","action":"identity.force_logoff",
     "input":{"principal_id":"{{principal}}"},
     "approval":{"required":true,"timeout_minutes":30}},
    {"id":"note","action":"case.add_note",
     "input":{"case_id":"{{case}}","body":"Containment executed"}}
  ]'::jsonb, 'initial version', p_ravi);

  update soar_playbook set state='enabled', enabled_by=p_ravi, enabled_at=now()
   where id = pb_contain;

  -- ===================================================================== SOC
  insert into soc_sla (tenant_id, severity, ack_minutes, resolve_minutes, warn_at_pct, updated_by)
   values (t_acme,'critical',15,240,75,p_ravi),
          (t_acme,'high',30,480,80,p_ravi),
          (t_acme,'medium',120,1440,80,p_ravi),
          (t_acme,'low',480,4320,90,p_ravi);

  insert into soc_escalation (tenant_id, severity, tier, members, ack_minutes, channel) values
   (t_acme,'critical',1, array[p_priya,p_ravi], 10, 'in-app,mobile'),
   (t_acme,'critical',2, array[p_ravi,coalesce(p_arun,p_priya)], 15, 'pagerduty'),
   (t_acme,'high',1, array[p_priya,p_ravi], 20, 'in-app'),
   (t_acme,'medium',1, array[p_priya,p_ravi], 60, 'in-app'),
   (t_acme,'low',1, array[p_priya,p_ravi], 240, 'in-app');

  -- a case derived from the Phase 3 cross-domain incident
  select id into inc from xdr_incident where tenant_id=t_acme
   order by severity='critical' desc, created_at desc limit 1;

  select out_case, out_reference into c1, c1ref
    from soc_open_case(t_acme,
      'Credential theft on SRV-APP-03', 'critical', 'xdr', inc, p_priya, p_ravi);

  insert into soc_case_note (case_id, tenant_id, author_id, body, kind) values
   (c1, t_acme, p_priya,
    'LSASS dump confirmed via process tree. Host isolated pending approval to disable the account.',
    'note');

  -- an ageing medium case, unowned, to exercise SLA risk reporting
  insert into soc_case (tenant_id, reference, title, severity, source, state,
                        sla_id, ack_due_at, resolve_due_at, created_at, created_by)
   values (t_acme, 'CASE-' || to_char(now(),'YYYYMM') || '-9001',
     'Repeated blocked USB insertions on LNX-CAD-01','medium','manual','new'::case_state,
     (select id from soc_sla where tenant_id=t_acme and severity='medium'),
     now() - interval '30 minutes', now() + interval '90 minutes',
     now() - interval '22 hours', p_ravi);

  insert into soc_shift (tenant_id, name, starts_at, ends_at, lead_id, members)
   values (t_acme,'Night IST', now() - interval '8 hours', now(), p_priya,
           array[p_priya])
   returning id into sh_night;
  insert into soc_shift (tenant_id, name, starts_at, ends_at, lead_id, members)
   values (t_acme,'Day IST', now(), now() + interval '8 hours', p_ravi,
           array[p_ravi])
   returning id into sh_day;

  -- ============================================================ WEB CONTROL
  insert into web_policy (tenant_id, name, is_default, default_decision,
                          unknown_decision, created_by)
   values (t_acme,'Standard Web Policy',true,'allow','warn',p_ravi)
   returning id into wp;

  insert into web_rule (tenant_id, policy_id, sequence, category_key, decision, reason) values
   (t_acme, wp, 10,'malware','block','known malicious infrastructure'),
   (t_acme, wp, 20,'phishing','block','credential harvesting'),
   (t_acme, wp, 30,'cryptomining','block','unauthorised resource use'),
   (t_acme, wp, 40,'anonymiser','block','evades inspection'),
   (t_acme, wp, 50,'adult','block','not permitted on corporate devices'),
   (t_acme, wp, 60,'gambling','block','regulatory risk'),
   (t_acme, wp, 70,'filesharing','warn','possible exfiltration route'),
   (t_acme, wp, 80,'genai','warn','review before pasting client data'),
   (t_acme, wp, 90,'newly_registered','isolate','open in an isolated session');

  -- social media permitted, but only outside core hours (WEB-FR-02)
  insert into web_rule (tenant_id, policy_id, sequence, category_key, decision,
                        days, start_time, end_time, reason)
   values (t_acme, wp, 100,'social','block','{1,2,3,4,5}','09:30','18:30',
           'social media restricted during working hours');

  insert into web_tls_config (tenant_id, enabled, updated_by)
   values (t_acme, true, p_ravi);

  insert into web_site_category (tenant_id, domain, category_key, confidence, source, set_by)
   values (t_acme,'acme.co.in','corporate',100,'override',p_ravi),
          (t_acme,'portal.acme.co.in','corporate',100,'override',p_ravi);

  insert into web_request (tenant_id, host_id, principal_id, user_name, url, domain,
                           category_key, decision, reason, off_network, tls_inspected,
                           bytes, latency_ms, occurred_at) values
   (t_acme,h3,p_priya,'ACME\priya','https://login-microsoft-verify.com/auth',
    'login-microsoft-verify.com','phishing','block','credential harvesting',
    false,true,0,7,now()-interval '40 minutes'),
   (t_acme,h1,p_ravi,'ACME\ravi','https://hdfcbank.com/netbanking','hdfcbank.com',
    'finance','allow','permitted (finance)',true,false,48211,11,
    now()-interval '35 minutes'),
   (t_acme,h4,p_priya,'ACME\priya','https://wetransfer.com/upload','wetransfer.com',
    'filesharing','warn','possible exfiltration route',true,true,1048576,14,
    now()-interval '20 minutes'),
   (t_acme,h1,p_ravi,'ACME\ravi','https://chat.openai.com/','chat.openai.com',
    'genai','warn','review before pasting client data',false,true,9122,9,
    now()-interval '10 minutes');

  insert into web_appeal (tenant_id, domain, current_category, requested_category,
                          requested_by, justification)
   values (t_acme,'wetransfer.com','filesharing','business',p_priya,
     'Client delivers CAD files by WeTransfer; blocking stops the CAD team working.');

  insert into web_shadow_it (tenant_id, application, domain, category_key,
                             users, bytes, risk_score, sanctioned) values
   (t_acme,'ChatGPT','chat.openai.com','genai',14,4211334,65,false),
   (t_acme,'WeTransfer','wetransfer.com','filesharing',6,912344112,72,false),
   (t_acme,'Dropbox','dropbox.com','cloud_storage',3,122334455,45,false);

  -- ======================================================= BROWSER SECURITY
  insert into browser_policy (tenant_id, updated_by) values (t_acme, p_ravi);

  -- sha256('salt-priya' || 'CorporateP@ss1') computed at enrolment on the endpoint
  insert into browser_credential_hash (tenant_id, principal_id, hash, salt)
   values (t_acme, p_priya,
     encode(digest('salt-priya' || 'CorporateP@ss1', 'sha256'), 'hex'), 'salt-priya');

  insert into browser_extension (tenant_id, extension_id, name, version, browser,
                                 permissions, risk_score, state, installs, reviewed_by) values
   (t_acme,'ghbmnnjooekpmoecnnnilnnbdlolhkhi','Google Docs Offline','1.62.0','chrome',
    '{storage,unlimitedStorage}',10,'approved',42,p_ravi),
   (t_acme,'cjpalhdlnbpafiamejdnhcphjbkeiagm','uBlock Origin','1.58.0','chrome',
    '{webRequest,webRequestBlocking,<all_urls>}',35,'approved',18,p_ravi),
   (t_acme,'kkiaobdnkkpkkjhbhkkkfnnpqoqhijkl','PDF Toolkit Pro','3.1.4','chrome',
    '{<all_urls>,cookies,history,clipboardRead}',88,'blocked',2,p_ravi),
   (t_acme,'ppmibgfeefcglejjlpeihfdimbkfbbnm','Grammarly','14.1120.0','edge',
    '{<all_urls>,storage}',55,'pending',7,null);

  insert into browser_event (tenant_id, host_id, principal_id, user_name, kind,
                             url, domain, reason, appeal_url, detail, occurred_at) values
   (t_acme,h3,p_priya,'ACME\priya','page_blocked',
    'https://login-microsoft-verify.com/auth','login-microsoft-verify.com',
    'Phishing page: impersonates Microsoft sign-in',
    '/web/appeals/new?domain=login-microsoft-verify.com',
    '{"category":"phishing","confidence":99}'::jsonb, now()-interval '40 minutes'),
   (t_acme,h3,p_priya,'ACME\priya','credential_reuse',
    'https://login-microsoft-verify.com/auth','login-microsoft-verify.com',
    'Corporate credential entered on an external site',
    null, '{"comparison":"sha256","plaintext_transmitted":false}'::jsonb,
    now()-interval '40 minutes'),
   (t_acme,h1,p_ravi,'ACME\ravi','extension_blocked',
    null,null,'Extension not on the allow-list: PDF Toolkit Pro',
    '/browser/extensions', '{"extension_id":"kkiaobdnkkpkkjhbhkkkfnnpqoqhijkl"}'::jsonb,
    now()-interval '2 hours'),
   (t_acme,h4,p_priya,'ACME\priya','download_blocked',
    'https://anon-relay.to/setup.exe','anon-relay.to',
    'Download blocked: reputation 12/100 from an anonymiser',
    '/web/appeals/new?domain=anon-relay.to','{"sha256":"deadbeef","size":8421376}'::jsonb,
    now()-interval '90 minutes');
end $$;
