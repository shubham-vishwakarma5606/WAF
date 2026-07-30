-- ============================================================================
-- CITADEL — 2500 WAF SEED
-- Permissions, the OWASP-aligned managed rule set, and demo wiring.
-- ============================================================================
set search_path = citadel, public;

insert into permission (key, category, description, risk) values
 ('waf.view','waf','View WAF configuration and events','normal'),
 ('waf.rule.write','waf','Create or edit rules','sensitive'),
 ('waf.mode.enforce','waf','Switch a rule set to enforce','critical'),
 ('waf.virtualpatch','waf','Create a virtual patch','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- RULE SETS — WAF-FR-01, mapped to the OWASP Top 10 2021
-- ==========================================================================
insert into waf_ruleset (key, name, description, category, owasp) values
 ('owasp-injection','Injection','SQL, NoSQL, command and LDAP injection','injection','A03:2021'),
 ('owasp-xss','Cross-Site Scripting','Reflected, stored and DOM-based XSS','xss','A03:2021'),
 ('owasp-access','Broken Access Control','Path traversal and forced browsing','access','A01:2021'),
 ('owasp-ssrf','Server-Side Request Forgery','Requests coerced to internal targets','ssrf','A10:2021'),
 ('owasp-deser','Insecure Deserialisation','Untrusted object deserialisation','deserialisation','A08:2021'),
 ('owasp-xxe','XML External Entity','Entity expansion and file disclosure','xxe','A05:2021'),
 ('bot-management','Bot Management','Scrapers, scanners and credential stuffing','bot',null)
on conflict (key) do nothing;

-- ==========================================================================
-- MANAGED RULES
--
-- Every one ships in DETECT mode. WAF-BR-01 is not a suggestion: a WAF that
-- arrives enforcing will block something legitimate in its first week and be
-- switched off permanently. Learn first, then promote.
-- ==========================================================================
insert into waf_rule (tenant_id, ruleset_key, rule_ref, kind, name, description,
                      severity, owasp, target, pattern, match_kind, action, mode) values
 -- ── injection
 (null,'owasp-injection','CTDL-942100','managed','SQL injection — union select',
  'Classic UNION-based extraction attempt','critical','A03:2021','any',
  '(?i)union[[:space:]]+(all[[:space:]]+)?select','regex','block','detect'),
 (null,'owasp-injection','CTDL-942110','managed','SQL injection — tautology',
  'Always-true condition used to bypass authentication','critical','A03:2021','any',
  '(?i)(''|%27)[[:space:]]*(or|and)[[:space:]]*(''?[0-9]|''[^'']*''[[:space:]]*=)','regex','block','detect'),
 (null,'owasp-injection','CTDL-942120','managed','SQL injection — comment terminator',
  'Statement truncation with an inline comment','high','A03:2021','any',
  '(?i)(--[[:space:]]|#|/\*).*(from|where|select)','regex','block','detect'),
 (null,'owasp-injection','CTDL-942130','managed','SQL injection — stacked query',
  'Second statement appended after a semicolon','critical','A03:2021','any',
  '(?i);[[:space:]]*(drop|delete|insert|update|truncate)[[:space:]]','regex','block','detect'),
 (null,'owasp-injection','CTDL-932100','managed','Command injection',
  'Shell metacharacters followed by a common binary','critical','A03:2021','any',
  '(?i)[;|`$][[:space:]]*(cat|ls|whoami|curl|wget|nc|bash|sh|powershell)[[:space:]]','regex','block','detect'),
 -- ── xss
 (null,'owasp-xss','CTDL-941100','managed','XSS — script tag',
  'Inline script element in user input','high','A03:2021','any',
  '(?i)<[[:space:]]*script','regex','block','detect'),
 (null,'owasp-xss','CTDL-941110','managed','XSS — javascript URI',
  'javascript: scheme in an attribute','high','A03:2021','any',
  '(?i)javascript[[:space:]]*:','regex','block','detect'),
 (null,'owasp-xss','CTDL-941120','managed','XSS — event handler',
  'Inline event handler attribute','high','A03:2021','any',
  '(?i)on(error|load|click|mouseover|focus)[[:space:]]*=','regex','block','detect'),
 (null,'owasp-xss','CTDL-941130','managed','XSS — svg or iframe payload',
  'Vector elements commonly used to carry script','medium','A03:2021','any',
  '(?i)<[[:space:]]*(svg|iframe|object|embed)','regex','block','detect'),
 -- ── access control
 (null,'owasp-access','CTDL-930100','managed','Path traversal',
  'Relative path escape from the document root','critical','A01:2021','uri',
  '(\.\./|\.\.%2f|%2e%2e/|%2e%2e%2f)','regex','block','detect'),
 (null,'owasp-access','CTDL-930110','managed','Sensitive file access',
  'Direct request for a credential or configuration file','high','A01:2021','uri',
  '(?i)/(\.env|\.git/|web\.config|wp-config\.php|id_rsa|\.aws/credentials)','regex','block','detect'),
 (null,'owasp-access','CTDL-930120','managed','Admin path probing',
  'Unauthenticated probing of administrative endpoints','medium','A01:2021','uri',
  '(?i)/(phpmyadmin|admin\.php|wp-admin|\.well-known/security)','regex','block','detect'),
 -- ── ssrf
 (null,'owasp-ssrf','CTDL-934100','managed','SSRF — cloud metadata',
  'Request coerced toward the instance metadata service','critical','A10:2021','any',
  '(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)','regex','block','detect'),
 (null,'owasp-ssrf','CTDL-934110','managed','SSRF — loopback target',
  'URL parameter pointing at the host itself','high','A10:2021','query',
  '(?i)(url|uri|target|dest|redirect)=.*(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])','regex','block','detect'),
 -- ── deserialisation and xxe
 (null,'owasp-deser','CTDL-944100','managed','Java deserialisation',
  'Serialised Java object in the request body','critical','A08:2021','body',
  '(rO0AB|aced0005)','regex','block','detect'),
 (null,'owasp-xxe','CTDL-933100','managed','XML external entity',
  'DOCTYPE declaration with an external entity','high','A05:2021','body',
  '(?i)<!(doctype|entity)[^>]*(system|public)','regex','block','detect'),
 -- ── bots
 (null,'bot-management','CTDL-913100','managed','Security scanner',
  'User agent belonging to a known scanning tool','medium',null,'header',
  '(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|burp|zaproxy|dirbuster)','regex','block','detect'),
 (null,'bot-management','CTDL-913110','managed','Headless browser',
  'Automation framework signature in the user agent','low',null,'header',
  '(?i)(headlesschrome|phantomjs|puppeteer|playwright|selenium)','regex','challenge','detect')
on conflict (tenant_id, rule_ref) do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  app_portal uuid; app_api uuid;
  r_traversal uuid; vp_rule uuid;
  rl_login uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission where key like 'waf.%'
    on conflict do nothing;

  -- Security Officer may write rules and virtual-patch, but promoting a rule
  -- set to enforce is critical and therefore four-eyes
  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'waf.view','allow'),(ar_sec,'waf.rule.write','allow'),
    (ar_sec,'waf.virtualpatch','allow'),(ar_sec,'waf.mode.enforce','deny'),
    (ar_l1,'waf.view','allow'),(ar_audit,'waf.view','allow')
    on conflict do nothing;

  -- one application enforcing, one still learning — the realistic mid-rollout
  -- state, and the one where WAF-BR-01 actually matters
  insert into waf_application (tenant_id, name, hostname, upstream, mode,
                               paranoia_level, latency_p95_ms, created_by)
   values (t_acme,'Customer Portal','portal.acme.co.in','10.20.4.11:8443',
           'enforce', 2, 6.40, p_ravi)
   returning id into app_portal;

  insert into waf_application (tenant_id, name, hostname, upstream, mode,
                               paranoia_level, latency_p95_ms, created_by)
   values (t_acme,'Partner API','api.acme.co.in','10.20.4.21:9000',
           'detect', 1, 4.10, p_ravi)
   returning id into app_api;

  -- promote a subset to enforce; the rest stay in detect while tuning
  update waf_rule set mode = 'enforce'
   where tenant_id is null
     and rule_ref in ('CTDL-942100','CTDL-942110','CTDL-942130','CTDL-930100',
                      'CTDL-934100','CTDL-941100','CTDL-913100');

  select id into r_traversal from waf_rule where rule_ref='CTDL-930100';

  -- WAF-BR-03: identity-keyed, so shared NAT does not punish everyone
  insert into waf_rate_limit (tenant_id, application_id, name, key_by,
                              path_pattern, requests, window_seconds, mode)
   values (t_acme, app_portal, 'Login attempts', 'identity',
           '^/login', 10, 300, 'enforce')
   returning id into rl_login;

  insert into waf_rate_limit (tenant_id, application_id, name, key_by,
                              path_pattern, requests, window_seconds, mode)
   values (t_acme, app_api, 'API burst', 'api_key', null, 1000, 60, 'detect');

  -- a virtual patch for a CVE the application team cannot fix this sprint
  insert into waf_rule (tenant_id, ruleset_key, rule_ref, kind, name, description,
                        severity, target, pattern, match_kind, action, mode, created_by)
   values (t_acme, null, 'VP-2026-21385', 'virtual_patch',
     'Virtual patch — CVE-2026-21385 LSASS report endpoint',
     'Blocks the vulnerable parameter shape until the upstream fix ships',
     'critical', 'query', '(?i)report_tpl=.*\.\./', 'regex', 'block', 'enforce', p_ravi)
   returning id into vp_rule;

  insert into waf_virtual_patch (tenant_id, application_id, rule_id, cve_id,
                                 description, expires_on, fix_reference,
                                 owner_id, created_by)
   values (t_acme, app_portal, vp_rule, 'CVE-2026-21385',
     'Path traversal in the report template parameter',
     current_date + 21, 'JIRA APP-4471 — fix scheduled for the 2026.8 release',
     p_ravi, p_ravi);

  -- one expiring within the week, so the sweep and the warning have something
  insert into waf_virtual_patch (tenant_id, application_id, cve_id, description,
                                 expires_on, fix_reference, owner_id, created_by)
   values (t_acme, app_api, null,
     'Temporary block on the legacy /v0 upload path',
     current_date + 4, 'JIRA APP-4402 — endpoint removal in progress',
     p_priya, p_ravi);

  -- events: a genuine block, a would-block from the detect-mode app, and a
  -- reported false positive, so the tuning view has real material
  perform waf_record(app_portal,'GET','/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users',
    'block',(select id from waf_rule where rule_ref='CTDL-942100'),'CTDL-942100',
    false,'any','1'' UNION SELECT password FROM users','critical','A03:2021',
    '89.64.12.7'::inet,null,null,'malicious_bot',5.8);

  perform waf_record(app_portal,'GET','/files?path=../../etc/passwd',
    'block', r_traversal,'CTDL-930100',
    false,'uri','../../etc/passwd','critical','A01:2021',
    '89.64.12.7'::inet,null,null,'malicious_bot',4.2);

  perform waf_record(app_api,'POST','/v1/import',
    'allow',(select id from waf_rule where rule_ref='CTDL-941100'),'CTDL-941100',
    true,'body','<script>legacy template</script>','high','A03:2021',
    '10.20.4.90'::inet,p_priya,'priya.nair@acme.co.in','human',3.1);

  perform waf_record(app_portal,'GET','/health',
    'allow',null,null,false,null,null,null,null,
    '10.20.4.5'::inet,null,null,'good_bot',1.2);

  -- the would-block above is a false positive: legacy content, not an attack
  update waf_rule set false_positives = 1 where rule_ref = 'CTDL-941100';

  insert into waf_exception (tenant_id, rule_id, application_id, path_pattern,
                             reason, owner_id, expires_on)
   values (t_acme,(select id from waf_rule where rule_ref='CTDL-941100'),
     app_api,'^/v1/import',
     'Legacy import payloads contain template markup; migration tracked in APP-4455',
     p_priya, current_date + 60);
end $$;
