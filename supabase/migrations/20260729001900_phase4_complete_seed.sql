-- ============================================================================
-- CITADEL — 1900 PHASE 4 COMPLETION SEED
-- Classifier rules, a feed of real domains, rotations, a schedule and a webhook.
-- ============================================================================
set search_path = citadel, public;

insert into permission (key, category, description, risk) values
 ('soar.schedule.write','automation','Create or modify playbook schedules','sensitive'),
 ('soar.webhook.write','automation','Create or rotate a webhook trigger','sensitive'),
 ('soc.oncall.write','soc','Configure on-call rotations and overrides','sensitive'),
 ('web.feed.import','web','Bulk import a URL categorisation feed','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- CLASSIFIER RULES — WEB-E-001
-- Deliberately conservative. A heuristic that guesses "business" for anything
-- unknown would hide the gap; these only fire on patterns that genuinely
-- indicate a category, and every confidence is below 100 so a curated entry
-- always wins.
-- ==========================================================================
insert into web_classifier_rule (tenant_id, kind, pattern, category_key, confidence, note) values
 -- infrastructure abused for phishing and staging
 (null,'suffix','.tk','phishing',55,'free TLD, disproportionately abused'),
 (null,'suffix','.gq','phishing',55,'free TLD, disproportionately abused'),
 (null,'suffix','.zip','phishing',65,'TLD collides with an archive extension'),
 (null,'suffix','.mov','phishing',60,'TLD collides with a media extension'),
 (null,'keyword','nip.io','malware',70,'wildcard DNS used to reach raw addresses'),
 (null,'keyword','sslip.io','malware',70,'wildcard DNS used to reach raw addresses'),
 (null,'regex','^\d{1,3}(-\d{1,3}){3}\.','malware',75,'address-shaped hostname'),
 -- credential-harvest patterns: a login page on a domain that also claims to be
 -- a known brand is the single most common phishing shape
 (null,'regex','(login|signin|verify|secure|account)[-.].*(microsoft|office365|google|okta|paypal)','phishing',85,'brand plus credential verb'),
 (null,'regex','(microsoft|office365|google|okta|paypal).*[-.](login|signin|verify|secure)','phishing',85,'brand plus credential verb'),
 -- anonymisers and mining
 (null,'keyword','torproject','anonymiser',80,'Tor distribution'),
 (null,'keyword','vpn','anonymiser',45,'weak signal; many false positives'),
 (null,'keyword','proxy','anonymiser',45,'weak signal'),
 (null,'keyword','miningpool','cryptomining',85,'mining pool'),
 (null,'keyword','xmrpool','cryptomining',90,'Monero pool'),
 (null,'keyword','nicehash','cryptomining',85,'mining marketplace'),
 -- generative AI, a real data-leakage surface
 (null,'keyword','openai','genai',80,'generative AI'),
 (null,'keyword','anthropic','genai',80,'generative AI'),
 (null,'keyword','perplexity','genai',75,'generative AI'),
 (null,'keyword','huggingface','genai',70,'model hosting'),
 -- file sharing
 (null,'keyword','filetransfer','filesharing',70,'file transfer'),
 (null,'keyword','sendspace','filesharing',80,'file transfer'),
 (null,'keyword','mega.nz','filesharing',85,'file transfer'),
 -- sector TLDs that map cleanly onto privacy-sensitive categories
 (null,'tld','gov.in','government',90,'Indian government'),
 (null,'tld','gov.uk','government',90,'UK government'),
 (null,'tld','gov','government',85,'government'),
 (null,'tld','bank','finance',90,'restricted TLD, verified banks only'),
 (null,'tld','insurance','finance',80,'restricted TLD'),
 (null,'tld','pharmacy','health',85,'restricted TLD'),
 (null,'tld','edu','business',70,'education'),
 (null,'tld','ac.in','business',70,'Indian academia'),
 (null,'keyword','hospital','health',75,'health provider'),
 (null,'keyword','clinic','health',70,'health provider'),
 (null,'keyword','pathlab','health',75,'diagnostics')
on conflict do nothing;

-- ==========================================================================
-- A LARGER CURATED FEED
-- Still not a commercial feed, and not pretending to be. It is enough that
-- coverage on realistic traffic stops being dominated by "uncategorised".
-- ==========================================================================
do $$
declare n integer;
begin
  select out_imported into n from web_import_feed(null, '[
    {"domain":"google.com","category":"business"},
    {"domain":"microsoft.com","category":"business"},
    {"domain":"office.com","category":"business"},
    {"domain":"live.com","category":"business"},
    {"domain":"apple.com","category":"business"},
    {"domain":"amazon.com","category":"business"},
    {"domain":"aws.amazon.com","category":"business"},
    {"domain":"azure.microsoft.com","category":"business"},
    {"domain":"cloud.google.com","category":"business"},
    {"domain":"atlassian.com","category":"business"},
    {"domain":"jira.com","category":"business"},
    {"domain":"slack.com","category":"business"},
    {"domain":"zoom.us","category":"business"},
    {"domain":"teams.microsoft.com","category":"business"},
    {"domain":"salesforce.com","category":"business"},
    {"domain":"servicenow.com","category":"business"},
    {"domain":"workday.com","category":"business"},
    {"domain":"sap.com","category":"business"},
    {"domain":"oracle.com","category":"business"},
    {"domain":"ibm.com","category":"business"},
    {"domain":"redhat.com","category":"business"},
    {"domain":"ubuntu.com","category":"business"},
    {"domain":"debian.org","category":"business"},
    {"domain":"kernel.org","category":"business"},
    {"domain":"stackoverflow.com","category":"business"},
    {"domain":"gitlab.com","category":"business"},
    {"domain":"bitbucket.org","category":"business"},
    {"domain":"npmjs.com","category":"business"},
    {"domain":"pypi.org","category":"business"},
    {"domain":"docker.com","category":"business"},
    {"domain":"linkedin.com","category":"social"},
    {"domain":"twitter.com","category":"social"},
    {"domain":"x.com","category":"social"},
    {"domain":"instagram.com","category":"social"},
    {"domain":"reddit.com","category":"social"},
    {"domain":"whatsapp.com","category":"social"},
    {"domain":"telegram.org","category":"social"},
    {"domain":"netflix.com","category":"streaming"},
    {"domain":"primevideo.com","category":"streaming"},
    {"domain":"hotstar.com","category":"streaming"},
    {"domain":"spotify.com","category":"streaming"},
    {"domain":"twitch.tv","category":"streaming"},
    {"domain":"onedrive.live.com","category":"cloud_storage"},
    {"domain":"drive.google.com","category":"cloud_storage"},
    {"domain":"box.com","category":"cloud_storage"},
    {"domain":"icloud.com","category":"cloud_storage"},
    {"domain":"mega.nz","category":"filesharing"},
    {"domain":"anonfiles.com","category":"filesharing"},
    {"domain":"claude.ai","category":"genai"},
    {"domain":"gemini.google.com","category":"genai"},
    {"domain":"copilot.microsoft.com","category":"genai"},
    {"domain":"icicibank.com","category":"finance"},
    {"domain":"sbi.co.in","category":"finance"},
    {"domain":"axisbank.com","category":"finance"},
    {"domain":"paytm.com","category":"finance"},
    {"domain":"razorpay.com","category":"finance"},
    {"domain":"npci.org.in","category":"finance"},
    {"domain":"practo.com","category":"health"},
    {"domain":"1mg.com","category":"health"},
    {"domain":"maxhealthcare.in","category":"health"},
    {"domain":"uidai.gov.in","category":"government"},
    {"domain":"gst.gov.in","category":"government"},
    {"domain":"mca.gov.in","category":"government"},
    {"domain":"epfindia.gov.in","category":"government"},
    {"domain":"barandbench.com","category":"legal"},
    {"domain":"livelaw.in","category":"legal"},
    {"domain":"bbc.com","category":"news"},
    {"domain":"reuters.com","category":"news"},
    {"domain":"economictimes.indiatimes.com","category":"news"},
    {"domain":"ndtv.com","category":"news"},
    {"domain":"dream11.com","category":"gambling"},
    {"domain":"bet365.com","category":"gambling"},
    {"domain":"coinimp.com","category":"cryptomining"},
    {"domain":"cryptoloot.pro","category":"cryptomining"},
    {"domain":"protonvpn.com","category":"anonymiser"},
    {"domain":"nordvpn.com","category":"anonymiser"},
    {"domain":"expressvpn.com","category":"anonymiser"}
  ]'::jsonb, 'feed', null);
  raise notice 'seeded % feed entries', n;
end $$;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid;
  pb_phish uuid; pb_contain uuid;
  rot uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key in ('soar.schedule.write','soar.webhook.write',
                   'soc.oncall.write','web.feed.import')
    on conflict do nothing;

  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'soar.schedule.write','allow'),
    (ar_sec,'soar.webhook.write','allow'),
    (ar_sec,'soc.oncall.write','allow'),
    (ar_sec,'web.feed.import','allow')
    on conflict do nothing;

  select id into pb_phish   from soar_playbook where tenant_id=t_acme and name='Phishing Triage';
  select id into pb_contain from soar_playbook where tenant_id=t_acme and name='Credential Theft Containment';

  -- a schedule that is already due, so the dispatcher has something to do
  insert into soar_schedule
    (tenant_id, playbook_id, name, every_minutes, context, next_run_at, created_by)
   values (t_acme, pb_phish, 'Hourly phishing sweep', 60,
     '{"signal":{"ip":"89.64.12.7","domain":"scheduled-sweep.test"},
       "incident":{"user":"administrator","title":"Scheduled sweep"}}'::jsonb,
     now() - interval '1 minute', p_ravi);

  -- a schedule constrained to working hours, to prove the window is honoured
  insert into soar_schedule
    (tenant_id, playbook_id, name, every_minutes, days, start_time, end_time,
     context, next_run_at, created_by)
   values (t_acme, pb_phish, 'Working-hours sweep', 120, '{1,2,3,4,5}',
     '09:30', '18:30',
     '{"signal":{"ip":"89.64.12.7","domain":"wh-sweep.test"},
       "incident":{"user":"administrator","title":"Working hours sweep"}}'::jsonb,
     now() - interval '1 minute', p_ravi);

  -- webhook secret 'acme-webhook-secret-2026', stored only as a digest
  insert into soar_webhook (tenant_id, playbook_id, name, secret_hash, created_by)
   values (t_acme, pb_phish, 'Mail gateway phish report',
     encode(digest('acme-webhook-secret-2026', 'sha256'), 'hex'), p_ravi);

  -- on-call rotation, anchored so Priya holds the pager now
  insert into soc_rotation (tenant_id, name, members, shift_hours, anchor_at, created_by)
   values (t_acme, 'Primary on-call', array[p_priya, p_ravi], 24,
           date_trunc('day', now()), p_ravi)
   returning id into rot;

  update soc_escalation set rotation_id = rot
   where tenant_id = t_acme and severity in ('critical','high') and tier = 1;

  -- some already-queued unknown domains, as real traffic would produce
  insert into web_classification_queue (tenant_id, domain, hits) values
   (t_acme,'internal-tool.acme-partner.test',14),
   (t_acme,'cdn-assets-7f3a.test',9),
   (t_acme,'unknown-vendor-portal.test',4)
  on conflict do nothing;
end $$;
