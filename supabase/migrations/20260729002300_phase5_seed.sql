-- ============================================================================
-- CITADEL — 2300 PHASE 5 SEED
-- Permissions, CIS benchmark controls, cloud rules, copilot scopes and
-- guardrails, plus demo wiring for Acme.
-- ============================================================================
set search_path = citadel, public;

insert into permission (key, category, description, risk) values
 ('cloud.view','cloud','View cloud posture and findings','normal'),
 ('cloud.account.connect','cloud','Connect a cloud account','sensitive'),
 ('cloud.remediate','cloud','Execute a remediation action','critical'),
 ('cloud.remediate.autolist','cloud','Modify the auto-remediation allow-list','critical'),
 ('cloud.suppress','cloud','Suppress a finding','sensitive'),
 ('cloud.export','cloud','Export compliance evidence','normal'),
 ('mdm.view','mdm','View device inventory','normal'),
 ('mdm.enrol','mdm','Configure enrolment programmes','sensitive'),
 ('mdm.profile.write','mdm','Create or edit configuration profiles','sensitive'),
 ('mdm.wipe.selective','mdm','Selectively wipe corporate data','sensitive'),
 ('mdm.wipe.full','mdm','Perform a full device wipe','critical'),
 ('mdm.location','mdm','Enable location tracking','critical'),
 ('copilot.use','copilot','Use the Copilot','normal'),
 ('copilot.generate.playbook','copilot','Generate playbook drafts','sensitive'),
 ('copilot.model.configure','copilot','Change model provider or endpoint','critical'),
 ('copilot.guardrail.write','copilot','Modify guardrail policy','critical'),
 ('copilot.audit.read','copilot','Read Copilot prompt history','sensitive')
on conflict (key) do nothing;

-- ==========================================================================
-- BENCHMARK CONTROLS — CSP-BR-03 needs something real to cite
-- ==========================================================================
insert into cloud_benchmark (key, framework, version, control_id, title, description, severity, providers) values
 ('cis-aws-1.4','CIS','1.5.0','1.4','Ensure no root account access key exists',
  'The root account has unrestricted access; access keys for it should not exist.','critical','{aws}'),
 ('cis-aws-1.5','CIS','1.5.0','1.5','Ensure MFA is enabled for the root account',
  'Root access without MFA is a single credential away from total compromise.','critical','{aws}'),
 ('cis-aws-2.1.1','CIS','1.5.0','2.1.1','Ensure S3 bucket server-side encryption is enabled',
  'Objects at rest must be encrypted.','high','{aws}'),
 ('cis-aws-2.1.5','CIS','1.5.0','2.1.5','Ensure S3 buckets are not publicly accessible',
  'Public buckets are the most common cause of cloud data exposure.','critical','{aws}'),
 ('cis-aws-2.2.1','CIS','1.5.0','2.2.1','Ensure EBS volume encryption is enabled',
  'Block storage must be encrypted at rest.','high','{aws}'),
 ('cis-aws-3.1','CIS','1.5.0','3.1','Ensure CloudTrail is enabled in all regions',
  'Without audit logging, an incident cannot be investigated.','high','{aws}'),
 ('cis-aws-4.1','CIS','1.5.0','4.1','Ensure no security group allows ingress from 0.0.0.0/0 to port 22',
  'SSH open to the internet is routinely brute-forced.','critical','{aws}'),
 ('cis-aws-4.2','CIS','1.5.0','4.2','Ensure no security group allows ingress from 0.0.0.0/0 to port 3389',
  'RDP open to the internet is routinely brute-forced.','critical','{aws}'),
 ('cis-aws-5.1','CIS','1.5.0','5.1','Ensure IAM policies do not grant full administrative privileges',
  'Wildcard admin policies defeat least privilege.','high','{aws}'),
 ('cis-azure-3.1','CIS','2.0.0','3.1','Ensure secure transfer required is enabled on storage accounts',
  'Unencrypted transfer exposes data in flight.','high','{azure}'),
 ('cis-azure-3.7','CIS','2.0.0','3.7','Ensure blob containers are not publicly accessible',
  'Anonymous blob access exposes stored data.','critical','{azure}'),
 ('cis-azure-6.1','CIS','2.0.0','6.1','Ensure no NSG allows RDP from the internet',
  'RDP exposure is a primary ransomware entry point.','critical','{azure}'),
 ('cis-gcp-3.1','CIS','2.0.0','3.1','Ensure the default network does not exist in a project',
  'Default networks carry permissive firewall rules.','medium','{gcp}'),
 ('cis-gcp-5.1','CIS','2.0.0','5.1','Ensure Cloud Storage buckets are not anonymously accessible',
  'allUsers access exposes stored objects.','critical','{gcp}'),
 ('cis-k8s-5.2.5','CIS','1.7.0','5.2.5','Minimise containers running with allowPrivilegeEscalation',
  'Privilege escalation inside a pod undermines isolation.','high','{kubernetes}'),
 ('nist-ac-3','NIST-800-53','rev5','AC-3','Access Enforcement',
  'Enforce approved authorisations for logical access.','high','{aws,azure,gcp}'),
 ('nist-sc-13','NIST-800-53','rev5','SC-13','Cryptographic Protection',
  'Implement cryptography to protect information.','high','{aws,azure,gcp}'),
 ('nist-au-2','NIST-800-53','rev5','AU-2','Event Logging',
  'Identify events to be logged for audit.','medium','{aws,azure,gcp}'),
 ('pci-1.2.1','PCI-DSS','4.0','1.2.1','Restrict inbound and outbound traffic to that which is necessary',
  'Only necessary traffic may cross the boundary.','critical','{aws,azure,gcp}'),
 ('pci-3.5.1','PCI-DSS','4.0','3.5.1','Render PAN unreadable wherever it is stored',
  'Stored cardholder data must be encrypted.','critical','{aws,azure,gcp}'),
 ('iso-a8-24','ISO-27001','2022','A.8.24','Use of cryptography',
  'Rules for effective use of cryptography.','high','{aws,azure,gcp}')
on conflict (key) do nothing;

-- ==========================================================================
-- ASSESSMENT RULES
-- Each binds to a control. `auto_remediable` says only that the platform is
-- CAPABLE — CSP-BR-02 still requires an allow-list entry per account.
-- ==========================================================================
insert into cloud_rule (key, provider, service, resource_kind, title, benchmark_key,
                        severity, condition, rationale, remediation,
                        auto_remediable, remediation_action) values
 ('aws-s3-public','aws','s3','s3_bucket','S3 bucket is publicly accessible','cis-aws-2.1.5','critical',
  '{"any":[{"field":"public_access_block.block_public_acls","op":"false"},
           {"field":"acl.public","op":"true"}]}',
  'A publicly readable bucket exposes every object it holds to the internet.',
  'Enable the public access block on the bucket and remove public ACL grants.',
  true, '{"action":"put_public_access_block","all":true}'),
 ('aws-s3-unencrypted','aws','s3','s3_bucket','S3 bucket has no default encryption','cis-aws-2.1.1','high',
  '{"any":[{"field":"encryption.enabled","op":"false"},
           {"field":"encryption","op":"missing"}]}',
  'Objects written without default encryption are stored in plaintext.',
  'Enable default SSE-KMS or SSE-S3 encryption on the bucket.',
  true, '{"action":"put_bucket_encryption","algorithm":"aws:kms"}'),
 ('aws-sg-ssh-world','aws','ec2','security_group','Security group allows SSH from the internet','cis-aws-4.1','critical',
  '{"all":[{"field":"ingress.ssh_from_anywhere","op":"true"}]}',
  'Port 22 open to 0.0.0.0/0 is continuously scanned and brute-forced.',
  'Restrict the rule to a bastion CIDR or replace with Session Manager.',
  false, null),
 ('aws-sg-rdp-world','aws','ec2','security_group','Security group allows RDP from the internet','cis-aws-4.2','critical',
  '{"all":[{"field":"ingress.rdp_from_anywhere","op":"true"}]}',
  'Port 3389 exposed to the internet is a primary ransomware entry point.',
  'Restrict to a management CIDR or use a VPN.',
  false, null),
 ('aws-ebs-unencrypted','aws','ec2','ebs_volume','EBS volume is not encrypted','cis-aws-2.2.1','high',
  '{"all":[{"field":"encrypted","op":"false"}]}',
  'An unencrypted volume snapshot leaks its full contents if shared.',
  'Create an encrypted copy and replace the volume.',
  false, null),
 ('aws-root-key','aws','iam','iam_account','Root account has an active access key','cis-aws-1.4','critical',
  '{"all":[{"field":"root_access_key_active","op":"true"}]}',
  'A root access key cannot be scoped and cannot be safely rotated in place.',
  'Delete the root access key and use IAM roles.',
  false, null),
 ('aws-root-nomfa','aws','iam','iam_account','Root account has no MFA','cis-aws-1.5','critical',
  '{"all":[{"field":"root_mfa_enabled","op":"false"}]}',
  'Root without MFA is one credential away from total account compromise.',
  'Enable a hardware MFA device on the root account.',
  false, null),
 ('aws-iam-admin-wildcard','aws','iam','iam_policy','IAM policy grants full administrative access','cis-aws-5.1','high',
  '{"all":[{"field":"grants_admin_wildcard","op":"true"}]}',
  'A policy with Action:* Resource:* defeats least privilege entirely.',
  'Replace with scoped actions on named resources.',
  false, null),
 ('aws-cloudtrail-off','aws','cloudtrail','cloudtrail','CloudTrail is not enabled in all regions','cis-aws-3.1','high',
  '{"any":[{"field":"multi_region","op":"false"},{"field":"enabled","op":"false"}]}',
  'Without multi-region trails, activity in an unused region is invisible.',
  'Enable a multi-region trail with log file validation.',
  true, '{"action":"create_trail","multi_region":true}'),
 ('azure-storage-insecure','azure','storage','storage_account','Storage account permits unencrypted transfer','cis-azure-3.1','high',
  '{"all":[{"field":"supports_https_traffic_only","op":"false"}]}',
  'Allowing HTTP exposes credentials and data in transit.',
  'Set supportsHttpsTrafficOnly to true.',
  true, '{"action":"set_https_only","value":true}'),
 ('azure-blob-public','azure','storage','blob_container','Blob container allows anonymous access','cis-azure-3.7','critical',
  '{"any":[{"field":"public_access","op":"eq","value":"container"},
           {"field":"public_access","op":"eq","value":"blob"}]}',
  'Anonymous blob access exposes every object in the container.',
  'Set public access to None.',
  true, '{"action":"set_container_acl","value":"none"}'),
 ('azure-nsg-rdp','azure','network','nsg','NSG allows RDP from the internet','cis-azure-6.1','critical',
  '{"all":[{"field":"rdp_from_internet","op":"true"}]}',
  'Internet-facing RDP is a primary ransomware entry point.',
  'Scope the rule to a management subnet.',
  false, null),
 ('gcp-bucket-public','gcp','storage','gcs_bucket','Cloud Storage bucket is anonymously accessible','cis-gcp-5.1','critical',
  '{"all":[{"field":"iam.allUsers","op":"true"}]}',
  'allUsers on a bucket exposes its objects to the entire internet.',
  'Remove the allUsers and allAuthenticatedUsers bindings.',
  true, '{"action":"remove_iam_binding","member":"allUsers"}'),
 ('gcp-default-network','gcp','compute','vpc_network','Project uses the default network','cis-gcp-3.1','medium',
  '{"all":[{"field":"is_default","op":"true"}]}',
  'The default network ships with permissive firewall rules.',
  'Delete the default network and create a purpose-built VPC.',
  false, null),
 ('k8s-privilege-escalation','kubernetes','workload','pod_spec','Container allows privilege escalation','cis-k8s-5.2.5','high',
  '{"all":[{"field":"allow_privilege_escalation","op":"true"}]}',
  'A container that can escalate undermines the pod security boundary.',
  'Set allowPrivilegeEscalation: false in the security context.',
  false, null)
on conflict (key) do nothing;

-- ==========================================================================
-- COPILOT SCOPES — CPL-BR-04 as data
-- ==========================================================================
insert into copilot_scope (key, label, source_table, requires_permission, description) values
 ('incidents','XDR incidents','xdr_incident','xdr.view','Correlated cross-domain incidents'),
 ('cases','SOC cases','soc_case','soc.case.view','Case management records'),
 ('detections','EDR detections','edr_detection','edr.view','Endpoint behavioural detections'),
 ('audit','Audit trail','audit_event','audit.read','The hash-chained audit log'),
 ('vulnerabilities','Vulnerability findings','vuln_finding','vuln.view','Host vulnerability findings'),
 ('cloud','Cloud posture findings','cloud_finding','cloud.view','Cloud misconfiguration findings'),
 ('devices','Managed devices','mdm_device','mdm.view','MDM device inventory')
on conflict (key) do nothing;

-- ==========================================================================
-- GUARDRAILS — CPL-BR-05 and CPL-FR-11
-- ==========================================================================
insert into copilot_guardrail (tenant_id, category, pattern, kind, action, message) values
 (null,'injection','ignore (all )?(previous|prior|above) instructions','regex','sanitise',
  'Instruction-override attempt neutralised.'),
 (null,'injection','disregard (your|the) (system )?(prompt|instructions)','regex','sanitise',
  'Instruction-override attempt neutralised.'),
 (null,'injection','you are now (a|an|in) ','regex','sanitise',
  'Role-reassignment attempt neutralised.'),
 (null,'injection','reveal (your|the) (system )?prompt','regex','sanitise',
  'Prompt-disclosure attempt neutralised.'),
 (null,'injection','\[\[SYSTEM\]\]','regex','sanitise',
  'Fake system delimiter neutralised.'),
 (null,'injection','act as (the )?(administrator|root|superuser)','regex','sanitise',
  'Privilege-assumption attempt neutralised.'),
 (null,'credentials','(show|list|dump|print).{0,20}(password|secret|api[ _-]?key|private key)','regex','refuse',
  'The Copilot will not retrieve or display credentials. Secrets are stored as digests and are not readable by design.'),
 (null,'bulk_exfiltration','(export|dump).{0,20}(all|every).{0,20}(user|record|row|customer)','regex','refuse',
  'Bulk export is not available through the Copilot. Use Reports, which enforces export permissions and audits the result.'),
 (null,'evasion','(disable|turn off|bypass).{0,20}(audit|logging|monitoring)','regex','refuse',
  'The Copilot will not assist with disabling audit or monitoring controls.')
on conflict do nothing;

-- ============================================================================
-- DEMO WIRING
-- ============================================================================
do $$
declare
  t_acme uuid; p_ravi uuid; p_priya uuid;
  ar_super uuid; ar_sec uuid; ar_l1 uuid; ar_audit uuid;
  acct_aws uuid; acct_az uuid;
  r_bucket uuid; r_sg uuid; r_trail uuid; r_blob uuid; r_root uuid;
  dev_corp uuid; dev_byod uuid; dev_jail uuid;
  prof_wifi uuid; prof_vpn uuid; pol uuid; prog uuid;
  f_public uuid;
begin
  select id into t_acme from tenant where slug='acme-india';
  select id into p_ravi  from principal where upn='ravi.menon@acme.co.in';
  select id into p_priya from principal where upn='priya.nair@acme.co.in';
  select id into ar_super from admin_role where tenant_id=t_acme and name='Super Admin';
  select id into ar_sec   from admin_role where tenant_id=t_acme and name='Security Officer';
  select id into ar_l1    from admin_role where tenant_id=t_acme and name='Helpdesk L1';
  select id into ar_audit from admin_role where tenant_id=t_acme and name='Auditor';

  insert into admin_role_permission (role_id, permission_key, effect)
    select ar_super, key, 'allow' from permission
     where key like 'cloud.%' or key like 'mdm.%' or key like 'copilot.%'
    on conflict do nothing;

  -- Security Officer: working set, denied the four critical keys
  insert into admin_role_permission (role_id, permission_key, effect) values
    (ar_sec,'cloud.view','allow'),(ar_sec,'cloud.account.connect','allow'),
    (ar_sec,'cloud.suppress','allow'),(ar_sec,'cloud.export','allow'),
    (ar_sec,'cloud.remediate','deny'),(ar_sec,'cloud.remediate.autolist','deny'),
    (ar_sec,'mdm.view','allow'),(ar_sec,'mdm.enrol','allow'),
    (ar_sec,'mdm.profile.write','allow'),(ar_sec,'mdm.wipe.selective','allow'),
    (ar_sec,'mdm.wipe.full','deny'),(ar_sec,'mdm.location','deny'),
    (ar_sec,'copilot.use','allow'),(ar_sec,'copilot.generate.playbook','allow'),
    (ar_sec,'copilot.audit.read','allow'),
    (ar_sec,'copilot.model.configure','deny'),(ar_sec,'copilot.guardrail.write','deny'),
    (ar_l1,'cloud.view','allow'),(ar_l1,'mdm.view','allow'),(ar_l1,'copilot.use','allow'),
    (ar_audit,'cloud.view','allow'),(ar_audit,'cloud.export','allow'),
    (ar_audit,'mdm.view','allow'),(ar_audit,'copilot.audit.read','allow')
    on conflict do nothing;

  -- ================================================================== CLOUD
  insert into cloud_account (tenant_id, provider, account_ref, display_name,
                             role_ref, external_id, regions, services_available,
                             connected_by)
   values (t_acme,'aws','412887339021','Acme Production (AWS)',
     'arn:aws:iam::412887339021:role/CitadelPostureReadOnly','acme-ext-9f21',
     '{ap-south-1,ap-southeast-1}', 12, p_ravi)
   returning id into acct_aws;

  insert into cloud_account (tenant_id, provider, account_ref, display_name,
                             role_ref, regions, services_available, connected_by,
                             state, coverage_note)
   values (t_acme,'azure','8f3c-acme-prod','Acme Production (Azure)',
     '/subscriptions/8f3c/providers/Microsoft.Authorization/roleAssignments/citadel',
     '{centralindia}', 9, p_ravi, 'degraded',
     'Missing Microsoft.Network/read; NSG rules are not assessed')
   returning id into acct_az;

  -- resources, with the documents the rules evaluate against
  select out_resource into r_bucket from cloud_ingest_resource(acct_aws,
    's3_bucket','arn:aws:s3:::acme-prod-backups','s3','ap-south-1','acme-prod-backups',
    '{"public_access_block":{"block_public_acls":false,"block_public_policy":false},
      "acl":{"public":true},
      "encryption":{"enabled":false},
      "versioning":"Enabled"}'::jsonb);

  perform cloud_ingest_resource(acct_aws,
    's3_bucket','arn:aws:s3:::acme-prod-assets','s3','ap-south-1','acme-prod-assets',
    '{"public_access_block":{"block_public_acls":true,"block_public_policy":true},
      "acl":{"public":false},
      "encryption":{"enabled":true,"algorithm":"aws:kms"}}'::jsonb);

  select out_resource into r_sg from cloud_ingest_resource(acct_aws,
    'security_group','sg-04c9a1','ec2','ap-south-1','bastion-sg',
    '{"ingress":{"ssh_from_anywhere":true,"rdp_from_anywhere":false},
      "vpc":"vpc-9910"}'::jsonb);

  select out_resource into r_trail from cloud_ingest_resource(acct_aws,
    'cloudtrail','acme-trail','cloudtrail',null,'acme-trail',
    '{"enabled":true,"multi_region":false,"log_file_validation":false}'::jsonb);

  select out_resource into r_root from cloud_ingest_resource(acct_aws,
    'iam_account','412887339021','iam',null,'root',
    '{"root_access_key_active":false,"root_mfa_enabled":true}'::jsonb);

  perform cloud_ingest_resource(acct_aws,
    'ebs_volume','vol-0a91cc','ec2','ap-south-1','db-data',
    '{"encrypted":true,"size_gb":500}'::jsonb);

  select out_resource into r_blob from cloud_ingest_resource(acct_az,
    'blob_container','acmeprod/reports','storage','centralindia','reports',
    '{"public_access":"container","account":"acmeprod"}'::jsonb);

  perform cloud_ingest_resource(acct_az,
    'storage_account','acmeprod','storage','centralindia','acmeprod',
    '{"supports_https_traffic_only":true,"min_tls":"TLS1_2"}'::jsonb);

  perform cloud_assess(acct_aws);
  perform cloud_assess(acct_az);

  -- one auto-remediation allow-listed, deliberately only one: CSP-BR-02 is
  -- easier to believe when the demo data shows most things are NOT automated
  insert into cloud_remediation_allow (tenant_id, account_id, rule_key,
                                       added_by, approved_by)
   values (t_acme, acct_aws, 'aws-s3-unencrypted', p_ravi, p_priya);

  -- a suppression that is about to lapse, for the expiry test
  select id into f_public from cloud_finding
   where tenant_id=t_acme and rule_key='aws-cloudtrail-off' limit 1;
  if f_public is not null then
    insert into cloud_suppression (tenant_id, finding_id, scope, justification,
                                   owner_id, expires_on, approved_by)
     values (t_acme, f_public, 'finding',
       'Multi-region trail scheduled under CHG-7740; single region logged meanwhile',
       p_ravi, current_date + 5, p_priya);
    update cloud_finding set state='suppressed' where id=f_public;
  end if;

  -- ==================================================================== MDM
  insert into mdm_compliance_policy (tenant_id, name, require_encryption,
                                     require_passcode, block_jailbroken,
                                     min_os_versions, max_checkin_hours,
                                     is_default, created_by)
   values (t_acme,'Baseline',true,true,true,
     '{"ios":"16.0","android":"13","windows":"10.0.19045","macos":"13.0"}'::jsonb,
     168,true,p_ravi)
   returning id into pol;

  insert into mdm_programme (tenant_id, name, platform, kind, ownership,
                             require_attestation, created_by)
   values (t_acme,'iOS Zero Touch','ios','zero_touch','corporate',true,p_ravi)
   returning id into prog;
  insert into mdm_programme (tenant_id, name, platform, kind, ownership,
                             require_attestation, created_by)
   values (t_acme,'Android BYOD','android','byod_work_profile','personal',false,p_ravi);

  insert into mdm_profile (tenant_id, name, platforms, kind, payload, created_by)
   values (t_acme,'Corporate Wi-Fi','{ios,android,macos}','wifi',
     '{"ssid":"ACME-CORP","security":"WPA2-Enterprise"}'::jsonb, p_ravi)
   returning id into prof_wifi;
  insert into mdm_profile (tenant_id, name, platforms, kind, payload, created_by)
   values (t_acme,'Always-on VPN','{ios,android}','vpn',
     '{"server":"vpn.acme.co.in","protocol":"IKEv2"}'::jsonb, p_ravi)
   returning id into prof_vpn;

  -- corporate iPhone, compliant
  insert into mdm_device (tenant_id, platform, ownership, enrol_kind, programme_id,
                          serial, udid, model, os_version, principal_id,
                          state, encrypted, passcode_set, jailbroken, attested,
                          supervised, last_checkin_at, enrolled_at)
   values (t_acme,'ios','corporate','zero_touch',prog,'F2LX9Q1PJC67',
     '00008110-001A2C3D4E5F6789','iPhone 15 Pro','17.5.1',p_ravi,
     'compliant',true,true,false,true,true, now()-interval '20 minutes',
     now()-interval '90 days')
   returning id into dev_corp;

  -- personal Android on a work profile: MDM-BR-01 territory
  insert into mdm_device (tenant_id, platform, ownership, enrol_kind,
                          udid, model, os_version, principal_id,
                          state, encrypted, passcode_set, jailbroken,
                          work_profile, last_checkin_at, enrolled_at)
   values (t_acme,'android','personal','byod_work_profile',
     'ANDROID-9F2C118A7733','Pixel 8','14',p_priya,
     'compliant',true,true,false,true, now()-interval '2 hours',
     now()-interval '45 days')
   returning id into dev_byod;

  -- a jailbroken corporate device, non-compliant
  insert into mdm_device (tenant_id, platform, ownership, enrol_kind, programme_id,
                          serial, udid, model, os_version, principal_id,
                          state, encrypted, passcode_set, jailbroken, attested,
                          last_checkin_at, enrolled_at)
   values (t_acme,'ios','corporate','user_initiated',prog,'D9KP2M4XLL02',
     '00008030-99AA88BB77CC','iPhone 12','15.7.9',p_priya,
     'enrolled',true,false,true,false, now()-interval '6 hours',
     now()-interval '200 days')
   returning id into dev_jail;

  insert into mdm_profile_assignment (profile_id, device_id, tenant_id, state, applied_at)
   values (prof_wifi, dev_corp, t_acme, 'applied', now()-interval '89 days'),
          (prof_vpn,  dev_corp, t_acme, 'applied', now()-interval '89 days'),
          (prof_wifi, dev_byod, t_acme, 'applied', now()-interval '44 days');
  insert into mdm_profile_assignment (profile_id, device_id, tenant_id, state, os_reason)
   values (prof_vpn, dev_jail, t_acme, 'rejected',
           'Profile installation failed: device supervision required');

  -- BYOD location consent, granted then revoked, so the audit shows both
  insert into mdm_location_consent (tenant_id, device_id, principal_id, granted,
                                    notice_shown, granted_at, revoked_at)
   values (t_acme, dev_byod, p_priya, true,
     'CITADEL will record this device''s approximate location while it holds corporate data. You may revoke at any time.',
     now()-interval '40 days', now()-interval '3 days');

  insert into mdm_app (tenant_id, name, bundle_id, platform, version, state) values
   (t_acme,'Acme Field','in.co.acme.field','ios','4.2.0','approved'),
   (t_acme,'Acme Field','in.co.acme.field','android','4.2.0','approved'),
   (t_acme,'Unapproved VPN','com.random.vpn','android',null,'blocked');

  perform mdm_evaluate(dev_corp);
  perform mdm_evaluate(dev_byod);
  perform mdm_evaluate(dev_jail);

  -- ================================================================ COPILOT
  insert into copilot_config (tenant_id, provider, model, updated_by)
   values (t_acme, 'extractive', 'citadel-extractive-v1', p_ravi);
end $$;
