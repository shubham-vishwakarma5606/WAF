import { MODULES, PILLARS, permissionCatalogue, apiCatalogue } from './modules.mjs';
import { write, doc, table, bullets, numbered } from './lib.mjs';

/* Additional depth for volumes that were thin relative to their scope. */

export function expandVol3() {
  write('02_Architecture/06-service-catalog.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'Service Catalog',
    owner: 'Platform Architecture',
    body: `
Each service below is documented with its interface, data ownership, dependencies and
failure behaviour. A service is not production-ready until every row here is filled in.

${['core-identity','core-policy','core-audit','core-licence','svc-access','svc-endpoint',
   'svc-detect','svc-siem','svc-respond','svc-posture','svc-device','svc-network',
   'svc-ai','svc-report','svc-agent'].map(svc => {
  const meta = {
    'core-identity': ['Identity graph, RBAC, MFA, elevation', 'principal, access_role, admin_role, permission, mfa_enrollment', 'None', 'Fail closed — deny all authorization'],
    'core-policy': ['Effective config resolution with provenance', 'setting_definition, setting_binding, history, snapshot', 'core-identity', 'Serve last known-good cached policy'],
    'core-audit': ['Hash-chained event ledger', 'audit_event, audit_anchor, retention_policy', 'None', 'Spool locally, never drop'],
    'core-licence': ['Entitlement, seats, activation', 'license, license_activation, license_usage', 'None', 'Fail open — never lock a customer out'],
    'svc-access': ['Session brokering, application publishing', 'session, host, host_pool, application, local_user', 'core-*', 'Refuse new sessions; existing continue'],
    'svc-endpoint': ['Agent protection, AV, device control', 'endpoint telemetry, quarantine, exclusions', 'core-*, svc-agent', 'Agents enforce locally'],
    'svc-detect': ['EDR, XDR, threat intelligence', 'detections, incidents, indicators, baselines', 'core-*, svc-siem', 'Buffer signals; correlate on recovery'],
    'svc-siem': ['Log ingestion, search, correlation', 'ClickHouse indices, parsers, sources', 'core-audit', 'Buffer at collector; never drop'],
    'svc-respond': ['SOAR playbooks, SOC cases', 'playbooks, executions, cases, approvals', 'core-*, svc-detect', 'Halt executions; preserve state'],
    'svc-posture': ['Patch, vulnerability, cloud posture', 'patches, findings, cloud accounts', 'core-*, svc-agent', 'Assessment pauses; last state retained'],
    'svc-device': ['MDM enrolment, profiles, compliance', 'devices, profiles, compliance policies', 'core-identity', 'Queue commands for delivery'],
    'svc-network': ['Browser, web control, WAF', 'categories, rules, activity', 'core-policy', 'Enforce last known-good policy'],
    'svc-ai': ['Copilot, LLM gateway, guardrails', 'prompts, responses, embeddings', 'core-identity, all read paths', 'Refuse — never silently switch provider'],
    'svc-report': ['Reports and dashboards', 'templates, schedules, generated reports', 'Read replicas of all', 'Serve cached; mark stale'],
    'svc-agent': ['Enrolment, jobs, telemetry intake', 'host, provisioning_job, telemetry buffer', 'core-*', 'Agents spool and retry']
  }[svc];
  return `
### \`${svc}\`

${table(['Attribute', 'Value'], [
['Responsibility', meta[0]],
['Owns', meta[1]],
['Depends on', meta[2]],
['Failure behaviour', meta[3]],
['Scaling', svc.startsWith('core') ? 'Horizontal, stateless where possible' : 'Horizontal'],
['Datastore', svc === 'svc-siem' ? 'ClickHouse + OpenSearch' : svc === 'svc-detect' ? 'ClickHouse + PostgreSQL' : 'PostgreSQL']
])}
`;
}).join('\n')}

## Dependency graph rules

${bullets([
'A service may depend on core services freely',
'A service may not depend on another module service synchronously — use events',
'No cycles; the dependency graph is a DAG, checked in CI',
'core-audit depends on nothing — everything depends on it'
])}
`}));

  write('02_Architecture/07-integration-patterns.md', doc({
    vol: 'Volume 3 — Software Requirements Specification',
    title: 'Integration Patterns',
    owner: 'Platform Architecture',
    body: `
## Inbound integrations

${table(['Integration', 'Protocol', 'Auth', 'Direction'], [
['Active Directory', 'LDAP/LDAPS', 'Service account or Kerberos', 'Read'],
['Entra ID', 'Graph API + OIDC', 'App registration', 'Read + auth'],
['Okta', 'SCIM + OIDC', 'API token', 'Read + auth'],
['Generic SAML', 'SAML 2.0', 'Certificate', 'Auth'],
['Syslog sources', 'Syslog over TLS', 'Per-source credential', 'Ingest'],
['Cloud audit logs', 'Provider API', 'Assumed role', 'Ingest'],
['Threat feeds', 'STIX/TAXII, HTTPS', 'API key', 'Ingest'],
['RMM platforms', 'REST webhook', 'HMAC', 'Bidirectional']
])}

## Outbound integrations

${table(['Target', 'Protocol', 'Content', 'Guarantee'], [
['Splunk', 'HTTP Event Collector', 'Audit and detection events', 'At-least-once'],
['Microsoft Sentinel', 'Data Collection Endpoint', 'Audit and detection events', 'At-least-once'],
['Generic SIEM', 'Syslog CEF', 'Audit events', 'At-least-once'],
['Elastic', 'Bulk API', 'Audit and telemetry', 'At-least-once'],
['PagerDuty', 'Events API v2', 'Critical alerts', 'At-least-once'],
['Slack / Teams', 'Incoming webhook', 'Notifications', 'Best effort'],
['ServiceNow', 'Table API', 'Incident creation', 'At-least-once'],
['Jira', 'REST API', 'Issue creation', 'At-least-once'],
['Customer webhook', 'HTTPS POST', 'Subscribed events', 'At-least-once with replay']
])}

## Webhook contract

${table(['Property', 'Value'], [
['Method', 'POST'],
['Content type', 'application/json'],
['Signature header', 'X-Citadel-Signature: sha256=<hmac>'],
['Timestamp header', 'X-Citadel-Timestamp (reject if skew > 5 min)'],
['Delivery ID', 'X-Citadel-Delivery (idempotency key for the receiver)'],
['Timeout', '10 seconds'],
['Retry', '0s, 30s, 2m, 10m, 1h, 6h then dead-letter'],
['Success', 'Any 2xx'],
['Replay', 'POST /v1/webhooks/{id}/replay?from={deliveryId}']
])}

## Connector framework

Third-party signal sources plug in through a connector interface rather than bespoke code:

${numbered([
'**Declare** the source schema and authentication method',
'**Map** source fields to the common information model',
'**Validate** with sample data through the parser test harness',
'**Deploy** with health monitoring and parse-failure tracking',
'**Monitor** — a connector with a rising failure rate raises an alert'
])}

## Idempotency

Every mutation accepts \`Idempotency-Key\`. The platform stores the key and its response
for 24 hours; a repeat with the same key returns the original response without re-executing.

This matters most for agents on unreliable networks: a job result reported twice must not
create two audit events.
`}));
}

export function expandVol7() {
  const ops = apiCatalogue();
  write('05_APIs/02-api-guides.md', doc({
    vol: 'Volume 7 — API Documentation',
    title: 'API Integration Guides',
    owner: 'Developer Relations',
    body: `
## Getting started

${numbered([
'Create a personal access token: Console → Settings → API → New token',
'Note your tenant UUID from the same page',
'Test connectivity against `/health`',
'Make your first authenticated call to `/v1/me/permissions`',
'Explore the OpenAPI specification or import the Postman collection'
])}

\`\`\`bash
export CITADEL_TOKEN="ctdl_pat_..."
export CITADEL_TENANT="..."

curl -s https://api.citadel.io/v1/me/permissions \\
  -H "Authorization: Bearer $CITADEL_TOKEN" \\
  -H "X-Tenant-Id: $CITADEL_TENANT" | jq
\`\`\`

## Guide: prove what policy applied to a user last March

The question every auditor asks, answered in one call.

\`\`\`bash
curl -s "https://api.citadel.io/v1/policy/as-of?at=2026-03-14T10:00:00Z" \\
  -H "Authorization: Bearer $CITADEL_TOKEN" \\
  -H "X-Tenant-Id: $CITADEL_TENANT" | jq '.bindings[] |
    select(.setting_key=="dlp.file_download")'
\`\`\`

For a specific person's *effective* value including the provenance chain:

\`\`\`bash
curl -s "https://api.citadel.io/v1/settings/effective?principal=$PRINCIPAL" \\
  -H "Authorization: Bearer $CITADEL_TOKEN" \\
  -H "X-Tenant-Id: $CITADEL_TENANT" \\
  | jq '.settings["dlp.file_download"]'
\`\`\`

## Guide: test a policy change before committing it

\`\`\`bash
curl -s -X POST https://api.citadel.io/v1/settings/simulate \\
  -H "Authorization: Bearer $CITADEL_TOKEN" \\
  -H "X-Tenant-Id: $CITADEL_TENANT" \\
  -H "Content-Type: application/json" \\
  -d '{
    "principal": "'$PRINCIPAL'",
    "context": { "country": "AE" },
    "proposed_changes": [{
      "setting_key": "security.allowed_countries",
      "scope_kind": "access_role",
      "scope_id": "'$ROLE_ID'",
      "value": ["IN"]
    }]
  }' | jq
\`\`\`

Read \`impact.active_sessions_that_would_break\` before you commit. Three disconnected
users at 3pm is better discovered here.

## Guide: provision a local account on any platform

The same request works for Windows, Linux and macOS — the platform renders the correct
commands from the target host's OS.

\`\`\`bash
curl -s -X POST https://api.citadel.io/v1/local-users \\
  -H "Authorization: Bearer $CITADEL_TOKEN" \\
  -H "X-Tenant-Id: $CITADEL_TENANT" \\
  -H "Idempotency-Key: $(uuidgen)" \\
  -H "Content-Type: application/json" \\
  -d '{
    "username": "svc_pipeline",
    "full_name": "Build Pipeline Service",
    "host": "LNX-BUILD-01",
    "access_role": "Contractors",
    "expires_on": "2026-12-31",
    "mfa_required": true
  }' | jq '.users[0].plan'
\`\`\`

To preview the commands without creating anything:

\`\`\`bash
curl -s -X POST https://api.citadel.io/v1/local-users/plan \\
  -H "Authorization: Bearer $CITADEL_TOKEN" \\
  -H "X-Tenant-Id: $CITADEL_TENANT" \\
  -d '{"os":"macos","operation":"create_user","username":"ci_runner"}' | jq
\`\`\`

## Guide: handle a 202 approval response

Critical permissions do not execute inline.

\`\`\`bash
RESP=$(curl -s -w '\\n%{http_code}' -X POST https://api.citadel.io/v1/local-users \\
  -H "Authorization: Bearer $CITADEL_TOKEN" -H "X-Tenant-Id: $CITADEL_TENANT" \\
  -d '{"username":"admin_svc","host":"SRV-01","primary_group":"Administrators",
       "justification":"break-glass service account per CHG-1234"}')

CODE=$(echo "$RESP" | tail -1)
if [ "$CODE" = "202" ]; then
  echo "Queued for approval:"
  echo "$RESP" | head -n -1 | jq '.queued_for_approval.id'
fi
\`\`\`

**You cannot approve your own request.** A different principal must call
\`POST /v1/approvals/{id}/approve\`.

## Guide: verify the audit chain

\`\`\`bash
curl -s https://api.citadel.io/v1/audit/verify \\
  -H "Authorization: Bearer $CITADEL_TOKEN" \\
  -H "X-Tenant-Id: $CITADEL_TENANT" | jq
# { "ok": true, "checked": 8847213, "broken_at": null }
\`\`\`

If \`ok\` is false, stop and escalate. Do not remediate before preserving evidence.

## Guide: stream live sessions

\`\`\`javascript
const es = new EventSource(
  'https://api.citadel.io/v1/stream/sessions',
  { headers: { Authorization: \`Bearer \${token}\`, 'X-Tenant-Id': tenant } }
);
es.addEventListener('session.metrics', e => {
  const m = JSON.parse(e.data);
  console.log(m.session_id, m.rtt_ms, m.dex_score);
});
\`\`\`

## Guide: policy as code with Terraform

\`\`\`hcl
terraform {
  required_providers {
    citadel = { source = "citadel-io/citadel", version = "~> 1.3" }
  }
}

provider "citadel" {
  api_url   = "https://api.citadel.io/v1"
  token     = var.citadel_token
  tenant_id = var.tenant_id
}

resource "citadel_access_role" "contractors" {
  name     = "Contractors"
  parent   = "Base-User"
  priority = 200

  settings = {
    "session.idle_timeout_min"      = 10
    "session.max_concurrent"        = 1
    "security.trusted_devices_only" = true
    "dlp.file_download"             = false
    "linux.allow_sudo"              = false
  }

  dynamic_rule {
    all { attr = "employee_type"  op = "eq"  value = "contractor" }
  }
}

resource "citadel_setting_binding" "no_drives" {
  setting_key = "redirect.drives"
  scope_kind  = "system"
  value       = false
  locked      = true
  reason      = "estate-wide prohibition, ISO 27001 A.8.3"
}
\`\`\`

## Pagination

\`\`\`bash
CURSOR=""
while :; do
  R=$(curl -s "https://api.citadel.io/v1/sessions?limit=100&cursor=$CURSOR" \\
      -H "Authorization: Bearer $CITADEL_TOKEN" -H "X-Tenant-Id: $CITADEL_TENANT")
  echo "$R" | jq -r '.data[].session_id'
  CURSOR=$(echo "$R" | jq -r '.next_cursor // empty')
  [ -z "$CURSOR" ] && break
done
\`\`\`

## Rate limit handling

\`\`\`python
import time, requests

def call(method, url, **kw):
    for attempt in range(5):
        r = requests.request(method, url, **kw)
        if r.status_code != 429:
            return r
        wait = int(r.headers.get('Retry-After', 2 ** attempt))
        time.sleep(wait)
    raise RuntimeError('rate limited after 5 attempts')
\`\`\`

## Common mistakes

${table(['Mistake', 'Symptom', 'Fix'], [
['Missing X-Tenant-Id', '401 or empty results', 'Always send the header'],
['Reusing an Idempotency-Key', 'Original response returned, no action taken', 'Generate a fresh UUID per logical operation'],
['Treating 202 as an error', 'Automation appears to fail on critical actions', 'Handle 202 as "queued", poll the approval'],
['Offset pagination', 'Duplicate or missing rows under concurrent writes', 'Use the cursor'],
['Polling instead of streaming', 'Rate limits, stale data', 'Use SSE for live views'],
['Ignoring the provenance chain', 'Confusion about why a value applies', 'Read the chain before raising a ticket']
])}
`}));
}

export function expandVol8() {
  write('09_Security/02-compliance-mapping.md', doc({
    vol: 'Volume 8 — Security Architecture',
    title: 'Compliance Control Mapping',
    owner: 'Security & Compliance',
    body: `
## Purpose

Maps platform capabilities to the control frameworks customers are audited against. This
is the document a customer's auditor reads.

## ISO/IEC 27001:2022 Annex A

${table(['Control', 'Title', 'How CITADEL supports it'], [
['A.5.15', 'Access control', 'Two-axis RBAC with per-identity policy resolution and provenance'],
['A.5.16', 'Identity management', 'Directory integration, lifecycle, service account ownership'],
['A.5.17', 'Authentication information', 'MFA, passwordless, vaulted credentials never shown to users'],
['A.5.18', 'Access rights', 'Access review campaigns with escalation on overdue'],
['A.8.2', 'Privileged access rights', 'JIT elevation only; zero standing privilege by default'],
['A.8.3', 'Information access restriction', 'Locked policy bindings; DLP; device control'],
['A.8.5', 'Secure authentication', 'FIDO2, TOTP, continuous risk re-evaluation'],
['A.8.7', 'Protection against malware', 'AI antivirus with signature, ML and behavioural engines'],
['A.8.8', 'Management of technical vulnerabilities', 'Vulnerability management with risk-based prioritisation'],
['A.8.9', 'Configuration management', 'Policy versioning, snapshots, point-in-time reconstruction'],
['A.8.12', 'Data leakage prevention', 'Clipboard, file transfer, device and web controls with watermarking'],
['A.8.15', 'Logging', 'Hash-chained append-only audit of every mutation'],
['A.8.16', 'Monitoring activities', 'EDR, XDR, SIEM, continuous risk scoring'],
['A.8.20', 'Networks security', 'Web control, WAF, geo restriction'],
['A.8.23', 'Web filtering', 'Category filtering on and off network'],
['A.8.24', 'Use of cryptography', 'TLS 1.3, AES-256-GCM, KMS-managed keys'],
['A.8.28', 'Secure coding', 'SAST, dependency scanning, signed commits, two-person review']
])}

## SOC 2 Trust Services Criteria

${table(['Criterion', 'Requirement', 'Evidence CITADEL produces'], [
['CC6.1', 'Logical access controls', 'Permission catalogue with enforcement audit'],
['CC6.2', 'Registration and authorization', 'Access review campaigns, approval records'],
['CC6.3', 'Role-based access', 'Two-axis RBAC export with effective role derivation'],
['CC6.6', 'Boundary protection', 'Geo restriction, device trust, network policy'],
['CC6.7', 'Data transmission', 'TLS configuration report'],
['CC6.8', 'Malicious software prevention', 'Protection coverage and detection reports'],
['CC7.1', 'Vulnerability detection', 'Vulnerability register with SLA attainment'],
['CC7.2', 'Monitoring for anomalies', 'Detection and incident reports'],
['CC7.3', 'Security incident evaluation', 'Incident records with disposition'],
['CC7.4', 'Incident response', 'SOAR execution audit, SOC case records'],
['CC8.1', 'Change management', 'Policy version history with before and after']
])}

## PCI-DSS v4.0

${table(['Requirement', 'Control', 'Support'], [
['7.2', 'Least privilege access', 'RBAC with scoped delegation'],
['8.3', 'Strong authentication', 'MFA enforcement with coverage reporting'],
['8.6', 'Application and system accounts', 'Local account register with rotation compliance'],
['10.2', 'Audit logs', 'Every mutation audited with actor, target and outcome'],
['10.3', 'Log protection', 'Hash chain and append-only enforcement'],
['10.5', 'Log retention', 'Contractual retention with legal hold'],
['11.3', 'Vulnerability scanning', 'Continuous assessment with evidence'],
['12.10', 'Incident response', 'SOC case management with SLA']
])}

## India DPDP Act 2023

${table(['Obligation', 'Section', 'Support'], [
['Purpose limitation', '§4', 'Data classification and access policy per purpose'],
['Data minimisation', '§8(1)', 'Configurable telemetry scope; content not collected by default'],
['Security safeguards', '§8(5)', 'Encryption, access control, monitoring — full stack'],
['Breach notification', '§8(6)', 'Detection with timestamped audit trail supporting notification timelines'],
['Data principal rights', '§11-14', 'Access, correction and erasure workflows with pseudonymisation'],
['Consent records', '§6', 'Audited consent for location tracking and sample submission'],
['Data localisation', '§16', 'India region deployment with data residency guarantee']
])}

## GDPR

${table(['Article', 'Requirement', 'Support'], [
['Art. 5', 'Principles', 'Purpose limitation, minimisation, integrity by design'],
['Art. 15', 'Right of access', 'Per-subject data export'],
['Art. 17', 'Right to erasure', 'Pseudonymisation preserving audit chain integrity'],
['Art. 25', 'Data protection by design', 'RLS isolation, least privilege, encryption by default'],
['Art. 30', 'Records of processing', 'Automated processing record from the audit ledger'],
['Art. 32', 'Security of processing', 'Full control stack with evidence'],
['Art. 33', 'Breach notification', 'Detection timestamps supporting the 72-hour obligation'],
['Art. 35', 'Impact assessment', 'Data flow documentation and processing inventory']
])}

## The erasure problem

GDPR Article 17 and DPDP §12 require erasure. A hash-chained audit log cannot delete rows
without breaking verification. Our resolution:

${numbered([
'Personal identifiers in audit events reference a **pseudonym**, not plaintext',
'The pseudonym-to-identity map is a separate, deletable table',
'Erasure deletes the map entry, rendering historical events non-attributable',
'The hash chain remains intact because hashes cover the pseudonym reference',
'The event record of *what happened* survives, which regulators require for security logs'
])}

This satisfies both obligations — erasure of personal data, retention of security
evidence — which are otherwise in direct tension.
`}));
}

export function expandVol10() {
  write('10_DevOps/02-deployment-runbook.md', doc({
    vol: 'Volume 10 — DevOps Architecture',
    title: 'Deployment Reference',
    owner: 'Platform Engineering',
    body: `
## Helm chart structure

\`\`\`
citadel/
├── Chart.yaml
├── values.yaml                 # defaults
├── values-production.yaml
├── values-dedicated.yaml       # single-tenant
├── values-onprem.yaml          # air-gap capable
└── templates/
    ├── core/                   # identity, policy, audit, licence
    ├── services/               # module services
    ├── gateway/
    ├── ingress/
    ├── networkpolicy/          # default deny, explicit allow
    ├── rbac/
    ├── hpa/
    ├── pdb/
    └── monitoring/
\`\`\`

## Key values

${table(['Value', 'Default', 'Notes'], [
['`global.region`', '`ap-south-1`', 'Determines data residency'],
['`global.tier`', '`shared`', '`shared`, `dedicated` or `onprem`'],
['`core.replicas`', '3', 'Minimum for quorum'],
['`postgres.mode`', '`managed`', '`managed` or `operator`'],
['`clickhouse.shards`', '2', 'Scale with telemetry volume'],
['`kafka.partitions`', '24', 'Partition by tenant hash'],
['`ai.provider`', '`cloud`', '`cloud`, `private` or `onprem`'],
['`agent.updateRing`', '`broad`', 'Controls which ring this cluster serves']
])}

## Terraform module layout

\`\`\`
infra/
├── modules/
│   ├── network/         # VPC, subnets, security groups
│   ├── kubernetes/      # cluster, node groups
│   ├── database/        # PostgreSQL with PITR
│   ├── clickhouse/      # telemetry cluster
│   ├── kafka/           # event bus
│   ├── storage/         # S3 with Object Lock
│   ├── kms/             # key management
│   └── observability/   # Prometheus, Grafana, OpenSearch
└── environments/
    ├── dev/  staging/  production/  dr/
\`\`\`

## Pre-deployment checklist

${numbered([
'Staging validation passed the full test suite',
'Database migrations reviewed and confirmed backward-compatible',
'Rollback path documented and tested in staging',
'Feature flags configured for any behavioural change',
'Runbook updated if operational behaviour changed',
'On-call notified of the deployment window',
'Error budget has headroom for the risk'
])}

## Canary observation

During the 30-minute canary window, watch:

${table(['Signal', 'Abort threshold'], [
['Error rate', '> 0.5% or 2× baseline'],
['p95 latency', '> 1.2× baseline'],
['Audit write failures', 'Any'],
['Permission check failures', 'Any increase'],
['Agent disconnect rate', '> 0.1%'],
['Memory growth', '> 10% over baseline in 30 min']
])}

Any abort threshold triggers automatic rollback without human intervention.

## Database migration safety

${bullets([
'**Forward-only.** No down migrations; a bad migration is fixed by a new migration.',
'**Backward-compatible for one version.** The previous application version must still run against the new schema.',
'**Additive first.** Add a column, backfill, switch reads, then drop the old column — across three releases.',
'**Never lock a large table.** Use `CREATE INDEX CONCURRENTLY`; batch backfills.',
'**Test against a production-sized dataset** in staging before shipping.'
])}

## Air-gapped deployment

For Ultimate tenants requiring no external connectivity:

${numbered([
'Bundle images, Helm charts and Terraform into a signed archive',
'Transfer via approved physical media',
'Verify signatures before load',
'Load into the customer registry',
'Deploy with `values-onprem.yaml`',
'Configure the on-premises AI model',
'Content updates (signatures, intelligence) delivered as signed bundles on the customer schedule'
])}

Air-gapped deployments accept: no cloud reputation lookup, no cross-tenant herd immunity,
and content freshness limited by the transfer cadence. We document these trade-offs
explicitly rather than implying parity.
`}));
}

export function expandVol11() {
  write('11_Testing/02-test-cases.md', doc({
    vol: 'Volume 11 — Testing Documentation',
    title: 'Test Case Reference',
    owner: 'Quality Engineering',
    body: `
## Critical path test cases

These verify the platform's central claims. If any fails, the release is blocked
regardless of other results.

### Tenant isolation

${table(['ID', 'Case', 'Expected'], [
['TI-01', 'Query hosts with tenant A context', 'Returns only tenant A hosts'],
['TI-02', 'Switch X-Tenant-Id header to tenant B', 'Returns zero tenant A rows'],
['TI-03', 'Attempt direct row access by known tenant B UUID', 'Not found, not forbidden — the row is unreachable'],
['TI-04', 'Service role query without tenant context', 'Returns all — expected for internal jobs only'],
['TI-05', 'Child table access across tenants', 'Blocked by parent EXISTS policy'],
['TI-06', 'Insert with mismatched tenant_id', 'Rejected by WITH CHECK']
])}

### Audit integrity

${table(['ID', 'Case', 'Expected'], [
['AI-01', 'Append 100 events', 'Sequence numbers gapless 1..100'],
['AI-02', 'Verify chain', 'ok: true, checked: 100'],
['AI-03', 'UPDATE an audit event', 'Refused with insufficient_privilege'],
['AI-04', 'DELETE an audit event', 'Refused with insufficient_privilege'],
['AI-05', 'Genesis event prev_hash', 'Sixty-four zeroes'],
['AI-06', 'Each prev_hash equals prior hash', 'True for all events'],
['AI-07', 'Concurrent appends from 10 threads', 'No duplicate sequence numbers'],
['AI-08', 'Permission denial during a 403', 'Event persists despite transaction rollback']
])}

### Separation of duties

${table(['ID', 'Case', 'Expected'], [
['SD-01', 'Approve own request', 'Rejected by CHECK constraint'],
['SD-02', 'Approve another principal request', 'Accepted'],
['SD-03', 'Security Officer requests rbac.delegate', 'Denied — explicit deny beats allow'],
['SD-04', 'Auditor attempts audit.retention change', 'Denied'],
['SD-05', 'Critical permission via API', 'Returns 202, not 200; no state change'],
['SD-06', 'Local user into Administrators group', 'Returns 202; account not created']
])}

### Policy resolution

${table(['ID', 'Case', 'Expected'], [
['PR-01', 'Role value tighter than system', 'Role wins under most_restrictive'],
['PR-02', 'Role value looser than system', 'System wins under most_restrictive'],
['PR-03', 'Locked system binding, role override attempt', 'System value applies'],
['PR-04', 'Intersection of country lists', 'Narrowest set applies'],
['PR-05', 'Unbound setting', 'Catalogue default with scope "default"'],
['PR-06', 'Provenance chain length', 'Equals the number of candidate bindings'],
['PR-07', 'Exactly one chain entry applied', 'True for every setting'],
['PR-08', 'Linux-scoped setting queried for Windows', 'Absent from the result'],
['PR-09', 'Simulation rolls back', 'Real config unchanged after simulate']
])}

### Cross-platform provisioning

${table(['ID', 'Case', 'Expected'], [
['CP-01', 'Windows create_user plan', 'Contains New-LocalUser and Add-LocalGroupMember'],
['CP-02', 'Linux create_user plan', 'Contains useradd, chpasswd, chage'],
['CP-03', 'macOS create_user plan', 'Contains dscl, createhomedir, dseditgroup'],
['CP-04', 'All 8 operations × 3 platforms', '24 plans, each with at least one step'],
['CP-05', 'OS inferred from target host', 'Plan matches host os_family, not a request parameter'],
['CP-06', 'Password never in response', 'Response contains vault_ref, not plaintext'],
['CP-07', 'Agent executes and reports', 'Job succeeded; local_user transitions pending → enabled']
])}

### Threat fusion

${table(['ID', 'Case', 'Expected'], [
['TF-01', 'Signature 94, others 0', 'Fused 94 — signature stands alone'],
['TF-02', 'Reputation 100, others 0', 'Fused 100 — decisive floor applies'],
['TF-03', 'Reputation 74, others 0', 'Fused 16 — below the decisive floor, weighted only'],
['TF-04', 'Behavioural 84, reputation 91', 'Fused ≥ 70 — triggers terminate'],
['TF-05', 'All zero', 'Fused 0, action none'],
['TF-06', 'All 100', 'Fused 100, saturated'],
['TF-07', 'CIDR containment for /24', 'Matches any address in range']
])}

## Test data management

${table(['Environment', 'Data source', 'Refresh', 'PII'], [
['Local', 'Seeded synthetic', 'On demand', 'None'],
['CI', 'Fresh in-process Postgres per run', 'Every run', 'None'],
['Staging', 'Anonymised production shape', 'Weekly', 'Pseudonymised'],
['Load', 'Generated at scale', 'Per test', 'None']
])}

Production data is never copied to a lower environment. Staging uses generated data with
production-like cardinality and distribution.

## Regression suite composition

${table(['Category', 'Cases', 'Runtime'], [
['Tenant isolation', 6, '4 s'],
['Audit integrity', 8, '9 s'],
['Separation of duties', 6, '5 s'],
['Policy resolution', 9, '11 s'],
['Cross-platform', 7, '14 s'],
['Threat fusion', 7, '3 s'],
['Licensing', 8, '6 s'],
['API contract', 128, '38 s'],
['Agent lifecycle', 32, '8 s'],
['**Total**', '**248**', '**~25 s**']
])}

A 25-second full suite is deliberate. A suite slow enough to skip is a suite that gets
skipped.
`}));
}

export function expandVol13() {
  write('14_User_Guides/partner/02-oem-distributor.md', doc({
    vol: 'Volume 13 — Partner Documentation',
    title: 'OEM & Distributor Guide',
    owner: 'Business Development',
    body: `
## OEM integration

### Technical onboarding

${numbered([
'Receive a partner tenant with child-tenant provisioning rights',
'Configure your JWKS endpoint so we can validate your tokens',
'Register your branding: name, colours, logo, domain',
'Request rebranded agent binaries with your code-signing certificate',
'Integrate against the headless API — no console dependency',
'Complete the certification review: security, load, support runbook',
'Phased launch with joint monitoring'
])}

### Headless operation

Every capability is available without the CITADEL console. Your product calls the API and
renders its own interface.

${table(['Concern', 'How'], [
['Authentication', 'You issue tokens; we validate against your JWKS'],
['Tenant creation', 'POST /v1/tenants with your partner tenant as parent'],
['Branding', 'Set at tenant creation; inherited by all descendants'],
['Agent identity', 'Rebuilt binaries carry your metadata and signature'],
['Notifications', 'Route to your webhook; we send nothing directly to end users'],
['Support escalation', 'Dedicated channel with 4-hour response for production']
])}

### White-label completeness

${table(['Surface', 'Rebrandable'], [
['API response headers', 'Yes — no platform identifiers'],
['Error messages', 'Yes — no product name'],
['Agent service name', 'Yes'],
['Agent process name', 'Yes'],
['Certificate subject', 'Yours'],
['Report PDF metadata', 'Yes'],
['Email sender and templates', 'Yes'],
['Documentation portal', 'Yes'],
['Security advisories', 'Yours, with our content']
])}

### Royalty reporting

${bullets([
'Monthly usage report generated automatically on the first business day',
'Peak concurrent units per calendar month is the billable measure',
'Self-service reconciliation in the partner portal',
'Disputes raised within 30 days; we default to your figure while investigating'
])}

## Distributor model

### Role

Distributors sell to resellers and MSPs within a territory, providing tier-1 support and
local commercial presence. They do not typically serve end customers directly.

### Territory

${table(['Aspect', 'Terms'], [
['Exclusivity', 'Available for defined territories, performance-conditioned, reviewed annually'],
['Performance requirement', 'Minimum annual volume, agreed at contract'],
['Sub-partner recruitment', 'Distributor recruits and manages resellers and MSPs'],
['Pricing authority', 'Distributor sets sub-partner pricing within a floor we define'],
['Marketing development funds', 'Percentage of prior-year revenue, claimable against approved activity']
])}

### Distributor portal

${table(['Capability', 'Purpose'], [
['Sub-partner management', 'Onboard, tier and monitor resellers and MSPs'],
['Consolidated ordering', 'Single purchase order covering multiple sub-partners'],
['Stock and licence pool', 'Pre-purchase licences for rapid fulfilment'],
['Territory reporting', 'Revenue, pipeline and utilisation across the territory'],
['Enablement tracking', 'Certification status across all sub-partners'],
['Deal registration oversight', 'Visibility and conflict resolution']
])}

### Support obligations

${table(['Tier', 'Provider', 'Response target'], [
['Tier 1', 'Reseller or MSP', 'Per their SLA to the end customer'],
['Tier 2', 'Distributor', '4 business hours'],
['Tier 3', 'CITADEL', '2 business hours for high severity']
])}

A distributor must maintain at least two certified engineers and demonstrate tier-2
capability at annual review.

## Common partner questions

### Can we resell to a customer CITADEL is already talking to?

Check deal registration first. If the opportunity is registered by another party and
actively worked, it is protected. If it is a direct CITADEL opportunity and you register
with demonstrated engagement, we will discuss — partner-first is our default.

### What happens to our customers if CITADEL is acquired?

Contracts assign to the acquirer, and you hold a 90-day termination right. Source escrow
is available at Platform OEM tier and releases on insolvency or sustained support failure.

### Can we run CITADEL in our own data centre?

Yes, at Ultimate tier or under an OEM contract. Air-gapped operation is supported with
documented trade-offs around content freshness and cross-tenant intelligence.

### How do we migrate a customer away if the relationship ends?

Full data export in open formats at any time. We commit contractually to supporting
migration to direct or to another partner with data intact. We do not hold customer data
hostage — including from partners we are parting ways with.
`}));
}
