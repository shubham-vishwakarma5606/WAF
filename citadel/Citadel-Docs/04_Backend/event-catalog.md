---
title: "Event Catalog"
volume: "Volume 15 — AI Coding Package"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Event Catalog

> 219 event types across 27 categories.

| | |
|---|---|
| **Volume** | Volume 15 — AI Coding Package |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Envelope

Every event, without exception, carries this envelope:

```jsonc
{
  "schema": "citadel.event.v1",
  "seq": 8847213,                    // gapless per tenant
  "id": "01J8ZK…",                   // ULID
  "ts": "2026-07-29T09:14:22.418Z",
  "tenant_id": "…",
  "category": "session",
  "action": "session.started",
  "outcome": "success",              // success|failure|blocked|denied|pending|error
  "severity": "info",
  "actor":   { "kind": "…", "principal_id": "…", "display_name": "…" },
  "target":  { "kind": "…", "id": "…", "name": "…" },
  "source":  { "ip": "…", "country": "…", "device_id": "…" },
  "context": { "session_id": "…", "correlation_id": "…" },
  "policy":  { "decision": "allow", "risk_score": 12, "config_version": 47 },
  "data":    { /* action-specific */ },
  "integrity": { "prev_hash": "sha256:…", "hash": "sha256:…" }
}
```

## Naming rule

`category.past_tense_verb` — always. `session.started`, never `session.start` or
`startSession`. The past tense signals that the event records something that already
happened and cannot be refused.

## Catalog


### `aav` — 10 events

| Event | Module |
| --- | --- |
| `aav.engine_disabled` | AI Antivirus |
| `aav.false_positive_reported` | AI Antivirus |
| `aav.inference_timeout` | AI Antivirus |
| `aav.model_deployed` | AI Antivirus |
| `aav.model_pinned` | AI Antivirus |
| `aav.model_rolled_back` | AI Antivirus |
| `aav.shadow_would_block` | AI Antivirus |
| `aav.signature_verification_failed` | AI Antivirus |
| `aav.verdict_allow` | AI Antivirus |
| `aav.verdict_block` | AI Antivirus |


### `app` — 1 events

| Event | Module |
| --- | --- |
| `app.published` | Remote Access |


### `browser` — 7 events

| Event | Module |
| --- | --- |
| `browser.credential_reuse` | Browser Security |
| `browser.download_blocked` | Browser Security |
| `browser.extension_approved` | Browser Security |
| `browser.extension_blocked` | Browser Security |
| `browser.isolation_started` | Browser Security |
| `browser.page_blocked` | Browser Security |
| `browser.policy_changed` | Browser Security |


### `cloud` — 10 events

| Event | Module |
| --- | --- |
| `cloud.account_connected` | Cloud Security (CSPM/CWPP) |
| `cloud.assessment_completed` | Cloud Security (CSPM/CWPP) |
| `cloud.drift_detected` | Cloud Security (CSPM/CWPP) |
| `cloud.finding_raised` | Cloud Security (CSPM/CWPP) |
| `cloud.finding_resolved` | Cloud Security (CSPM/CWPP) |
| `cloud.iac_scan_failed` | Cloud Security (CSPM/CWPP) |
| `cloud.remediation_denied` | Cloud Security (CSPM/CWPP) |
| `cloud.remediation_executed` | Cloud Security (CSPM/CWPP) |
| `cloud.suppression_created` | Cloud Security (CSPM/CWPP) |
| `cloud.suppression_expired` | Cloud Security (CSPM/CWPP) |


### `copilot` — 9 events

| Event | Module |
| --- | --- |
| `copilot.action_confirmed` | AI Copilot |
| `copilot.action_declined` | AI Copilot |
| `copilot.action_proposed` | AI Copilot |
| `copilot.answer_returned` | AI Copilot |
| `copilot.budget_exceeded` | AI Copilot |
| `copilot.guardrail_refusal` | AI Copilot |
| `copilot.injection_detected` | AI Copilot |
| `copilot.model_changed` | AI Copilot |
| `copilot.query_submitted` | AI Copilot |


### `dashboard` — 5 events

| Event | Module |
| --- | --- |
| `dashboard.created` | Dashboard |
| `dashboard.default_changed` | Dashboard |
| `dashboard.shared` | Dashboard |
| `dashboard.viewed` | Dashboard |
| `dashboard.widget_error` | Dashboard |


### `devctl` — 8 events

| Event | Module |
| --- | --- |
| `devctl.device_allowed` | Device Control |
| `devctl.device_blocked` | Device Control |
| `devctl.device_inserted` | Device Control |
| `devctl.encryption_enforced` | Device Control |
| `devctl.exception_expired` | Device Control |
| `devctl.exception_granted` | Device Control |
| `devctl.file_written` | Device Control |
| `devctl.policy_changed` | Device Control |


### `edr` — 15 events

| Event | Module |
| --- | --- |
| `edr.detection_closed` | Endpoint Detection & Response |
| `edr.detection_raised` | Endpoint Detection & Response |
| `edr.detection_triaged` | Endpoint Detection & Response |
| `edr.evidence_collected` | Endpoint Detection & Response |
| `edr.evidence_exported` | Endpoint Detection & Response |
| `edr.host_isolated` | Endpoint Detection & Response |
| `edr.host_released` | Endpoint Detection & Response |
| `edr.hunt_query_executed` | Endpoint Detection & Response |
| `edr.process_killed` | Endpoint Detection & Response |
| `edr.rule_backtested` | Endpoint Detection & Response |
| `edr.rule_created` | Endpoint Detection & Response |
| `edr.rule_enabled` | Endpoint Detection & Response |
| `edr.shell_command` | Endpoint Detection & Response |
| `edr.shell_opened` | Endpoint Detection & Response |
| `edr.telemetry_gap` | Endpoint Detection & Response |


### `endpoint` — 16 events

| Event | Module |
| --- | --- |
| `endpoint.content_updated` | Endpoint Security |
| `endpoint.enrolled` | Endpoint Security |
| `endpoint.exclusion_added` | Endpoint Security |
| `endpoint.exclusion_expired` | Endpoint Security |
| `endpoint.isolated` | Endpoint Security |
| `endpoint.malware_blocked` | Endpoint Security |
| `endpoint.malware_detected` | Endpoint Security |
| `endpoint.offline` | Endpoint Security |
| `endpoint.policy_applied` | Endpoint Security |
| `endpoint.quarantine_added` | Endpoint Security |
| `endpoint.quarantine_deleted` | Endpoint Security |
| `endpoint.quarantine_restored` | Endpoint Security |
| `endpoint.released` | Endpoint Security |
| `endpoint.scan_completed` | Endpoint Security |
| `endpoint.scan_started` | Endpoint Security |
| `endpoint.tamper_attempt` | Endpoint Security |


### `identity` — 17 events

| Event | Module |
| --- | --- |
| `identity.auth_failure` | Identity Security |
| `identity.auth_success` | Identity Security |
| `identity.delegation_denied` | Identity Security |
| `identity.elevation_expired` | Identity Security |
| `identity.elevation_granted` | Identity Security |
| `identity.elevation_requested` | Identity Security |
| `identity.mfa_challenged` | Identity Security |
| `identity.mfa_failure` | Identity Security |
| `identity.mfa_success` | Identity Security |
| `identity.review_certified` | Identity Security |
| `identity.review_overdue` | Identity Security |
| `identity.review_started` | Identity Security |
| `identity.role_assigned` | Identity Security |
| `identity.role_revoked` | Identity Security |
| `identity.sod_violation` | Identity Security |
| `identity.threat_detected` | Identity Security |
| `identity.vault_accessed` | Identity Security |


### `infra` — 1 events

| Event | Module |
| --- | --- |
| `infra.host_registered` | Remote Access |


### `intel` — 9 events

| Event | Module |
| --- | --- |
| `intel.allowlist_collision` | Threat Intelligence |
| `intel.conflict_raised` | Threat Intelligence |
| `intel.distribution_completed` | Threat Intelligence |
| `intel.feed_ingested` | Threat Intelligence |
| `intel.indicator_added` | Threat Intelligence |
| `intel.indicator_expired` | Threat Intelligence |
| `intel.indicator_matched` | Threat Intelligence |
| `intel.retrohunt_executed` | Threat Intelligence |
| `intel.shared_outbound` | Threat Intelligence |


### `localuser` — 3 events

| Event | Module |
| --- | --- |
| `localuser.created` | Remote Access |
| `localuser.deleted` | Remote Access |
| `localuser.password_reset` | Remote Access |


### `mdm` — 10 events

| Event | Module |
| --- | --- |
| `mdm.app_deployed` | Mobile Device Management |
| `mdm.certificate_issued` | Mobile Device Management |
| `mdm.compliance_changed` | Mobile Device Management |
| `mdm.device_enrolled` | Mobile Device Management |
| `mdm.device_retired` | Mobile Device Management |
| `mdm.jailbreak_detected` | Mobile Device Management |
| `mdm.profile_applied` | Mobile Device Management |
| `mdm.profile_rejected` | Mobile Device Management |
| `mdm.wipe_full` | Mobile Device Management |
| `mdm.wipe_selective` | Mobile Device Management |


### `patch` — 12 events

| Event | Module |
| --- | --- |
| `patch.approved` | Patch Management |
| `patch.catalogue_updated` | Patch Management |
| `patch.deployment_completed` | Patch Management |
| `patch.deployment_started` | Patch Management |
| `patch.failed` | Patch Management |
| `patch.installed` | Patch Management |
| `patch.reboot_deferred` | Patch Management |
| `patch.reboot_enforced` | Patch Management |
| `patch.ring_halted` | Patch Management |
| `patch.rollback_completed` | Patch Management |
| `patch.rollback_started` | Patch Management |
| `patch.sla_breached` | Patch Management |


### `policy` — 2 events

| Event | Module |
| --- | --- |
| `policy.setting_changed` | Remote Access |
| `policy.simulated` | Remote Access |


### `provisioning` — 2 events

| Event | Module |
| --- | --- |
| `provisioning.failed` | Remote Access |
| `provisioning.succeeded` | Remote Access |


### `report` — 6 events

| Event | Module |
| --- | --- |
| `report.branding_changed` | Reporting |
| `report.delivery_failed` | Reporting |
| `report.exported` | Reporting |
| `report.generated` | Reporting |
| `report.scheduled` | Reporting |
| `report.template_created` | Reporting |


### `security` — 2 events

| Event | Module |
| --- | --- |
| `security.geo_blocked` | Remote Access |
| `security.risk_elevated` | Remote Access |


### `session` — 8 events

| Event | Module |
| --- | --- |
| `session.control_taken` | Remote Access |
| `session.ended` | Remote Access |
| `session.killed` | Remote Access |
| `session.reconnected` | Remote Access |
| `session.recording_started` | Remote Access |
| `session.requested` | Remote Access |
| `session.shadowed` | Remote Access |
| `session.started` | Remote Access |


### `siem` — 11 events

| Event | Module |
| --- | --- |
| `siem.backpressure` | SIEM |
| `siem.legalhold_applied` | SIEM |
| `siem.legalhold_released` | SIEM |
| `siem.parse_failure_spike` | SIEM |
| `siem.parser_created` | SIEM |
| `siem.query_executed` | SIEM |
| `siem.query_exported` | SIEM |
| `siem.retention_changed` | SIEM |
| `siem.rule_fired` | SIEM |
| `siem.source_disabled` | SIEM |
| `siem.source_onboarded` | SIEM |


### `soar` — 12 events

| Event | Module |
| --- | --- |
| `soar.approval_expired` | SOAR |
| `soar.approval_granted` | SOAR |
| `soar.approval_requested` | SOAR |
| `soar.custom_action_registered` | SOAR |
| `soar.dryrun_executed` | SOAR |
| `soar.execution_completed` | SOAR |
| `soar.execution_failed` | SOAR |
| `soar.execution_started` | SOAR |
| `soar.playbook_created` | SOAR |
| `soar.playbook_enabled` | SOAR |
| `soar.playbook_versioned` | SOAR |
| `soar.step_executed` | SOAR |


### `soc` — 10 events

| Event | Module |
| --- | --- |
| `soc.case_assigned` | SOC Operations |
| `soc.case_closed` | SOC Operations |
| `soc.case_created` | SOC Operations |
| `soc.case_escalated` | SOC Operations |
| `soc.case_note_added` | SOC Operations |
| `soc.handover_accepted` | SOC Operations |
| `soc.handover_initiated` | SOC Operations |
| `soc.quality_review_completed` | SOC Operations |
| `soc.sla_breached` | SOC Operations |
| `soc.sla_warning` | SOC Operations |


### `vuln` — 9 events

| Event | Module |
| --- | --- |
| `vuln.acceptance_expired` | Vulnerability Management |
| `vuln.assessment_completed` | Vulnerability Management |
| `vuln.exploit_observed` | Vulnerability Management |
| `vuln.finding_closed` | Vulnerability Management |
| `vuln.finding_raised` | Vulnerability Management |
| `vuln.network_scan_started` | Vulnerability Management |
| `vuln.risk_accepted` | Vulnerability Management |
| `vuln.sbom_generated` | Vulnerability Management |
| `vuln.sla_breached` | Vulnerability Management |


### `waf` — 8 events

| Event | Module |
| --- | --- |
| `waf.bot_detected` | Web Application Firewall |
| `waf.mode_changed` | Web Application Firewall |
| `waf.rate_limited` | Web Application Firewall |
| `waf.request_blocked` | Web Application Firewall |
| `waf.rule_created` | Web Application Firewall |
| `waf.virtual_patch_created` | Web Application Firewall |
| `waf.virtual_patch_expired` | Web Application Firewall |
| `waf.would_block` | Web Application Firewall |


### `web` — 7 events

| Event | Module |
| --- | --- |
| `web.category_appealed` | Web Control |
| `web.category_overridden` | Web Control |
| `web.policy_changed` | Web Control |
| `web.request_allowed` | Web Control |
| `web.request_blocked` | Web Control |
| `web.shadow_it_discovered` | Web Control |
| `web.tls_bypassed` | Web Control |


### `xdr` — 9 events

| Event | Module |
| --- | --- |
| `xdr.connector_configured` | Extended Detection & Response |
| `xdr.correlation_lag` | Extended Detection & Response |
| `xdr.crossdomain_response` | Extended Detection & Response |
| `xdr.entity_resolved` | Extended Detection & Response |
| `xdr.incident_closed` | Extended Detection & Response |
| `xdr.incident_created` | Extended Detection & Response |
| `xdr.incident_escalated` | Extended Detection & Response |
| `xdr.incident_updated` | Extended Detection & Response |
| `xdr.signals_correlated` | Extended Detection & Response |


## Durable events

These are emitted on paths that throw, so they are buffered and committed on a separate
transaction to survive the rollback:

- `admin.permission_denied`
- `security.geo_blocked`
- `security.risk_elevated` (when it terminates)
- `session.requested` (when licence-denied)
- `audit.viewed`

Without this, a 403 response would roll back the very record proving the denial occurred.

## Consumers

| Consumer | Subscribes to | Purpose |
| --- | --- | --- |
| Audit ledger | Everything | Hash-chained persistence |
| SIEM forwarder | Everything | Customer SIEM integration |
| Webhook dispatcher | Customer-selected | External automation |
| XDR correlator | security.*, session.*, identity.* | Cross-domain incident construction |
| SOAR trigger | security.*, xdr.* | Playbook initiation |
| Notification service | Severity ≥ warning | Email, push, PagerDuty |
| Analytics pipeline | Aggregate only | Product telemetry |

