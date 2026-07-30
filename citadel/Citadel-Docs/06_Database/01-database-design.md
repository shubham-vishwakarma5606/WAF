---
title: "Database Design"
volume: "Volume 6 — Database Design"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Database Design

> Derived from the applied schema in the working codebase.

| | |
|---|---|
| **Volume** | Volume 6 — Database Design |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Design principles

1. **Constraints over conventions.** If a rule matters, express it as a constraint. Separation of duties is a `CHECK`, not a code review comment.
2. **Row-level security is the isolation boundary.** Application code cannot be the only thing standing between tenants.
3. **Audit is append-only at the engine level.** Triggers refuse UPDATE and DELETE regardless of credential.
4. **History is automatic.** Configuration changes are captured by trigger, not by remembering to log them.
5. **Enums for closed sets.** If the set of valid values is known, the database should know it too.

## Schema organisation

All objects live in the `citadel` schema. The `public` schema is left empty
deliberately, so that a missing search path fails loudly rather than silently resolving
to the wrong table.

## Entity relationship overview

```
tenant ──┬── principal ──┬── principal_membership
         │               ├── mfa_enrollment
         │               ├── access_role_assignment ── access_role ── access_role_rule
         │               └── admin_role_assignment ── admin_role ── admin_role_permission
         │                                                              └── permission
         ├── directory_source
         ├── setting_binding ── setting_definition
         │      └── setting_binding_history   (trigger-maintained)
         ├── policy_snapshot
         ├── site ── host_pool ── host ──┬── local_user ── provisioning_job
         │                               └── license_activation
         ├── application ── application_grant
         ├── device ── device_binding
         ├── session ──┬── session_summary
         │             ├── session_metric
         │             └── session_application
         ├── license ──┬── license_activation
         │             └── license_usage
         ├── subscription_plan ── invoice
         ├── threat_engine
         ├── threat_detection ── threat_response
         ├── behavior_baseline
         ├── ip_blocklist
         ├── audit_event ── audit_anchor       (hash-chained, append-only)
         ├── retention_policy
         ├── change_approval                   (four-eyes, self-approval blocked)
         └── support_computer ── support_session

Global reference (not tenant-scoped):
   permission · setting_definition · license_edition
   threat_signature · ip_reputation
```

## Tables

| # | Table |
| --- | --- |
| 1 | `tenant` |
| 2 | `directory_source` |
| 3 | `principal` |
| 4 | `principal_membership` |
| 5 | `mfa_enrollment` |
| 6 | `access_role` |
| 7 | `access_role_assignment` |
| 8 | `access_role_rule` |
| 9 | `permission` |
| 10 | `admin_role` |
| 11 | `admin_role_permission` |
| 12 | `admin_role_assignment` |
| 13 | `change_approval` |
| 14 | `setting_definition` |
| 15 | `setting_binding` |
| 16 | `setting_binding_history` |
| 17 | `policy_snapshot` |
| 18 | `site` |
| 19 | `host_pool` |
| 20 | `host` |
| 21 | `application` |
| 22 | `application_grant` |
| 23 | `device` |
| 24 | `device_binding` |
| 25 | `session` |
| 26 | `session_summary` |
| 27 | `session_metric` |
| 28 | `session_application` |
| 29 | `license_edition` |
| 30 | `license` |
| 31 | `license_activation` |
| 32 | `license_usage` |
| 33 | `subscription_plan` |
| 34 | `invoice` |
| 35 | `local_user` |
| 36 | `provisioning_job` |
| 37 | `provisioning_template` |
| 38 | `threat_engine` |
| 39 | `threat_signature` |
| 40 | `ip_reputation` |
| 41 | `ip_blocklist` |
| 42 | `behavior_baseline` |
| 43 | `threat_detection` |
| 44 | `threat_response` |
| 45 | `audit_event` |
| 46 | `audit_anchor` |
| 47 | `retention_policy` |
| 48 | `support_computer` |
| 49 | `support_session` |
| 50 | `protection_policy` |
| 51 | `protection_assignment` |
| 52 | `endpoint_state` |
| 53 | `scan_job` |
| 54 | `quarantine_item` |
| 55 | `scan_exclusion` |
| 56 | `tamper_event` |
| 57 | `av_model` |
| 58 | `av_model_deployment` |
| 59 | `av_verdict` |
| 60 | `av_feedback` |
| 61 | `file_reputation` |
| 62 | `dashboard` |
| 63 | `dashboard_widget` |
| 64 | `telemetry_event` |
| 65 | `telemetry_rollup` |
| 66 | `telemetry_ingest_state` |
| 67 | `edr_rule` |
| 68 | `edr_rule_version` |
| 69 | `edr_detection` |
| 70 | `edr_response` |
| 71 | `edr_evidence` |
| 72 | `edr_shell_session` |
| 73 | `edr_shell_command` |
| 74 | `patch` |
| 75 | `patch_ring` |
| 76 | `patch_ring_member` |
| 77 | `maintenance_window` |
| 78 | `patch_deployment` |
| 79 | `patch_status` |
| 80 | `vulnerability` |
| 81 | `asset_criticality` |
| 82 | `vuln_finding` |
| 83 | `vuln_acceptance` |
| 84 | `sbom_component` |
| 85 | `report_template` |
| 86 | `report_schedule` |
| 87 | `report_run` |
| 88 | `log_source` |
| 89 | `log_parser` |
| 90 | `siem_event` |
| 91 | `siem_dead_letter` |
| 92 | `siem_retention` |
| 93 | `legal_hold` |
| 94 | `siem_correlation_rule` |
| 95 | `siem_alert` |
| 96 | `xdr_signal` |
| 97 | `xdr_entity` |
| 98 | `xdr_incident` |
| 99 | `xdr_incident_entity` |
| 100 | `xdr_incident_note` |
| 101 | `xdr_correlation_config` |
| 102 | `device_policy` |
| 103 | `device_allowlist` |
| 104 | `device_exception` |
| 105 | `device_event` |
| 106 | `soar_action` |
| 107 | `soar_playbook` |
| 108 | `soar_playbook_version` |
| 109 | `soar_execution` |
| 110 | `soar_step_run` |
| 111 | `soar_approval` |
| 112 | `soc_sla` |
| 113 | `soc_escalation` |
| 114 | `soc_case` |
| 115 | `soc_case_note` |
| 116 | `soc_case_event` |
| 117 | `soc_shift` |
| 118 | `soc_handover` |
| 119 | `web_category` |
| 120 | `web_site_category` |
| 121 | `web_policy` |
| 122 | `web_rule` |
| 123 | `web_tls_config` |
| 124 | `web_request` |
| 125 | `web_appeal` |
| 126 | `web_shadow_it` |
| 127 | `browser_policy` |
| 128 | `browser_credential_hash` |
| 129 | `browser_extension` |
| 130 | `browser_event` |
| 131 | `soar_sandbox_source` |
| 132 | `soar_sandbox_run` |
| 133 | `soar_schedule` |
| 134 | `soar_webhook` |
| 135 | `soar_webhook_call` |
| 136 | `soc_rotation` |
| 137 | `soc_oncall_override` |
| 138 | `web_classifier_rule` |
| 139 | `web_classification_queue` |
| 140 | `cloud_account` |
| 141 | `cloud_session` |
| 142 | `cloud_benchmark` |
| 143 | `cloud_rule` |
| 144 | `cloud_resource` |
| 145 | `cloud_drift` |
| 146 | `cloud_finding` |
| 147 | `cloud_suppression` |
| 148 | `cloud_remediation_allow` |
| 149 | `cloud_remediation` |
| 150 | `cloud_iac_scan` |
| 151 | `mdm_programme` |
| 152 | `mdm_device` |
| 153 | `mdm_profile` |
| 154 | `mdm_profile_assignment` |
| 155 | `mdm_compliance_policy` |
| 156 | `mdm_compliance_event` |
| 157 | `mdm_wipe` |
| 158 | `mdm_location_consent` |
| 159 | `mdm_location_ping` |
| 160 | `mdm_app` |
| 161 | `mdm_app_deployment` |
| 162 | `copilot_config` |
| 163 | `copilot_guardrail` |
| 164 | `copilot_session` |
| 165 | `copilot_turn` |
| 166 | `copilot_citation` |
| 167 | `copilot_proposal` |
| 168 | `copilot_injection_event` |
| 169 | `copilot_scope` |
| 170 | `waf_application` |
| 171 | `waf_ruleset` |
| 172 | `waf_rule` |
| 173 | `waf_virtual_patch` |
| 174 | `waf_rate_limit` |
| 175 | `waf_rate_state` |
| 176 | `waf_event` |
| 177 | `waf_exception` |

## Enumerated types

| Type | Values |
| --- | --- |
| `os_family` | windows, linux, macos |
| `host_state` | unknown, healthy, degraded, draining, maintenance, offline |
| `principal_kind` | user, group, service_account |
| `session_state` | connecting, active, disconnected, ended |
| `scope_kind` | system, access_role, group, user, device, network, host_pool |
| `effect_t` | allow, deny |
| `risk_t` | normal, sensitive, critical |
| `merge_t` | override, most_restrictive, union, intersection |
| `protection_state` | protected, degraded, at_risk, unknown, disabled |
| `scan_kind` | on_access, scheduled, on_demand, removable, boot |
| `scan_state` | queued, running, completed, failed, cancelled, throttled |
| `quarantine_state` | quarantined, restored, deleted, expired, pending_upload |
| `verdict_t` | clean, malicious, suspicious, unknown, pup |
| `model_ring` | shadow, canary, early, broad, fleet, retired |
| `detect_engine` | signature, static_ml, behavioral, reputation, fusion |
| `rollup_grain` | raw, minute, hour, day |
| `rule_state` | draft, testing, enabled, disabled |
| `patch_severity` | low, moderate, important, critical |
| `patch_state` | available, approved, deploying, installed, failed, rolled_back, superseded |
| `ring_state` | pending, deploying, soaking, completed, halted |
| `finding_state` | open, remediating, resolved, accepted, false_positive |
| `retention_tier` | hot, warm, cold, archived |
| `source_state` | active, degraded, stopped, disabled |
| `device_access` | block, read_only, full |
| `playbook_state` | draft, testing, enabled, disabled, archived |
| `trigger_kind` | manual, incident, detection, schedule, webhook |
| `handover_state` | draft, offered, accepted, rejected, expired |
| `web_decision` | allow, block, warn, isolate, inspect_bypass |
| `appeal_state` | open, approved, rejected, withdrawn |
| `ext_state` | approved, blocked, pending, unreviewed |
| `cloud_provider` | aws, azure, gcp, kubernetes |
| `cloud_access` | read_only, remediate |
| `finding_severity` | info, low, medium, high, critical |
| `mdm_platform` | ios, android, windows, macos, chromeos |
| `mdm_ownership` | corporate, personal |
| `mdm_enrol_kind` | zero_touch, user_initiated, byod_work_profile |
| `wipe_kind` | selective, full |
| `waf_mode` | off, detect, enforce |
| `waf_action` | allow, block, challenge, rate_limit |
| `waf_rule_kind` | managed, custom, virtual_patch |
| `bot_class` | human, good_bot, suspected_bot, malicious_bot |

## Functions

| Function | Purpose |
| --- | --- |
| `current_tenant()` | Reads the tenant GUC set per request; the basis of all RLS |
| `current_principal()` | Reads the acting principal GUC |
| `is_service_role()` | Identifies service-role callers that bypass RLS |
| `fn_binding_history()` | Trigger function capturing every config change with before and after |
| `local_user_password_age_days()` | Computed password age for rotation compliance |
| `fn_audit_immutable()` | Supporting function |
| `eval_rule()` | Recursive JSON rule evaluator for dynamic role membership |
| `effective_roles()` | Resolves static, group, rule-based and inherited roles for a principal |
| `resolve_config()` | THE policy resolver — returns effective value plus full provenance chain |
| `has_permission()` | Scope-aware admin permission check with deny-wins semantics |
| `audit_append()` | Atomic hash-chained audit write, serialised per tenant by advisory lock |
| `audit_verify()` | Walks the chain and reports the first broken sequence, if any |
| `plan_local_user()` | Renders platform-correct commands for Windows, Linux or macOS |
| `enqueue_provisioning()` | Queues a provisioning job with its rendered plan |
| `ip_reputation_score()` | CIDR-containment lookup returning score, categories and sources |
| `fuse_threat_score()` | Combines signature, reputation and behavioural scores with decisive floors |
| `evaluate_threat()` | End-to-end threat evaluation returning verdict, severity and action |
| `license_seat_usage()` | Current concurrent seat consumption against entitlement |
| `license_check()` | Entitlement gate consulted before every session admission |
| `endpoint_content_age_hours()` | Supporting function |
| `endpoint_effective_state()` | Supporting function |
| `resolve_protection_policy()` | Supporting function |
| `endpoint_posture_summary()` | Supporting function |
| `active_model_for_host()` | Supporting function |
| `check_model_regression()` | Supporting function |
| `expire_scan_exclusions()` | Supporting function |
| `telemetry_ensure_partition()` | Supporting function |
| `telemetry_provision()` | Supporting function |
| `telemetry_expire()` | Supporting function |
| `telemetry_rollup_build()` | Supporting function |
| `telemetry_ingest()` | Supporting function |
| `edr_eval()` | Supporting function |
| `edr_backtest()` | Supporting function |
| `edr_evaluate_rules()` | Supporting function |
| `edr_process_tree()` | Supporting function |
| `edr_coverage()` | Supporting function |
| `vuln_risk_score()` | Supporting function |
| `vuln_rescore()` | Supporting function |
| `vuln_remediation_plan()` | Supporting function |
| `patch_check_halt()` | Supporting function |
| `in_maintenance_window()` | Supporting function |
| `patch_sla()` | Supporting function |
| `vuln_expire_acceptances()` | Supporting function |
| `log_source_parse_rate()` | Supporting function |
| `siem_ensure_partition()` | Supporting function |
| `siem_provision()` | Supporting function |
| `siem_under_hold()` | Supporting function |
| `siem_expire()` | Supporting function |
| `siem_tier_migrate()` | Supporting function |
| `siem_parse()` | Supporting function |
| `siem_ingest()` | Supporting function |
| `siem_evaluate_rule()` | Supporting function |
| `siem_evaluate_all()` | Supporting function |
| `siem_health()` | Supporting function |
| `xdr_resolve_entity()` | Supporting function |
| `xdr_correlate()` | Supporting function |
| `xdr_attack_chain()` | Supporting function |
| `xdr_reduction()` | Supporting function |
| `device_resolve_access()` | Supporting function |
| `device_expire_exceptions()` | Supporting function |
| `xdr_emit_from_edr()` | Supporting function |
| `xdr_emit_from_threat()` | Supporting function |
| `xdr_emit_from_siem()` | Supporting function |
| `soar_validate()` | Supporting function |
| `soar_publish()` | Supporting function |
| `soar_expire_approvals()` | Supporting function |
| `soar_metrics()` | Supporting function |
| `fn_version_immutable()` | Supporting function |
| `soc_open_case()` | Supporting function |
| `soc_sla_risk()` | Supporting function |
| `soc_sla_sweep()` | Supporting function |
| `soc_workload()` | Supporting function |
| `soc_expire_handovers()` | Supporting function |
| `fn_note_append_only()` | Supporting function |
| `web_resolve()` | Supporting function |
| `browser_check_credential()` | Supporting function |
| `web_appeal_sla()` | Supporting function |
| `soar_sandbox_activate()` | Supporting function |
| `soar_due_schedules()` | Supporting function |
| `soar_schedule_advance()` | Supporting function |
| `soc_oncall_at()` | Supporting function |
| `soc_escalation_target()` | Supporting function |
| `web_classify()` | Supporting function |
| `web_import_feed()` | Supporting function |
| `web_coverage()` | Supporting function |
| `fn_sandbox_source_immutable()` | Supporting function |
| `cloud_eval()` | Supporting function |
| `cloud_is_suppressed()` | Supporting function |
| `cloud_assess()` | Supporting function |
| `cloud_ingest_resource()` | Supporting function |
| `cloud_expire_suppressions()` | Supporting function |
| `cloud_compliance()` | Supporting function |
| `mdm_evaluate()` | Supporting function |
| `mdm_wipe_scope()` | Supporting function |
| `mdm_location_allowed()` | Supporting function |
| `fn_wipe_scope_immutable()` | Supporting function |
| `copilot_retrieve()` | Supporting function |
| `copilot_scan_injection()` | Supporting function |
| `copilot_check_guardrails()` | Supporting function |
| `copilot_budget()` | Supporting function |
| `fn_turn_grounded_needs_citation()` | Supporting function |
| `waf_inspect()` | Supporting function |
| `waf_record()` | Supporting function |
| `waf_rate_check()` | Supporting function |
| `waf_expire_patches()` | Supporting function |
| `waf_rule_health()` | Supporting function |
| `waf_regex_valid()` | Supporting function |
| `ensure_endpoint_state()` | Supporting function |
| `agent_fleet_summary()` | Supporting function |

## Views

| View | Purpose |
| --- | --- |
| `v_live_session` | Live session grid with joined user, host and role names |
| `v_local_user_status` | Local account status with computed password age and rotation flags |
| `v_endpoint_posture` | Reporting projection |
| `v_av_model_status` | Reporting projection |
| `v_edr_detection` | Reporting projection |
| `v_vuln_finding` | Reporting projection |
| `v_patch_compliance` | Reporting projection |
| `v_siem_source` | Reporting projection |
| `v_xdr_incident` | Reporting projection |
| `v_soar_playbook` | Reporting projection |
| `v_soc_case` | Reporting projection |
| `v_web_activity` | Reporting projection |
| `v_cloud_finding` | Reporting projection |
| `v_mdm_device` | Reporting projection |
| `v_copilot_turn` | Reporting projection |
| `v_waf_event` | Reporting projection |
| `v_agent_fleet` | Reporting projection |

## Triggers

| Trigger | Table | Purpose |
| --- | --- | --- |
| `trg_binding_history` | setting_binding | Captures create, update and delete into history |
| `trg_audit_no_update` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_audit_no_delete` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_xdr_from_edr` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_xdr_from_threat` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_xdr_from_siem` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_version_immutable` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_note_append_only` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_sandbox_immutable` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_wipe_immutable` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |
| `trg_host_endpoint_state` | audit_event | Refuses UPDATE and DELETE — append-only enforcement |

## The policy resolver

The single most important function in the schema. It answers "what value applies to this
person, on this device, in this country, on this operating system — and why?"

Precedence, lowest to highest:

| Rank | Scope | Example |
| --- | --- | --- |
| 10 | system | Estate-wide default |
| 20 | access_role | Finance role tightens idle timeout |
| 30 | group | Directory group override |
| 40 | user | Individual exception |
| 50 | device | Device-specific restriction |
| 60 | network | Location-based rule |

Two mechanisms modify plain precedence:

- **Locked bindings** — a binding marked `locked` cannot be overridden by any higher scope. This is how an estate-wide prohibition survives a role that tries to relax it.
- **Merge strategies** — `override` takes the winner; `most_restrictive` takes the tightest value; `intersection` narrows list values down the chain; `union` widens them.

The function returns not just the winning value but the complete candidate chain with an
Applied flag, which is what powers the "why is this value set?" interface and the
point-in-time reconstruction.

## The audit chain

```
hash(n) = sha256( hash(n-1) || canonical_payload(n) )
hash(0) = sha256( "0"×64 || canonical_payload(1) )
```

- Sequence numbers are gapless per tenant, serialised by `pg_advisory_xact_lock`
- `prev_hash` of event n equals `hash` of event n−1, verifiable independently
- UPDATE and DELETE are refused by trigger with `insufficient_privilege`
- Periodic anchors record a range hash, optionally KMS-signed and stored separately
- `audit_verify()` walks the chain and returns the first broken sequence number

Deleting a single event breaks verification at that point. Editing one breaks it too.
This is the difference between logs and evidence.

## Row-level security

Every tenant-scoped table carries:

```sql
create policy tenant_isolation on <table>
  using (is_service_role() or tenant_id = current_tenant())
  with check (is_service_role() or tenant_id = current_tenant());
```

Child tables without their own `tenant_id` inherit isolation through an `EXISTS`
subquery against their parent. Global reference tables are readable by all and writable
only by the service role.

The tenant is established per request by `set_config('citadel.tenant_id', …)`. Because
this is a session variable read by the policy, **there is no application code path that
can bypass it** — including a bug in a route handler.

## Indexing strategy

| Pattern | Index type | Example |
| --- | --- | --- |
| Tenant + state filters | Partial B-tree | `session_live_idx` on active sessions only |
| Time-ordered reads | B-tree descending | `audit_time_idx (tenant_id, ts desc)` |
| JSON attribute search | GIN with jsonb_path_ops | `principal_attr_gin` for dynamic role rules |
| CIDR containment | GiST with inet_ops | `ip_rep_cidr_idx` for reputation lookup |
| Uniqueness with nullable columns | Unique on COALESCE expression | `setting_binding_uq` |
| Foreign key joins | B-tree on the FK column | `session_user_time` |

Total indexes in the applied schema: **149**.

## Partitioning and retention

| Table | Strategy | Retention |
| --- | --- | --- |
| audit_event | Range by month, per tenant in ClickHouse mirror | 7 years |
| session_metric | Range by day | 90 days, downsampled |
| setting_binding_history | Range by month | Indefinite — small and audit-relevant |
| provisioning_job | Range by month | 1 year |
| threat_detection | Range by month | 7 years |
| license_usage | Range by month | 13 months |

