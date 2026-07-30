/**
 * CITADEL Module Registry
 *
 * Single source of truth for Volume 2 (FRS). Every module below expands into a
 * full specification with the 13 mandated sections. Keep this file authoritative:
 * the FRS, the permission catalogue, the event catalog and the sprint plan are
 * all generated from it, so edits here propagate everywhere.
 */

export const PILLARS = {
  endpoint:  'Endpoint Protection',
  detection: 'Detection & Response',
  identity:  'Identity & Access',
  posture:   'Posture & Hygiene',
  network:   'Network & Web',
  platform:  'Platform Services'
};

export const MODULES = [
/* ═══════════════════════════════════════════════════ 1. ENDPOINT SECURITY */
{
  id: 'endpoint-security', code: 'EPS', name: 'Endpoint Security', pillar: 'endpoint',
  edition: 'Essentials', priority: 'P0', phase: 1,
  purpose:
    'Provide the resident protection layer on every managed Windows, Linux and macOS host: '
    + 'on-access file scanning, behavioural process monitoring, exploit mitigation, device '
    + 'firewall orchestration and tamper-resistant self-defence. Endpoint Security is the '
    + 'sensor and the enforcement point that every other detection module depends on.',
  outcomes: [
    'Block known malware before execution with < 1% CPU steady-state overhead',
    'Detect and halt unknown malicious behaviour within 200 ms of the triggering syscall',
    'Guarantee the agent cannot be stopped, unloaded or deleted by a local administrator',
    'Maintain protection when the host is offline for up to 30 days'
  ],
  businessRules: [
    ['EPS-BR-01', 'An endpoint MUST NOT report "protected" unless real-time scanning, behavioural monitoring and self-defence are all active.'],
    ['EPS-BR-02', 'Quarantine is always reversible for 30 days; destructive delete requires a separate, four-eyes-approved action.'],
    ['EPS-BR-03', 'Scan exclusions are a sensitive permission and MUST be justified, time-bounded and re-reviewed every 90 days.'],
    ['EPS-BR-04', 'The agent MUST fail closed on policy: if it cannot reach the control plane it continues enforcing the last known-good policy indefinitely.'],
    ['EPS-BR-05', 'Signature content older than 72 hours raises a posture warning; older than 7 days marks the endpoint non-compliant.'],
    ['EPS-BR-06', 'Self-protection MUST survive local admin: service stop, driver unload, file deletion and registry tampering are all blocked and audited.'],
    ['EPS-BR-07', 'Any detection that results in a block MUST emit an audit event even when the control plane is unreachable (spooled locally, replayed on reconnect).'],
    ['FLT-BR-01', 'A host MUST appear in the fleet inventory from the moment it enrols, before it has reported any protection state. An agent that enrolled and is then invisible is a failed deployment that looks like a success.'],
    ['FLT-BR-02', 'Connectivity MUST be derived from heartbeat age, never read from a stored status column: a host recorded as healthy that last reported two days ago is unreachable, not healthy.'],
    ['FLT-BR-03', 'Retiring a host revokes its agent and is therefore a critical, four-eyes action.'],
    ['FLT-BR-04', 'Retirement is soft: the host record and its full audit history survive, because a machine that was compromised and then decommissioned is exactly the one an investigator returns for.']
  ],
  stories: [
    ['EPS-US-01', 'security administrator', 'define a single protection policy and target it at a dynamic group of endpoints', 'I do not have to touch machines individually when standards change'],
    ['EPS-US-02', 'SOC analyst', 'see exactly which detection engine blocked a file and why', 'I can judge quickly whether it is a true positive'],
    ['EPS-US-03', 'endpoint user', 'continue working while a scheduled scan runs', 'security does not cost me productivity'],
    ['EPS-US-04', 'IT administrator', 'add a scan exclusion for a line-of-business application with an expiry date', 'a temporary workaround does not become a permanent hole'],
    ['EPS-US-05', 'compliance officer', 'prove that every endpoint had protection enabled on a given past date', 'I can satisfy an auditor without screenshots'],
    ['EPS-US-06', 'incident responder', 'isolate a host from the network but keep my own management channel', 'I can investigate without the threat spreading']
  ],
  functional: [
    ['EPS-FR-01', 'Real-time on-access scanning of file create, write, rename and execute events.', 'MUST'],
    ['EPS-FR-02', 'Scheduled and on-demand scans with configurable scope, throttling and idle-time triggers.', 'MUST'],
    ['EPS-FR-03', 'Behavioural process monitoring covering process ancestry, injection, credential access and persistence.', 'MUST'],
    ['EPS-FR-04', 'Quarantine with encrypted storage, metadata retention and one-click restore.', 'MUST'],
    ['EPS-FR-05', 'Agent self-protection: service, driver, file and configuration tamper resistance.', 'MUST'],
    ['EPS-FR-06', 'Host firewall policy orchestration abstracting Windows Filtering Platform, nftables and macOS PF.', 'MUST'],
    ['EPS-FR-07', 'Device isolation preserving the management channel.', 'MUST'],
    ['EPS-FR-08', 'Offline operation with locally cached policy and content, spooled telemetry and replay on reconnect.', 'MUST'],
    ['EPS-FR-09', 'Exploit mitigation: ROP, heap spray, stack pivot detection for browsers and Office processes.', 'SHOULD'],
    ['EPS-FR-10', 'Removable-media scanning on mount with configurable block-until-clean behaviour.', 'SHOULD'],
    ['EPS-FR-11', 'Per-policy CPU and I/O budget enforcement with automatic back-off under user load.', 'SHOULD'],
    ['EPS-FR-12', 'Bandwidth-aware content distribution with peer-to-peer caching inside a site.', 'COULD']
  ],
  acceptance: [
    ['EPS-AC-01', 'Given an EICAR test file is written to disk, when on-access scanning is enabled, then the write is blocked and a detection event is emitted within 500 ms.'],
    ['EPS-AC-02', 'Given the agent service is stopped by a local administrator, when self-protection is enabled, then the stop fails and a tamper event is recorded.'],
    ['EPS-AC-03', 'Given an endpoint has been offline for 14 days, when it reconnects, then all spooled events are replayed in original order with no sequence gaps.'],
    ['EPS-AC-04', 'Given a scan exclusion with a 30-day expiry, when the expiry passes, then the exclusion stops applying and the owner is notified.'],
    ['EPS-AC-05', 'Given a host is isolated, when an analyst connects over the management channel, then the session succeeds while all other egress is denied.'],
    ['EPS-AC-06', 'Given a scheduled scan is running, when the user starts an interactive application, then scan I/O throttles to the configured budget within 5 seconds.']
  ],
  navigation: [
    'Endpoints › Overview — fleet posture, protection coverage, content freshness',
    'Endpoints › Devices — searchable inventory, per-device drill-down',
    'Endpoints › Policies — protection policy editor with inheritance preview',
    'Endpoints › Quarantine — quarantined items, restore and delete workflow',
    'Endpoints › Exclusions — active exclusions, expiry, justification, review queue'
  ],
  permissions: [
    ['endpoint.view', 'normal', 'View endpoint inventory and posture'],
    ['endpoint.policy.write', 'sensitive', 'Create and edit protection policies'],
    ['endpoint.scan.trigger', 'normal', 'Trigger on-demand scans'],
    ['endpoint.quarantine.restore', 'sensitive', 'Restore a quarantined item'],
    ['endpoint.quarantine.delete', 'critical', 'Permanently delete quarantined evidence'],
    ['endpoint.exclusion.write', 'critical', 'Add or modify scan exclusions'],
    ['endpoint.isolate', 'sensitive', 'Isolate or release a host'],
    ['endpoint.selfprotect.disable', 'critical', 'Temporarily disable agent self-protection'],
    ['fleet.view', 'normal', 'View the agent fleet inventory'],
    ['fleet.retire', 'critical', 'Retire a host and revoke its agent']
  ],
  errors: [
    ['EPS-E-001', 'AGENT_UNREACHABLE', 'Endpoint has not checked in within the heartbeat window.', 'Show last-seen time; queue the action for delivery on reconnect.'],
    ['EPS-E-002', 'POLICY_CONFLICT', 'Two policies at equal precedence set contradictory values.', 'Block the save; show both bindings and require an explicit priority.'],
    ['EPS-E-003', 'QUARANTINE_FULL', 'Local quarantine store has reached its size cap.', 'Evict oldest restorable items after upload; alert the administrator.'],
    ['EPS-E-004', 'CONTENT_STALE', 'Signature content is older than the compliance threshold.', 'Mark non-compliant; force an out-of-band content pull.'],
    ['EPS-E-005', 'SELFPROTECT_VIOLATION', 'A tamper attempt was detected and blocked.', 'Raise a high-severity detection; notify the SOC channel.'],
    ['EPS-E-006', 'SCAN_TIMEOUT', 'A scan exceeded its maximum permitted duration.', 'Abort, record partial coverage, reschedule off-hours.']
  ],
  notifications: [
    ['Malware blocked', 'critical', 'in-app, email, webhook, SIEM'],
    ['Tamper attempt detected', 'critical', 'in-app, email, PagerDuty'],
    ['Content out of date', 'warning', 'in-app, daily digest'],
    ['Exclusion expiring in 7 days', 'info', 'email to owner'],
    ['Scan completed with findings', 'warning', 'in-app, digest'],
    ['Endpoint offline > 7 days', 'warning', 'weekly digest']
  ],
  reports: [
    'Protection coverage by OS, site and business unit',
    'Detections over time, split by engine and disposition',
    'Top infected endpoints and top detected threats',
    'Content freshness distribution across the fleet',
    'Exclusion register with justification, owner and expiry',
    'Scan completion and failure rates'
  ],
  events: [
    'endpoint.enrolled', 'endpoint.policy_applied', 'endpoint.scan_started',
    'endpoint.scan_completed', 'endpoint.malware_detected', 'endpoint.malware_blocked',
    'endpoint.quarantine_added', 'endpoint.quarantine_restored', 'endpoint.quarantine_deleted',
    'endpoint.exclusion_added', 'endpoint.exclusion_expired', 'endpoint.tamper_attempt',
    'endpoint.isolated', 'endpoint.released', 'endpoint.content_updated', 'endpoint.offline'
  ],
  apis: [
    ['GET',  '/v1/endpoints', 'List endpoints with posture and filters'],
    ['GET',  '/v1/endpoints/{id}', 'Endpoint detail including engine states'],
    ['POST', '/v1/endpoints/{id}/scan', 'Trigger an on-demand scan'],
    ['POST', '/v1/endpoints/{id}/isolate', 'Isolate the host'],
    ['POST', '/v1/endpoints/{id}/release', 'Release from isolation'],
    ['GET',  '/v1/endpoints/policies', 'List protection policies'],
    ['PUT',  '/v1/endpoints/policies/{id}', 'Update a protection policy'],
    ['GET',  '/v1/quarantine', 'List quarantined items'],
    ['POST', '/v1/quarantine/{id}/restore', 'Restore a quarantined item'],
    ['POST', '/v1/endpoints/exclusions', 'Create a time-bounded exclusion'],
    ['GET',  '/v1/fleet', 'Agent fleet inventory — every host with the agent installed'],
    ['GET',  '/v1/fleet/summary', 'Fleet rollup: deployed, online, silent, version spread'],
    ['GET',  '/v1/fleet/versions', 'Agent version spread, to surface an upgrade backlog'],
    ['GET',  '/v1/fleet/{id}', 'One machine: platform, agent, jobs, scans, audit trail'],
    ['POST', '/v1/fleet/{id}/retire', 'Retire a host and revoke its agent (four-eyes)']
  ],
  future: [
    'Peer-to-peer content distribution to cut WAN usage at large sites',
    'Kernel-level eBPF sensor on Linux replacing the current LSM hooks',
    'Hardware-assisted detection via Intel TDT where available',
    'Automatic exclusion recommendation from observed false-positive patterns'
  ],
  deps: ['identity-security', 'threat-intelligence'],
  metrics: [
    ['Protection coverage', '≥ 99% of enrolled endpoints', 'daily'],
    ['Mean detection latency', '< 200 ms', 'continuous'],
    ['Agent CPU overhead (idle)', '< 1%', 'continuous'],
    ['False-positive rate', '< 0.1% of detections', 'weekly']
  ]
},

/* ══════════════════════════════════════════════════════ 2. AI ANTIVIRUS */
{
  id: 'ai-antivirus', code: 'AAV', name: 'AI Antivirus', pillar: 'endpoint',
  edition: 'Essentials', priority: 'P0', phase: 1,
  purpose:
    'Replace signature-only detection with a layered engine stack: static ML classification of '
    + 'binaries pre-execution, dynamic behavioural scoring during execution, and cloud reputation '
    + 'lookup. The goal is to catch never-before-seen malware without the false-positive burden '
    + 'that makes heuristics unusable in production.',
  outcomes: [
    'Detect ≥ 98% of previously unseen malware samples in offline evaluation',
    'Hold false positives below 1 in 10,000 clean files',
    'Deliver a verdict in under 50 ms for a typical 2 MB executable',
    'Operate at full fidelity with no cloud connectivity'
  ],
  businessRules: [
    ['AAV-BR-01', 'A local model verdict MUST be explainable: every block records the top contributing features.'],
    ['AAV-BR-02', 'Cloud reputation MAY raise confidence but MUST NOT be required for a block decision.'],
    ['AAV-BR-03', 'Model rollout is staged: canary 1%, then 10%, then fleet, with automatic rollback on FP-rate regression.'],
    ['AAV-BR-04', 'Any analyst false-positive verdict feeds the training set and triggers re-evaluation of similar recent detections.'],
    ['AAV-BR-05', 'Model artefacts MUST be signed; an unsigned or unverifiable model is never loaded.'],
    ['AAV-BR-06', 'Customer file content MUST NOT leave the tenant boundary unless explicit sample submission is enabled.']
  ],
  stories: [
    ['AAV-US-01', 'SOC analyst', 'see which features drove an ML verdict', 'I can defend the decision to an application owner'],
    ['AAV-US-02', 'security administrator', 'run a new model in shadow mode before enforcing it', 'I learn its false-positive profile without disrupting users'],
    ['AAV-US-03', 'analyst', 'mark a detection as a false positive and have similar detections re-scored', 'one correction fixes a class of errors'],
    ['AAV-US-04', 'CISO', 'know that no file content leaves our tenant', 'we satisfy data-residency obligations'],
    ['AAV-US-05', 'administrator', 'pin a specific model version', 'a validated environment stays stable through an audit window']
  ],
  functional: [
    ['AAV-FR-01', 'Static ML classification of PE, ELF and Mach-O binaries pre-execution.', 'MUST'],
    ['AAV-FR-02', 'Dynamic behavioural scoring with a rolling risk value per process tree.', 'MUST'],
    ['AAV-FR-03', 'Explainability output: ranked feature contributions per verdict.', 'MUST'],
    ['AAV-FR-04', 'Signed model artefacts with verification before load.', 'MUST'],
    ['AAV-FR-05', 'Shadow (detect-only) mode per model version.', 'MUST'],
    ['AAV-FR-06', 'Staged rollout with automatic rollback on FP-rate regression.', 'MUST'],
    ['AAV-FR-07', 'Offline-capable inference with no cloud dependency.', 'MUST'],
    ['AAV-FR-08', 'Cloud reputation lookup by hash with a privacy-preserving protocol.', 'SHOULD'],
    ['AAV-FR-09', 'Analyst feedback loop feeding the training pipeline.', 'SHOULD'],
    ['AAV-FR-10', 'Script and macro analysis for PowerShell, bash, VBA and JavaScript.', 'SHOULD'],
    ['AAV-FR-11', 'Memory-resident (fileless) payload detection.', 'SHOULD'],
    ['AAV-FR-12', 'Per-tenant model fine-tuning on locally observed benign software.', 'COULD']
  ],
  acceptance: [
    ['AAV-AC-01', 'Given a novel malware sample not present in any signature set, when it is written to disk, then the static model blocks it and records the top 5 contributing features.'],
    ['AAV-AC-02', 'Given a model is deployed in shadow mode, when it would have blocked a file, then the event is recorded as would-block and execution proceeds.'],
    ['AAV-AC-03', 'Given a canary model exceeds the configured FP-rate threshold, when the rollout controller evaluates it, then the rollout halts and the previous version is restored automatically.'],
    ['AAV-AC-04', 'Given a model artefact fails signature verification, when the agent attempts to load it, then the load is refused and the previous model remains active.'],
    ['AAV-AC-05', 'Given an analyst marks a detection as a false positive, when the feedback is submitted, then similar detections from the last 30 days are re-scored and listed for review.'],
    ['AAV-AC-06', 'Given the endpoint has no internet connectivity, when a file is executed, then a full static verdict is still produced locally.']
  ],
  navigation: [
    'Protection › AI Engine — model versions, rollout state, live FP rate',
    'Protection › Detections — verdicts with explainability panel',
    'Protection › Model Registry — versions, signatures, deployment rings',
    'Protection › Feedback Queue — analyst false-positive submissions'
  ],
  permissions: [
    ['aav.view', 'normal', 'View AI engine state and detections'],
    ['aav.model.deploy', 'sensitive', 'Promote a model to a deployment ring'],
    ['aav.model.pin', 'sensitive', 'Pin or roll back a model version'],
    ['aav.shadow.toggle', 'sensitive', 'Switch a model between shadow and enforce'],
    ['aav.feedback.submit', 'normal', 'Submit false-positive feedback'],
    ['aav.engine.disable', 'critical', 'Disable an AI detection engine']
  ],
  errors: [
    ['AAV-E-001', 'MODEL_SIGNATURE_INVALID', 'Model artefact failed verification.', 'Refuse load; keep prior model; raise a critical alert.'],
    ['AAV-E-002', 'MODEL_LOAD_FAILED', 'Model could not be loaded into the inference runtime.', 'Fall back to previous version; report degraded capability.'],
    ['AAV-E-003', 'INFERENCE_TIMEOUT', 'Verdict exceeded the latency budget.', 'Allow with monitoring; record for tuning; never block on timeout.'],
    ['AAV-E-004', 'FP_RATE_REGRESSION', 'Canary false-positive rate exceeded threshold.', 'Halt rollout; auto-revert; notify owners.'],
    ['AAV-E-005', 'REPUTATION_UNAVAILABLE', 'Cloud reputation service unreachable.', 'Proceed on local verdict alone; do not degrade protection.']
  ],
  notifications: [
    ['Novel malware blocked by ML', 'critical', 'in-app, email, SIEM'],
    ['Model rollout auto-reverted', 'critical', 'in-app, email, PagerDuty'],
    ['New model available', 'info', 'in-app'],
    ['FP feedback processed', 'info', 'in-app to submitter'],
    ['Model signature verification failed', 'critical', 'in-app, email, PagerDuty']
  ],
  reports: [
    'Detection volume by engine (static ML, behavioural, reputation, signature)',
    'Model performance: precision, recall and FP rate by version',
    'Shadow-mode would-block analysis before promotion',
    'Explainability summary: most common contributing features',
    'Analyst feedback throughput and resulting model changes'
  ],
  events: [
    'aav.model_deployed', 'aav.model_rolled_back', 'aav.model_pinned',
    'aav.verdict_block', 'aav.verdict_allow', 'aav.shadow_would_block',
    'aav.false_positive_reported', 'aav.signature_verification_failed',
    'aav.engine_disabled', 'aav.inference_timeout'
  ],
  apis: [
    ['GET',  '/v1/ai/models', 'List model versions and ring assignment'],
    ['POST', '/v1/ai/models/{id}/promote', 'Promote a model to the next ring'],
    ['POST', '/v1/ai/models/{id}/rollback', 'Roll back to a prior version'],
    ['GET',  '/v1/ai/verdicts/{id}', 'Verdict detail with feature attribution'],
    ['POST', '/v1/ai/feedback', 'Submit false-positive feedback'],
    ['GET',  '/v1/ai/metrics', 'Precision, recall and FP rate by version']
  ],
  future: [
    'On-device fine-tuning against the tenant benign corpus',
    'Federated learning across tenants with differential privacy',
    'Adversarial-robustness testing in the release pipeline',
    'GPU-accelerated inference for large-file analysis'
  ],
  deps: ['endpoint-security', 'threat-intelligence'],
  metrics: [
    ['Detection rate (unseen malware)', '≥ 98%', 'per release'],
    ['False-positive rate', '< 0.01%', 'continuous'],
    ['Inference latency p95', '< 50 ms', 'continuous'],
    ['Explainability coverage', '100% of blocks', 'continuous']
  ]
},

/* ═══════════════════════════════════════════════════════════════ 3. EDR */
{
  id: 'edr', code: 'EDR', name: 'Endpoint Detection & Response', pillar: 'detection',
  edition: 'Professional', priority: 'P0', phase: 2,
  purpose:
    'Record a continuous, queryable history of endpoint activity — process, file, registry, '
    + 'network and authentication — so analysts can detect intrusions that evade prevention, '
    + 'reconstruct exactly what happened, and respond remotely without touching the machine.',
  outcomes: [
    'Retain 30 days of full endpoint telemetry, searchable in under 5 seconds',
    'Reconstruct a complete process ancestry tree for any detection',
    'Contain a compromised host within 60 seconds of analyst decision',
    'Map every detection to MITRE ATT&CK technique'
  ],
  businessRules: [
    ['EDR-BR-01', 'Telemetry retention is a licensed capability; downgrade MUST NOT silently delete data still inside its paid window.'],
    ['EDR-BR-02', 'Remote shell access is a critical permission, always recorded, and always visible to the endpoint owner in the audit trail.'],
    ['EDR-BR-03', 'Detections MUST carry a MITRE ATT&CK mapping or an explicit "unmapped" justification.'],
    ['EDR-BR-04', 'Containment MUST preserve the management channel so the analyst never loses the host.'],
    ['EDR-BR-05', 'Evidence collected for an investigation is subject to legal hold and is exempt from routine retention expiry.'],
    ['EDR-BR-06', 'Detection rules MUST be versioned and tested against a historical corpus before fleet enablement.']
  ],
  stories: [
    ['EDR-US-01', 'SOC analyst', 'search all endpoint telemetry for an IOC across 30 days', 'I can scope an incident in minutes rather than days'],
    ['EDR-US-02', 'incident responder', 'view the full process tree that led to a detection', 'I understand the initial access vector'],
    ['EDR-US-03', 'responder', 'kill a process, quarantine a file and isolate a host from one console', 'containment does not require three tools'],
    ['EDR-US-04', 'threat hunter', 'write a custom detection rule and backtest it against historical data', 'I know its noise level before I enable it'],
    ['EDR-US-05', 'analyst', 'open a remote shell on a host under investigation', 'I can collect volatile evidence before it is lost'],
    ['EDR-US-06', 'manager', 'see mean time to detect and mean time to respond', 'I can demonstrate the team is improving']
  ],
  functional: [
    ['EDR-FR-01', 'Continuous telemetry collection: process, file, registry, network, module load, authentication.', 'MUST'],
    ['EDR-FR-02', 'Full-text and structured search across telemetry with sub-5-second p95.', 'MUST'],
    ['EDR-FR-03', 'Process ancestry reconstruction with parent, children and injected threads.', 'MUST'],
    ['EDR-FR-04', 'Detection rule engine with versioning, testing and staged enablement.', 'MUST'],
    ['EDR-FR-05', 'MITRE ATT&CK mapping on every detection.', 'MUST'],
    ['EDR-FR-06', 'Response actions: kill process, quarantine file, isolate host, delete persistence, collect artefact.', 'MUST'],
    ['EDR-FR-07', 'Remote shell with full command capture.', 'MUST'],
    ['EDR-FR-08', 'Rule backtesting against historical telemetry.', 'SHOULD'],
    ['EDR-FR-09', 'Automatic incident grouping of related detections into a single case.', 'SHOULD'],
    ['EDR-FR-10', 'Live memory acquisition for offline forensics.', 'SHOULD'],
    ['EDR-FR-11', 'Timeline export in a format accepted by common forensic tooling.', 'COULD'],
    ['EDR-FR-12', 'Attack-path visualisation across multiple hosts.', 'COULD']
  ],
  acceptance: [
    ['EDR-AC-01', 'Given 30 days of telemetry for 10,000 endpoints, when an analyst searches for a file hash, then results return in under 5 seconds at p95.'],
    ['EDR-AC-02', 'Given a detection on a child process, when the analyst opens the process tree, then the full ancestry to the root process is displayed with command lines.'],
    ['EDR-AC-03', 'Given an analyst isolates a host, when isolation completes, then all egress except the management channel is blocked within 60 seconds and an audit event is written.'],
    ['EDR-AC-04', 'Given a new detection rule, when it is backtested over 7 days of history, then the expected alert volume and sample matches are shown before enablement.'],
    ['EDR-AC-05', 'Given an analyst opens a remote shell, when any command is executed, then the command and its output are captured in the audit stream.'],
    ['EDR-AC-06', 'Given evidence is placed on legal hold, when its retention period expires, then it is retained and flagged rather than deleted.']
  ],
  navigation: [
    'Detect › Detections — triage queue with severity and ATT&CK mapping',
    'Detect › Hunt — telemetry search with saved queries',
    'Detect › Process Explorer — ancestry tree and timeline',
    'Detect › Rules — detection rule editor, versions, backtest results',
    'Detect › Response — action history and pending containments'
  ],
  permissions: [
    ['edr.view', 'normal', 'View detections and telemetry'],
    ['edr.hunt', 'normal', 'Run telemetry searches'],
    ['edr.rule.write', 'sensitive', 'Create and edit detection rules'],
    ['edr.respond.kill', 'sensitive', 'Kill a remote process'],
    ['edr.respond.isolate', 'sensitive', 'Isolate or release a host'],
    ['edr.shell', 'critical', 'Open a remote shell'],
    ['edr.evidence.export', 'sensitive', 'Export collected evidence'],
    ['edr.evidence.delete', 'critical', 'Delete collected evidence']
  ],
  errors: [
    ['EDR-E-001', 'TELEMETRY_GAP', 'A period of missing telemetry was detected for a host.', 'Flag the gap in the timeline; never present it as clean.'],
    ['EDR-E-002', 'SEARCH_TIMEOUT', 'Query exceeded the execution budget.', 'Return partial results with an explicit truncation marker and suggest narrowing.'],
    ['EDR-E-003', 'ACTION_FAILED', 'A response action could not be executed on the endpoint.', 'Retry with backoff; surface failure prominently; never report success optimistically.'],
    ['EDR-E-004', 'RULE_SYNTAX_ERROR', 'Detection rule failed validation.', 'Reject at save time with line and column detail.'],
    ['EDR-E-005', 'RETENTION_EXCEEDED', 'Requested time range is outside the licensed retention window.', 'Return the available range and offer an upgrade path.'],
    ['EDR-E-006', 'SHELL_DENIED', 'Remote shell blocked by policy or missing permission.', 'Log the attempt as a denial; show the required permission.']
  ],
  notifications: [
    ['Critical detection raised', 'critical', 'in-app, email, PagerDuty, SIEM'],
    ['Host isolated', 'warning', 'in-app, email'],
    ['Telemetry gap detected', 'warning', 'in-app'],
    ['Remote shell opened', 'notice', 'in-app to security leads'],
    ['Response action failed', 'warning', 'in-app, email'],
    ['New rule enabled fleet-wide', 'info', 'in-app']
  ],
  reports: [
    'Detections by ATT&CK tactic and technique',
    'Mean time to detect and mean time to respond',
    'Top hosts and users by detection volume',
    'Telemetry coverage and gap analysis',
    'Response action outcomes and failure rates',
    'Rule performance: alerts raised versus true positives'
  ],
  events: [
    'edr.detection_raised', 'edr.detection_triaged', 'edr.detection_closed',
    'edr.hunt_query_executed', 'edr.rule_created', 'edr.rule_enabled',
    'edr.rule_backtested', 'edr.process_killed', 'edr.host_isolated',
    'edr.host_released', 'edr.shell_opened', 'edr.shell_command',
    'edr.evidence_collected', 'edr.evidence_exported', 'edr.telemetry_gap'
  ],
  apis: [
    ['GET',  '/v1/edr/detections', 'List detections with filters'],
    ['GET',  '/v1/edr/detections/{id}', 'Detection detail with ATT&CK mapping'],
    ['POST', '/v1/edr/hunt', 'Execute a telemetry search'],
    ['GET',  '/v1/edr/process-tree/{pid}', 'Process ancestry for a detection'],
    ['POST', '/v1/edr/respond/kill', 'Kill a process'],
    ['POST', '/v1/edr/respond/isolate', 'Isolate a host'],
    ['POST', '/v1/edr/shell', 'Open a remote shell session'],
    ['GET',  '/v1/edr/rules', 'List detection rules'],
    ['POST', '/v1/edr/rules/backtest', 'Backtest a rule against history']
  ],
  future: [
    'Cross-host attack-path graph with lateral movement inference',
    'Automated root-cause narrative generated by the AI Copilot',
    'Deception assets (honey tokens) integrated into the telemetry stream',
    'Hardware-level telemetry from TPM and firmware attestation'
  ],
  deps: ['endpoint-security', 'threat-intelligence', 'siem'],
  metrics: [
    ['Telemetry search p95', '< 5 s', 'continuous'],
    ['Containment time', '< 60 s', 'per action'],
    ['ATT&CK mapping coverage', '100% of detections', 'continuous'],
    ['Telemetry ingestion loss', '< 0.01%', 'continuous']
  ]
},

/* ═══════════════════════════════════════════════════════════════ 4. XDR */
{
  id: 'xdr', code: 'XDR', name: 'Extended Detection & Response', pillar: 'detection',
  edition: 'Enterprise', priority: 'P1', phase: 3,
  purpose:
    'Correlate signals across endpoint, identity, cloud, network and email into a single incident '
    + 'narrative. XDR exists because attackers cross domains and single-domain tools cannot see '
    + 'the whole chain — a suspicious logon, an odd process and an unusual egress become one story.',
  outcomes: [
    'Reduce alert volume by ≥ 80% through cross-domain correlation into incidents',
    'Attribute every incident to an attack chain with entry point and blast radius',
    'Cut analyst triage time per incident by half versus single-domain alerting',
    'Correlate signals arriving up to 7 days apart'
  ],
  businessRules: [
    ['XDR-BR-01', 'An incident MUST identify its constituent signals and remain traceable to each source alert.'],
    ['XDR-BR-02', 'Correlation MUST NOT discard the original signals; incidents are a view, not a replacement.'],
    ['XDR-BR-03', 'Cross-domain correlation operates strictly within a tenant boundary unless MSP-wide correlation is explicitly enabled.'],
    ['XDR-BR-04', 'Incident severity is derived from the highest-severity constituent signal plus a correlation uplift, never lower than any member.'],
    ['XDR-BR-05', 'Closing an incident MUST require a disposition and MUST close or explicitly re-open its member signals.']
  ],
  stories: [
    ['XDR-US-01', 'SOC analyst', 'see one incident instead of forty related alerts', 'I spend my time investigating rather than de-duplicating'],
    ['XDR-US-02', 'analyst', 'view an attack chain across identity, endpoint and cloud', 'I understand the full scope before I act'],
    ['XDR-US-03', 'responder', 'take a single containment action that applies across domains', 'I close every door at once'],
    ['XDR-US-04', 'SOC manager', 'measure correlation effectiveness', 'I can justify the platform investment'],
    ['XDR-US-05', 'analyst', 'pivot from an incident to raw telemetry in any domain', 'correlation never hides the evidence']
  ],
  functional: [
    ['XDR-FR-01', 'Signal normalisation from endpoint, identity, cloud, network and email into a common schema.', 'MUST'],
    ['XDR-FR-02', 'Entity resolution linking user, host, IP, file and account identities across domains.', 'MUST'],
    ['XDR-FR-03', 'Temporal and causal correlation with a configurable window up to 7 days.', 'MUST'],
    ['XDR-FR-04', 'Incident construction with attack-chain ordering and blast-radius calculation.', 'MUST'],
    ['XDR-FR-05', 'Cross-domain response orchestration from a single action.', 'MUST'],
    ['XDR-FR-06', 'Bidirectional pivot between incident view and raw domain telemetry.', 'MUST'],
    ['XDR-FR-07', 'Third-party signal ingestion via connector framework.', 'SHOULD'],
    ['XDR-FR-08', 'Incident similarity search against historical incidents.', 'SHOULD'],
    ['XDR-FR-09', 'AI-generated incident summary narrative.', 'SHOULD'],
    ['XDR-FR-10', 'Predictive next-step suggestion based on observed attack chain.', 'COULD']
  ],
  acceptance: [
    ['XDR-AC-01', 'Given 40 related alerts across three domains within one hour, when correlation runs, then a single incident is produced listing all 40 as members.'],
    ['XDR-AC-02', 'Given an incident, when the analyst opens the attack chain, then events are ordered causally with the entry point identified.'],
    ['XDR-AC-03', 'Given a cross-domain containment action, when executed, then the endpoint is isolated, the identity is disabled and the cloud session is revoked, each individually audited.'],
    ['XDR-AC-04', 'Given signals arriving 5 days apart, when they share a resolved entity, then correlation still links them into one incident.'],
    ['XDR-AC-05', 'Given an incident is closed, when no disposition is supplied, then the close is rejected.']
  ],
  navigation: [
    'Detect › Incidents — correlated incident queue',
    'Detect › Incident Detail — attack chain, entities, blast radius, timeline',
    'Detect › Correlation Rules — window, entity weighting, uplift configuration',
    'Detect › Connectors — third-party signal sources and health'
  ],
  permissions: [
    ['xdr.view', 'normal', 'View incidents and attack chains'],
    ['xdr.triage', 'normal', 'Assign, comment and change incident state'],
    ['xdr.close', 'normal', 'Close an incident with a disposition'],
    ['xdr.respond.crossdomain', 'critical', 'Execute a cross-domain containment'],
    ['xdr.correlation.write', 'sensitive', 'Modify correlation rules'],
    ['xdr.connector.write', 'sensitive', 'Configure third-party connectors']
  ],
  errors: [
    ['XDR-E-001', 'ENTITY_AMBIGUOUS', 'Entity resolution produced multiple candidate matches.', 'Present candidates; require analyst confirmation; never guess silently.'],
    ['XDR-E-002', 'CONNECTOR_UNAVAILABLE', 'A third-party signal source is unreachable.', 'Mark the domain as degraded on affected incidents.'],
    ['XDR-E-003', 'CORRELATION_BACKLOG', 'Correlation lag exceeded the configured SLA.', 'Alert operations; shed lowest-severity correlation first.'],
    ['XDR-E-004', 'DISPOSITION_REQUIRED', 'Incident close attempted without a disposition.', 'Reject with the list of valid dispositions.'],
    ['XDR-E-005', 'PARTIAL_CONTAINMENT', 'One or more domains failed during cross-domain response.', 'Report per-domain outcome; never report overall success.']
  ],
  notifications: [
    ['Critical incident created', 'critical', 'in-app, email, PagerDuty, SIEM'],
    ['Incident severity escalated', 'warning', 'in-app, email'],
    ['Correlation lag over SLA', 'warning', 'in-app to operations'],
    ['Connector unhealthy', 'warning', 'in-app, daily digest'],
    ['Partial containment', 'critical', 'in-app, email']
  ],
  reports: [
    'Alert-to-incident reduction ratio',
    'Incidents by attack chain pattern',
    'Mean time to triage and resolve by severity',
    'Cross-domain coverage: signals per domain per incident',
    'Connector health and ingestion volume'
  ],
  events: [
    'xdr.incident_created', 'xdr.incident_updated', 'xdr.incident_escalated',
    'xdr.incident_closed', 'xdr.signals_correlated', 'xdr.entity_resolved',
    'xdr.crossdomain_response', 'xdr.connector_configured', 'xdr.correlation_lag'
  ],
  apis: [
    ['GET',  '/v1/xdr/incidents', 'List incidents'],
    ['GET',  '/v1/xdr/incidents/{id}', 'Incident with attack chain and members'],
    ['POST', '/v1/xdr/incidents/{id}/close', 'Close with disposition'],
    ['POST', '/v1/xdr/incidents/{id}/respond', 'Cross-domain containment'],
    ['GET',  '/v1/xdr/entities/{id}', 'Resolved entity and its appearances'],
    ['GET',  '/v1/xdr/connectors', 'Connector inventory and health']
  ],
  future: [
    'Attack simulation to validate correlation coverage',
    'Automatic playbook selection based on incident pattern',
    'Cross-tenant campaign detection for MSPs',
    'Business-impact scoring using asset criticality'
  ],
  deps: ['edr', 'siem', 'identity-security', 'cloud-security'],
  metrics: [
    ['Alert reduction ratio', '≥ 80%', 'weekly'],
    ['Correlation lag p95', '< 60 s', 'continuous'],
    ['Entity resolution accuracy', '≥ 99%', 'monthly'],
    ['Incidents with full attack chain', '≥ 90%', 'weekly']
  ]
},

/* ══════════════════════════════════════════════════════════════ 5. SIEM */
{
  id: 'siem', code: 'SIM', name: 'SIEM', pillar: 'detection',
  edition: 'Enterprise', priority: 'P1', phase: 3,
  purpose:
    'Ingest, normalise, retain and search security-relevant log data from every source in the '
    + 'estate, and evaluate correlation rules against it in near real time. SIEM is the system '
    + 'of record for security evidence and the substrate compliance reporting depends on.',
  outcomes: [
    'Ingest 100,000 events per second per tenant with under 30 seconds end-to-end lag',
    'Retain 90 days hot and up to 7 years cold, with consistent search semantics',
    'Normalise every source to a documented common schema',
    'Evaluate correlation rules continuously without blocking ingestion'
  ],
  businessRules: [
    ['SIM-BR-01', 'Ingested events are immutable; enrichment adds fields but MUST NOT alter the original payload.'],
    ['SIM-BR-02', 'Retention tiers are contractual: expiry MUST NOT occur early even under storage pressure.'],
    ['SIM-BR-03', 'Every ingestion pipeline MUST report a parse-failure rate; silent drops are prohibited.'],
    ['SIM-BR-04', 'Search over cold storage MAY be slower but MUST return identical results to hot search.'],
    ['SIM-BR-05', 'Log sources MUST be authenticated; anonymous ingestion is never permitted.'],
    ['SIM-BR-06', 'Legal hold overrides all retention policy and MUST be recorded with its authorising principal.']
  ],
  stories: [
    ['SIM-US-01', 'analyst', 'search all logs across all sources with one query language', 'I do not learn a different syntax per product'],
    ['SIM-US-02', 'compliance officer', 'prove logs were retained unaltered for the required period', 'audits become evidence retrieval, not archaeology'],
    ['SIM-US-03', 'engineer', 'onboard a new log source with a guided parser', 'integration takes hours rather than weeks'],
    ['SIM-US-04', 'analyst', 'write a correlation rule that fires on a pattern across sources', 'I detect things no single source reveals'],
    ['SIM-US-05', 'operations lead', 'see ingestion health and parse failures per source', 'I notice a broken feed before an auditor does']
  ],
  functional: [
    ['SIM-FR-01', 'Multi-protocol ingestion: syslog, CEF, LEEF, JSON, Windows Event Log, cloud audit APIs.', 'MUST'],
    ['SIM-FR-02', 'Normalisation to a documented common information model.', 'MUST'],
    ['SIM-FR-03', 'Tiered retention (hot, warm, cold) with uniform search semantics.', 'MUST'],
    ['SIM-FR-04', 'Query language supporting filter, aggregate, join and time-series.', 'MUST'],
    ['SIM-FR-05', 'Streaming correlation rule evaluation with sub-minute latency.', 'MUST'],
    ['SIM-FR-06', 'Parse-failure tracking and dead-letter inspection per source.', 'MUST'],
    ['SIM-FR-07', 'Authenticated ingestion with per-source credentials and rate limits.', 'MUST'],
    ['SIM-FR-08', 'Legal hold at index, source or query-result granularity.', 'MUST'],
    ['SIM-FR-09', 'Guided parser builder with sample-driven field extraction.', 'SHOULD'],
    ['SIM-FR-10', 'Scheduled searches producing alerts or reports.', 'SHOULD'],
    ['SIM-FR-11', 'Enrichment pipeline: geo-IP, asset criticality, identity context, threat intel.', 'SHOULD'],
    ['SIM-FR-12', 'Federated search across archived tenants for MSPs.', 'COULD']
  ],
  acceptance: [
    ['SIM-AC-01', 'Given a sustained 100,000 EPS ingestion load, when events are queried, then end-to-end lag stays under 30 seconds at p95.'],
    ['SIM-AC-02', 'Given a malformed event, when parsing fails, then the raw event is preserved in the dead-letter store and the failure counter increments.'],
    ['SIM-AC-03', 'Given the same query run against hot and cold tiers, when results are compared, then they are identical apart from latency.'],
    ['SIM-AC-04', 'Given a legal hold on a source, when its retention period expires, then data is retained and the hold is shown on the source.'],
    ['SIM-AC-05', 'Given an unauthenticated ingestion attempt, when it reaches the collector, then it is rejected and logged as a security event.'],
    ['SIM-AC-06', 'Given a correlation rule spanning two sources, when the pattern occurs, then an alert fires within 60 seconds.']
  ],
  navigation: [
    'SIEM › Search — query editor with schema autocomplete',
    'SIEM › Sources — inventory, health, parse-failure rate',
    'SIEM › Parsers — guided builder and test harness',
    'SIEM › Correlation — rule editor and firing history',
    'SIEM › Retention — tier configuration and legal holds'
  ],
  permissions: [
    ['siem.search', 'normal', 'Run searches over ingested data'],
    ['siem.source.write', 'sensitive', 'Onboard or modify log sources'],
    ['siem.parser.write', 'sensitive', 'Create or edit parsers'],
    ['siem.rule.write', 'sensitive', 'Create or edit correlation rules'],
    ['siem.retention.write', 'critical', 'Change retention configuration'],
    ['siem.legalhold', 'critical', 'Apply or release a legal hold'],
    ['siem.export', 'sensitive', 'Export search results']
  ],
  errors: [
    ['SIM-E-001', 'PARSE_FAILURE', 'Event did not match any parser.', 'Store raw in dead-letter; increment counter; never drop.'],
    ['SIM-E-002', 'INGEST_BACKPRESSURE', 'Ingestion rate exceeds capacity.', 'Buffer at the collector; shed lowest-priority sources last; alert operations.'],
    ['SIM-E-003', 'QUERY_TOO_BROAD', 'Query would scan beyond the resource budget.', 'Reject with a cost estimate and suggested narrowing.'],
    ['SIM-E-004', 'RETENTION_CONFLICT', 'Requested retention conflicts with an active legal hold.', 'Refuse; show the hold and its owner.'],
    ['SIM-E-005', 'SOURCE_UNAUTHENTICATED', 'Ingestion attempted without valid credentials.', 'Reject; raise a security event; rate-limit the origin.'],
    ['SIM-E-006', 'COLD_RESTORE_PENDING', 'Query targets cold data requiring rehydration.', 'Return hot results immediately; stream cold results as they restore.']
  ],
  notifications: [
    ['Correlation rule fired', 'warning', 'in-app, email, SIEM forward'],
    ['Source stopped sending', 'warning', 'in-app, email'],
    ['Parse-failure rate over threshold', 'warning', 'in-app'],
    ['Ingestion backpressure', 'critical', 'in-app, PagerDuty'],
    ['Legal hold applied', 'notice', 'in-app, email to compliance']
  ],
  reports: [
    'Ingestion volume and lag by source',
    'Parse success and failure rates',
    'Storage consumption by tier and projected cost',
    'Correlation rule firing frequency and precision',
    'Log source coverage against the asset inventory',
    'Compliance evidence pack: retention proof by source'
  ],
  events: [
    'siem.source_onboarded', 'siem.source_disabled', 'siem.parser_created',
    'siem.parse_failure_spike', 'siem.query_executed', 'siem.query_exported',
    'siem.rule_fired', 'siem.retention_changed', 'siem.legalhold_applied',
    'siem.legalhold_released', 'siem.backpressure'
  ],
  apis: [
    ['POST', '/v1/siem/search', 'Execute a query'],
    ['GET',  '/v1/siem/sources', 'List sources with health'],
    ['POST', '/v1/siem/sources', 'Onboard a source'],
    ['POST', '/v1/siem/parsers/test', 'Test a parser against samples'],
    ['GET',  '/v1/siem/rules', 'List correlation rules'],
    ['POST', '/v1/siem/legalhold', 'Apply a legal hold'],
    ['GET',  '/v1/siem/retention', 'Retention configuration and usage']
  ],
  future: [
    'Natural-language to query translation via the AI Copilot',
    'Automatic parser generation from unstructured samples',
    'Cost-aware query planner with pre-execution estimates',
    'Streaming export to customer-owned data lakes'
  ],
  deps: ['threat-intelligence'],
  metrics: [
    ['Ingestion lag p95', '< 30 s', 'continuous'],
    ['Parse success rate', '≥ 99.5%', 'daily'],
    ['Search p95 (hot tier)', '< 3 s', 'continuous'],
    ['Ingestion loss', '0', 'continuous']
  ]
},

/* ══════════════════════════════════════════════════════════════ 6. SOAR */
{
  id: 'soar', code: 'SOR', name: 'SOAR', pillar: 'detection',
  edition: 'Enterprise', priority: 'P1', phase: 4,
  purpose:
    'Automate repetitive response work through versioned playbooks, so analysts spend their time '
    + 'on judgement rather than mechanics. Every automated action carries the same audit weight '
    + 'as a human one, and destructive steps still require human authorisation.',
  outcomes: [
    'Automate ≥ 60% of tier-1 response actions',
    'Cut mean time to respond by 70% for playbook-covered incident types',
    'Guarantee every automated action is reversible or explicitly flagged as not',
    'Provide a dry-run mode for every playbook'
  ],
  businessRules: [
    ['SOR-BR-01', 'A playbook step that is destructive and irreversible MUST require human approval regardless of automation level.'],
    ['SOR-BR-02', 'Playbooks are versioned; a running execution continues on the version it started with.'],
    ['SOR-BR-03', 'Every playbook MUST be executable in dry-run mode showing the actions it would take.'],
    ['SOR-BR-04', 'Automated actions are audited with the playbook identity as actor plus the triggering human or rule.'],
    ['SOR-BR-05', 'A playbook that fails mid-execution MUST leave the system in a documented state and surface a remediation path.'],
    ['SOR-BR-06', 'Loops and external calls MUST have hard timeouts and iteration caps to prevent runaway executions.']
  ],
  stories: [
    ['SOR-US-01', 'SOC manager', 'automate the first ten minutes of every phishing response', 'analysts start from an enriched case rather than a raw email'],
    ['SOR-US-02', 'analyst', 'dry-run a playbook before enabling it', 'I see its blast radius safely'],
    ['SOR-US-03', 'responder', 'have a playbook pause for my approval before disabling an account', 'automation does not lock out an executive at 3am'],
    ['SOR-US-04', 'engineer', 'build a playbook visually and test it against a past incident', 'I do not need to write code for common workflows'],
    ['SOR-US-05', 'auditor', 'see exactly which actions were automated versus human', 'accountability survives automation']
  ],
  functional: [
    ['SOR-FR-01', 'Visual playbook designer with branching, loops and parallel steps.', 'MUST'],
    ['SOR-FR-02', 'Playbook versioning with execution pinned to the launch version.', 'MUST'],
    ['SOR-FR-03', 'Dry-run mode producing the full planned action list.', 'MUST'],
    ['SOR-FR-04', 'Human-approval steps with timeout and escalation.', 'MUST'],
    ['SOR-FR-05', 'Action library covering endpoint, identity, network, cloud and ticketing.', 'MUST'],
    ['SOR-FR-06', 'Execution timeouts and iteration caps.', 'MUST'],
    ['SOR-FR-07', 'Full audit of every step with inputs, outputs and duration.', 'MUST'],
    ['SOR-FR-08', 'Trigger sources: detection, incident, schedule, webhook, manual.', 'MUST'],
    ['SOR-FR-09', 'Playbook testing against historical incidents.', 'SHOULD'],
    ['SOR-FR-10', 'Custom action authoring with a sandboxed runtime.', 'SHOULD'],
    ['SOR-FR-11', 'AI-assisted playbook generation from a natural-language description.', 'SHOULD'],
    ['SOR-FR-12', 'Playbook marketplace with community and vendor content.', 'COULD']
  ],
  acceptance: [
    ['SOR-AC-01', 'Given a playbook with a destructive step, when it executes without approval configured, then validation fails at save time.'],
    ['SOR-AC-02', 'Given a playbook is edited while an execution is running, when the execution continues, then it uses the version it started with.'],
    ['SOR-AC-03', 'Given a dry-run, when it completes, then no external side effects occurred and a full planned-action list is produced.'],
    ['SOR-AC-04', 'Given an approval step times out, when the timeout elapses, then the playbook escalates per configuration and does not proceed silently.'],
    ['SOR-AC-05', 'Given a playbook step fails, when the failure is unrecoverable, then execution halts, state is recorded and a remediation path is presented.'],
    ['SOR-AC-06', 'Given any automated action, when the audit log is inspected, then the playbook, version, execution id and triggering entity are all present.']
  ],
  navigation: [
    'Automate › Playbooks — library with version and enablement state',
    'Automate › Designer — visual editor and validation',
    'Automate › Executions — run history, step timeline, dry-run results',
    'Automate › Approvals — pending human-approval steps',
    'Automate › Actions — action library and custom action registry'
  ],
  permissions: [
    ['soar.view', 'normal', 'View playbooks and executions'],
    ['soar.playbook.write', 'sensitive', 'Create or edit playbooks'],
    ['soar.playbook.enable', 'sensitive', 'Enable a playbook for live triggering'],
    ['soar.execute', 'sensitive', 'Manually execute a playbook'],
    ['soar.approve', 'sensitive', 'Approve a paused playbook step'],
    ['soar.action.custom', 'critical', 'Register a custom action with code execution']
  ],
  errors: [
    ['SOR-E-001', 'STEP_TIMEOUT', 'A step exceeded its timeout.', 'Halt; record partial state; notify the owner.'],
    ['SOR-E-002', 'APPROVAL_EXPIRED', 'An approval step was not actioned in time.', 'Escalate per policy; never auto-approve.'],
    ['SOR-E-003', 'ACTION_UNAVAILABLE', 'A required integration is unreachable.', 'Retry with backoff; then halt with a clear cause.'],
    ['SOR-E-004', 'LOOP_CAP_EXCEEDED', 'Iteration cap reached.', 'Halt; flag the playbook for review.'],
    ['SOR-E-005', 'VALIDATION_FAILED', 'Playbook failed pre-save validation.', 'Reject with the offending step highlighted.'],
    ['SOR-E-006', 'PARTIAL_ROLLBACK', 'Compensating actions only partially succeeded.', 'Report exactly which steps were reversed and which were not.']
  ],
  notifications: [
    ['Approval required', 'warning', 'in-app, email, mobile push'],
    ['Playbook execution failed', 'critical', 'in-app, email'],
    ['Playbook completed with findings', 'info', 'in-app'],
    ['Approval expired and escalated', 'critical', 'in-app, PagerDuty'],
    ['Custom action registered', 'notice', 'in-app to security leads']
  ],
  reports: [
    'Automation coverage: percentage of incidents with a playbook',
    'Time saved per playbook versus manual baseline',
    'Execution success and failure rates by playbook',
    'Approval latency distribution',
    'Most-used actions and integration reliability'
  ],
  events: [
    'soar.playbook_created', 'soar.playbook_versioned', 'soar.playbook_enabled',
    'soar.execution_started', 'soar.execution_completed', 'soar.execution_failed',
    'soar.step_executed', 'soar.approval_requested', 'soar.approval_granted',
    'soar.approval_expired', 'soar.dryrun_executed', 'soar.custom_action_registered'
  ],
  apis: [
    ['GET',  '/v1/soar/playbooks', 'List playbooks'],
    ['POST', '/v1/soar/playbooks', 'Create a playbook'],
    ['POST', '/v1/soar/playbooks/{id}/execute', 'Execute (live or dry-run)'],
    ['GET',  '/v1/soar/executions/{id}', 'Execution detail with step timeline'],
    ['POST', '/v1/soar/approvals/{id}/approve', 'Approve a paused step'],
    ['GET',  '/v1/soar/actions', 'Action library']
  ],
  future: [
    'Natural-language playbook authoring via the AI Copilot',
    'Automatic playbook suggestion from incident pattern',
    'Cross-tenant playbook distribution for MSPs',
    'Formal verification of playbook safety properties'
  ],
  deps: ['xdr', 'edr', 'identity-security', 'ai-copilot'],
  metrics: [
    ['Tier-1 automation coverage', '≥ 60%', 'monthly'],
    ['MTTR reduction', '≥ 70%', 'quarterly'],
    ['Execution success rate', '≥ 95%', 'weekly'],
    ['Approval latency p50', '< 10 min', 'weekly']
  ]
},

/* ═══════════════════════════════════════════════════════════════ 7. SOC */
{
  id: 'soc', code: 'SOC', name: 'SOC Operations', pillar: 'detection',
  edition: 'Enterprise', priority: 'P2', phase: 4,
  purpose:
    'Provide the operational layer a security team actually works in: case management, shift '
    + 'handover, SLA tracking, escalation paths and analyst performance visibility. Detection '
    + 'without an operating model produces alerts nobody owns.',
  outcomes: [
    'Every incident has a named owner and an SLA clock from creation',
    'Shift handover loses no context',
    'SLA breaches are predicted before they occur, not reported after',
    'Analyst workload is visible and balanced'
  ],
  businessRules: [
    ['SOC-BR-01', 'Every case MUST have exactly one accountable owner at all times.'],
    ['SOC-BR-02', 'SLA clocks start at case creation, not at first human touch.'],
    ['SOC-BR-03', 'Handover MUST require explicit acceptance by the incoming shift.'],
    ['SOC-BR-04', 'Escalation paths MUST be defined per severity and MUST NOT depend on a single individual.'],
    ['SOC-BR-05', 'Case notes are append-only; corrections are additions, never edits.']
  ],
  stories: [
    ['SOC-US-01', 'analyst', 'see only the cases assigned to me, ordered by SLA risk', 'I always know what to work on next'],
    ['SOC-US-02', 'shift lead', 'hand over open cases with context and have it acknowledged', 'nothing is dropped at shift change'],
    ['SOC-US-03', 'SOC manager', 'be warned before an SLA breaches', 'I can reassign in time'],
    ['SOC-US-04', 'analyst', 'escalate a case and know who picked it up', 'escalation is not a black hole'],
    ['SOC-US-05', 'manager', 'see per-analyst throughput and quality', 'coaching is based on data']
  ],
  functional: [
    ['SOC-FR-01', 'Case management with ownership, state machine and append-only notes.', 'MUST'],
    ['SOC-FR-02', 'SLA definition per severity with predictive breach warning.', 'MUST'],
    ['SOC-FR-03', 'Shift handover with explicit acceptance.', 'MUST'],
    ['SOC-FR-04', 'Escalation matrix by severity with on-call rotation integration.', 'MUST'],
    ['SOC-FR-05', 'Analyst queue with workload balancing suggestions.', 'SHOULD'],
    ['SOC-FR-06', 'Case templates for common incident types.', 'SHOULD'],
    ['SOC-FR-07', 'Quality review sampling of closed cases.', 'SHOULD'],
    ['SOC-FR-08', 'Customer-facing case portal for MSP clients.', 'COULD']
  ],
  acceptance: [
    ['SOC-AC-01', 'Given a case is created, when no owner is assigned within the configured window, then it auto-assigns per the escalation matrix.'],
    ['SOC-AC-02', 'Given a shift handover, when the incoming shift has not accepted, then the outgoing owner remains accountable.'],
    ['SOC-AC-03', 'Given a case at 80% of its SLA, when the threshold is crossed, then the owner and shift lead are notified.'],
    ['SOC-AC-04', 'Given a case note is submitted, when a correction is needed, then a new note is appended and the original remains visible.'],
    ['SOC-AC-05', 'Given an escalation, when the primary on-call does not acknowledge, then the secondary is notified automatically.']
  ],
  navigation: [
    'SOC › My Queue — assigned cases by SLA risk',
    'SOC › All Cases — searchable case list',
    'SOC › Handover — shift board and acceptance',
    'SOC › SLA — breach risk and historical performance',
    'SOC › Team — workload distribution and quality metrics'
  ],
  permissions: [
    ['soc.case.view', 'normal', 'View cases'],
    ['soc.case.own', 'normal', 'Take ownership of a case'],
    ['soc.case.assign', 'sensitive', 'Assign cases to others'],
    ['soc.case.close', 'normal', 'Close a case with disposition'],
    ['soc.sla.write', 'sensitive', 'Configure SLA definitions'],
    ['soc.handover', 'normal', 'Perform or accept a shift handover'],
    ['soc.quality.review', 'sensitive', 'Perform quality review on closed cases']
  ],
  errors: [
    ['SOC-E-001', 'NO_OWNER', 'Case has no accountable owner.', 'Auto-assign via escalation matrix; alert the shift lead.'],
    ['SOC-E-002', 'HANDOVER_UNACCEPTED', 'Handover was not accepted before shift end.', 'Retain accountability with the outgoing owner; escalate.'],
    ['SOC-E-003', 'SLA_BREACH', 'A case exceeded its SLA.', 'Record the breach with cause; notify management.'],
    ['SOC-E-004', 'ESCALATION_UNACKNOWLEDGED', 'On-call did not acknowledge.', 'Escalate to secondary, then to manager.'],
    ['SOC-E-005', 'CLOSE_WITHOUT_DISPOSITION', 'Close attempted without a disposition.', 'Reject with valid options.']
  ],
  notifications: [
    ['Case assigned to you', 'info', 'in-app, email, mobile push'],
    ['SLA breach predicted', 'warning', 'in-app, email'],
    ['SLA breached', 'critical', 'in-app, email, manager escalation'],
    ['Handover pending acceptance', 'warning', 'in-app, mobile push'],
    ['Escalation unacknowledged', 'critical', 'PagerDuty']
  ],
  reports: [
    'SLA attainment by severity and team',
    'Case volume, ageing and backlog trend',
    'Analyst throughput and quality scores',
    'Escalation frequency and acknowledgement latency',
    'Handover completeness and rejection rate'
  ],
  events: [
    'soc.case_created', 'soc.case_assigned', 'soc.case_note_added',
    'soc.case_escalated', 'soc.case_closed', 'soc.sla_warning',
    'soc.sla_breached', 'soc.handover_initiated', 'soc.handover_accepted',
    'soc.quality_review_completed'
  ],
  apis: [
    ['GET',  '/v1/soc/cases', 'List cases'],
    ['POST', '/v1/soc/cases/{id}/assign', 'Assign ownership'],
    ['POST', '/v1/soc/cases/{id}/notes', 'Append a note'],
    ['POST', '/v1/soc/cases/{id}/escalate', 'Escalate a case'],
    ['POST', '/v1/soc/handover', 'Initiate a shift handover'],
    ['GET',  '/v1/soc/sla', 'SLA configuration and attainment']
  ],
  future: [
    'AI-drafted case summaries at handover',
    'Predictive workload balancing across shifts',
    'Automatic case-template selection from incident type',
    'Client-facing SLA transparency portal'
  ],
  deps: ['xdr', 'soar'],
  metrics: [
    ['SLA attainment', '≥ 95%', 'monthly'],
    ['Cases with owner within 5 min', '100%', 'daily'],
    ['Handover acceptance rate', '100%', 'per shift'],
    ['Mean case age (open)', '< 24 h', 'daily']
  ]
},

/* ════════════════════════════════════════════════════ 8. CLOUD SECURITY */
{
  id: 'cloud-security', code: 'CSP', name: 'Cloud Security (CSPM/CWPP)', pillar: 'posture',
  edition: 'Enterprise', priority: 'P2', phase: 5,
  purpose:
    'Continuously assess cloud configuration against benchmarks, detect drift and risky '
    + 'permissions, and protect cloud workloads. Most cloud breaches are misconfiguration, not '
    + 'exploitation, so posture management is the highest-leverage cloud control.',
  outcomes: [
    'Detect a misconfiguration within 15 minutes of it being introduced',
    'Map every finding to CIS, NIST or the relevant benchmark control',
    'Provide safe auto-remediation for well-understood finding classes',
    'Cover AWS, Azure and GCP with consistent semantics'
  ],
  businessRules: [
    ['CSP-BR-01', 'Read-only assessment is the default; write access for remediation is opt-in per account.'],
    ['CSP-BR-02', 'Auto-remediation MUST be allow-listed per finding type and per account, never global by default.'],
    ['CSP-BR-03', 'Every finding MUST cite the specific benchmark control it violates.'],
    ['CSP-BR-04', 'Cloud credentials MUST use short-lived, role-assumed access; long-lived keys are prohibited.'],
    ['CSP-BR-05', 'Suppressions MUST carry justification, owner and expiry.']
  ],
  stories: [
    ['CSP-US-01', 'cloud engineer', 'see misconfigurations mapped to the benchmark control', 'I know exactly what to fix and why it matters'],
    ['CSP-US-02', 'security lead', 'auto-remediate public S3 buckets but not IAM changes', 'automation is applied where it is safe'],
    ['CSP-US-03', 'auditor', 'export CIS benchmark compliance status', 'certification evidence is one click'],
    ['CSP-US-04', 'engineer', 'suppress a finding with a justification and expiry', 'accepted risk is tracked, not forgotten'],
    ['CSP-US-05', 'architect', 'see identity permission blast radius in cloud accounts', 'I can reduce over-privilege']
  ],
  functional: [
    ['CSP-FR-01', 'Multi-cloud configuration assessment for AWS, Azure and GCP.', 'MUST'],
    ['CSP-FR-02', 'Benchmark mapping: CIS, NIST 800-53, PCI-DSS, ISO 27001.', 'MUST'],
    ['CSP-FR-03', 'Continuous drift detection with sub-15-minute latency.', 'MUST'],
    ['CSP-FR-04', 'Short-lived role-assumed credentials only.', 'MUST'],
    ['CSP-FR-05', 'Finding suppression with justification, owner and expiry.', 'MUST'],
    ['CSP-FR-06', 'Allow-listed auto-remediation per finding type per account.', 'SHOULD'],
    ['CSP-FR-07', 'IAM permission analysis and blast-radius visualisation.', 'SHOULD'],
    ['CSP-FR-08', 'Container and Kubernetes posture assessment.', 'SHOULD'],
    ['CSP-FR-09', 'Infrastructure-as-code scanning pre-deployment.', 'SHOULD'],
    ['CSP-FR-10', 'Cloud workload runtime protection agent.', 'COULD'],
    ['CSP-FR-11', 'Cost-anomaly correlation with security events.', 'COULD']
  ],
  acceptance: [
    ['CSP-AC-01', 'Given a storage bucket is made public, when the next assessment cycle runs, then a finding is raised within 15 minutes citing the benchmark control.'],
    ['CSP-AC-02', 'Given auto-remediation is not allow-listed for a finding type, when that finding occurs, then no write action is attempted.'],
    ['CSP-AC-03', 'Given a suppression reaches its expiry, when the assessment runs, then the finding reappears and the owner is notified.'],
    ['CSP-AC-04', 'Given cloud credentials are configured, when the platform authenticates, then it uses a role assumption with a session under 60 minutes.'],
    ['CSP-AC-05', 'Given an IaC template with a public resource, when it is scanned pre-deployment, then the pipeline receives a failing result with the offending line.']
  ],
  navigation: [
    'Cloud › Posture — findings by severity, account and benchmark',
    'Cloud › Accounts — connected cloud accounts and permission scope',
    'Cloud › Benchmarks — compliance status per framework',
    'Cloud › Remediation — auto-remediation allow-list and history',
    'Cloud › Suppressions — active suppressions with expiry'
  ],
  permissions: [
    ['cloud.view', 'normal', 'View cloud posture and findings'],
    ['cloud.account.connect', 'sensitive', 'Connect a cloud account'],
    ['cloud.remediate', 'critical', 'Execute a remediation action'],
    ['cloud.remediate.autolist', 'critical', 'Modify the auto-remediation allow-list'],
    ['cloud.suppress', 'sensitive', 'Suppress a finding'],
    ['cloud.export', 'normal', 'Export compliance evidence']
  ],
  errors: [
    ['CSP-E-001', 'CREDENTIAL_EXPIRED', 'Assumed role session expired.', 'Re-assume; if refused, mark the account degraded and alert.'],
    ['CSP-E-002', 'PERMISSION_INSUFFICIENT', 'Missing read permission for a service.', 'Report partial coverage explicitly; never imply full assessment.'],
    ['CSP-E-003', 'REMEDIATION_DENIED', 'Remediation blocked by allow-list or permission.', 'Log the attempt; present the manual remediation steps.'],
    ['CSP-E-004', 'RATE_LIMITED', 'Cloud provider API throttled the assessment.', 'Back off exponentially; extend the cycle; report delayed coverage.'],
    ['CSP-E-005', 'SUPPRESSION_EXPIRED', 'A suppression lapsed and the finding returned.', 'Notify the owner; require re-justification.']
  ],
  notifications: [
    ['Critical misconfiguration detected', 'critical', 'in-app, email, SIEM'],
    ['Public exposure detected', 'critical', 'in-app, email, PagerDuty'],
    ['Benchmark compliance dropped', 'warning', 'in-app, weekly digest'],
    ['Suppression expiring in 7 days', 'info', 'email to owner'],
    ['Cloud account coverage degraded', 'warning', 'in-app']
  ],
  reports: [
    'Benchmark compliance by framework and account',
    'Finding trend by severity and service',
    'Mean time to remediate by finding class',
    'Suppression register with justification and expiry',
    'IAM over-privilege summary',
    'Coverage: assessed services versus available services'
  ],
  events: [
    'cloud.account_connected', 'cloud.assessment_completed', 'cloud.finding_raised',
    'cloud.finding_resolved', 'cloud.remediation_executed', 'cloud.remediation_denied',
    'cloud.suppression_created', 'cloud.suppression_expired', 'cloud.drift_detected',
    'cloud.iac_scan_failed'
  ],
  apis: [
    ['GET',  '/v1/cloud/findings', 'List posture findings'],
    ['GET',  '/v1/cloud/accounts', 'Connected accounts and coverage'],
    ['POST', '/v1/cloud/accounts', 'Connect an account'],
    ['POST', '/v1/cloud/findings/{id}/remediate', 'Execute remediation'],
    ['POST', '/v1/cloud/findings/{id}/suppress', 'Suppress with justification'],
    ['GET',  '/v1/cloud/benchmarks/{framework}', 'Compliance status'],
    ['POST', '/v1/cloud/iac/scan', 'Scan an IaC template']
  ],
  future: [
    'Runtime workload protection with eBPF sensors',
    'Attack-path analysis combining posture and identity',
    'Automated least-privilege policy generation',
    'Multi-cloud unified asset graph'
  ],
  deps: ['identity-security', 'vulnerability-management'],
  metrics: [
    ['Drift detection latency', '< 15 min', 'continuous'],
    ['Benchmark control coverage', '≥ 95%', 'per release'],
    ['Auto-remediation success rate', '≥ 98%', 'monthly'],
    ['Assessment completeness', '≥ 99% of services', 'daily']
  ]
},

/* ═════════════════════════════════════════════════ 9. IDENTITY SECURITY */
{
  id: 'identity-security', code: 'IDS', name: 'Identity Security', pillar: 'identity',
  edition: 'Essentials', priority: 'P0', phase: 1,
  purpose:
    'Govern who can access what, prove it continuously, and detect identity-based attack '
    + 'techniques. Identity is the primary attack surface in a perimeter-less estate, so this '
    + 'module owns authentication, authorisation, privileged access and identity threat detection.',
  outcomes: [
    'Enforce MFA on 100% of privileged access',
    'Detect credential-based attacks within 60 seconds',
    'Eliminate standing privilege through just-in-time elevation',
    'Provide a complete, provable access review trail'
  ],
  businessRules: [
    ['IDS-BR-01', 'Privileged access MUST be just-in-time and time-bounded; standing admin rights are prohibited by default.'],
    ['IDS-BR-02', 'MFA exemption is a critical permission requiring four-eyes approval and automatic expiry.'],
    ['IDS-BR-03', 'Separation of duties MUST be enforced in the data model, not only the interface.'],
    ['IDS-BR-04', 'Every authentication decision MUST be logged, including the policies evaluated.'],
    ['IDS-BR-05', 'Access reviews MUST be completed within their cycle; overdue reviews escalate automatically.'],
    ['IDS-BR-06', 'Service accounts MUST have an accountable human owner and a documented rotation schedule.']
  ],
  stories: [
    ['IDS-US-01', 'administrator', 'grant a contractor elevated rights that expire automatically', 'temporary access does not become permanent'],
    ['IDS-US-02', 'security officer', 'be unable to grant myself new permissions', 'separation of duties is real, not procedural'],
    ['IDS-US-03', 'auditor', 'see every access grant, who approved it and why', 'access review is evidence-based'],
    ['IDS-US-04', 'analyst', 'be alerted to impossible travel or credential stuffing', 'identity attacks surface immediately'],
    ['IDS-US-05', 'manager', 'certify my team access quarterly in one workflow', 'reviews are completed rather than avoided'],
    ['IDS-US-06', 'engineer', 'retrieve a service credential without ever seeing it', 'secrets do not spread through the organisation']
  ],
  functional: [
    ['IDS-FR-01', 'Directory integration: Active Directory, Entra ID, Okta, LDAP, generic SAML and OIDC.', 'MUST'],
    ['IDS-FR-02', 'Multi-factor authentication: TOTP, WebAuthn/FIDO2, push, SMS and email.', 'MUST'],
    ['IDS-FR-03', 'Just-in-time privileged elevation with approval and automatic expiry.', 'MUST'],
    ['IDS-FR-04', 'Role-based access control with two axes: entitlement roles and administrative roles.', 'MUST'],
    ['IDS-FR-05', 'Separation-of-duties enforcement at the persistence layer.', 'MUST'],
    ['IDS-FR-06', 'Identity threat detection: impossible travel, credential stuffing, password spray, anomalous privilege use.', 'MUST'],
    ['IDS-FR-07', 'Access review campaigns with escalation on overdue items.', 'MUST'],
    ['IDS-FR-08', 'Credential vault with zero-knowledge retrieval for service accounts.', 'SHOULD'],
    ['IDS-FR-09', 'Passwordless authentication as the default option.', 'SHOULD'],
    ['IDS-FR-10', 'Session risk re-evaluation continuously, not only at logon.', 'SHOULD'],
    ['IDS-FR-11', 'Entitlement mining to recommend role definitions from observed access.', 'COULD']
  ],
  acceptance: [
    ['IDS-AC-01', 'Given a JIT elevation with a 4-hour window, when the window expires, then the elevated role is removed automatically and the removal is audited.'],
    ['IDS-AC-02', 'Given a Security Officer attempts to grant themselves an admin role, when the request is submitted, then it is denied and the denial is audited.'],
    ['IDS-AC-03', 'Given an MFA exemption request, when submitted, then it requires a second approver and carries a mandatory expiry.'],
    ['IDS-AC-04', 'Given logons from two geographically impossible locations within 20 minutes, when the second occurs, then a critical identity detection is raised.'],
    ['IDS-AC-05', 'Given an access review is overdue, when the grace period elapses, then it escalates to the reviewer manager automatically.'],
    ['IDS-AC-06', 'Given a service credential is retrieved through the vault, when the retrieval completes, then the plaintext was never returned to the requesting user interface.']
  ],
  navigation: [
    'Identity › Users — directory-synced principals and attributes',
    'Identity › Roles — entitlement roles with inheritance and dynamic membership',
    'Identity › Admin Roles — permission matrix and scoped delegation',
    'Identity › Elevation — JIT requests, approvals and active elevations',
    'Identity › Reviews — access review campaigns',
    'Identity › Threats — identity-based detections',
    'Identity › Vault — service credentials and rotation schedule'
  ],
  permissions: [
    ['identity.view', 'normal', 'View users, roles and assignments'],
    ['identity.role.write', 'sensitive', 'Create or modify entitlement roles'],
    ['identity.assign', 'sensitive', 'Assign roles to principals'],
    ['identity.delegate', 'critical', 'Grant administrative roles'],
    ['identity.mfa.exempt', 'critical', 'Grant an MFA exemption'],
    ['identity.elevate.approve', 'sensitive', 'Approve a JIT elevation'],
    ['identity.review.certify', 'sensitive', 'Certify an access review'],
    ['identity.vault.read', 'critical', 'Retrieve a vaulted credential']
  ],
  errors: [
    ['IDS-E-001', 'SELF_DELEGATION_DENIED', 'A principal attempted to grant themselves privilege.', 'Deny; audit as a security event; notify the security lead.'],
    ['IDS-E-002', 'MFA_REQUIRED', 'Access requires a second factor not yet satisfied.', 'Challenge; never bypass; log the challenge outcome.'],
    ['IDS-E-003', 'ELEVATION_EXPIRED', 'A JIT elevation lapsed mid-session.', 'Downgrade in place; notify; do not terminate work in progress destructively.'],
    ['IDS-E-004', 'DIRECTORY_UNREACHABLE', 'Identity provider is unavailable.', 'Use cached group membership within the configured grace window; deny new privilege grants.'],
    ['IDS-E-005', 'REVIEW_OVERDUE', 'An access review passed its due date.', 'Escalate; optionally auto-revoke per policy.'],
    ['IDS-E-006', 'SOD_VIOLATION', 'Requested combination violates separation of duties.', 'Reject with the conflicting entitlements named.']
  ],
  notifications: [
    ['Impossible travel detected', 'critical', 'in-app, email, PagerDuty'],
    ['Privilege elevation requested', 'warning', 'in-app, email to approvers'],
    ['MFA exemption requested', 'critical', 'in-app, email to security leads'],
    ['Access review due in 7 days', 'info', 'email to reviewer'],
    ['Access review overdue', 'warning', 'email to reviewer and manager'],
    ['Credential rotation due', 'warning', 'email to owner']
  ],
  reports: [
    'Privileged access: who holds what, and for how long',
    'MFA coverage by user population',
    'Access review completion and revocation outcomes',
    'Identity threat detections by technique',
    'Standing privilege trend (target: zero)',
    'Service account inventory with owner and rotation status'
  ],
  events: [
    'identity.auth_success', 'identity.auth_failure', 'identity.mfa_challenged',
    'identity.mfa_success', 'identity.mfa_failure', 'identity.role_assigned',
    'identity.role_revoked', 'identity.elevation_requested', 'identity.elevation_granted',
    'identity.elevation_expired', 'identity.delegation_denied', 'identity.review_started',
    'identity.review_certified', 'identity.review_overdue', 'identity.vault_accessed',
    'identity.sod_violation', 'identity.threat_detected'
  ],
  apis: [
    ['GET',  '/v1/principals', 'List principals'],
    ['GET',  '/v1/principals/{id}/roles', 'Effective roles with derivation reason'],
    ['POST', '/v1/access-roles', 'Create an entitlement role'],
    ['POST', '/v1/access-roles/{id}/members', 'Assign, optionally time-bounded'],
    ['GET',  '/v1/me/permissions', 'Caller effective permissions'],
    ['POST', '/v1/identity/elevate', 'Request JIT elevation'],
    ['GET',  '/v1/identity/reviews', 'Access review campaigns'],
    ['POST', '/v1/identity/vault/retrieve', 'Retrieve a vaulted credential']
  ],
  future: [
    'Continuous authentication using behavioural biometrics',
    'Entitlement mining and automatic role recommendation',
    'Decentralised identity and verifiable credential support',
    'Cross-cloud permission unification'
  ],
  deps: [],
  metrics: [
    ['MFA coverage (privileged)', '100%', 'daily'],
    ['Standing privileged accounts', '0', 'daily'],
    ['Access review completion', '≥ 98% on time', 'per cycle'],
    ['Identity detection latency', '< 60 s', 'continuous']
  ]
},

/* ══════════════════════════════════════════════════ 10. PATCH MANAGEMENT */
{
  id: 'patch-management', code: 'PTM', name: 'Patch Management', pillar: 'posture',
  edition: 'Professional', priority: 'P1', phase: 2,
  purpose:
    'Close the window between vulnerability disclosure and remediation across operating systems '
    + 'and third-party applications, with staged rollout and reliable rollback so patching does '
    + 'not itself become the outage.',
  outcomes: [
    'Patch 95% of critical vulnerabilities within 7 days of release',
    'Zero unplanned outages caused by patch deployment',
    'Provide rollback for any deployed patch',
    'Cover Windows, Linux and macOS plus common third-party applications'
  ],
  businessRules: [
    ['PTM-BR-01', 'Patches MUST progress through rings: test, pilot, broad, with automatic halt on failure-rate regression.'],
    ['PTM-BR-02', 'Maintenance windows MUST be respected; emergency patching outside a window requires explicit authorisation.'],
    ['PTM-BR-03', 'A patch that fails on more than the configured threshold of hosts MUST halt automatically.'],
    ['PTM-BR-04', 'Reboot-required patches MUST honour user deferral limits and communicate deadlines.'],
    ['PTM-BR-05', 'Patch approval and deployment MUST be separable duties.']
  ],
  stories: [
    ['PTM-US-01', 'IT administrator', 'deploy patches in rings with automatic halt on failure', 'a bad patch affects ten machines rather than ten thousand'],
    ['PTM-US-02', 'user', 'defer a reboot up to a stated deadline', 'patching does not interrupt a critical task'],
    ['PTM-US-03', 'security lead', 'see which vulnerabilities remain unpatched and their exposure', 'I can prioritise by risk rather than count'],
    ['PTM-US-04', 'administrator', 'roll back a patch that caused a regression', 'recovery does not require reimaging'],
    ['PTM-US-05', 'compliance officer', 'evidence patch SLA attainment', 'we can demonstrate control effectiveness']
  ],
  functional: [
    ['PTM-FR-01', 'OS patch management for Windows, Linux distributions and macOS.', 'MUST'],
    ['PTM-FR-02', 'Third-party application patching for a maintained catalogue.', 'MUST'],
    ['PTM-FR-03', 'Ring-based staged deployment with automatic halt.', 'MUST'],
    ['PTM-FR-04', 'Maintenance window enforcement with emergency override.', 'MUST'],
    ['PTM-FR-05', 'Reboot orchestration with user deferral and deadline.', 'MUST'],
    ['PTM-FR-06', 'Patch rollback where the platform supports it.', 'MUST'],
    ['PTM-FR-07', 'Vulnerability-to-patch correlation for risk-based prioritisation.', 'SHOULD'],
    ['PTM-FR-08', 'Bandwidth-aware distribution with site-local caching.', 'SHOULD'],
    ['PTM-FR-09', 'Pre-deployment compatibility testing against a golden image.', 'COULD'],
    ['PTM-FR-10', 'Automatic patch scheduling driven by exploit-in-the-wild signals.', 'COULD']
  ],
  acceptance: [
    ['PTM-AC-01', 'Given a patch fails on 10% of the pilot ring, when the threshold is evaluated, then the rollout halts and owners are notified.'],
    ['PTM-AC-02', 'Given a maintenance window of 22:00–02:00, when a non-emergency patch is scheduled, then it does not execute outside that window.'],
    ['PTM-AC-03', 'Given a reboot-required patch with a 72-hour deferral limit, when the limit is reached, then the reboot is enforced with prior user warning.'],
    ['PTM-AC-04', 'Given a deployed patch is rolled back, when rollback completes, then the prior version is restored and the state is reported accurately.'],
    ['PTM-AC-05', 'Given a critical CVE with an available patch, when 7 days elapse without deployment, then an SLA breach is recorded.']
  ],
  navigation: [
    'Patch › Overview — compliance posture and SLA attainment',
    'Patch › Catalogue — available patches with severity and CVE mapping',
    'Patch › Deployments — active and historical rollouts by ring',
    'Patch › Rings — ring membership and promotion criteria',
    'Patch › Windows — maintenance window configuration'
  ],
  permissions: [
    ['patch.view', 'normal', 'View patch status and catalogue'],
    ['patch.approve', 'sensitive', 'Approve a patch for deployment'],
    ['patch.deploy', 'sensitive', 'Deploy an approved patch'],
    ['patch.emergency', 'critical', 'Deploy outside a maintenance window'],
    ['patch.rollback', 'critical', 'Roll back a deployed patch'],
    ['patch.ring.write', 'sensitive', 'Modify ring membership']
  ],
  errors: [
    ['PTM-E-001', 'PATCH_FAILED', 'Installation failed on an endpoint.', 'Record the failure code; retry once; exclude from ring promotion.'],
    ['PTM-E-002', 'REBOOT_DEFERRED', 'User deferred a required reboot.', 'Track against the deferral limit; escalate as the deadline nears.'],
    ['PTM-E-003', 'WINDOW_MISSED', 'Deployment could not complete within the window.', 'Pause; resume in the next window; never overrun silently.'],
    ['PTM-E-004', 'ROLLBACK_UNSUPPORTED', 'The platform does not support rolling back this patch.', 'State this before deployment, not after.'],
    ['PTM-E-005', 'DEPENDENCY_MISSING', 'A prerequisite patch is absent.', 'Resolve the chain automatically or report the required order.'],
    ['PTM-E-006', 'RING_HALTED', 'Failure rate exceeded the halt threshold.', 'Stop promotion; notify; require explicit resume.']
  ],
  notifications: [
    ['Critical patch available', 'warning', 'in-app, email'],
    ['Rollout halted on failure rate', 'critical', 'in-app, email'],
    ['Reboot required by deadline', 'warning', 'endpoint toast, email'],
    ['Patch SLA breach', 'warning', 'in-app, email to security lead'],
    ['Rollback completed', 'info', 'in-app']
  ],
  reports: [
    'Patch compliance by OS, ring and business unit',
    'SLA attainment for critical and high severity',
    'Deployment success and failure rates by patch',
    'Reboot deferral distribution',
    'Unpatched critical vulnerabilities with exposure context'
  ],
  events: [
    'patch.catalogue_updated', 'patch.approved', 'patch.deployment_started',
    'patch.deployment_completed', 'patch.installed', 'patch.failed',
    'patch.ring_halted', 'patch.rollback_started', 'patch.rollback_completed',
    'patch.reboot_deferred', 'patch.reboot_enforced', 'patch.sla_breached'
  ],
  apis: [
    ['GET',  '/v1/patches', 'Patch catalogue'],
    ['POST', '/v1/patches/{id}/approve', 'Approve for deployment'],
    ['POST', '/v1/patches/{id}/deploy', 'Deploy to a ring'],
    ['POST', '/v1/patches/{id}/rollback', 'Roll back'],
    ['GET',  '/v1/patches/compliance', 'Compliance posture'],
    ['GET',  '/v1/patches/rings', 'Ring configuration']
  ],
  future: [
    'Exploit-prediction-driven automatic prioritisation',
    'Virtual patching via compensating controls where patching is impossible',
    'Compatibility prediction from fleet-wide telemetry',
    'Firmware and BIOS patching'
  ],
  deps: ['vulnerability-management', 'endpoint-security'],
  metrics: [
    ['Critical patch SLA (7 days)', '≥ 95%', 'monthly'],
    ['Patch-caused incidents', '0', 'monthly'],
    ['Deployment success rate', '≥ 98%', 'per rollout'],
    ['Mean time to patch (critical)', '< 72 h', 'monthly']
  ]
},

/* ═══════════════════════════════════ 11. VULNERABILITY MANAGEMENT */
{
  id: 'vulnerability-management', code: 'VLM', name: 'Vulnerability Management', pillar: 'posture',
  edition: 'Professional', priority: 'P1', phase: 2,
  purpose:
    'Discover, prioritise and track vulnerabilities across the estate using exposure and '
    + 'exploitability rather than CVSS alone, so remediation effort goes where real risk is.',
  outcomes: [
    'Maintain continuous vulnerability visibility without scheduled scan windows',
    'Prioritise by exploitability and asset criticality, not raw CVSS',
    'Track remediation SLA per severity',
    'Reconcile findings with available patches automatically'
  ],
  businessRules: [
    ['VLM-BR-01', 'Prioritisation MUST combine CVSS, exploit availability, asset criticality and network exposure.'],
    ['VLM-BR-02', 'A vulnerability MUST NOT be closed without evidence: a rescan, patch confirmation or accepted-risk record.'],
    ['VLM-BR-03', 'Risk acceptance requires an owner, justification and expiry.'],
    ['VLM-BR-04', 'Agent-based assessment is continuous; network scanning is supplementary and MUST be rate-limited.'],
    ['VLM-BR-05', 'Findings MUST reconcile with the patch catalogue to show a remediation path.']
  ],
  stories: [
    ['VLM-US-01', 'security analyst', 'see the twenty vulnerabilities that actually matter', 'I am not paralysed by ten thousand findings'],
    ['VLM-US-02', 'IT lead', 'see which patch resolves which vulnerabilities', 'one action closes many findings'],
    ['VLM-US-03', 'risk manager', 'record accepted risk with an expiry', 'exceptions are reviewed rather than forgotten'],
    ['VLM-US-04', 'analyst', 'know which vulnerabilities have exploits in the wild', 'urgency reflects reality'],
    ['VLM-US-05', 'auditor', 'see remediation SLA attainment by severity', 'control effectiveness is measurable']
  ],
  functional: [
    ['VLM-FR-01', 'Continuous agent-based vulnerability assessment.', 'MUST'],
    ['VLM-FR-02', 'Risk-based prioritisation combining CVSS, exploit intelligence, criticality and exposure.', 'MUST'],
    ['VLM-FR-03', 'Patch reconciliation showing the remediation path per finding.', 'MUST'],
    ['VLM-FR-04', 'Risk acceptance with owner, justification and expiry.', 'MUST'],
    ['VLM-FR-05', 'Evidence-based closure through rescan or patch confirmation.', 'MUST'],
    ['VLM-FR-06', 'Authenticated network scanning as a supplement with rate limiting.', 'SHOULD'],
    ['VLM-FR-07', 'Software bill of materials generation per host.', 'SHOULD'],
    ['VLM-FR-08', 'Container image scanning in the registry and at runtime.', 'SHOULD'],
    ['VLM-FR-09', 'Attack-path analysis showing chained exploitability.', 'COULD']
  ],
  acceptance: [
    ['VLM-AC-01', 'Given a vulnerability with a public exploit on an internet-facing asset, when prioritisation runs, then it ranks above a higher-CVSS finding on an isolated asset.'],
    ['VLM-AC-02', 'Given a vulnerability is marked resolved, when no rescan or patch evidence exists, then closure is rejected.'],
    ['VLM-AC-03', 'Given a risk acceptance expires, when the expiry passes, then the finding reopens and the owner is notified.'],
    ['VLM-AC-04', 'Given a patch resolves 40 findings, when it is applied, then all 40 close automatically on the next assessment.'],
    ['VLM-AC-05', 'Given network scanning is enabled, when it runs, then it respects the configured rate limit and excluded ranges.']
  ],
  navigation: [
    'Vulnerabilities › Overview — risk-ranked findings',
    'Vulnerabilities › Assets — findings grouped by asset with criticality',
    'Vulnerabilities › Remediation — patch reconciliation and effort estimate',
    'Vulnerabilities › Exceptions — accepted risks with expiry',
    'Vulnerabilities › SBOM — software inventory per host'
  ],
  permissions: [
    ['vuln.view', 'normal', 'View vulnerability findings'],
    ['vuln.scan.trigger', 'normal', 'Trigger an assessment'],
    ['vuln.accept_risk', 'critical', 'Record an accepted risk'],
    ['vuln.close', 'sensitive', 'Close a finding with evidence'],
    ['vuln.scan.network', 'sensitive', 'Configure network scanning']
  ],
  errors: [
    ['VLM-E-001', 'SCAN_INCOMPLETE', 'Assessment could not cover all components.', 'Report partial coverage explicitly with the gap named.'],
    ['VLM-E-002', 'NO_REMEDIATION', 'No patch or mitigation is available.', 'Flag for compensating control; do not silently defer.'],
    ['VLM-E-003', 'CLOSURE_WITHOUT_EVIDENCE', 'Closure attempted without proof.', 'Reject; list acceptable evidence types.'],
    ['VLM-E-004', 'ACCEPTANCE_EXPIRED', 'A risk acceptance lapsed.', 'Reopen the finding; notify the owner.'],
    ['VLM-E-005', 'SCAN_RATE_EXCEEDED', 'Network scan exceeded its rate limit.', 'Throttle; extend duration; report delayed completion.']
  ],
  notifications: [
    ['Critical vulnerability with known exploit', 'critical', 'in-app, email, PagerDuty'],
    ['New vulnerability on a critical asset', 'warning', 'in-app, email'],
    ['Risk acceptance expiring', 'info', 'email to owner'],
    ['Remediation SLA breach', 'warning', 'in-app, email'],
    ['Assessment coverage degraded', 'warning', 'in-app']
  ],
  reports: [
    'Risk-ranked vulnerability register',
    'Remediation SLA attainment by severity',
    'Exposure trend over time',
    'Findings by asset criticality tier',
    'Accepted risk register with expiry',
    'SBOM export for supply-chain review'
  ],
  events: [
    'vuln.assessment_completed', 'vuln.finding_raised', 'vuln.finding_closed',
    'vuln.risk_accepted', 'vuln.acceptance_expired', 'vuln.exploit_observed',
    'vuln.sla_breached', 'vuln.network_scan_started', 'vuln.sbom_generated'
  ],
  apis: [
    ['GET',  '/v1/vulnerabilities', 'Risk-ranked findings'],
    ['GET',  '/v1/vulnerabilities/{id}', 'Finding detail with remediation path'],
    ['POST', '/v1/vulnerabilities/{id}/accept', 'Record accepted risk'],
    ['POST', '/v1/vulnerabilities/scan', 'Trigger assessment'],
    ['GET',  '/v1/vulnerabilities/sbom/{hostId}', 'Host SBOM'],
    ['GET',  '/v1/vulnerabilities/sla', 'SLA attainment']
  ],
  future: [
    'Exploit prediction scoring integrated into ranking',
    'Automated compensating-control recommendation',
    'Supply-chain risk scoring from SBOM provenance',
    'Attack-path chaining across hosts'
  ],
  deps: ['endpoint-security', 'threat-intelligence', 'patch-management'],
  metrics: [
    ['Assessment coverage', '≥ 99% of hosts', 'daily'],
    ['Critical remediation SLA', '≥ 95% in 7 days', 'monthly'],
    ['False-positive rate', '< 2%', 'quarterly'],
    ['Mean exposure window', '< 14 days', 'monthly']
  ]
},

/* ═══════════════════════════════════════════════════════════════ 12. MDM */
{
  id: 'mdm', code: 'MDM', name: 'Mobile Device Management', pillar: 'endpoint',
  edition: 'Professional', priority: 'P2', phase: 5,
  purpose:
    'Enrol, configure, secure and retire mobile and desktop endpoints across iOS, Android, '
    + 'Windows, macOS and ChromeOS, including bring-your-own-device scenarios where the '
    + 'organisation controls corporate data without owning the device.',
  outcomes: [
    'Zero-touch enrolment for corporate-owned devices',
    'Separate corporate and personal data on BYOD with selective wipe',
    'Enforce encryption, passcode and OS-version baselines',
    'Retire a device and revoke access in under 5 minutes'
  ],
  businessRules: [
    ['MDM-BR-01', 'On BYOD, only the corporate work profile may be wiped; personal data MUST never be touched.'],
    ['MDM-BR-02', 'Location tracking on personal devices requires explicit, revocable user consent.'],
    ['MDM-BR-03', 'A non-compliant device MUST lose access to corporate resources before remediation, not after.'],
    ['MDM-BR-04', 'Full-device wipe is a critical action requiring four-eyes approval for corporate devices.'],
    ['MDM-BR-05', 'Enrolment MUST be attested where the platform supports it.']
  ],
  stories: [
    ['MDM-US-01', 'IT administrator', 'ship a device that configures itself on first boot', 'onboarding does not require a technician'],
    ['MDM-US-02', 'employee', 'know my personal data is untouchable on my own phone', 'I am willing to enrol'],
    ['MDM-US-03', 'security lead', 'block corporate access from a jailbroken device', 'compromised devices cannot reach data'],
    ['MDM-US-04', 'administrator', 'selectively wipe corporate data when someone leaves', 'offboarding is clean and proportionate'],
    ['MDM-US-05', 'compliance officer', 'prove encryption is enforced on every device', 'we meet regulatory baselines']
  ],
  functional: [
    ['MDM-FR-01', 'Enrolment: zero-touch (DEP, Autopilot, Zero-Touch), user-initiated and BYOD work profile.', 'MUST'],
    ['MDM-FR-02', 'Configuration profiles: Wi-Fi, VPN, certificates, email, restrictions.', 'MUST'],
    ['MDM-FR-03', 'Compliance policy with automatic access revocation on breach.', 'MUST'],
    ['MDM-FR-04', 'Selective wipe of corporate data on BYOD.', 'MUST'],
    ['MDM-FR-05', 'Full wipe with four-eyes approval for corporate devices.', 'MUST'],
    ['MDM-FR-06', 'Jailbreak and root detection.', 'MUST'],
    ['MDM-FR-07', 'Application management: deploy, update, remove, and app allow/deny lists.', 'SHOULD'],
    ['MDM-FR-08', 'Certificate lifecycle via SCEP or ACME.', 'SHOULD'],
    ['MDM-FR-09', 'Kiosk and single-app mode.', 'SHOULD'],
    ['MDM-FR-10', 'Location tracking with consent and audit.', 'COULD'],
    ['MDM-FR-11', 'Content and document management with per-file policy.', 'COULD']
  ],
  acceptance: [
    ['MDM-AC-01', 'Given a BYOD selective wipe, when it completes, then corporate data is removed and personal data is verifiably untouched.'],
    ['MDM-AC-02', 'Given a device becomes non-compliant, when the next evaluation runs, then corporate resource access is revoked within 5 minutes.'],
    ['MDM-AC-03', 'Given a jailbroken device attempts enrolment, when detection runs, then enrolment is refused and the attempt is audited.'],
    ['MDM-AC-04', 'Given a full-wipe request for a corporate device, when submitted, then it requires a second approver before execution.'],
    ['MDM-AC-05', 'Given a zero-touch device is powered on, when it completes setup, then all assigned profiles are applied without user action.']
  ],
  navigation: [
    'Devices › Inventory — all managed devices with compliance state',
    'Devices › Enrolment — programmes, tokens and pending enrolments',
    'Devices › Profiles — configuration profile library',
    'Devices › Compliance — policies and non-compliant devices',
    'Devices › Applications — managed app catalogue and assignment'
  ],
  permissions: [
    ['mdm.view', 'normal', 'View device inventory'],
    ['mdm.enrol', 'sensitive', 'Configure enrolment programmes'],
    ['mdm.profile.write', 'sensitive', 'Create or edit configuration profiles'],
    ['mdm.wipe.selective', 'sensitive', 'Selectively wipe corporate data'],
    ['mdm.wipe.full', 'critical', 'Perform a full device wipe'],
    ['mdm.location', 'critical', 'Enable location tracking']
  ],
  errors: [
    ['MDM-E-001', 'ENROLMENT_FAILED', 'Device could not complete enrolment.', 'Report the platform error verbatim with a remediation hint.'],
    ['MDM-E-002', 'PROFILE_REJECTED', 'The OS rejected a configuration profile.', 'Surface the OS reason; do not report success.'],
    ['MDM-E-003', 'DEVICE_UNREACHABLE', 'Device has not checked in.', 'Queue the command; show last-seen; expire after the configured period.'],
    ['MDM-E-004', 'WIPE_UNCONFIRMED', 'Wipe was issued but not confirmed by the device.', 'Keep the device in wipe-pending; never mark it clean.'],
    ['MDM-E-005', 'COMPLIANCE_UNKNOWN', 'Compliance state cannot be determined.', 'Treat as non-compliant; do not fail open.']
  ],
  notifications: [
    ['Device non-compliant', 'warning', 'in-app, email to user and admin'],
    ['Jailbreak detected', 'critical', 'in-app, email, SIEM'],
    ['Enrolment completed', 'info', 'in-app'],
    ['Wipe pending confirmation', 'warning', 'in-app'],
    ['Certificate expiring', 'warning', 'email to admin']
  ],
  reports: [
    'Device inventory by platform, ownership and compliance',
    'Encryption and passcode enforcement coverage',
    'OS version distribution against the supported baseline',
    'Enrolment funnel and failure causes',
    'Application deployment status'
  ],
  events: [
    'mdm.device_enrolled', 'mdm.device_retired', 'mdm.profile_applied',
    'mdm.profile_rejected', 'mdm.compliance_changed', 'mdm.jailbreak_detected',
    'mdm.wipe_selective', 'mdm.wipe_full', 'mdm.app_deployed', 'mdm.certificate_issued'
  ],
  apis: [
    ['GET',  '/v1/mdm/devices', 'Device inventory'],
    ['POST', '/v1/mdm/devices/{id}/wipe', 'Selective or full wipe'],
    ['GET',  '/v1/mdm/profiles', 'Configuration profiles'],
    ['POST', '/v1/mdm/profiles/{id}/assign', 'Assign a profile'],
    ['GET',  '/v1/mdm/compliance', 'Compliance state summary'],
    ['POST', '/v1/mdm/apps/{id}/deploy', 'Deploy a managed application']
  ],
  future: [
    'Declarative device management on Apple platforms',
    'Android Enterprise dedicated-device provisioning at scale',
    'Automated device lifecycle from procurement to disposal',
    'eSIM and cellular plan management'
  ],
  deps: ['identity-security', 'device-control'],
  metrics: [
    ['Enrolment success rate', '≥ 98%', 'monthly'],
    ['Compliance rate', '≥ 95%', 'daily'],
    ['Time to revoke access', '< 5 min', 'per event'],
    ['Encryption coverage', '100%', 'daily']
  ]
},

/* ═════════════════════════════════════════════════════ 13. REMOTE ACCESS */
{
  id: 'remote-access', code: 'RMA', name: 'Remote Access', pillar: 'identity',
  edition: 'Essentials', priority: 'P0', phase: 1,
  purpose:
    'Deliver Windows, Linux and macOS desktops and published applications to any device through '
    + 'a browser or native client, with policy resolved per identity rather than per server. '
    + 'This is the module the platform was founded on and it remains the primary access path.',
  outcomes: [
    'Publish applications and desktops without RDS client access licences',
    'Resolve configuration per user with full provenance',
    'Deliver sessions to any device via HTML5 with no client install',
    'Prove months later exactly what policy applied to any past session'
  ],
  businessRules: [
    ['RMA-BR-01', 'Configuration resolves per identity: system, then role, then group, then user, then device.'],
    ['RMA-BR-02', 'A locked setting at a higher scope MUST NOT be overridable at a lower one.'],
    ['RMA-BR-03', 'The effective configuration MUST be stored on the session record for later proof.'],
    ['RMA-BR-04', 'Session admission MUST pass licence, geography and risk gates in that order.'],
    ['RMA-BR-05', 'Recording playback is itself an audited event.'],
    ['RMA-BR-06', 'Local server accounts MUST be provisioned through the platform, never by hand on the host.']
  ],
  stories: [
    ['RMA-US-01', 'user', 'reach my Windows application from a browser on any device', 'I can work without a managed laptop'],
    ['RMA-US-02', 'administrator', 'set an idle timeout for the Finance role and see which users it affects', 'policy changes are predictable'],
    ['RMA-US-03', 'auditor', 'prove a contractor could not download files on a specific past date', 'compliance questions have definitive answers'],
    ['RMA-US-04', 'administrator', 'create a local service account on a Linux host from the same console I use for Windows', 'I do not learn three tools'],
    ['RMA-US-05', 'security officer', 'terminate a session automatically when risk rises mid-session', 'access decisions are continuous'],
    ['RMA-US-06', 'helpdesk agent', 'shadow a session with the user consent prompt', 'support is effective and respectful']
  ],
  functional: [
    ['RMA-FR-01', 'HTML5 browser access with no plugin or client installation.', 'MUST'],
    ['RMA-FR-02', 'Native clients for Windows, macOS, Linux, iOS and Android.', 'MUST'],
    ['RMA-FR-03', 'Application publishing and full desktop delivery.', 'MUST'],
    ['RMA-FR-04', 'Per-identity configuration resolution with provenance chain.', 'MUST'],
    ['RMA-FR-05', 'Effective configuration persisted on the session record.', 'MUST'],
    ['RMA-FR-06', 'Cross-platform local user provisioning for Windows, Linux and macOS.', 'MUST'],
    ['RMA-FR-07', 'Gateway with single sign-on, load balancing and failover.', 'MUST'],
    ['RMA-FR-08', 'Session shadowing with configurable consent.', 'MUST'],
    ['RMA-FR-09', 'Session recording with searchable metadata.', 'SHOULD'],
    ['RMA-FR-10', 'Universal and virtual printing.', 'SHOULD'],
    ['RMA-FR-11', 'Policy simulation showing blast radius before saving.', 'SHOULD'],
    ['RMA-FR-12', 'Point-in-time configuration reconstruction.', 'SHOULD'],
    ['RMA-FR-13', 'Linux and macOS session publishing at parity with Windows.', 'COULD']
  ],
  acceptance: [
    ['RMA-AC-01', 'Given a user in the Finance role, when the effective configuration is requested, then the winning value and the full candidate chain are returned.'],
    ['RMA-AC-02', 'Given a setting locked at system scope, when a role attempts to override it, then the system value still applies.'],
    ['RMA-AC-03', 'Given a session started 90 days ago, when its effective configuration is queried, then the exact values that applied are returned from the session record.'],
    ['RMA-AC-04', 'Given a connection from a country outside the role allow-list, when admission is evaluated, then it is denied and the denial is durably audited.'],
    ['RMA-AC-05', 'Given a local user creation targeting a macOS host, when the job is planned, then dscl-based commands are generated rather than useradd or New-LocalUser.'],
    ['RMA-AC-06', 'Given a policy change is simulated, when the result is returned, then affected user count and breaking session count are both reported.']
  ],
  navigation: [
    'Access › Sessions — live sessions with telemetry and risk',
    'Access › Applications — published applications and grants',
    'Access › Hosts — host pools, health and capacity',
    'Access › Policy — role configuration with provenance',
    'Access › Local Users — cross-platform account provisioning',
    'Access › Recordings — session recordings and search'
  ],
  permissions: [
    ['session.view', 'normal', 'View live and historical sessions'],
    ['session.shadow', 'sensitive', 'Shadow a live session'],
    ['session.control', 'sensitive', 'Take input control'],
    ['session.disconnect', 'normal', 'Disconnect or log off a session'],
    ['recording.view', 'sensitive', 'Play back a recording'],
    ['recording.delete', 'critical', 'Delete a recording'],
    ['localuser.create', 'sensitive', 'Create local server users'],
    ['localuser.admin_group', 'critical', 'Add a local user to an administrative group'],
    ['policy.write', 'sensitive', 'Modify access policy'],
    ['app.publish', 'normal', 'Publish applications']
  ],
  errors: [
    ['RMA-E-001', 'LICENSE_DENIED', 'No licence covers the requested module or seats are exhausted.', 'Refuse admission; state the reason; audit durably.'],
    ['RMA-E-002', 'GEO_BLOCKED', 'Source country is outside the allow-list.', 'Refuse; audit durably; show the effective allow-list to admins only.'],
    ['RMA-E-003', 'RISK_BLOCKED', 'Fused risk score exceeded the termination threshold.', 'Refuse or terminate; record the full signal breakdown.'],
    ['RMA-E-004', 'HOST_UNAVAILABLE', 'No healthy host in the target pool.', 'Fail over; if none, queue with an honest wait estimate.'],
    ['RMA-E-005', 'POLICY_CONFLICT', 'Two bindings at equal precedence disagree.', 'Refuse the save; show both and require explicit priority.'],
    ['RMA-E-006', 'PROVISIONING_FAILED', 'A local user job failed on the host.', 'Report the platform error; leave state as pending; never mark enabled.']
  ],
  notifications: [
    ['Session terminated by risk', 'critical', 'in-app, email, SIEM'],
    ['Geo-blocked access attempt', 'warning', 'in-app, SIEM'],
    ['Host pool capacity warning', 'warning', 'in-app, email'],
    ['Local user provisioning failed', 'warning', 'in-app'],
    ['Session shadow started', 'notice', 'in-app to security leads'],
    ['Licence seats near limit', 'warning', 'in-app, email']
  ],
  reports: [
    'Session volume by user, host, client type and geography',
    'Digital employee experience score distribution',
    'Policy provenance report: which scope set each value',
    'Local account register across all platforms with rotation status',
    'Access denials by cause: licence, geography, risk',
    'Recording inventory and playback audit'
  ],
  events: [
    'session.requested', 'session.started', 'session.reconnected', 'session.ended',
    'session.killed', 'session.shadowed', 'session.control_taken',
    'session.recording_started', 'security.geo_blocked', 'security.risk_elevated',
    'policy.setting_changed', 'policy.simulated', 'localuser.created',
    'localuser.deleted', 'localuser.password_reset', 'app.published',
    'infra.host_registered', 'provisioning.succeeded', 'provisioning.failed'
  ],
  apis: [
    ['GET',  '/v1/sessions', 'List sessions'],
    ['POST', '/v1/sessions', 'Broker a new session'],
    ['POST', '/v1/sessions/{id}/disconnect', 'Disconnect'],
    ['POST', '/v1/sessions/{id}/shadow', 'Shadow a session'],
    ['GET',  '/v1/settings/effective', 'Effective configuration with provenance'],
    ['POST', '/v1/settings/simulate', 'Simulate a policy change'],
    ['GET',  '/v1/policy/as-of', 'Historical configuration reconstruction'],
    ['POST', '/v1/local-users', 'Provision a local account on any platform'],
    ['POST', '/v1/local-users/plan', 'Preview platform-specific commands'],
    ['GET',  '/v1/hosts', 'Host inventory']
  ],
  future: [
    'Full Linux and macOS session publishing parity',
    'Adaptive codec selection with AV1 support',
    'Browser-isolated publishing for untrusted endpoints',
    'GPU allocation per role for design workloads'
  ],
  deps: ['identity-security'],
  metrics: [
    ['Session admission latency p95', '< 3 s', 'continuous'],
    ['Policy resolution correctness', '100%', 'per release'],
    ['Provisioning success rate', '≥ 98%', 'weekly'],
    ['DEX score median', '≥ 85', 'daily']
  ]
},

/* ══════════════════════════════════════════════════════ 14. DEVICE CONTROL */
{
  id: 'device-control', code: 'DVC', name: 'Device Control', pillar: 'endpoint',
  edition: 'Professional', priority: 'P2', phase: 3,
  purpose:
    'Control which peripherals may attach to managed endpoints and what data may cross them. '
    + 'Removable media remains a persistent exfiltration and malware-introduction path that '
    + 'network controls cannot see.',
  outcomes: [
    'Enforce read-only or blocked removable storage by policy',
    'Allow-list specific approved devices by hardware identifier',
    'Log every file transferred to removable media',
    'Support temporary, expiring exceptions'
  ],
  businessRules: [
    ['DVC-BR-01', 'Default posture is deny for mass storage; allow-listing is explicit.'],
    ['DVC-BR-02', 'Exceptions MUST carry an owner, justification and expiry.'],
    ['DVC-BR-03', 'Blocking MUST NOT interfere with human-interface devices such as keyboards.'],
    ['DVC-BR-04', 'Encryption may be required as a condition of write access.'],
    ['DVC-BR-05', 'Every file copied to removable media MUST be logged with name, size and hash.']
  ],
  stories: [
    ['DVC-US-01', 'security administrator', 'block USB storage but allow approved encrypted drives', 'business continues while risk is controlled'],
    ['DVC-US-02', 'user', 'request temporary USB access with a business reason', 'exceptions are possible but visible'],
    ['DVC-US-03', 'analyst', 'see what was copied to removable media before an employee left', 'exfiltration is investigable'],
    ['DVC-US-04', 'administrator', 'allow-list a specific device serial number', 'control is precise rather than blunt']
  ],
  functional: [
    ['DVC-FR-01', 'Policy by device class: mass storage, optical, printer, Bluetooth, mobile, HID.', 'MUST'],
    ['DVC-FR-02', 'Allow-listing by vendor, product and serial number.', 'MUST'],
    ['DVC-FR-03', 'Access modes: block, read-only, full access.', 'MUST'],
    ['DVC-FR-04', 'File transfer logging with name, size and hash.', 'MUST'],
    ['DVC-FR-05', 'Time-bounded exceptions with approval.', 'MUST'],
    ['DVC-FR-06', 'Encryption enforcement as a condition of write.', 'SHOULD'],
    ['DVC-FR-07', 'Content inspection of files written to removable media.', 'SHOULD'],
    ['DVC-FR-08', 'Bluetooth and wireless peripheral control.', 'COULD']
  ],
  acceptance: [
    ['DVC-AC-01', 'Given mass storage is blocked, when a USB drive is inserted, then it is not mounted and the attempt is logged.'],
    ['DVC-AC-02', 'Given a device is allow-listed by serial, when it is inserted, then access is granted at the configured level.'],
    ['DVC-AC-03', 'Given a file is copied to approved removable media, when the copy completes, then name, size and hash are recorded.'],
    ['DVC-AC-04', 'Given an exception expires, when the device is next inserted, then the default policy applies again.'],
    ['DVC-AC-05', 'Given a USB keyboard is connected, when mass-storage blocking is active, then the keyboard functions normally.']
  ],
  navigation: [
    'Device Control › Policies — class rules and access modes',
    'Device Control › Allow-list — approved devices by identifier',
    'Device Control › Exceptions — active temporary grants',
    'Device Control › Activity — insertion and transfer log'
  ],
  permissions: [
    ['devctl.view', 'normal', 'View device control policy and activity'],
    ['devctl.policy.write', 'sensitive', 'Modify device control policy'],
    ['devctl.allowlist', 'sensitive', 'Add a device to the allow-list'],
    ['devctl.exception', 'sensitive', 'Grant a temporary exception']
  ],
  errors: [
    ['DVC-E-001', 'DEVICE_BLOCKED', 'A device was blocked by policy.', 'Notify the user with the reason and the request path.'],
    ['DVC-E-002', 'ENCRYPTION_REQUIRED', 'Write refused because the medium is unencrypted.', 'Offer to encrypt where supported.'],
    ['DVC-E-003', 'EXCEPTION_EXPIRED', 'A temporary grant lapsed.', 'Revert to default; notify the owner.'],
    ['DVC-E-004', 'IDENTIFIER_UNAVAILABLE', 'Device serial could not be read.', 'Treat as unlisted; do not fail open.']
  ],
  notifications: [
    ['Blocked device insertion', 'info', 'endpoint toast, in-app'],
    ['Large transfer to removable media', 'warning', 'in-app, email'],
    ['Exception expiring in 3 days', 'info', 'email to owner'],
    ['Unlisted device repeatedly attempted', 'warning', 'in-app']
  ],
  reports: [
    'Device insertion attempts by class and outcome',
    'Data volume transferred to removable media by user',
    'Allow-list inventory',
    'Exception register with expiry',
    'Top users by removable-media activity'
  ],
  events: [
    'devctl.device_inserted', 'devctl.device_blocked', 'devctl.device_allowed',
    'devctl.file_written', 'devctl.exception_granted', 'devctl.exception_expired',
    'devctl.policy_changed', 'devctl.encryption_enforced'
  ],
  apis: [
    ['GET',  '/v1/device-control/policies', 'List policies'],
    ['PUT',  '/v1/device-control/policies/{id}', 'Update a policy'],
    ['GET',  '/v1/device-control/allowlist', 'Allow-listed devices'],
    ['POST', '/v1/device-control/exceptions', 'Grant a temporary exception'],
    ['GET',  '/v1/device-control/activity', 'Insertion and transfer log']
  ],
  future: [
    'Content-aware blocking using DLP classification',
    'Automatic allow-list suggestion from observed benign usage',
    'Thunderbolt and DMA attack surface control'
  ],
  deps: ['endpoint-security'],
  metrics: [
    ['Policy enforcement rate', '100%', 'continuous'],
    ['Transfer log completeness', '100%', 'continuous'],
    ['Exception mean duration', '< 14 days', 'monthly']
  ]
},

/* ═════════════════════════════════════════════════════ 15. BROWSER SECURITY */
{
  id: 'browser-security', code: 'BRW', name: 'Browser Security', pillar: 'network',
  edition: 'Professional', priority: 'P2', phase: 4,
  purpose:
    'Protect the browser as the primary application surface: block malicious pages and downloads, '
    + 'prevent credential reuse against phishing sites, control extensions, and isolate untrusted '
    + 'content without degrading the user experience.',
  outcomes: [
    'Block phishing pages before credentials are submitted',
    'Prevent corporate password reuse on non-corporate sites',
    'Control browser extensions centrally',
    'Isolate risky content without blocking legitimate work'
  ],
  businessRules: [
    ['BRW-BR-01', 'Credential-reuse detection MUST operate on hashes; plaintext passwords never leave the endpoint.'],
    ['BRW-BR-02', 'Blocking MUST present a clear reason and a request-access path.'],
    ['BRW-BR-03', 'Extension policy MUST be allow-list based for managed browsers.'],
    ['BRW-BR-04', 'Browsing history collection MUST be limited to security-relevant events and disclosed to users.']
  ],
  stories: [
    ['BRW-US-01', 'user', 'be warned before entering my corporate password on a phishing page', 'a moment of inattention is not a breach'],
    ['BRW-US-02', 'administrator', 'allow only approved browser extensions', 'the extension supply chain is controlled'],
    ['BRW-US-03', 'analyst', 'see which users visited a malicious domain', 'incident scoping is fast'],
    ['BRW-US-04', 'user', 'open an unknown link in an isolated session', 'I can do my job without taking the risk locally']
  ],
  functional: [
    ['BRW-FR-01', 'Malicious URL and phishing page blocking.', 'MUST'],
    ['BRW-FR-02', 'Credential-reuse detection using hashed comparison.', 'MUST'],
    ['BRW-FR-03', 'Extension allow-listing and inventory.', 'MUST'],
    ['BRW-FR-04', 'Malicious download blocking with reputation and ML.', 'MUST'],
    ['BRW-FR-05', 'Remote browser isolation for untrusted content.', 'SHOULD'],
    ['BRW-FR-06', 'Data-loss controls: copy, paste, print and upload restrictions per site category.', 'SHOULD'],
    ['BRW-FR-07', 'Managed browser profile enforcement.', 'SHOULD'],
    ['BRW-FR-08', 'Browser vulnerability posture reporting.', 'COULD']
  ],
  acceptance: [
    ['BRW-AC-01', 'Given a known phishing page, when the user attempts to submit credentials, then submission is blocked and the user is warned.'],
    ['BRW-AC-02', 'Given a corporate password is typed on a non-corporate site, when detection runs, then it triggers on hash comparison without transmitting the password.'],
    ['BRW-AC-03', 'Given an extension is not allow-listed, when installation is attempted, then it is blocked and logged.'],
    ['BRW-AC-04', 'Given an isolated browsing session, when the user downloads a file, then the file is scanned before release to the endpoint.']
  ],
  navigation: [
    'Browser › Policy — URL categories, extensions, isolation rules',
    'Browser › Extensions — inventory and allow-list',
    'Browser › Activity — blocked pages, downloads, credential events',
    'Browser › Isolation — isolated session usage'
  ],
  permissions: [
    ['browser.view', 'normal', 'View browser policy and activity'],
    ['browser.policy.write', 'sensitive', 'Modify browser policy'],
    ['browser.extension.approve', 'sensitive', 'Approve an extension'],
    ['browser.isolation.config', 'sensitive', 'Configure isolation rules']
  ],
  errors: [
    ['BRW-E-001', 'PAGE_BLOCKED', 'Page blocked by policy or reputation.', 'Show category, reason and a request-access link.'],
    ['BRW-E-002', 'EXTENSION_BLOCKED', 'Extension not on the allow-list.', 'Log; offer the approval workflow.'],
    ['BRW-E-003', 'ISOLATION_UNAVAILABLE', 'Isolation service unreachable.', 'Fail closed for high-risk categories; warn for others.'],
    ['BRW-E-004', 'CREDENTIAL_REUSE', 'Corporate credential entered on an external site.', 'Block submission; force a password reset workflow.']
  ],
  notifications: [
    ['Credential reuse blocked', 'critical', 'in-app, email to user and SOC'],
    ['Phishing page blocked', 'warning', 'endpoint toast, in-app'],
    ['Unapproved extension attempted', 'info', 'in-app'],
    ['Malicious download blocked', 'warning', 'in-app, SIEM']
  ],
  reports: [
    'Blocked pages by category and user',
    'Credential reuse incidents',
    'Extension inventory and risk assessment',
    'Isolated session usage and cost',
    'Download blocking outcomes'
  ],
  events: [
    'browser.page_blocked', 'browser.download_blocked', 'browser.credential_reuse',
    'browser.extension_blocked', 'browser.extension_approved',
    'browser.isolation_started', 'browser.policy_changed'
  ],
  apis: [
    ['GET',  '/v1/browser/policy', 'Browser policy'],
    ['PUT',  '/v1/browser/policy', 'Update policy'],
    ['GET',  '/v1/browser/extensions', 'Extension inventory'],
    ['POST', '/v1/browser/extensions/{id}/approve', 'Approve an extension'],
    ['GET',  '/v1/browser/activity', 'Browser security activity']
  ],
  future: [
    'Full enterprise browser with built-in DLP',
    'AI-based zero-hour phishing detection on page render',
    'Session recording for high-risk web applications'
  ],
  deps: ['web-control', 'threat-intelligence'],
  metrics: [
    ['Phishing block rate', '≥ 99%', 'monthly'],
    ['Credential reuse prevented', '100% of detections', 'continuous'],
    ['False block rate', '< 0.5%', 'weekly']
  ]
},

/* ═══════════════════════════════════════════════════════ 16. WEB CONTROL */
{
  id: 'web-control', code: 'WEB', name: 'Web Control', pillar: 'network',
  edition: 'Professional', priority: 'P2', phase: 4,
  purpose:
    'Filter and inspect outbound web traffic by category, reputation and content, applying policy '
    + 'consistently whether the user is in the office, at home or travelling.',
  outcomes: [
    'Apply identical policy on and off the corporate network',
    'Block access to malicious and policy-violating categories',
    'Inspect encrypted traffic where legally and technically appropriate',
    'Keep added latency under 20 ms'
  ],
  businessRules: [
    ['WEB-BR-01', 'TLS inspection MUST be configurable to exclude categories such as health and finance for privacy and legal reasons.'],
    ['WEB-BR-02', 'Policy MUST be identical on-network and off-network.'],
    ['WEB-BR-03', 'Block pages MUST identify the category and offer an appeal route.'],
    ['WEB-BR-04', 'Category misclassification appeals MUST be actioned within one business day.']
  ],
  stories: [
    ['WEB-US-01', 'administrator', 'apply one web policy regardless of user location', 'protection does not depend on being in the office'],
    ['WEB-US-02', 'privacy officer', 'exclude banking and health sites from TLS inspection', 'we respect legal boundaries'],
    ['WEB-US-03', 'user', 'appeal a miscategorised block', 'legitimate work is not permanently obstructed'],
    ['WEB-US-04', 'analyst', 'see web activity that preceded a compromise', 'initial access is traceable']
  ],
  functional: [
    ['WEB-FR-01', 'URL categorisation with a maintained taxonomy.', 'MUST'],
    ['WEB-FR-02', 'Policy by user, group, time and location.', 'MUST'],
    ['WEB-FR-03', 'Off-network enforcement via the endpoint agent.', 'MUST'],
    ['WEB-FR-04', 'Selective TLS inspection with category exclusions.', 'MUST'],
    ['WEB-FR-05', 'Block page with category, reason and appeal link.', 'MUST'],
    ['WEB-FR-06', 'Bandwidth control by category.', 'SHOULD'],
    ['WEB-FR-07', 'Cloud application discovery and shadow-IT reporting.', 'SHOULD'],
    ['WEB-FR-08', 'Inline data-loss inspection of uploads.', 'COULD']
  ],
  acceptance: [
    ['WEB-AC-01', 'Given a user moves off the corporate network, when they browse, then the same policy applies as on-network.'],
    ['WEB-AC-02', 'Given a category is excluded from TLS inspection, when a site in that category is visited, then no decryption occurs.'],
    ['WEB-AC-03', 'Given a page is blocked, when the block page renders, then it shows the category and an appeal link.'],
    ['WEB-AC-04', 'Given web filtering is active, when latency is measured, then added latency stays under 20 ms at p95.']
  ],
  navigation: [
    'Web › Policy — category rules by user and group',
    'Web › Categories — taxonomy and custom categories',
    'Web › TLS Inspection — scope and exclusions',
    'Web › Activity — allowed and blocked requests',
    'Web › Shadow IT — discovered cloud applications'
  ],
  permissions: [
    ['web.view', 'normal', 'View web policy and activity'],
    ['web.policy.write', 'sensitive', 'Modify web policy'],
    ['web.tls.configure', 'critical', 'Configure TLS inspection scope'],
    ['web.category.override', 'sensitive', 'Override a category assignment']
  ],
  errors: [
    ['WEB-E-001', 'CATEGORY_UNKNOWN', 'A site could not be categorised.', 'Apply the configured default; queue for classification.'],
    ['WEB-E-002', 'TLS_INSPECTION_FAILED', 'Decryption failed, for example due to pinning.', 'Bypass with logging; never break the connection silently.'],
    ['WEB-E-003', 'POLICY_UNAVAILABLE', 'Endpoint could not retrieve current policy.', 'Enforce the last known-good policy.'],
    ['WEB-E-004', 'APPEAL_PENDING', 'A category appeal is under review.', 'Show status to the requesting user.']
  ],
  notifications: [
    ['Malicious site blocked', 'warning', 'endpoint toast, SIEM'],
    ['Category appeal submitted', 'info', 'in-app to administrators'],
    ['Shadow IT application discovered', 'info', 'weekly digest'],
    ['TLS inspection failure rate elevated', 'warning', 'in-app']
  ],
  reports: [
    'Web activity by category, user and outcome',
    'Blocked requests and appeal outcomes',
    'Shadow IT inventory with risk rating',
    'Bandwidth consumption by category',
    'TLS inspection coverage and bypass reasons'
  ],
  events: [
    'web.request_allowed', 'web.request_blocked', 'web.category_appealed',
    'web.category_overridden', 'web.tls_bypassed', 'web.shadow_it_discovered',
    'web.policy_changed'
  ],
  apis: [
    ['GET',  '/v1/web/policy', 'Web policy'],
    ['PUT',  '/v1/web/policy', 'Update policy'],
    ['GET',  '/v1/web/categories', 'Category taxonomy'],
    ['POST', '/v1/web/appeals', 'Submit a category appeal'],
    ['GET',  '/v1/web/shadow-it', 'Discovered cloud applications']
  ],
  future: [
    'Full secure web gateway with SASE integration',
    'AI-based real-time page classification',
    'User-risk-adaptive policy tightening'
  ],
  deps: ['browser-security', 'threat-intelligence'],
  metrics: [
    ['Added latency p95', '< 20 ms', 'continuous'],
    ['Categorisation coverage', '≥ 99%', 'weekly'],
    ['Appeal turnaround', '< 1 business day', 'weekly']
  ]
},

/* ═══════════════════════════════════════════════════════════════ 17. WAF */
{
  id: 'waf', code: 'WAF', name: 'Web Application Firewall', pillar: 'network',
  edition: 'Enterprise', priority: 'P3', phase: 6,
  purpose:
    'Protect published web applications from injection, cross-site scripting, bot abuse and '
    + 'application-layer denial of service, with virtual patching for vulnerabilities that cannot '
    + 'be fixed in code immediately.',
  outcomes: [
    'Block OWASP Top 10 attack classes with a low false-positive rate',
    'Provide virtual patching for known application vulnerabilities',
    'Distinguish malicious bots from legitimate automation',
    'Keep added latency under 10 ms'
  ],
  businessRules: [
    ['WAF-BR-01', 'New rules MUST be deployable in detect-only mode before enforcement.'],
    ['WAF-BR-02', 'A blocked request MUST be traceable to the specific rule that blocked it.'],
    ['WAF-BR-03', 'Rate limits MUST be per-identity where identity is available, not only per IP.'],
    ['WAF-BR-04', 'Virtual patches MUST carry an expiry aligned to the real fix schedule.']
  ],
  stories: [
    ['WAF-US-01', 'application owner', 'deploy protection in detect-only mode first', 'I learn the false-positive profile without breaking production'],
    ['WAF-US-02', 'security engineer', 'virtually patch a vulnerability while development schedules the real fix', 'exposure closes today rather than next quarter'],
    ['WAF-US-03', 'analyst', 'see which rule blocked a request and the matching payload', 'tuning is evidence-based'],
    ['WAF-US-04', 'operations lead', 'rate-limit by user rather than IP', 'shared-NAT users are not collectively punished']
  ],
  functional: [
    ['WAF-FR-01', 'OWASP Top 10 rule set with managed updates.', 'MUST'],
    ['WAF-FR-02', 'Detect-only mode per rule and per rule set.', 'MUST'],
    ['WAF-FR-03', 'Custom rule authoring.', 'MUST'],
    ['WAF-FR-04', 'Rate limiting by IP, identity and API key.', 'MUST'],
    ['WAF-FR-05', 'Bot detection and classification.', 'SHOULD'],
    ['WAF-FR-06', 'Virtual patching with expiry.', 'SHOULD'],
    ['WAF-FR-07', 'API schema validation from an OpenAPI document.', 'SHOULD'],
    ['WAF-FR-08', 'Application-layer DDoS mitigation.', 'COULD']
  ],
  acceptance: [
    ['WAF-AC-01', 'Given a SQL injection payload, when it reaches the WAF in enforce mode, then it is blocked and the rule identifier is recorded.'],
    ['WAF-AC-02', 'Given a rule in detect-only mode, when it matches, then the request proceeds and a would-block event is logged.'],
    ['WAF-AC-03', 'Given a virtual patch with an expiry, when the expiry passes, then the patch is removed and the owner is notified.'],
    ['WAF-AC-04', 'Given WAF inspection is active, when latency is measured, then added latency stays under 10 ms at p95.']
  ],
  navigation: [
    'WAF › Applications — protected applications and mode',
    'WAF › Rules — managed and custom rule sets',
    'WAF › Events — blocked and would-block requests',
    'WAF › Rate Limits — limit configuration',
    'WAF › Virtual Patches — active patches and expiry'
  ],
  permissions: [
    ['waf.view', 'normal', 'View WAF configuration and events'],
    ['waf.rule.write', 'sensitive', 'Create or edit rules'],
    ['waf.mode.enforce', 'critical', 'Switch a rule set to enforce'],
    ['waf.virtualpatch', 'sensitive', 'Create a virtual patch']
  ],
  errors: [
    ['WAF-E-001', 'RULE_FALSE_POSITIVE', 'A rule blocked legitimate traffic.', 'Provide one-click exception with scope and expiry.'],
    ['WAF-E-002', 'BACKEND_UNAVAILABLE', 'Protected application is unreachable.', 'Return a maintenance page; do not mask as a security block.'],
    ['WAF-E-003', 'RULE_COMPILE_ERROR', 'A custom rule failed to compile.', 'Reject at save; show the syntax error.'],
    ['WAF-E-004', 'RATE_LIMIT_EXCEEDED', 'Client exceeded the configured rate.', 'Return 429 with Retry-After.']
  ],
  notifications: [
    ['Attack campaign detected', 'critical', 'in-app, email, SIEM'],
    ['Rule false-positive rate elevated', 'warning', 'in-app'],
    ['Virtual patch expiring', 'warning', 'email to owner'],
    ['Backend unavailable', 'critical', 'in-app, PagerDuty']
  ],
  reports: [
    'Blocked requests by rule and application',
    'Attack types over time',
    'False-positive rate by rule',
    'Bot traffic classification',
    'Virtual patch register'
  ],
  events: [
    'waf.request_blocked', 'waf.would_block', 'waf.rule_created',
    'waf.mode_changed', 'waf.virtual_patch_created', 'waf.virtual_patch_expired',
    'waf.rate_limited', 'waf.bot_detected'
  ],
  apis: [
    ['GET',  '/v1/waf/applications', 'Protected applications'],
    ['GET',  '/v1/waf/rules', 'Rule sets'],
    ['POST', '/v1/waf/rules', 'Create a custom rule'],
    ['POST', '/v1/waf/virtual-patches', 'Create a virtual patch'],
    ['GET',  '/v1/waf/events', 'WAF event log']
  ],
  future: [
    'ML-based anomaly detection on request patterns',
    'Automatic rule tuning from observed traffic',
    'GraphQL-aware inspection',
    'Client-side supply-chain protection'
  ],
  deps: ['threat-intelligence'],
  metrics: [
    ['OWASP Top 10 coverage', '100%', 'per release'],
    ['Added latency p95', '< 10 ms', 'continuous'],
    ['False-positive rate', '< 0.1%', 'weekly']
  ]
},

/* ═══════════════════════════════════════════════════════════ 18. REPORTS */
{
  id: 'reports', code: 'RPT', name: 'Reporting', pillar: 'platform',
  edition: 'Essentials', priority: 'P1', phase: 2,
  purpose:
    'Turn platform data into evidence: scheduled and ad-hoc reports for executives, auditors and '
    + 'operators, with consistent definitions so the same metric means the same thing everywhere.',
  outcomes: [
    'Provide audit-ready compliance packs for major frameworks',
    'Allow any dashboard view to be scheduled as a report',
    'Guarantee metric definitions are consistent and documented',
    'Support white-labelled reports for MSP clients'
  ],
  businessRules: [
    ['RPT-BR-01', 'Every metric MUST have a single documented definition used by all reports and dashboards.'],
    ['RPT-BR-02', 'Reports MUST state their generation time, data window and tenant scope.'],
    ['RPT-BR-03', 'Compliance reports MUST be reproducible: the same period always yields the same result.'],
    ['RPT-BR-04', 'Report generation and export are audited events.'],
    ['RPT-BR-05', 'Scheduled reports MUST respect the recipient permissions, not the creator permissions.']
  ],
  stories: [
    ['RPT-US-01', 'compliance officer', 'generate an ISO 27001 evidence pack for a date range', 'audit preparation takes minutes'],
    ['RPT-US-02', 'MSP partner', 'send clients a branded monthly security report automatically', 'reporting is a product feature rather than manual work'],
    ['RPT-US-03', 'executive', 'receive a one-page monthly posture summary', 'I understand risk without reading dashboards'],
    ['RPT-US-04', 'analyst', 'save an ad-hoc query as a recurring report', 'investigation becomes monitoring'],
    ['RPT-US-05', 'auditor', 'verify a report was not altered after generation', 'evidence integrity is provable']
  ],
  functional: [
    ['RPT-FR-01', 'Report template library covering compliance, operations and executive audiences.', 'MUST'],
    ['RPT-FR-02', 'Scheduled generation and delivery by email or webhook.', 'MUST'],
    ['RPT-FR-03', 'Export formats: PDF, CSV, JSON and Parquet.', 'MUST'],
    ['RPT-FR-04', 'Permission-aware content honouring recipient scope.', 'MUST'],
    ['RPT-FR-05', 'Documented metric catalogue with single definitions.', 'MUST'],
    ['RPT-FR-06', 'White-label branding per tenant.', 'SHOULD'],
    ['RPT-FR-07', 'Ad-hoc report builder from saved queries.', 'SHOULD'],
    ['RPT-FR-08', 'Report integrity signature for audit evidence.', 'SHOULD'],
    ['RPT-FR-09', 'Natural-language report generation via the AI Copilot.', 'COULD']
  ],
  acceptance: [
    ['RPT-AC-01', 'Given the same compliance report is generated twice for an identical period, when outputs are compared, then they are identical.'],
    ['RPT-AC-02', 'Given a scheduled report is sent to a recipient with limited scope, when it renders, then it contains only data that recipient may see.'],
    ['RPT-AC-03', 'Given a report is generated, when the audit log is inspected, then generation and any export are both recorded.'],
    ['RPT-AC-04', 'Given a white-label tenant, when a report is produced, then it carries the partner branding with no platform marks.']
  ],
  navigation: [
    'Reports › Library — templates by audience and framework',
    'Reports › Scheduled — recurring reports and recipients',
    'Reports › Builder — ad-hoc report construction',
    'Reports › History — generated reports and integrity status',
    'Reports › Metrics — the metric definition catalogue'
  ],
  permissions: [
    ['report.view', 'normal', 'View and run reports'],
    ['report.schedule', 'normal', 'Create scheduled reports'],
    ['report.export', 'sensitive', 'Export report data'],
    ['report.template.write', 'sensitive', 'Create or edit templates'],
    ['report.branding', 'sensitive', 'Configure white-label branding']
  ],
  errors: [
    ['RPT-E-001', 'DATA_INCOMPLETE', 'Requested period includes a data gap.', 'Render with an explicit gap annotation; never imply completeness.'],
    ['RPT-E-002', 'GENERATION_TIMEOUT', 'Report exceeded its generation budget.', 'Offer async generation with notification on completion.'],
    ['RPT-E-003', 'PERMISSION_SCOPE_EMPTY', 'Recipient may see no data in this report.', 'Do not send an empty report; notify the owner.'],
    ['RPT-E-004', 'DELIVERY_FAILED', 'Report could not be delivered.', 'Retry with backoff; alert the owner after final failure.']
  ],
  notifications: [
    ['Scheduled report delivered', 'info', 'email'],
    ['Report generation failed', 'warning', 'in-app, email to owner'],
    ['Compliance report ready', 'info', 'in-app, email'],
    ['Data gap in report period', 'warning', 'in-app']
  ],
  reports: [
    'Report usage and popularity',
    'Scheduled report delivery success rate',
    'Metric definition change history',
    'Export activity by user and destination'
  ],
  events: [
    'report.generated', 'report.exported', 'report.scheduled',
    'report.delivery_failed', 'report.template_created', 'report.branding_changed'
  ],
  apis: [
    ['GET',  '/v1/reports/templates', 'Template library'],
    ['POST', '/v1/reports/generate', 'Generate a report'],
    ['GET',  '/v1/reports/history', 'Generated report history'],
    ['POST', '/v1/reports/schedule', 'Create a schedule'],
    ['GET',  '/v1/reports/metrics', 'Metric definition catalogue']
  ],
  future: [
    'Natural-language report requests',
    'Automated narrative commentary on trends',
    'Benchmarking against anonymised peer data'
  ],
  deps: ['siem', 'dashboard'],
  metrics: [
    ['Scheduled delivery success', '≥ 99%', 'monthly'],
    ['Report reproducibility', '100%', 'per release'],
    ['Generation p95', '< 30 s', 'continuous']
  ]
},

/* ═════════════════════════════════════════════════════════ 19. DASHBOARD */
{
  id: 'dashboard', code: 'DSH', name: 'Dashboard', pillar: 'platform',
  edition: 'Essentials', priority: 'P1', phase: 1,
  purpose:
    'Give every role an immediately useful default view and the ability to build their own, with '
    + 'live data, honest loading states and drill-through to the underlying records.',
  outcomes: [
    'Role-appropriate default dashboards with no configuration required',
    'Sub-2-second initial render',
    'Every visual drills through to source records',
    'Live updates without a full page refresh'
  ],
  businessRules: [
    ['DSH-BR-01', 'A widget MUST show its data freshness; stale data is never presented as live.'],
    ['DSH-BR-02', 'Widgets MUST respect viewer permissions; a shared dashboard shows each viewer only their scope.'],
    ['DSH-BR-03', 'Every visual MUST support drill-through to the underlying records.'],
    ['DSH-BR-04', 'Loading and empty states MUST be distinguishable from zero values.']
  ],
  stories: [
    ['DSH-US-01', 'analyst', 'land on a queue-focused dashboard by default', 'I start working immediately'],
    ['DSH-US-02', 'executive', 'see posture at a glance without technical detail', 'I can act on the summary'],
    ['DSH-US-03', 'administrator', 'build a dashboard for my team and share it', 'everyone sees the same picture'],
    ['DSH-US-04', 'user', 'click a chart segment and see the records behind it', 'I can always get to the evidence'],
    ['DSH-US-05', 'MSP operator', 'see all tenants on one dashboard', 'I manage the estate rather than one client']
  ],
  functional: [
    ['DSH-FR-01', 'Role-based default dashboards.', 'MUST'],
    ['DSH-FR-02', 'Widget library: counters, time series, distributions, tables, maps, status grids.', 'MUST'],
    ['DSH-FR-03', 'Drill-through from any visual to source records.', 'MUST'],
    ['DSH-FR-04', 'Live updates via server-sent events or websockets.', 'MUST'],
    ['DSH-FR-05', 'Data-freshness indicator per widget.', 'MUST'],
    ['DSH-FR-06', 'Permission-aware rendering per viewer.', 'MUST'],
    ['DSH-FR-07', 'Custom dashboard builder with drag-and-drop layout.', 'SHOULD'],
    ['DSH-FR-08', 'Cross-tenant dashboards for MSP operators.', 'SHOULD'],
    ['DSH-FR-09', 'Dashboard sharing with scoped links.', 'SHOULD'],
    ['DSH-FR-10', 'TV or wallboard mode with auto-rotation.', 'COULD']
  ],
  acceptance: [
    ['DSH-AC-01', 'Given a dashboard with ten widgets, when it loads, then initial render completes in under 2 seconds at p95.'],
    ['DSH-AC-02', 'Given a widget whose data is 10 minutes old, when it renders, then the freshness indicator shows the age.'],
    ['DSH-AC-03', 'Given a shared dashboard, when two users with different scopes view it, then each sees only their permitted data.'],
    ['DSH-AC-04', 'Given a widget with no data, when it renders, then the empty state is visually distinct from a zero value.'],
    ['DSH-AC-05', 'Given a chart segment is clicked, when drill-through executes, then the underlying records are listed with the filter applied.']
  ],
  navigation: [
    'Dashboard › Home — role default',
    'Dashboard › My Dashboards — personal and shared',
    'Dashboard › Builder — layout and widget configuration',
    'Dashboard › Fleet — cross-tenant view for MSP operators'
  ],
  permissions: [
    ['dashboard.view', 'normal', 'View dashboards'],
    ['dashboard.create', 'normal', 'Create personal dashboards'],
    ['dashboard.share', 'normal', 'Share a dashboard'],
    ['dashboard.default.write', 'sensitive', 'Change role default dashboards']
  ],
  errors: [
    ['DSH-E-001', 'WIDGET_LOAD_FAILED', 'A widget query failed.', 'Show a per-widget error; never fail the whole dashboard.'],
    ['DSH-E-002', 'DATA_STALE', 'Underlying data is older than the freshness threshold.', 'Show the age prominently and offer a refresh.'],
    ['DSH-E-003', 'PERMISSION_PARTIAL', 'Viewer may see only part of the widget data.', 'Indicate that the view is filtered by permission.'],
    ['DSH-E-004', 'LAYOUT_INVALID', 'Saved layout is incompatible with the current widget set.', 'Fall back to the default layout and warn.']
  ],
  notifications: [
    ['Dashboard shared with you', 'info', 'in-app'],
    ['Widget data source unavailable', 'warning', 'in-app'],
    ['Default dashboard changed', 'info', 'in-app']
  ],
  reports: [
    'Dashboard usage by role',
    'Widget performance and error rates',
    'Most-used widgets and drill-through paths'
  ],
  events: [
    'dashboard.viewed', 'dashboard.created', 'dashboard.shared',
    'dashboard.default_changed', 'dashboard.widget_error'
  ],
  apis: [
    ['GET',  '/v1/dashboards', 'List accessible dashboards'],
    ['POST', '/v1/dashboards', 'Create a dashboard'],
    ['GET',  '/v1/dashboards/{id}/data', 'Widget data payload'],
    ['GET',  '/v1/stream/dashboard', 'Live update stream']
  ],
  future: [
    'AI-suggested widgets based on role and behaviour',
    'Anomaly highlighting directly on charts',
    'Mobile-optimised dashboard layouts'
  ],
  deps: ['reports'],
  metrics: [
    ['Initial render p95', '< 2 s', 'continuous'],
    ['Widget error rate', '< 0.5%', 'daily'],
    ['Live update latency', '< 3 s', 'continuous']
  ]
},

/* ══════════════════════════════════════════════ 20. THREAT INTELLIGENCE */
{
  id: 'threat-intelligence', code: 'TIP', name: 'Threat Intelligence', pillar: 'detection',
  edition: 'Professional', priority: 'P1', phase: 3,
  purpose:
    'Aggregate, deduplicate, score and distribute indicators and adversary context from commercial, '
    + 'open-source, government and internal sources, so every other module makes decisions with '
    + 'current knowledge of what is actually being used against organisations like this one.',
  outcomes: [
    'Deliver curated indicators to enforcement points within 5 minutes of ingestion',
    'Score and age indicators to prevent stale-intel false positives',
    'Attribute activity to known adversary groups where evidence supports it',
    'Feed internal observations back as first-party intelligence'
  ],
  businessRules: [
    ['TIP-BR-01', 'Indicators MUST carry a source, confidence and expiry; unaged intelligence is prohibited.'],
    ['TIP-BR-02', 'Internal observations MUST NOT be shared outside the tenant without explicit opt-in.'],
    ['TIP-BR-03', 'Conflicting verdicts across sources MUST be surfaced, not silently resolved.'],
    ['TIP-BR-04', 'Allow-listed organisational assets MUST never be blocked by third-party intelligence.'],
    ['TIP-BR-05', 'Attribution MUST state its confidence and evidence basis.']
  ],
  stories: [
    ['TIP-US-01', 'analyst', 'see why an indicator is considered malicious and by whom', 'I can weigh conflicting sources'],
    ['TIP-US-02', 'engineer', 'have indicators pushed to enforcement points automatically', 'intelligence produces protection, not reading material'],
    ['TIP-US-03', 'threat hunter', 'pivot from an indicator to every place it appeared in my estate', 'scoping is immediate'],
    ['TIP-US-04', 'CISO', 'know which adversary groups target my sector', 'defence is prioritised by relevance'],
    ['TIP-US-05', 'analyst', 'suppress an indicator that matches our own infrastructure', 'we do not block ourselves']
  ],
  functional: [
    ['TIP-FR-01', 'Multi-source ingestion: commercial feeds, OSINT, ISAC, government and internal telemetry.', 'MUST'],
    ['TIP-FR-02', 'Deduplication and confidence scoring across sources.', 'MUST'],
    ['TIP-FR-03', 'Indicator ageing and automatic expiry.', 'MUST'],
    ['TIP-FR-04', 'Distribution to enforcement points within 5 minutes.', 'MUST'],
    ['TIP-FR-05', 'Organisational allow-list that overrides third-party intelligence.', 'MUST'],
    ['TIP-FR-06', 'Retro-hunting: match new indicators against historical telemetry.', 'MUST'],
    ['TIP-FR-07', 'Adversary profiles with technique mapping.', 'SHOULD'],
    ['TIP-FR-08', 'STIX and TAXII import and export.', 'SHOULD'],
    ['TIP-FR-09', 'Sector-relevant intelligence prioritisation.', 'SHOULD'],
    ['TIP-FR-10', 'Cross-tenant campaign detection for MSPs with consent.', 'COULD']
  ],
  acceptance: [
    ['TIP-AC-01', 'Given a new indicator is ingested, when distribution runs, then enforcement points have it within 5 minutes.'],
    ['TIP-AC-02', 'Given an indicator reaches its expiry, when ageing runs, then it stops being enforced and is archived.'],
    ['TIP-AC-03', 'Given an organisational asset appears in a third-party feed, when distribution runs, then it is not blocked and a conflict is raised.'],
    ['TIP-AC-04', 'Given a new indicator, when retro-hunt runs, then historical matches from the retention window are reported.'],
    ['TIP-AC-05', 'Given two sources disagree on an indicator, when it is displayed, then both verdicts and confidences are shown.']
  ],
  navigation: [
    'Intel › Indicators — searchable indicator store with scoring',
    'Intel › Sources — feed inventory, health and contribution',
    'Intel › Adversaries — group profiles and technique coverage',
    'Intel › Retro-Hunt — historical matching results',
    'Intel › Allow-list — organisational assets exempt from blocking'
  ],
  permissions: [
    ['intel.view', 'normal', 'View indicators and adversary profiles'],
    ['intel.source.write', 'sensitive', 'Configure intelligence sources'],
    ['intel.allowlist', 'critical', 'Modify the organisational allow-list'],
    ['intel.share', 'critical', 'Enable outbound intelligence sharing'],
    ['intel.retrohunt', 'normal', 'Execute a retro-hunt']
  ],
  errors: [
    ['TIP-E-001', 'FEED_UNAVAILABLE', 'A source is unreachable.', 'Continue with remaining sources; mark coverage degraded.'],
    ['TIP-E-002', 'INDICATOR_CONFLICT', 'Sources disagree on a verdict.', 'Surface both; apply the configured tie-break; never hide the conflict.'],
    ['TIP-E-003', 'ALLOWLIST_COLLISION', 'A third-party indicator matches an organisational asset.', 'Suppress enforcement; raise a conflict for review.'],
    ['TIP-E-004', 'DISTRIBUTION_LAG', 'Distribution exceeded the latency target.', 'Alert operations; prioritise high-confidence indicators.'],
    ['TIP-E-005', 'RETROHUNT_TRUNCATED', 'Retro-hunt exceeded its budget.', 'Return partial results with an explicit marker.']
  ],
  notifications: [
    ['High-confidence indicator matched in estate', 'critical', 'in-app, email, SIEM'],
    ['Retro-hunt found historical matches', 'warning', 'in-app, email'],
    ['Intelligence source unavailable', 'warning', 'in-app'],
    ['Allow-list collision detected', 'warning', 'in-app to security leads'],
    ['New adversary targeting your sector', 'info', 'weekly digest']
  ],
  reports: [
    'Indicator inventory by type, source and confidence',
    'Source contribution and unique-value analysis',
    'Match rate and true-positive ratio per source',
    'Adversary technique coverage against detections',
    'Retro-hunt findings summary'
  ],
  events: [
    'intel.feed_ingested', 'intel.indicator_added', 'intel.indicator_expired',
    'intel.indicator_matched', 'intel.distribution_completed', 'intel.retrohunt_executed',
    'intel.allowlist_collision', 'intel.conflict_raised', 'intel.shared_outbound'
  ],
  apis: [
    ['GET',  '/v1/intel/indicators', 'Search indicators'],
    ['POST', '/v1/intel/indicators', 'Submit an indicator'],
    ['GET',  '/v1/intel/sources', 'Source inventory and health'],
    ['POST', '/v1/intel/retrohunt', 'Execute a retro-hunt'],
    ['GET',  '/v1/intel/adversaries', 'Adversary profiles'],
    ['POST', '/v1/intel/allowlist', 'Add an organisational asset']
  ],
  future: [
    'Automated adversary attribution from behaviour clustering',
    'Predictive targeting based on sector and geography',
    'Bidirectional ISAC participation',
    'Intelligence-driven automatic policy tightening'
  ],
  deps: [],
  metrics: [
    ['Distribution latency p95', '< 5 min', 'continuous'],
    ['Indicator false-positive rate', '< 0.5%', 'monthly'],
    ['Source coverage', '≥ 8 active sources', 'continuous'],
    ['Retro-hunt completion', '< 10 min', 'per execution']
  ]
},

/* ═════════════════════════════════════════════════════════ 21. AI COPILOT */
{
  id: 'ai-copilot', code: 'CPL', name: 'AI Copilot', pillar: 'platform',
  edition: 'Ultimate', priority: 'P2', phase: 5,
  purpose:
    'Provide a natural-language interface to the platform that answers questions, summarises '
    + 'incidents, drafts playbooks and explains findings — always grounded in tenant data, always '
    + 'citing sources, and never taking action without explicit human confirmation.',
  outcomes: [
    'Answer estate questions in natural language with cited evidence',
    'Cut incident summarisation time by 80%',
    'Draft playbooks and detection rules from a description',
    'Guarantee no tenant data leaks between tenants or to model training'
  ],
  businessRules: [
    ['CPL-BR-01', 'The Copilot MUST NOT execute any state-changing action without explicit human confirmation.'],
    ['CPL-BR-02', 'Every answer MUST cite the records it is grounded in.'],
    ['CPL-BR-03', 'Tenant data MUST NOT be used for model training and MUST NOT cross tenant boundaries.'],
    ['CPL-BR-04', 'The Copilot MUST operate strictly within the calling user permissions; it never sees more than the user.'],
    ['CPL-BR-05', 'Prompt injection defences MUST be applied to all ingested content.'],
    ['CPL-BR-06', 'Where confidence is low, the Copilot MUST say so rather than fabricate.'],
    ['CPL-BR-07', 'On-premises and private model deployment MUST be supported for regulated tenants.']
  ],
  stories: [
    ['CPL-US-01', 'analyst', 'ask who accessed a system from outside the country last month', 'I get an answer without writing a query'],
    ['CPL-US-02', 'analyst', 'get a plain-language incident summary', 'handover and escalation are faster'],
    ['CPL-US-03', 'engineer', 'describe a playbook and have a draft generated', 'automation starts from something rather than nothing'],
    ['CPL-US-04', 'CISO', 'be certain our data never trains a vendor model', 'we can use AI within our obligations'],
    ['CPL-US-05', 'analyst', 'see the records behind every Copilot claim', 'I can verify before acting'],
    ['CPL-US-06', 'administrator', 'run the Copilot against a private on-premises model', 'data residency is satisfied']
  ],
  functional: [
    ['CPL-FR-01', 'Natural-language question answering grounded in tenant data.', 'MUST'],
    ['CPL-FR-02', 'Source citation on every factual claim.', 'MUST'],
    ['CPL-FR-03', 'Permission inheritance from the calling user.', 'MUST'],
    ['CPL-FR-04', 'Human confirmation required for any action.', 'MUST'],
    ['CPL-FR-05', 'Prompt-injection defence on ingested content.', 'MUST'],
    ['CPL-FR-06', 'Incident summarisation with timeline and impact.', 'MUST'],
    ['CPL-FR-07', 'LLM gateway supporting cloud, private cloud and on-premises models.', 'MUST'],
    ['CPL-FR-08', 'Playbook and detection-rule drafting.', 'SHOULD'],
    ['CPL-FR-09', 'Report narrative generation.', 'SHOULD'],
    ['CPL-FR-10', 'Query translation from natural language to the platform query language.', 'SHOULD'],
    ['CPL-FR-11', 'Guardrail policy engine with configurable refusal categories.', 'MUST'],
    ['CPL-FR-12', 'Conversation memory scoped to a session with explicit clearing.', 'COULD']
  ],
  acceptance: [
    ['CPL-AC-01', 'Given a user asks a question about data they cannot see, when the Copilot answers, then it reports no accessible data rather than revealing it.'],
    ['CPL-AC-02', 'Given the Copilot proposes an action, when the user does not confirm, then no state change occurs.'],
    ['CPL-AC-03', 'Given a factual answer, when it is displayed, then each claim links to the underlying records.'],
    ['CPL-AC-04', 'Given content containing an injection attempt, when it is processed, then the instruction is neutralised and the attempt is logged.'],
    ['CPL-AC-05', 'Given an on-premises model is configured, when a query is processed, then no data leaves the tenant network boundary.'],
    ['CPL-AC-06', 'Given low retrieval confidence, when the Copilot answers, then it states its uncertainty explicitly.']
  ],
  navigation: [
    'Copilot › Chat — conversational interface with citations',
    'Copilot › Suggestions — contextual prompts within each module',
    'Copilot › Settings — model selection, guardrails, data residency',
    'Copilot › Audit — prompt and response history'
  ],
  permissions: [
    ['copilot.use', 'normal', 'Use the Copilot'],
    ['copilot.generate.playbook', 'sensitive', 'Generate playbook drafts'],
    ['copilot.model.configure', 'critical', 'Change model provider or endpoint'],
    ['copilot.guardrail.write', 'critical', 'Modify guardrail policy'],
    ['copilot.audit.read', 'sensitive', 'Read Copilot prompt history']
  ],
  errors: [
    ['CPL-E-001', 'INSUFFICIENT_CONTEXT', 'Not enough grounded data to answer.', 'State the limitation; suggest what would help; never guess.'],
    ['CPL-E-002', 'MODEL_UNAVAILABLE', 'The configured model endpoint is unreachable.', 'Fail closed; do not silently fall back to another provider.'],
    ['CPL-E-003', 'GUARDRAIL_REFUSAL', 'The request violates guardrail policy.', 'Explain the category refused; log the attempt.'],
    ['CPL-E-004', 'INJECTION_DETECTED', 'Prompt injection detected in ingested content.', 'Neutralise; continue with sanitised content; raise a security event.'],
    ['CPL-E-005', 'CITATION_UNAVAILABLE', 'An answer could not be grounded.', 'Withhold the claim rather than present it uncited.'],
    ['CPL-E-006', 'RATE_LIMITED', 'Token or request budget exceeded.', 'Queue or refuse with a clear quota message.']
  ],
  notifications: [
    ['Prompt injection attempt detected', 'critical', 'in-app, SIEM'],
    ['Model endpoint unavailable', 'warning', 'in-app to administrators'],
    ['Token budget 80% consumed', 'warning', 'in-app, email'],
    ['Guardrail policy changed', 'notice', 'in-app to security leads']
  ],
  reports: [
    'Copilot usage by module and user',
    'Answer grounding rate and citation coverage',
    'Guardrail refusals by category',
    'Token consumption and cost by tenant',
    'Injection attempts detected'
  ],
  events: [
    'copilot.query_submitted', 'copilot.answer_returned', 'copilot.action_proposed',
    'copilot.action_confirmed', 'copilot.action_declined', 'copilot.guardrail_refusal',
    'copilot.injection_detected', 'copilot.model_changed', 'copilot.budget_exceeded'
  ],
  apis: [
    ['POST', '/v1/copilot/query', 'Submit a natural-language query'],
    ['POST', '/v1/copilot/summarise', 'Summarise an incident or case'],
    ['POST', '/v1/copilot/generate/playbook', 'Draft a playbook'],
    ['GET',  '/v1/copilot/history', 'Prompt and response history'],
    ['PUT',  '/v1/copilot/settings', 'Model and guardrail configuration']
  ],
  future: [
    'Autonomous investigation with human checkpoints',
    'Multi-agent workflows for complex analysis',
    'Fine-tuned per-tenant models on private infrastructure',
    'Voice interface for hands-free operations'
  ],
  deps: ['siem', 'xdr', 'soar', 'reports'],
  metrics: [
    ['Answer grounding rate', '100%', 'continuous'],
    ['Cross-tenant leakage incidents', '0', 'continuous'],
    ['Summarisation time saved', '≥ 80%', 'quarterly'],
    ['Injection detection rate', '≥ 99%', 'per release']
  ]
}
];

export const EDITIONS = ['Essentials', 'Professional', 'Enterprise', 'Ultimate'];

export function moduleById(id) { return MODULES.find(m => m.id === id); }
export function modulesByPillar(p) { return MODULES.filter(m => m.pillar === p); }
export function modulesByPhase(n) { return MODULES.filter(m => m.phase === n); }

/** Flatten every permission across every module into one catalogue. */
export function permissionCatalogue() {
  const out = [];
  for (const m of MODULES)
    for (const [key, risk, desc] of m.permissions)
      out.push({ key, risk, description: desc, module: m.name, moduleId: m.id });
  return out.sort((a, b) => a.key.localeCompare(b.key));
}

/** Flatten every audit event across every module. */
export function eventCatalogue() {
  const out = [];
  for (const m of MODULES)
    for (const e of m.events)
      out.push({ event: e, module: m.name, moduleId: m.id, category: e.split('.')[0] });
  return out.sort((a, b) => a.event.localeCompare(b.event));
}

/** Flatten every API operation. */
export function apiCatalogue() {
  const out = [];
  for (const m of MODULES)
    for (const [method, path, summary] of m.apis)
      out.push({ method, path, summary, module: m.name, moduleId: m.id });
  return out;
}

export function counts() {
  const t = (f) => MODULES.reduce((a, m) => a + (m[f]?.length ?? 0), 0);
  return {
    modules: MODULES.length,
    businessRules: t('businessRules'), stories: t('stories'),
    functional: t('functional'), acceptance: t('acceptance'),
    permissions: t('permissions'), errors: t('errors'),
    notifications: t('notifications'), reports: t('reports'),
    events: t('events'), apis: t('apis'), future: t('future'), metrics: t('metrics')
  };
}
