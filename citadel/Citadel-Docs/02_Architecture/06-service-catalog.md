---
title: "Service Catalog"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Service Catalog

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


Each service below is documented with its interface, data ownership, dependencies and
failure behaviour. A service is not production-ready until every row here is filled in.


### `core-identity`

| Attribute | Value |
| --- | --- |
| Responsibility | Identity graph, RBAC, MFA, elevation |
| Owns | principal, access_role, admin_role, permission, mfa_enrollment |
| Depends on | None |
| Failure behaviour | Fail closed — deny all authorization |
| Scaling | Horizontal, stateless where possible |
| Datastore | PostgreSQL |


### `core-policy`

| Attribute | Value |
| --- | --- |
| Responsibility | Effective config resolution with provenance |
| Owns | setting_definition, setting_binding, history, snapshot |
| Depends on | core-identity |
| Failure behaviour | Serve last known-good cached policy |
| Scaling | Horizontal, stateless where possible |
| Datastore | PostgreSQL |


### `core-audit`

| Attribute | Value |
| --- | --- |
| Responsibility | Hash-chained event ledger |
| Owns | audit_event, audit_anchor, retention_policy |
| Depends on | None |
| Failure behaviour | Spool locally, never drop |
| Scaling | Horizontal, stateless where possible |
| Datastore | PostgreSQL |


### `core-licence`

| Attribute | Value |
| --- | --- |
| Responsibility | Entitlement, seats, activation |
| Owns | license, license_activation, license_usage |
| Depends on | None |
| Failure behaviour | Fail open — never lock a customer out |
| Scaling | Horizontal, stateless where possible |
| Datastore | PostgreSQL |


### `svc-access`

| Attribute | Value |
| --- | --- |
| Responsibility | Session brokering, application publishing |
| Owns | session, host, host_pool, application, local_user |
| Depends on | core-* |
| Failure behaviour | Refuse new sessions; existing continue |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-endpoint`

| Attribute | Value |
| --- | --- |
| Responsibility | Agent protection, AV, device control |
| Owns | endpoint telemetry, quarantine, exclusions |
| Depends on | core-*, svc-agent |
| Failure behaviour | Agents enforce locally |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-detect`

| Attribute | Value |
| --- | --- |
| Responsibility | EDR, XDR, threat intelligence |
| Owns | detections, incidents, indicators, baselines |
| Depends on | core-*, svc-siem |
| Failure behaviour | Buffer signals; correlate on recovery |
| Scaling | Horizontal |
| Datastore | ClickHouse + PostgreSQL |


### `svc-siem`

| Attribute | Value |
| --- | --- |
| Responsibility | Log ingestion, search, correlation |
| Owns | ClickHouse indices, parsers, sources |
| Depends on | core-audit |
| Failure behaviour | Buffer at collector; never drop |
| Scaling | Horizontal |
| Datastore | ClickHouse + OpenSearch |


### `svc-respond`

| Attribute | Value |
| --- | --- |
| Responsibility | SOAR playbooks, SOC cases |
| Owns | playbooks, executions, cases, approvals |
| Depends on | core-*, svc-detect |
| Failure behaviour | Halt executions; preserve state |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-posture`

| Attribute | Value |
| --- | --- |
| Responsibility | Patch, vulnerability, cloud posture |
| Owns | patches, findings, cloud accounts |
| Depends on | core-*, svc-agent |
| Failure behaviour | Assessment pauses; last state retained |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-device`

| Attribute | Value |
| --- | --- |
| Responsibility | MDM enrolment, profiles, compliance |
| Owns | devices, profiles, compliance policies |
| Depends on | core-identity |
| Failure behaviour | Queue commands for delivery |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-network`

| Attribute | Value |
| --- | --- |
| Responsibility | Browser, web control, WAF |
| Owns | categories, rules, activity |
| Depends on | core-policy |
| Failure behaviour | Enforce last known-good policy |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-ai`

| Attribute | Value |
| --- | --- |
| Responsibility | Copilot, LLM gateway, guardrails |
| Owns | prompts, responses, embeddings |
| Depends on | core-identity, all read paths |
| Failure behaviour | Refuse — never silently switch provider |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-report`

| Attribute | Value |
| --- | --- |
| Responsibility | Reports and dashboards |
| Owns | templates, schedules, generated reports |
| Depends on | Read replicas of all |
| Failure behaviour | Serve cached; mark stale |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


### `svc-agent`

| Attribute | Value |
| --- | --- |
| Responsibility | Enrolment, jobs, telemetry intake |
| Owns | host, provisioning_job, telemetry buffer |
| Depends on | core-* |
| Failure behaviour | Agents spool and retry |
| Scaling | Horizontal |
| Datastore | PostgreSQL |


## Dependency graph rules

- A service may depend on core services freely
- A service may not depend on another module service synchronously — use events
- No cycles; the dependency graph is a DAG, checked in CI
- core-audit depends on nothing — everything depends on it

