---
title: "Test Strategy"
volume: "Volume 11 — Testing Documentation"
status: Approved
version: 1.0
owner: Quality Engineering
updated: 2026-07-29
classification: Internal
---

# Test Strategy

| | |
|---|---|
| **Volume** | Volume 11 — Testing Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Quality Engineering |
| **Last updated** | 2026-07-29 |

---


## Testing philosophy

A security platform that claims to prove things must itself be proven. Our test suite is
not a quality gate bolted on at the end — it is the mechanism by which the product's
central claims are verified continuously.

Three claims must be re-verified on every build:

1. **Tenant isolation holds.** A tenant cannot see another tenant's data at the query layer.
2. **The audit chain is unbreakable.** Update and delete are refused; verification detects tampering.
3. **Separation of duties is enforced.** Self-approval is impossible; deny beats allow.

If any of these fail, nothing else about the product matters.

## Current verified state

The working implementation carries **248 passing tests** across three suites:

| Suite | Tests | Verifies |
| --- | --- | --- |
| Database | 88 | Role resolution, policy precedence and locking, OS scoping, deny-wins, self-approval constraint, hash chain, append-only triggers, 24 planner combinations, CIDR matching, fusion maths, licence gating, RLS isolation, config history |
| API | 128 | Authentication, permission gating with denial auditing, four-eyes interception, cross-platform provisioning, agent contract, threat endpoints, licensing, MSP, session brokering, audit self-auditing, tenant isolation over HTTP |
| Agent | 32 | Real platform detection, all three platform modules, real shell execution, dry-run safety, full enrol-poll-execute-report cycle against a live API |

## Test pyramid

| Level | Proportion | Runs on | Duration budget |
| --- | --- | --- | --- |
| Unit | 60% | Every commit | < 3 min |
| Integration | 25% | Every commit | < 8 min |
| Contract | 5% | Every commit | < 2 min |
| End-to-end | 8% | Every commit | < 12 min |
| Manual exploratory | 2% | Every release | 1 day |

## Test types

| Type | Scope | Frequency | Owner |
| --- | --- | --- | --- |
| Unit | Single function or class | Every commit | Developer |
| Integration | Service plus real database | Every commit | Developer |
| Contract | API schema compatibility | Every commit | Developer |
| End-to-end | Full user journey | Every commit | QA |
| Performance | Latency against budget | Every commit (regression gate) | Engineering |
| Load | Sustained throughput | Weekly and pre-release | Engineering |
| Soak | 72-hour stability | Pre-release | Engineering |
| Chaos | Dependency failure injection | Weekly | SRE |
| Security (SAST/DAST) | Code and running application | Every commit / every RC | Security |
| Penetration | Full platform | Annual and major release | External |
| Accessibility | WCAG 2.2 AA | Every UI commit | Design + QA |
| Cross-platform | Windows, Linux, macOS parity | Every agent commit | Endpoint team |
| Upgrade | Version N-1 to N migration | Every release | QA |
| Disaster recovery | Restore from backup | Monthly | SRE |

## Acceptance criteria as tests

Every acceptance criterion in Volume 2 maps to at least one automated test. There are
**109 acceptance criteria** across 21 modules; coverage is tracked
and reported per module.

| Module | Acceptance criteria | Required test type |
| --- | --- | --- |
| Endpoint Security | 6 | Integration + cross-platform |
| AI Antivirus | 6 | Integration + cross-platform |
| Endpoint Detection & Response | 6 | Integration |
| Extended Detection & Response | 5 | Integration |
| SIEM | 6 | Integration |
| SOAR | 6 | Integration |
| SOC Operations | 5 | Integration |
| Cloud Security (CSPM/CWPP) | 5 | Integration |
| Identity Security | 6 | Integration |
| Patch Management | 5 | Integration |
| Vulnerability Management | 5 | Integration |
| Mobile Device Management | 5 | Integration + cross-platform |
| Remote Access | 6 | Integration |
| Device Control | 5 | Integration + cross-platform |
| Browser Security | 4 | Integration |
| Web Control | 4 | Integration |
| Web Application Firewall | 4 | Integration |
| Reporting | 4 | Integration + E2E |
| Dashboard | 5 | Integration + E2E |
| Threat Intelligence | 5 | Integration |
| AI Copilot | 6 | Integration + E2E |

## Performance regression gates

A pull request that exceeds any budget fails CI. Budgets are in Volume 3.

| Gate | Threshold | Action |
| --- | --- | --- |
| Any p95 latency regression | > 10% versus baseline | Block merge |
| Memory growth | > 5% versus baseline | Block merge |
| Bundle size (console) | > 3% versus baseline | Block merge |
| Agent CPU (idle) | > 1% | Block merge |
| Database query count per request | Any increase | Review required |

## Load testing profile

| Scenario | Load | Duration | Success criteria |
| --- | --- | --- | --- |
| Steady state | 10K endpoints, 2K sessions, 20K EPS | 1 hour | All SLOs met |
| Peak | 50K endpoints, 10K sessions, 100K EPS | 30 min | p99 within 2× budget |
| Spike | 0 to peak in 60 s | 10 min | No errors, autoscale within 3 min |
| Soak | 60% of peak | 72 hours | No memory growth, no connection leak |
| Incident storm | 10K detections in 60 s | 5 min | No event loss, correlation lag < 5 min |

## Chaos engineering

| Experiment | Hypothesis | Frequency |
| --- | --- | --- |
| Kill a service pod | Traffic reroutes with no user-visible error | Weekly |
| Database failover | Reconnect within 30 s, no data loss | Monthly |
| Kafka broker loss | Producers buffer, no event loss | Monthly |
| Network partition | Circuit breakers open, degraded mode reported honestly | Monthly |
| Cloud AZ loss | Full failover within 5 min | Quarterly |
| Threat feed outage | Cached indicators continue, coverage marked degraded | Monthly |
| LLM provider outage | Copilot refuses cleanly, no silent provider switch | Monthly |

## Bug workflow

| Severity | Definition | Response | Fix target |
| --- | --- | --- | --- |
| S1 Critical | Data loss, security breach, complete outage | Immediate page | 4 hours |
| S2 High | Major feature broken, no workaround | Same business day | 3 days |
| S3 Medium | Feature impaired, workaround exists | Next sprint | 2 sprints |
| S4 Low | Cosmetic or minor inconvenience | Backlog | Best effort |

### Bug lifecycle

```
Reported → Triaged → Accepted → In progress → In review
        → Verified in staging → Released → Closed
                ↓ (at any point)
            Rejected / Duplicate / Cannot reproduce
```

Every S1 and S2 requires a written post-incident review including a regression test that
would have caught it.

## Definition of Done

A change is done when **all** of the following are true:

1. Code is written and peer-reviewed by at least one other engineer
2. Unit tests cover the new logic including failure paths
3. Integration tests cover the interaction with real dependencies
4. Any relevant acceptance criteria have automated tests
5. Performance budgets are met, verified by the regression gate
6. Security scans pass with no new high or critical findings
7. Audit events are emitted for every mutation, verified by test
8. Permissions are enforced and denials are audited, verified by test
9. Cross-platform behaviour verified on Windows, Linux and macOS where applicable
10. Accessibility verified for any UI change
11. Documentation updated: FRS, API reference, runbook as applicable
12. Feature flag configured if the change is behavioural
13. Rollback path documented and tested

