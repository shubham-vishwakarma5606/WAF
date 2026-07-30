---
title: "Test Case Reference"
volume: "Volume 11 — Testing Documentation"
status: Approved
version: 1.0
owner: Quality Engineering
updated: 2026-07-29
classification: Internal
---

# Test Case Reference

| | |
|---|---|
| **Volume** | Volume 11 — Testing Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Quality Engineering |
| **Last updated** | 2026-07-29 |

---


## Critical path test cases

These verify the platform's central claims. If any fails, the release is blocked
regardless of other results.

### Tenant isolation

| ID | Case | Expected |
| --- | --- | --- |
| TI-01 | Query hosts with tenant A context | Returns only tenant A hosts |
| TI-02 | Switch X-Tenant-Id header to tenant B | Returns zero tenant A rows |
| TI-03 | Attempt direct row access by known tenant B UUID | Not found, not forbidden — the row is unreachable |
| TI-04 | Service role query without tenant context | Returns all — expected for internal jobs only |
| TI-05 | Child table access across tenants | Blocked by parent EXISTS policy |
| TI-06 | Insert with mismatched tenant_id | Rejected by WITH CHECK |

### Audit integrity

| ID | Case | Expected |
| --- | --- | --- |
| AI-01 | Append 100 events | Sequence numbers gapless 1..100 |
| AI-02 | Verify chain | ok: true, checked: 100 |
| AI-03 | UPDATE an audit event | Refused with insufficient_privilege |
| AI-04 | DELETE an audit event | Refused with insufficient_privilege |
| AI-05 | Genesis event prev_hash | Sixty-four zeroes |
| AI-06 | Each prev_hash equals prior hash | True for all events |
| AI-07 | Concurrent appends from 10 threads | No duplicate sequence numbers |
| AI-08 | Permission denial during a 403 | Event persists despite transaction rollback |

### Separation of duties

| ID | Case | Expected |
| --- | --- | --- |
| SD-01 | Approve own request | Rejected by CHECK constraint |
| SD-02 | Approve another principal request | Accepted |
| SD-03 | Security Officer requests rbac.delegate | Denied — explicit deny beats allow |
| SD-04 | Auditor attempts audit.retention change | Denied |
| SD-05 | Critical permission via API | Returns 202, not 200; no state change |
| SD-06 | Local user into Administrators group | Returns 202; account not created |

### Policy resolution

| ID | Case | Expected |
| --- | --- | --- |
| PR-01 | Role value tighter than system | Role wins under most_restrictive |
| PR-02 | Role value looser than system | System wins under most_restrictive |
| PR-03 | Locked system binding, role override attempt | System value applies |
| PR-04 | Intersection of country lists | Narrowest set applies |
| PR-05 | Unbound setting | Catalogue default with scope "default" |
| PR-06 | Provenance chain length | Equals the number of candidate bindings |
| PR-07 | Exactly one chain entry applied | True for every setting |
| PR-08 | Linux-scoped setting queried for Windows | Absent from the result |
| PR-09 | Simulation rolls back | Real config unchanged after simulate |

### Cross-platform provisioning

| ID | Case | Expected |
| --- | --- | --- |
| CP-01 | Windows create_user plan | Contains New-LocalUser and Add-LocalGroupMember |
| CP-02 | Linux create_user plan | Contains useradd, chpasswd, chage |
| CP-03 | macOS create_user plan | Contains dscl, createhomedir, dseditgroup |
| CP-04 | All 8 operations × 3 platforms | 24 plans, each with at least one step |
| CP-05 | OS inferred from target host | Plan matches host os_family, not a request parameter |
| CP-06 | Password never in response | Response contains vault_ref, not plaintext |
| CP-07 | Agent executes and reports | Job succeeded; local_user transitions pending → enabled |

### Threat fusion

| ID | Case | Expected |
| --- | --- | --- |
| TF-01 | Signature 94, others 0 | Fused 94 — signature stands alone |
| TF-02 | Reputation 100, others 0 | Fused 100 — decisive floor applies |
| TF-03 | Reputation 74, others 0 | Fused 16 — below the decisive floor, weighted only |
| TF-04 | Behavioural 84, reputation 91 | Fused ≥ 70 — triggers terminate |
| TF-05 | All zero | Fused 0, action none |
| TF-06 | All 100 | Fused 100, saturated |
| TF-07 | CIDR containment for /24 | Matches any address in range |

## Test data management

| Environment | Data source | Refresh | PII |
| --- | --- | --- | --- |
| Local | Seeded synthetic | On demand | None |
| CI | Fresh in-process Postgres per run | Every run | None |
| Staging | Anonymised production shape | Weekly | Pseudonymised |
| Load | Generated at scale | Per test | None |

Production data is never copied to a lower environment. Staging uses generated data with
production-like cardinality and distribution.

## Regression suite composition

| Category | Cases | Runtime |
| --- | --- | --- |
| Tenant isolation | 6 | 4 s |
| Audit integrity | 8 | 9 s |
| Separation of duties | 6 | 5 s |
| Policy resolution | 9 | 11 s |
| Cross-platform | 7 | 14 s |
| Threat fusion | 7 | 3 s |
| Licensing | 8 | 6 s |
| API contract | 128 | 38 s |
| Agent lifecycle | 32 | 8 s |
| **Total** | **248** | **~25 s** |

A 25-second full suite is deliberate. A suite slow enough to skip is a suite that gets
skipped.

