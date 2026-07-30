---
title: "Device Control (DVC)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Device Control (DVC)

> Control which peripherals may attach to managed endpoints and what data may cross them.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 10 API operations · 4/4 permissions seeded · 4/10 rules referenced by tests

## 1. Purpose

Control which peripherals may attach to managed endpoints and what data may cross them. Removable media remains a persistent exfiltration and malware-introduction path that network controls cannot see.

### Intended outcomes

- Enforce read-only or blocked removable storage by policy
- Allow-list specific approved devices by hardware identifier
- Log every file transferred to removable media
- Support temporary, expiring exceptions

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | DVC |
| Pillar | Endpoint Protection |
| Minimum edition | Professional |
| Priority | P2 |
| Delivery phase | Phase 3 |
| Depends on | Endpoint Security |
| Functional requirements | 8 |
| Acceptance criteria | 5 |
| Audit events | 8 |
| API operations specified | 5 |
| **API operations built** | **10** |
| **Permissions seeded** | **4 of 4** |
| **Rules referenced by tests** | **4 of 10** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| DVC-BR-01 | Default posture is deny for mass storage; allow-listing is explicit. |
| DVC-BR-02 | Exceptions MUST carry an owner, justification and expiry. |
| DVC-BR-03 | Blocking MUST NOT interfere with human-interface devices such as keyboards. |
| DVC-BR-04 | Encryption may be required as a condition of write access. |
| DVC-BR-05 | Every file copied to removable media MUST be logged with name, size and hash. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| DVC-US-01 | security administrator | block USB storage but allow approved encrypted drives | business continues while risk is controlled |
| DVC-US-02 | user | request temporary USB access with a business reason | exceptions are possible but visible |
| DVC-US-03 | analyst | see what was copied to removable media before an employee left | exfiltration is investigable |
| DVC-US-04 | administrator | allow-list a specific device serial number | control is precise rather than blunt |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| DVC-FR-01 | Policy by device class: mass storage, optical, printer, Bluetooth, mobile, HID. | MUST |
| DVC-FR-02 | Allow-listing by vendor, product and serial number. | MUST |
| DVC-FR-03 | Access modes: block, read-only, full access. | MUST |
| DVC-FR-04 | File transfer logging with name, size and hash. | MUST |
| DVC-FR-05 | Time-bounded exceptions with approval. | MUST |
| DVC-FR-06 | Encryption enforcement as a condition of write. | SHOULD |
| DVC-FR-07 | Content inspection of files written to removable media. | SHOULD |
| DVC-FR-08 | Bluetooth and wireless peripheral control. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 5 |
| SHOULD | 2 |
| COULD | 1 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**DVC-AC-01** — Given mass storage is blocked, when a USB drive is inserted, then it is not mounted and the attempt is logged.

**DVC-AC-02** — Given a device is allow-listed by serial, when it is inserted, then access is granted at the configured level.

**DVC-AC-03** — Given a file is copied to approved removable media, when the copy completes, then name, size and hash are recorded.

**DVC-AC-04** — Given an exception expires, when the device is next inserted, then the default policy applies again.

**DVC-AC-05** — Given a USB keyboard is connected, when mass-storage blocking is active, then the keyboard functions normally.

---

## 6. Navigation

Where this module's capability appears in the console.

- Device Control › Policies — class rules and access modes
- Device Control › Allow-list — approved devices by identifier
- Device Control › Exceptions — active temporary grants
- Device Control › Activity — insertion and transfer log

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| devctl.view | normal | View device control policy and activity |
| devctl.policy.write | sensitive | Modify device control policy |
| devctl.allowlist | sensitive | Add a device to the allow-list |
| devctl.exception | sensitive | Grant a temporary exception |



---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| DVC-E-001 | DEVICE_BLOCKED | A device was blocked by policy. | Notify the user with the reason and the request path. |
| DVC-E-002 | ENCRYPTION_REQUIRED | Write refused because the medium is unencrypted. | Offer to encrypt where supported. |
| DVC-E-003 | EXCEPTION_EXPIRED | A temporary grant lapsed. | Revert to default; notify the owner. |
| DVC-E-004 | IDENTIFIER_UNAVAILABLE | Device serial could not be read. | Treat as unlisted; do not fail open. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Blocked device insertion | info | endpoint toast, in-app |
| Large transfer to removable media | warning | in-app, email |
| Exception expiring in 3 days | info | email to owner |
| Unlisted device repeatedly attempted | warning | in-app |

---

## 10. Reporting

- Device insertion attempts by class and outcome
- Data volume transferred to removable media by user
- Allow-list inventory
- Exception register with expiry
- Top users by removable-media activity

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `devctl.device_inserted` | devctl |
| `devctl.device_blocked` | devctl |
| `devctl.device_allowed` | devctl |
| `devctl.file_written` | devctl |
| `devctl.exception_granted` | devctl |
| `devctl.exception_expired` | devctl |
| `devctl.policy_changed` | devctl |
| `devctl.encryption_enforced` | devctl |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/device-control/policies` | List policies |
| PUT | `/v1/device-control/policies/{id}` | Update a policy |
| GET | `/v1/device-control/allowlist` | Allow-listed devices |
| POST | `/v1/device-control/exceptions` | Grant a temporary exception |
| GET | `/v1/device-control/activity` | Insertion and transfer log |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Content-aware blocking using DLP classification
- Automatic allow-list suggestion from observed benign usage
- Thunderbolt and DMA attack surface control

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Policy enforcement rate | 100% | continuous |
| Transfer log completeness | 100% | continuous |
| Exception mean duration | < 14 days | monthly |

