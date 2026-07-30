---
title: "Mobile Device Management (MDM)"
volume: "Volume 2 — Functional Requirements Specification"
status: Approved
version: 1.0
owner: Product & Engineering
updated: 2026-07-29
classification: Internal
---

# Mobile Device Management (MDM)

> Enrol, configure, secure and retire mobile and desktop endpoints across iOS, Android, Windows, macOS and ChromeOS, including bring-your-own-device scenarios where the organisation controls corporate data without owning the device.

| | |
|---|---|
| **Volume** | Volume 2 — Functional Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product & Engineering |
| **Last updated** | 2026-07-29 |

---


> ✅ Shipped · 16 API operations · 6/6 permissions seeded · 4/10 rules referenced by tests

## 1. Purpose

Enrol, configure, secure and retire mobile and desktop endpoints across iOS, Android, Windows, macOS and ChromeOS, including bring-your-own-device scenarios where the organisation controls corporate data without owning the device.

### Intended outcomes

- Zero-touch enrolment for corporate-owned devices
- Separate corporate and personal data on BYOD with selective wipe
- Enforce encryption, passcode and OS-version baselines
- Retire a device and revoke access in under 5 minutes

### Module facts

| Attribute | Value |
| --- | --- |
| Module code | MDM |
| Pillar | Endpoint Protection |
| Minimum edition | Professional |
| Priority | P2 |
| Delivery phase | Phase 5 |
| Depends on | Identity Security, Device Control |
| Functional requirements | 11 |
| Acceptance criteria | 5 |
| Audit events | 10 |
| API operations specified | 6 |
| **API operations built** | **16** |
| **Permissions seeded** | **6 of 6** |
| **Rules referenced by tests** | **4 of 10** |



---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

| # | Rule |
| --- | --- |
| MDM-BR-01 | On BYOD, only the corporate work profile may be wiped; personal data MUST never be touched. |
| MDM-BR-02 | Location tracking on personal devices requires explicit, revocable user consent. |
| MDM-BR-03 | A non-compliant device MUST lose access to corporate resources before remediation, not after. |
| MDM-BR-04 | Full-device wipe is a critical action requiring four-eyes approval for corporate devices. |
| MDM-BR-05 | Enrolment MUST be attested where the platform supports it. |

---

## 3. User Stories

| # | As a… | I want to… | So that… |
| --- | --- | --- | --- |
| MDM-US-01 | IT administrator | ship a device that configures itself on first boot | onboarding does not require a technician |
| MDM-US-02 | employee | know my personal data is untouchable on my own phone | I am willing to enrol |
| MDM-US-03 | security lead | block corporate access from a jailbroken device | compromised devices cannot reach data |
| MDM-US-04 | administrator | selectively wipe corporate data when someone leaves | offboarding is clean and proportionate |
| MDM-US-05 | compliance officer | prove encryption is enforced on every device | we meet regulatory baselines |

---

## 4. Functional Requirements

| # | Requirement | Priority |
| --- | --- | --- |
| MDM-FR-01 | Enrolment: zero-touch (DEP, Autopilot, Zero-Touch), user-initiated and BYOD work profile. | MUST |
| MDM-FR-02 | Configuration profiles: Wi-Fi, VPN, certificates, email, restrictions. | MUST |
| MDM-FR-03 | Compliance policy with automatic access revocation on breach. | MUST |
| MDM-FR-04 | Selective wipe of corporate data on BYOD. | MUST |
| MDM-FR-05 | Full wipe with four-eyes approval for corporate devices. | MUST |
| MDM-FR-06 | Jailbreak and root detection. | MUST |
| MDM-FR-07 | Application management: deploy, update, remove, and app allow/deny lists. | SHOULD |
| MDM-FR-08 | Certificate lifecycle via SCEP or ACME. | SHOULD |
| MDM-FR-09 | Kiosk and single-app mode. | SHOULD |
| MDM-FR-10 | Location tracking with consent and audit. | COULD |
| MDM-FR-11 | Content and document management with per-file policy. | COULD |

### Priority distribution

| Priority | Count |
| --- | --- |
| MUST | 6 |
| SHOULD | 3 |
| COULD | 2 |

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

**MDM-AC-01** — Given a BYOD selective wipe, when it completes, then corporate data is removed and personal data is verifiably untouched.

**MDM-AC-02** — Given a device becomes non-compliant, when the next evaluation runs, then corporate resource access is revoked within 5 minutes.

**MDM-AC-03** — Given a jailbroken device attempts enrolment, when detection runs, then enrolment is refused and the attempt is audited.

**MDM-AC-04** — Given a full-wipe request for a corporate device, when submitted, then it requires a second approver before execution.

**MDM-AC-05** — Given a zero-touch device is powered on, when it completes setup, then all assigned profiles are applied without user action.

---

## 6. Navigation

Where this module's capability appears in the console.

- Devices › Inventory — all managed devices with compliance state
- Devices › Enrolment — programmes, tokens and pending enrolments
- Devices › Profiles — configuration profile library
- Devices › Compliance — policies and non-compliant devices
- Devices › Applications — managed app catalogue and assignment

---

## 7. Permissions

| Permission key | Risk | Description |
| --- | --- | --- |
| mdm.view | normal | View device inventory |
| mdm.enrol | sensitive | Configure enrolment programmes |
| mdm.profile.write | sensitive | Create or edit configuration profiles |
| mdm.wipe.selective | sensitive | Selectively wipe corporate data |
| mdm.wipe.full | critical | Perform a full device wipe |
| mdm.location | critical | Enable location tracking |


### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

- `mdm.wipe.full` — Perform a full device wipe
- `mdm.location` — Enable location tracking


---

## 8. Error Handling

| # | Code | Condition | Required behaviour |
| --- | --- | --- | --- |
| MDM-E-001 | ENROLMENT_FAILED | Device could not complete enrolment. | Report the platform error verbatim with a remediation hint. |
| MDM-E-002 | PROFILE_REJECTED | The OS rejected a configuration profile. | Surface the OS reason; do not report success. |
| MDM-E-003 | DEVICE_UNREACHABLE | Device has not checked in. | Queue the command; show last-seen; expire after the configured period. |
| MDM-E-004 | WIPE_UNCONFIRMED | Wipe was issued but not confirmed by the device. | Keep the device in wipe-pending; never mark it clean. |
| MDM-E-005 | COMPLIANCE_UNKNOWN | Compliance state cannot be determined. | Treat as non-compliant; do not fail open. |

### General error principles for this module

- Errors state what happened, why, and what the operator can do next
- Partial success is never reported as success
- Security-relevant failures are audited durably, surviving transaction rollback
- No error message leaks data the caller is not permitted to see

---

## 9. Notifications

| Event | Severity | Channels |
| --- | --- | --- |
| Device non-compliant | warning | in-app, email to user and admin |
| Jailbreak detected | critical | in-app, email, SIEM |
| Enrolment completed | info | in-app |
| Wipe pending confirmation | warning | in-app |
| Certificate expiring | warning | email to admin |

---

## 10. Reporting

- Device inventory by platform, ownership and compliance
- Encryption and passcode enforcement coverage
- OS version distribution against the supported baseline
- Enrolment funnel and failure causes
- Application deployment status

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

| Event | Category |
| --- | --- |
| `mdm.device_enrolled` | mdm |
| `mdm.device_retired` | mdm |
| `mdm.profile_applied` | mdm |
| `mdm.profile_rejected` | mdm |
| `mdm.compliance_changed` | mdm |
| `mdm.jailbreak_detected` | mdm |
| `mdm.wipe_selective` | mdm |
| `mdm.wipe_full` | mdm |
| `mdm.app_deployed` | mdm |
| `mdm.certificate_issued` | mdm |

---

## 12. API Requirements

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/v1/mdm/devices` | Device inventory |
| POST | `/v1/mdm/devices/{id}/wipe` | Selective or full wipe |
| GET | `/v1/mdm/profiles` | Configuration profiles |
| POST | `/v1/mdm/profiles/{id}/assign` | Assign a profile |
| GET | `/v1/mdm/compliance` | Compliance state summary |
| POST | `/v1/mdm/apps/{id}/deploy` | Deploy a managed application |

### API conventions

- All operations are tenant-scoped through the `X-Tenant-Id` header
- All mutations require an `Idempotency-Key`
- All list operations are cursor-paginated
- All errors return RFC 9457 `application/problem+json`
- Every operation emits at least one audit event

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

- Declarative device management on Apple platforms
- Android Enterprise dedicated-device provisioning at scale
- Automated device lifecycle from procurement to disposal
- eSIM and cellular plan management

---

## 14. Success Metrics

| Metric | Target | Measurement cadence |
| --- | --- | --- |
| Enrolment success rate | ≥ 98% | monthly |
| Compliance rate | ≥ 95% | daily |
| Time to revoke access | < 5 min | per event |
| Encryption coverage | 100% | daily |

