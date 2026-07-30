---
title: "Compliance Control Mapping"
volume: "Volume 8 — Security Architecture"
status: Approved
version: 1.0
owner: Security & Compliance
updated: 2026-07-29
classification: Internal
---

# Compliance Control Mapping

| | |
|---|---|
| **Volume** | Volume 8 — Security Architecture |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Security & Compliance |
| **Last updated** | 2026-07-29 |

---


## Purpose

Maps platform capabilities to the control frameworks customers are audited against. This
is the document a customer's auditor reads.

## ISO/IEC 27001:2022 Annex A

| Control | Title | How CITADEL supports it |
| --- | --- | --- |
| A.5.15 | Access control | Two-axis RBAC with per-identity policy resolution and provenance |
| A.5.16 | Identity management | Directory integration, lifecycle, service account ownership |
| A.5.17 | Authentication information | MFA, passwordless, vaulted credentials never shown to users |
| A.5.18 | Access rights | Access review campaigns with escalation on overdue |
| A.8.2 | Privileged access rights | JIT elevation only; zero standing privilege by default |
| A.8.3 | Information access restriction | Locked policy bindings; DLP; device control |
| A.8.5 | Secure authentication | FIDO2, TOTP, continuous risk re-evaluation |
| A.8.7 | Protection against malware | AI antivirus with signature, ML and behavioural engines |
| A.8.8 | Management of technical vulnerabilities | Vulnerability management with risk-based prioritisation |
| A.8.9 | Configuration management | Policy versioning, snapshots, point-in-time reconstruction |
| A.8.12 | Data leakage prevention | Clipboard, file transfer, device and web controls with watermarking |
| A.8.15 | Logging | Hash-chained append-only audit of every mutation |
| A.8.16 | Monitoring activities | EDR, XDR, SIEM, continuous risk scoring |
| A.8.20 | Networks security | Web control, WAF, geo restriction |
| A.8.23 | Web filtering | Category filtering on and off network |
| A.8.24 | Use of cryptography | TLS 1.3, AES-256-GCM, KMS-managed keys |
| A.8.28 | Secure coding | SAST, dependency scanning, signed commits, two-person review |

## SOC 2 Trust Services Criteria

| Criterion | Requirement | Evidence CITADEL produces |
| --- | --- | --- |
| CC6.1 | Logical access controls | Permission catalogue with enforcement audit |
| CC6.2 | Registration and authorization | Access review campaigns, approval records |
| CC6.3 | Role-based access | Two-axis RBAC export with effective role derivation |
| CC6.6 | Boundary protection | Geo restriction, device trust, network policy |
| CC6.7 | Data transmission | TLS configuration report |
| CC6.8 | Malicious software prevention | Protection coverage and detection reports |
| CC7.1 | Vulnerability detection | Vulnerability register with SLA attainment |
| CC7.2 | Monitoring for anomalies | Detection and incident reports |
| CC7.3 | Security incident evaluation | Incident records with disposition |
| CC7.4 | Incident response | SOAR execution audit, SOC case records |
| CC8.1 | Change management | Policy version history with before and after |

## PCI-DSS v4.0

| Requirement | Control | Support |
| --- | --- | --- |
| 7.2 | Least privilege access | RBAC with scoped delegation |
| 8.3 | Strong authentication | MFA enforcement with coverage reporting |
| 8.6 | Application and system accounts | Local account register with rotation compliance |
| 10.2 | Audit logs | Every mutation audited with actor, target and outcome |
| 10.3 | Log protection | Hash chain and append-only enforcement |
| 10.5 | Log retention | Contractual retention with legal hold |
| 11.3 | Vulnerability scanning | Continuous assessment with evidence |
| 12.10 | Incident response | SOC case management with SLA |

## India DPDP Act 2023

| Obligation | Section | Support |
| --- | --- | --- |
| Purpose limitation | §4 | Data classification and access policy per purpose |
| Data minimisation | §8(1) | Configurable telemetry scope; content not collected by default |
| Security safeguards | §8(5) | Encryption, access control, monitoring — full stack |
| Breach notification | §8(6) | Detection with timestamped audit trail supporting notification timelines |
| Data principal rights | §11-14 | Access, correction and erasure workflows with pseudonymisation |
| Consent records | §6 | Audited consent for location tracking and sample submission |
| Data localisation | §16 | India region deployment with data residency guarantee |

## GDPR

| Article | Requirement | Support |
| --- | --- | --- |
| Art. 5 | Principles | Purpose limitation, minimisation, integrity by design |
| Art. 15 | Right of access | Per-subject data export |
| Art. 17 | Right to erasure | Pseudonymisation preserving audit chain integrity |
| Art. 25 | Data protection by design | RLS isolation, least privilege, encryption by default |
| Art. 30 | Records of processing | Automated processing record from the audit ledger |
| Art. 32 | Security of processing | Full control stack with evidence |
| Art. 33 | Breach notification | Detection timestamps supporting the 72-hour obligation |
| Art. 35 | Impact assessment | Data flow documentation and processing inventory |

## The erasure problem

GDPR Article 17 and DPDP §12 require erasure. A hash-chained audit log cannot delete rows
without breaking verification. Our resolution:

1. Personal identifiers in audit events reference a **pseudonym**, not plaintext
2. The pseudonym-to-identity map is a separate, deletable table
3. Erasure deletes the map entry, rendering historical events non-attributable
4. The hash chain remains intact because hashes cover the pseudonym reference
5. The event record of *what happened* survives, which regulators require for security logs

This satisfies both obligations — erasure of personal data, retention of security
evidence — which are otherwise in direct tension.

