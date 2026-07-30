---
title: "Security Architecture"
volume: "Volume 8 — Security Architecture"
status: Approved
version: 1.0
owner: Security Engineering
updated: 2026-07-29
classification: Internal
---

# Security Architecture

| | |
|---|---|
| **Volume** | Volume 8 — Security Architecture |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Security Engineering |
| **Last updated** | 2026-07-29 |

---


## Security posture

We hold ourselves to the standard we sell. Every control CITADEL provides to customers is
applied to CITADEL's own infrastructure, and our own audit chain is subject to the same
verification we offer them.

## Zero trust implementation

| Principle | Implementation |
| --- | --- |
| Never trust, always verify | Every request authenticates; no network position grants access |
| Least privilege | Two-axis RBAC with scoped delegation; JIT elevation with automatic expiry |
| Assume breach | Tenant isolation at the database layer; blast radius limited by scope |
| Verify explicitly | Device trust, geography, risk score and time all evaluated at admission |
| Continuous evaluation | Risk is re-scored mid-session, not only at logon |
| Micro-segmentation | Service-to-service mTLS with explicit allow-lists |

## Encryption

| State | Algorithm | Key management | Rotation |
| --- | --- | --- | --- |
| In transit (external) | TLS 1.3, TLS 1.2 minimum | ACME-managed certificates | 90 days |
| In transit (internal) | mTLS 1.3 | Internal CA with SPIFFE identities | 24 hours |
| At rest (database) | AES-256-GCM | Cloud KMS, per-tenant DEK | Annual |
| At rest (objects) | AES-256-GCM (SSE-KMS) | Cloud KMS | Annual |
| Backups | AES-256-GCM | Separate KMS key, separate credential | Annual |
| Secrets | AES-256-GCM | Vault with transit engine | 90 days |
| Agent-to-cloud | TLS 1.3 with certificate pinning | Per-agent certificate | 1 year |
| Vaulted credentials | AES-256-GCM, envelope encrypted | Per-tenant KEK in HSM | On access policy |

Post-quantum readiness: hybrid X25519+Kyber768 key agreement is planned for the agent
channel in Phase 5, ahead of any regulatory requirement.

## Authentication and identity

| Control | Implementation |
| --- | --- |
| Multi-factor | TOTP, WebAuthn/FIDO2, push, SMS, email — WebAuthn preferred |
| Passwordless | FIDO2 passkeys and Windows Hello supported |
| Single sign-on | SAML 2.0 and OIDC against any compliant provider |
| Session management | 8-hour idle, 24-hour absolute, revocable centrally |
| Privileged access | JIT elevation only; standing admin rights prohibited by default |
| Service accounts | Human owner mandatory, documented rotation, vault-held credentials |
| Brute force | Exponential backoff, account lockout, source blocking |

## Permission catalogue

126 permissions across 21 modules.

| Risk class | Count | Enforcement |
| --- | --- | --- |
| normal | 38 | Permission check |
| sensitive | 59 | Permission check plus prominent audit |
| critical | 29 | Permission check, four-eyes approval, durable audit |

### Critical permissions

These cannot execute inline under any circumstance. Requesting one returns HTTP 202 and
queues for a second approver.

| Permission | Module | Description |
| --- | --- | --- |
| `aav.engine.disable` | AI Antivirus | Disable an AI detection engine |
| `cloud.remediate` | Cloud Security (CSPM/CWPP) | Execute a remediation action |
| `cloud.remediate.autolist` | Cloud Security (CSPM/CWPP) | Modify the auto-remediation allow-list |
| `copilot.guardrail.write` | AI Copilot | Modify guardrail policy |
| `copilot.model.configure` | AI Copilot | Change model provider or endpoint |
| `edr.evidence.delete` | Endpoint Detection & Response | Delete collected evidence |
| `edr.shell` | Endpoint Detection & Response | Open a remote shell |
| `endpoint.exclusion.write` | Endpoint Security | Add or modify scan exclusions |
| `endpoint.quarantine.delete` | Endpoint Security | Permanently delete quarantined evidence |
| `endpoint.selfprotect.disable` | Endpoint Security | Temporarily disable agent self-protection |
| `fleet.retire` | Endpoint Security | Retire a host and revoke its agent |
| `identity.delegate` | Identity Security | Grant administrative roles |
| `identity.mfa.exempt` | Identity Security | Grant an MFA exemption |
| `identity.vault.read` | Identity Security | Retrieve a vaulted credential |
| `intel.allowlist` | Threat Intelligence | Modify the organisational allow-list |
| `intel.share` | Threat Intelligence | Enable outbound intelligence sharing |
| `localuser.admin_group` | Remote Access | Add a local user to an administrative group |
| `mdm.location` | Mobile Device Management | Enable location tracking |
| `mdm.wipe.full` | Mobile Device Management | Perform a full device wipe |
| `patch.emergency` | Patch Management | Deploy outside a maintenance window |
| `patch.rollback` | Patch Management | Roll back a deployed patch |
| `recording.delete` | Remote Access | Delete a recording |
| `siem.legalhold` | SIEM | Apply or release a legal hold |
| `siem.retention.write` | SIEM | Change retention configuration |
| `soar.action.custom` | SOAR | Register a custom action with code execution |
| `vuln.accept_risk` | Vulnerability Management | Record an accepted risk |
| `waf.mode.enforce` | Web Application Firewall | Switch a rule set to enforce |
| `web.tls.configure` | Web Control | Configure TLS inspection scope |
| `xdr.respond.crossdomain` | Extended Detection & Response | Execute a cross-domain containment |

## Secrets management

| Secret type | Storage | Access pattern |
| --- | --- | --- |
| Database credentials | Vault dynamic secrets | Short-lived, per-service |
| API signing keys | Cloud KMS | Sign-only; key material never exported |
| Customer vaulted credentials | Envelope-encrypted, per-tenant KEK | Zero-knowledge — retrieved by the host, never shown in the UI |
| Agent certificates | Internal CA | Issued at enrolment, auto-renewed |
| Third-party API keys | Vault static secrets | Rotated on schedule |
| Code signing keys | HSM | Never leaves the HSM; CI signs via API |

Local account passwords generated by the platform are **never returned by the API and
never stored in the database**. The database holds a vault reference; the plaintext is
substituted on the host at execution time and exists nowhere else.

## Audit and tamper protection

- Every event is hash-chained to its predecessor
- UPDATE and DELETE on the audit table are refused by trigger, regardless of credential
- Periodic range anchors are KMS-signed and stored on separate infrastructure
- `audit_verify()` independently walks the chain and reports the first break
- Security denials are written **durably** — they survive the transaction rollback that a 403 causes
- Reading the audit log is itself an audited event
- Legal hold overrides all retention

### The durable audit problem

A 403 aborts the request transaction. Any audit row written during that request rolls
back with it — meaning the events that matter most (permission denials, geo blocks, risk
terminations) silently vanish. This was a real defect found by our own test suite.

The fix: events marked `durable` are buffered and committed on a **separate
transaction** after the request unwinds. This is not an optimisation; it is a correctness
requirement for an audit system.

## Agent security

| Control | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Code signing | Authenticode EV | GPG-signed packages | Apple Developer ID + notarisation |
| Self-protection | PPL, driver protection, registry ACL | Immutable attributes, systemd hardening | SIP-aware, TCC-compliant |
| Tamper detection | Service, file and registry monitoring | File integrity and unit monitoring | File integrity and LaunchDaemon monitoring |
| Update verification | Signature check before load | Package signature verification | Notarisation check |
| Least privilege | LocalSystem with restricted token | systemd NoNewPrivileges, ProtectSystem=strict | Minimal TCC grants |
| Secure channel | mTLS with pinning | mTLS with pinning | mTLS with pinning |

## Supply chain security

1. **SBOM generated for every build** and published with each release
2. **Dependency scanning** on every commit; critical vulnerabilities block the merge
3. **Reproducible builds** — the same commit produces a byte-identical artefact
4. **Signed commits required** on protected branches
5. **Two-person review** on all changes to the core, agents and CI configuration
6. **Isolated build environment** with no network access during compilation
7. **Artefact signing** with HSM-held keys; verification is mandatory at deployment
8. **Base image pinning** by digest, never by tag

## Threat model summary

| Threat | STRIDE | Mitigation | Residual |
| --- | --- | --- | --- |
| Tenant data leakage | Information disclosure | RLS at the database; tested in CI on every build | Low |
| Privilege escalation via role grant | Elevation | Deny-wins RBAC; self-delegation blocked by constraint | Low |
| Audit tampering | Repudiation | Hash chain, append-only triggers, external anchors | Very low |
| Agent compromise | Tampering | Self-protection, signed updates, mTLS | Medium |
| Malicious insider (our staff) | All | Scoped access, four-eyes on critical, all access audited | Medium |
| Supply chain compromise | Tampering | SBOM, signing, reproducible builds, isolated CI | Medium |
| Credential theft | Spoofing | MFA, passwordless, JIT, continuous risk evaluation | Low |
| Prompt injection into the Copilot | Tampering | Input sanitisation, guardrails, permission inheritance, no autonomous action | Medium |
| Denial of service | DoS | Rate limiting, per-tenant quotas, autoscaling | Low |
| Ransomware on our infrastructure | Tampering | Immutable backups, Object Lock, separate credentials | Low |

Residual risk is stated honestly. "Medium" means we have controls but would not claim the
threat is eliminated.

## Security testing

| Activity | Frequency | Scope |
| --- | --- | --- |
| SAST | Every commit | All code |
| Dependency scan | Every commit plus daily | All dependencies |
| DAST | Every release candidate | API and console |
| Container scan | Every build | All images |
| IaC scan | Every commit | Terraform and Helm |
| Penetration test | Annual plus major releases | Full platform |
| Red team exercise | Annual | Full platform plus corporate |
| Bug bounty | Continuous | Production platform |
| Tenant isolation test | Every build | RLS boundary — automated |

