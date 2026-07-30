---
title: "Agent Architecture"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Endpoint Engineering
updated: 2026-07-29
classification: Internal
---

# Agent Architecture

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Endpoint Engineering |
| **Last updated** | 2026-07-29 |

---


## Design goal

**One codebase, three platforms, no platform branching in business logic.** Every
OS-specific detail lives behind a platform abstraction; the enrolment, job and telemetry
loops are identical everywhere.

## Structure

```
packages/agent/src/
├── agent.mjs               enrol → heartbeat → poll → execute → report
├── platform/
│   └── index.mjs           Windows | Linux | macOS abstraction
└── collectors/             telemetry gatherers
```

## Platform abstraction interface

Each platform module implements the same shape:

| Member | Purpose |
| --- | --- |
| `family` | windows \| linux \| macos |
| `shell` / `shellArgs` | How to execute a command on this platform |
| `osInfo()` | Version, kernel, arch, distribution |
| `capabilities()` | CPU, memory, GPU, platform-specific features |
| `serviceInstall` | Service, unit or LaunchDaemon definition |
| `localUser.*` | create, delete, enable, disable, setPassword, exists |
| `sessions()` | Currently logged-in local sessions |
| `securityChecks` | Platform posture checks |

## Platform-specific detail

| Concern | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Service model | Windows Service | systemd unit | LaunchDaemon |
| Shell | PowerShell | /bin/sh | /bin/sh |
| User creation | New-LocalUser | useradd | dscl -create ×6 |
| Home directory | Automatic | --create-home | createhomedir |
| Group membership | Add-LocalGroupMember | usermod --groups | dseditgroup |
| Password set | Set-LocalUser | chpasswd | dscl -passwd |
| Account expiry | net user /expires | chage --expiredate | pwpolicy |
| Self-protection | PPL + driver | systemd hardening + immutable attrs | SIP-aware, TCC |
| Code signing | Authenticode EV | GPG package signing | Developer ID + notarisation |
| Privilege model | LocalSystem restricted token | NoNewPrivileges, ProtectSystem | Minimal TCC grants |
| Telemetry source | ETW | eBPF / auditd | EndpointSecurity framework |

## Job execution

Jobs arrive **pre-rendered** for the target platform. The agent does not decide what
commands to run; the server planned them. This means:

- The exact commands are auditable before execution
- A preview endpoint can show them without an agent present
- Agent logic stays thin and uniform
- A planning bug is fixed server-side without an agent update

Execution sequence:

1. Poll `/v1/agent/jobs?hostname=…` — jobs are atomically marked dispatched so no two agents take the same job
2. For each step, substitute secrets from the vault reference (secrets never travel in the job payload)
3. Execute in order; abort the job on the first failure
4. Report the full step-by-step result to `/v1/agent/jobs/{id}/result`
5. The server updates the entity state and emits the audit event

## Offline behaviour

| Aspect | Behaviour |
| --- | --- |
| Policy | Last known-good cached and enforced indefinitely |
| Content | Signatures and models cached; staleness reported when connectivity returns |
| Telemetry | Spooled to local disk, capped at 2 GB, oldest evicted after upload |
| Audit events | Spooled and replayed in original order with no sequence gaps |
| Jobs | Not received while offline; delivered on reconnection |
| Protection | Fully active — offline never means unprotected |

## Self-protection

| Attack | Defence |
| --- | --- |
| Service stop by local admin | Blocked at the service manager level; tamper event raised |
| Binary deletion | File lock plus watchdog restore |
| Configuration tampering | Signed configuration; signature verified on load |
| Driver unload (Windows) | Protected Process Light |
| Debugger attach | Anti-debug checks in the protected build |
| DNS redirection | Certificate pinning to the control plane |
| Update poisoning | Signature verified before any artefact loads |

## Resource discipline

The agent must yield to the user. An agent that makes a laptop unusable gets uninstalled,
and an uninstalled agent protects nothing.

| Budget | Idle | Scanning | Hard cap |
| --- | --- | --- | --- |
| CPU | < 1% | < 25% | 40% then throttle |
| Memory | < 120 MB | < 350 MB | 512 MB |
| Disk I/O | < 1 MB/s | < 40 MB/s | Throttled |
| Spool | — | — | 2 GB |

Scan I/O throttles within 5 seconds of detecting interactive user load.

## Update mechanism

1. Agent checks for updates on its heartbeat
2. Update descriptor is signed; signature verified before download
3. Artefact downloaded to a staging location and verified again
4. Update applied on next restart, or immediately if configured
5. Rollback to the previous version if the new one fails to start twice
6. Ring membership governs which agents receive which version

