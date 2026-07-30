---
title: "Administrator Guide"
volume: "Volume 14 — User Documentation"
status: Approved
version: 1.0
owner: Documentation
updated: 2026-07-29
classification: Internal
---

# Administrator Guide

| | |
|---|---|
| **Volume** | Volume 14 — User Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Documentation |
| **Last updated** | 2026-07-29 |

---


## Who this is for

You administer CITADEL for your organisation. You configure policy, manage users and
roles, deploy agents and respond to what the platform reports.

## First 30 minutes

1. **Sign in** with the credentials from your welcome email. Set up MFA immediately — you will not be able to proceed without it.
2. **Review the default roles.** Identity → Admin Roles. Note that Security Officer cannot delegate roles; this is intentional.
3. **Connect your directory.** Identity → Directory Sources. Active Directory, Entra ID, Okta and generic LDAP or SAML are supported.
4. **Create your first access role.** Identity → Roles. Start from Base-User and add restrictions rather than starting permissive.
5. **Deploy your first agent.** Devices → Add. Copy the enrolment command for your platform.
6. **Verify.** The endpoint should appear within 60 seconds and show its first audit event.

## Understanding policy resolution

This is the most important concept in the platform, and the one most likely to cause
confusion at first.

Configuration does not belong to a server. It belongs to a **person**, resolved at the
moment they connect, from a stack of scopes:

```
system default  →  role  →  group  →  user  →  device  →  network
     (lowest)                                              (highest)
```

Two things modify this:

**Locked bindings.** A value marked locked cannot be overridden by anything above it.
This is how you make an estate-wide prohibition stick even if someone creates a
permissive role later.

**Merge strategies.** Some settings do not simply override:

| Strategy | Behaviour | Example |
| --- | --- | --- |
| override | The highest scope wins outright | Default landing page |
| most_restrictive | The tightest value wins regardless of scope | Idle timeout — a role can shorten it, never lengthen it |
| intersection | List values narrow down the chain | Allowed countries — a role can remove countries, never add |
| union | List values accumulate | Rarely used; permitted device classes |

### Reading the provenance chain

When a value surprises you, open **Access → Policy → Effective config** for that user.
Every setting shows its full chain:

```
session.idle_timeout_min = 15
  system default    30    (overridden)
  role Base-User    30    (overridden)
  role Finance      15    ✓ applied — most_restrictive
```

This is the answer to "why is this happening?" and it is also the answer you give an
auditor.

## Before you change policy: simulate

Never save a policy change blind. Use **Simulate** first:

- It applies your change in a transaction, measures the effect, then rolls back
- It tells you how many users are affected
- It tells you how many active sessions would break
- It shows the exact before-and-after diff

A change that would disconnect 3 people mid-afternoon is better discovered before you
click save.

## Managing local server accounts

You can create local operating system accounts on any host from one place, on any
platform. The platform generates the command sequence appropriate to the target:

| Platform | What actually runs |
| --- | --- |
| Windows | `New-LocalUser` and `Add-LocalGroupMember` |
| Linux | `useradd`, `chpasswd`, `chage` |
| macOS | Six `dscl` calls, `createhomedir`, `dseditgroup` |

You do not need to know this — you fill in the same form regardless. Use **Preview
commands** if you want to see exactly what will run before it runs.

**Passwords are never shown to you.** They are generated, stored as a vault reference,
and substituted on the host at execution. This is deliberate: a password you never see
is a password you cannot leak.

**Administrator group membership requires a second approver.** Requesting it returns
"pending approval" rather than creating the account. This is not a bug.

## Four-eyes approval

Certain actions cannot be performed by one person, regardless of their permissions:

- Adding a local user to an administrative group
- Granting an MFA exemption
- Opening a geographic allow-list
- Disabling an AI detection engine
- Deleting session recordings
- Changing audit retention
- Delegating administrative roles

Requesting one of these queues it for approval. **You cannot approve your own request** —
this is enforced by the database, not by a policy document.

## Reading the audit log

| Question | Where to look |
| --- | --- |
| What did this user do? | Identity → Users → Timeline |
| Who changed this policy? | Settings → Policy versions → Diff |
| What applied on a past date? | Access → Policy → View as of date |
| Has anything been tampered with? | Audit → Verify chain |
| Who viewed this recording? | Audit log — `recording.view` events |
| What was denied and why? | Audit log — filter by outcome `denied` or `blocked` |

Note that **reading the audit log is itself logged.** This is intentional and is
frequently the control an auditor asks about.

## Common tasks

| Task | Path |
| --- | --- |
| Add a user to a role | Identity → Roles → select → Members → Add |
| Create a time-limited elevation | Identity → Elevation → Request, set an expiry |
| Publish an application | Access → Applications → Publish |
| Deploy a patch | Patch → Catalogue → Approve → Deploy to ring |
| Investigate a detection | Detect → Detections → select → Investigate |
| Isolate a compromised host | Devices → select → Isolate |
| Generate a compliance report | Reports → Library → select framework → Generate |
| Add an API token | Settings → API → New token |
| Block an IP estate-wide | Defend → Blocklist → Add |

## When something looks wrong

1. **Check the provenance chain** before assuming a bug. Most "wrong" policy is correct behaviour that was not understood.
2. **Check the audit log** for a recent change.
3. **Check the freshness indicator** on any widget — you may be looking at stale data.
4. **Check whether your view is permission-limited** — the banner will tell you.
5. **Then** raise a support ticket, including the correlation id from the error.

