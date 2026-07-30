---
title: "FAQ & Troubleshooting"
volume: "Volume 14 — User Documentation"
status: Approved
version: 1.0
owner: Documentation
updated: 2026-07-29
classification: Internal
---

# FAQ & Troubleshooting

| | |
|---|---|
| **Volume** | Volume 14 — User Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Documentation |
| **Last updated** | 2026-07-29 |

---


## Frequently asked questions

### Why is my policy value not what I set?

Almost always because a higher-precedence scope or a locked binding is winning. Open the
effective configuration for the affected user and read the provenance chain — it shows
every candidate and which one applied, with the reason.

### Why can I not approve my own request?

Because separation of duties is enforced by a database constraint. This is deliberate and
cannot be overridden by any permission, including Super Admin.

### Why does the platform not show a password after creating a local user?

The password is generated server-side, stored as a vault reference, and substituted on the
host at execution time. It exists in plaintext only momentarily, on the target host. A
password you never see cannot leak from you.

### An endpoint shows "unknown" rather than "healthy". Why not green?

Because we do not know. Unknown means the platform cannot currently verify the state. We
never show green for unverified state — that would be the interface lying to you.

### My agent is offline. Is the endpoint unprotected?

No. Agents cache policy and content locally and continue enforcing indefinitely. Offline
means it is not *reporting*; it does not mean it is not *protecting*.

### Our licence expired. Did protection stop?

No. Licence state never disables security controls. The console becomes read-only and
reporting stops, but endpoints continue enforcing policy. A billing dispute must never
become a security incident.

### Why did my policy change get rejected as a conflict?

Two bindings at the same precedence set contradictory values. The platform refuses to
guess. Set an explicit priority on one of them.

### Can I delete an audit event?

No. Not through the interface, not through the API, and not through direct database
access — triggers refuse UPDATE and DELETE regardless of credential. This is what makes
the audit log evidence rather than logs.

### How do I prove a control was in force on a past date?

Access → Policy → View as of date. It reconstructs the exact effective configuration at
that instant from the automatically maintained history.

### Does the Copilot see our data?

It is grounded in your tenant's data and inherits the calling user's permissions. Your
data is never used for model training. Ultimate tenants can run the model entirely on
their own infrastructure.

## Troubleshooting

### Agent will not enrol

| Symptom | Likely cause | Resolution |
| --- | --- | --- |
| Connection refused | Firewall or proxy blocking | Allow outbound 443 to the agent endpoint |
| Certificate error | TLS interception | Add the agent endpoint to the inspection bypass list |
| 401 unauthorized | Wrong or expired token | Reissue the enrolment token |
| Enrols then disappears | Duplicate hostname | Hostnames must be unique per tenant |
| macOS: silent failure | Missing TCC grants | Deploy the PPPC profile via MDM |

### Sessions failing to start

| Error | Meaning | Action |
| --- | --- | --- |
| `license_denied` | No entitlement or seats exhausted | Check Licensing → utilisation |
| `geo_blocked` | Source country not in the allow-list | Check the role's allowed countries |
| `risk_blocked` | Fused risk exceeded the threshold | Review the detection; the breakdown is in the audit log |
| `host_unavailable` | No healthy host in the pool | Check Hosts → health |
| `policy_conflict` | Contradictory bindings | Resolve with an explicit priority |

### Performance concerns

| Symptom | Check | Typical cause |
| --- | --- | --- |
| Slow console | Browser network tab, then service latency | Query returning too much data; add filters |
| Slow search | Time range and result count | Range too broad; narrow it |
| Agent using CPU | Whether a scan is running | Scheduled scan; adjust the throttle budget |
| Ingestion lag | SIEM → Sources volume | Volume increase; scale or tier |
| Dashboard stale | Freshness indicator on the widget | Upstream data source degraded |

### Getting help

Include these when raising a ticket — without them the first response will just ask for them:

- Tenant identifier
- Correlation id from the error response
- Exact time with timezone
- Steps to reproduce
- What you expected versus what happened
- What you have already tried

