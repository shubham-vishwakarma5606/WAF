---
title: "Analyst Guide"
volume: "Volume 14 — User Documentation"
status: Approved
version: 1.0
owner: Documentation
updated: 2026-07-29
classification: Internal
---

# Analyst Guide

| | |
|---|---|
| **Volume** | Volume 14 — User Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Documentation |
| **Last updated** | 2026-07-29 |

---


## Who this is for

You investigate and respond to security events. You live in the detection queue, the hunt
interface and the incident view.

## Your working day

| Time | Activity | Where |
| --- | --- | --- |
| Shift start | Accept handover, review open cases | SOC → Handover |
| Continuous | Triage the detection queue by severity and SLA risk | SOC → My Queue |
| As needed | Investigate detections and build incident context | Detect → Detections |
| As needed | Hunt on hypotheses from intelligence | Detect → Hunt |
| Shift end | Hand over with context, confirm acceptance | SOC → Handover |

## Triage workflow

1. **Read the detection**, including which engine fired and its confidence
2. **Check the fused score breakdown** — signature, reputation and behavioural contributions are shown separately
3. **Open the process tree** if it is an endpoint detection; the ancestry usually reveals the vector
4. **Check the entity across domains** — has this user, host or IP appeared elsewhere?
5. **Decide**: true positive, false positive, or benign true positive
6. **Act**: contain, monitor, or close with disposition
7. **Record why** — the next analyst needs your reasoning, not just your conclusion

## Understanding fused scores

A detection score combines three independent engines:

```
fused = max(
    signature,                       // a definite IOC stands alone
    iprep if iprep >= 95,            // confirmed hostile infrastructure stands alone
    0.62·behavioural + 0.22·iprep + 0.16·signature
)
```

Practical reading:

| Pattern | Interpretation |
| --- | --- |
| High signature, low others | Known malware. High confidence. Act. |
| High reputation, low others | Connection to known-bad infrastructure. Verify it is not a false attribution. |
| High behavioural, low others | Something unusual for this user. Could be legitimate change. Investigate context. |
| All three moderate | Corroborated. Treat seriously even though no single engine is decisive. |
| High behavioural + moderate reputation | The classic compromised-account pattern. |

## Response actions

| Action | Effect | Reversible | Permission |
| --- | --- | --- | --- |
| Kill process | Terminates the process tree | No | `edr.respond.kill` |
| Quarantine file | Encrypts and isolates the file | Yes, 30 days | `endpoint.quarantine.restore` |
| Isolate host | Blocks all egress except management | Yes | `edr.respond.isolate` |
| Disable account | Revokes all sessions and blocks authentication | Yes | `identity.assign` |
| Block IP | Adds to the blocklist, optionally estate-wide | Yes | `policy.write` |
| Remote shell | Interactive shell on the host | n/a | `edr.shell` (critical) |
| Snapshot rollback | Restores files from before encryption | No | `cloud.remediate` |

**Every action you take is audited with your name.** Including opening a shell, including
watching a recording. This is not surveillance of you; it is what makes your actions
defensible.

## Hunting

Start from a hypothesis, not from data. Good hypotheses come from:

- New threat intelligence — "this group uses technique X; do we see it?"
- An incident elsewhere — "this happened at another client; are we exposed?"
- An anomaly you noticed — "why does this service account log on at night?"
- A control gap — "what would we miss if an attacker did Y?"

Retro-hunt is your friend: when new intelligence arrives, match it against historical
telemetry rather than only watching forward.

## Working with the Copilot

The Copilot is grounded in your tenant's data and inherits **your** permissions — it
cannot see anything you cannot.

| Good use | Poor use |
| --- | --- |
| "Summarise this incident" | "Is this malicious?" — it cannot judge better than you |
| "Who accessed the ERP from outside India last month?" | "Write me a detection rule for everything bad" |
| "Explain why this policy value applies" | "Should I close this case?" |
| "Draft a playbook for phishing response" | Anything where you would not verify the output |

Every factual claim it makes is cited. **Click the citations.** If a claim has no
citation, it was withheld — the Copilot is designed to say "I do not have enough
information" rather than guess.

## Escalation

| Situation | Escalate to | Timeframe |
| --- | --- | --- |
| Confirmed compromise | Shift lead immediately | Immediate |
| Suspected data exfiltration | Shift lead and security lead | Immediate |
| Detection you cannot classify after 30 minutes | Shift lead | 30 minutes |
| Possible platform defect | Engineering via support ticket | Same day |
| SLA at 80% | Shift lead | Automatic notification |

