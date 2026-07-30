---
title: "Product Editions"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product
updated: 2026-07-29
classification: Internal
---

# Product Editions

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product |
| **Last updated** | 2026-07-29 |

---


## Edition design principles

1. **Every edition includes the core.** Identity, policy provenance and audit are never withheld — they are what makes the product coherent.
2. **Editions gate scope, not safety.** We never sell a less secure version; we sell fewer modules.
3. **Upgrade must be instantaneous.** Changing edition is a licence change, never a redeployment.
4. **Downgrade must be honest.** Data inside a paid retention window is never deleted early.

## Editions

### Essentials — "Protect and prove"
**Target:** 25–250 seats, no dedicated security team, first formal compliance requirement.

- Remote access with per-identity policy and full provenance
- Identity security with two-axis RBAC and JIT elevation
- Endpoint security and AI antivirus across Windows, Linux and macOS
- Cross-platform local user provisioning
- Hash-chained audit with 7-day telemetry retention
- Dashboard and standard reports
- Business-hours support

### Professional — "Manage the estate"
**Target:** 100–1,000 seats, small IT team, active compliance programme.

Everything in Essentials, plus:

- Patch management with ring-based rollout
- Vulnerability management with risk-based prioritisation
- Device control and MDM
- Browser and web control
- Threat intelligence
- EDR available as an add-on
- 30-day telemetry retention

### Enterprise — "Detect and respond"
**Target:** 500–5,000 seats, dedicated security function or MSP-supported.

Everything in Professional, plus:

- EDR included
- SIEM with 90-day hot retention
- XDR cross-domain correlation
- SOAR playbook automation
- SOC case management with SLA tracking
- Cloud security posture management
- Web application firewall
- MSP multi-tenancy
- 24×5 support

### Ultimate — "Everything, private"
**Target:** Regulated organisations, MSPs, and anyone needing data-residency guarantees.

Everything in Enterprise, plus:

- AI Copilot with grounded citations
- Private and on-premises AI model deployment
- White-label branding
- 365-day telemetry retention
- Dedicated tenant infrastructure option
- 24×7 support with a named technical account manager
- Unlimited API rate

## Edition comparison

|  | Essentials | Professional | Enterprise | Ultimate |
| --- | --- | --- | --- | --- |
| Modules included | 7 | 13 | 20 | 21 |
| Telemetry retention | 7 days | 30 days | 90 days | 365 days |
| Audit retention | 1 year | 3 years | 7 years | 7 years + archive |
| Support | Business hours | Business hours | 24×5 | 24×7 + TAM |
| Response SLA (critical) | 8 hours | 4 hours | 1 hour | 30 minutes |
| API rate (req/min) | 600 | 1,200 | 6,000 | Unlimited |
| Multi-tenancy | — | — | ✔ | ✔ |
| White label | — | — | — | ✔ |
| On-premises AI | — | — | — | ✔ |
| Minimum seats | 10 | 25 | 100 | 250 |

## Add-ons available to any edition

| Add-on | Description | Availability |
| --- | --- | --- |
| EDR | Full endpoint detection and response | Professional and above |
| AI Copilot | Grounded natural-language interface | Enterprise and above |
| Extended retention | Additional telemetry retention in 90-day increments | All editions |
| Dedicated infrastructure | Single-tenant deployment | Enterprise and above |
| Premium support | Upgrade to the next support tier | All editions |
| Managed SOC | CITADEL-operated monitoring | Enterprise and above |

## Migration between editions

| Transition | Effect | Data handling |
| --- | --- | --- |
| Upgrade | Immediate; new modules activate on next agent check-in | No data change; retention extends prospectively |
| Downgrade | Effective at renewal, never mid-term | Data inside the previously paid retention window is preserved until it naturally expires |
| Trial to paid | Immediate; all trial configuration and data are preserved | No reset |
| Cancellation | 90-day read-only grace period | Full export available throughout; deletion only after explicit confirmation |

