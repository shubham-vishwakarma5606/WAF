---
title: "White Label Strategy"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Channel
updated: 2026-07-29
classification: Internal
---

# White Label Strategy

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Channel |
| **Last updated** | 2026-07-29 |

---


## Rationale

MSPs and distributors build businesses on their own brand. A platform that forces the
vendor's brand into the client relationship limits how deeply the partner can invest.
White labelling removes that ceiling and, in exchange, dramatically increases partner
switching cost — a partner who has built their service brand on our platform does not
migrate lightly.

## Levels of white labelling

| Level | What changes | Available from |
| --- | --- | --- |
| Co-branded | Partner logo alongside CITADEL branding | Enterprise |
| White label | All CITADEL branding replaced by partner branding | Ultimate |
| Full OEM | No indication CITADEL exists anywhere in the product | OEM contract |

## Brandable surfaces

| Surface | Co-branded | White label | Full OEM |
| --- | --- | --- | --- |
| Console logo and colours | ✔ | ✔ | ✔ |
| Login page and boot sequence | ✔ | ✔ | ✔ |
| Product name in the interface | — | ✔ | ✔ |
| Email notifications | ✔ | ✔ | ✔ |
| Report headers and footers | ✔ | ✔ | ✔ |
| PDF metadata | — | ✔ | ✔ |
| Custom domain (console and API) | ✔ | ✔ | ✔ |
| Agent display name and service name | — | ✔ | ✔ |
| Agent code signing certificate | — | — | ✔ |
| API response headers | — | ✔ | ✔ |
| Documentation portal | — | ✔ | ✔ |
| Mobile application | — | Partner store listing | ✔ |
| Support contact routing | ✔ | ✔ | ✔ |

## Technical implementation

Branding is a first-class tenant property resolved at request time, not a build-time
configuration. This means:

- A partner can change branding without a redeployment
- Sub-tenants inherit partner branding by default and may override with permission
- The API returns branding with the session so the client renders correctly on first paint
- Emails and reports resolve branding at generation time, so historical documents keep the branding in force when they were produced

## Constraints and obligations

| Constraint | Reason |
| --- | --- |
| Partner must not misrepresent the security architecture | Misstatements create liability for both parties |
| Security advisories must be passed to end customers within 72 hours | Regulatory and ethical obligation |
| CITADEL attribution is required in security certifications | SOC 2 and ISO reports name the actual processor |
| Partner must maintain a support capability appropriate to the tier | A white-label partner is the customer's only visible support path |
| Version currency within two minor versions | Unsupported versions create security exposure |
| Sub-processor disclosure to end customers | GDPR and DPDP requirement |

## Pricing

| Level | Fee | Notes |
| --- | --- | --- |
| Co-branded | Included with Enterprise | No additional charge |
| White label | $1,200 per month per partner | Flat, regardless of tenant count |
| Custom domain | $150 per month per domain | Includes certificate management |
| Branded mobile application | $8,000 one-off plus $400 per month | Partner owns the store listing |
| Branded agent with partner signing | $15,000 one-off plus $900 per month | OEM tier only |

## Support model under white label

The partner is the customer's only visible support contact. Escalation therefore runs:

1. End customer contacts the partner
2. Partner tier-1 and tier-2 resolve, or escalate to CITADEL with full diagnostic context
3. CITADEL tier-3 works with the partner, never directly with the end customer unless the partner explicitly introduces us
4. Resolution is communicated by the partner in their own voice

Direct end-customer contact by CITADEL under white label is a contract breach except
where the partner has introduced us or where a critical security matter requires it and
the partner is unreachable within the agreed window.

