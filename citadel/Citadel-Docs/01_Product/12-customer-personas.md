---
title: "Customer Personas"
volume: "Volume 1 — Product Vision & Business Requirements"
status: Approved
version: 1.0
owner: Product
updated: 2026-07-29
classification: Internal
---

# Customer Personas

| | |
|---|---|
| **Volume** | Volume 1 — Product Vision & Business Requirements |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Product |
| **Last updated** | 2026-07-29 |

---


Personas are drawn from discovery interviews and are deliberately specific. Generic
personas produce generic products.

---

## Priya Nair — Head of IT & Security, mid-size financial services (India)

| Attribute | Detail |
| --- | --- |
| Organisation | 600 employees, regulated financial services, Mumbai |
| Team | 4 IT staff, no dedicated security specialist |
| Budget authority | Up to $80,000 annually without board approval |
| Current stack | TSplus for remote access, a legacy antivirus, manual patching, spreadsheet-based access reviews |
| Reports to | CFO |

**What keeps her awake:** The DPDP Act audit is in seven months. She cannot currently
answer "who accessed customer data, from where, on what device" without a week of manual
log correlation. Her auditor has already flagged this once.

**What she needs:** Evidence she can hand over, not raw logs she must interpret. Per-user
access policy she can explain to a regulator. Something her four-person team can operate.

**What she will not tolerate:** A three-month deployment. A tool requiring a dedicated
analyst. Anything that makes her remote workers' experience worse.

**How we win her:** The provenance chain and point-in-time reconstruction answer her
audit question directly, in a demo, in under five minutes.

**How we lose her:** If deployment slips past a week, or if the console requires
security expertise she does not have.

---

## Marcus Webb — SOC Manager, managed security provider (UK)

| Attribute | Detail |
| --- | --- |
| Organisation | MSSP with 45 clients, 2,000–15,000 endpoints under management |
| Team | 12 analysts across three shifts |
| Budget authority | Recommends; the managing director approves |
| Current stack | Sophos Central, a separate SIEM, ConnectWise for RMM |
| Reports to | Managing Director |

**What keeps him awake:** Alert volume. His tier-1 analysts spend most of their time
de-duplicating rather than investigating. Cross-client visibility is manual, so a campaign
hitting three clients looks like three unrelated incidents.

**What he needs:** Correlation that genuinely reduces alert count. Cross-tenant visibility.
Scoped delegation so tier-1 analysts see only their assigned clients. Consolidated billing.

**What he will not tolerate:** Per-client console switching. Anything that cannot be
automated through an API. A platform that treats multi-tenancy as an afterthought.

**How we win him:** Cross-tenant threat correlation and herd immunity are capabilities
his current stack simply does not have.

**How we lose him:** If our EDR depth is visibly weaker than what he runs today, or if
scoped delegation turns out to be interface-only.

---

## Arjun Rao — Security Architect, technology company (India)

| Attribute | Detail |
| --- | --- |
| Organisation | 1,800 employees, SaaS company, hybrid cloud |
| Team | 6 in the security function |
| Budget authority | Influences a $400,000 security budget |
| Current stack | CrowdStrike, Okta, Wiz, a home-grown SOAR |
| Reports to | CTO |

**What keeps him awake:** Tool sprawl. Nine security products, six consoles, and no single
place where policy is defined. Every audit means assembling evidence from nine exports.

**What he needs:** Consolidation without capability loss. An API for everything. Policy as
code. Terraform. He will evaluate the API before he evaluates the interface.

**What he will not tolerate:** Click-only administration. Anything that cannot be
version-controlled. Marketing claims he cannot verify in a trial.

**How we win him:** Hand him API documentation and a sandbox tenant. He will find the
provenance endpoint himself and understand immediately why it matters.

**How we lose him:** If any console action lacks an API equivalent, or if the Terraform
provider is incomplete.

---

## Sarah Lindqvist — Compliance Officer, healthcare group (EU)

| Attribute | Detail |
| --- | --- |
| Organisation | 3,200 employees across 14 clinics |
| Team | 3 in compliance; no direct IT reports |
| Budget authority | Veto power over security purchases; does not hold the budget |
| Current stack | Whatever IT chose; she consumes the reports |
| Reports to | General Counsel |

**What keeps her awake:** NIS2 and GDPR. She must attest to control effectiveness and she
currently relies on IT telling her the controls work. She has no independent verification.

**What she needs:** Reports she can read without technical translation. Reproducible
evidence. Proof that logs have not been altered. Access review workflows she can run.

**What she will not tolerate:** Being told "IT has that." Evidence that arrives as a
screenshot. Anything she cannot defend to a regulator.

**How we win her:** The hash-chained audit with independent verification, and the fact
that reading the audit log is itself audited.

**How we lose her:** If reports require technical interpretation, or if she cannot run
them herself.

---

## Dev Kumar — Managing Director, IT services firm (India)

| Attribute | Detail |
| --- | --- |
| Organisation | MSP with 60 SMB clients, 20 staff |
| Team | 12 technical, 4 sales, 4 admin |
| Budget authority | Complete |
| Current stack | N-able RMM, a bundled antivirus, no formal security offering |
| Reports to | Himself |

**What keeps him awake:** Margin. His clients want security but will not pay enterprise
prices, and he cannot afford to hire analysts. He needs a security offering he can sell
at a profit and deliver without a SOC team.

**What he needs:** Low per-client cost. Fast onboarding. White labelling so it is *his*
service. Automation so his existing team can deliver it. Consolidated billing.

**What he will not tolerate:** Per-client minimum commitments. A platform requiring a
security specialist. Anything that puts a vendor brand between him and his client.

**How we win him:** White labelling plus 30-minute onboarding plus no minimum commitment
at Registered tier.

**How we lose him:** If onboarding takes hours, or if the platform needs expertise he
does not have and cannot hire.

---

## Persona priority

| Persona | Segment value | Acquisition difficulty | Priority |
| --- | --- | --- | --- |
| Priya (mid-market IT lead) | High | Medium | P0 — primary buyer |
| Dev (small MSP) | High in aggregate | Low | P0 — channel volume |
| Marcus (MSSP SOC manager) | Very high | High | P1 — high value, long cycle |
| Arjun (security architect) | Medium | Medium | P1 — technical validator, influences others |
| Sarah (compliance officer) | Low direct | Low | P2 — veto holder, not budget holder |

Sarah is listed as P2 not because she is unimportant but because she rarely initiates a
purchase. She can, however, stop one — so the compliance reporting must satisfy her even
though she is not the primary target.

