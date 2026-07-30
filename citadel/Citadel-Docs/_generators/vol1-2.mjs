import { MODULES, PILLARS, EDITIONS, permissionCatalogue, counts } from './modules.mjs';
import { write, doc, table, bullets, numbered, toc } from './lib.mjs';
import { statusBanners } from './deliverystatus.mjs';
import { deliveryStatus } from './status.mjs';

/* ════════════════════════════════════════════════════════════════════════
   VOLUME 1 — PRODUCT VISION & BUSINESS REQUIREMENTS
   ═══════════════════════════════════════════════════════════════════════ */

export function volume1() {

  /* ---------------------------------------------------- 1.1 Product Vision */
  write('01_Product/01-product-vision.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Product Vision',
    subtitle: 'Why CITADEL exists, who it is for, and what it refuses to be.',
    owner: 'Product',
    body: `
## Vision statement

> **Security platforms today force an impossible choice: cheap tools that cannot prove
> anything, or enterprise suites that cost more than the risk they mitigate. CITADEL
> exists to collapse that choice — a unified security fabric where every control shares
> one identity model, one policy engine and one tamper-evident audit chain, priced so
> that a 200-person company can afford what a 20,000-person company gets.**

## The problem, stated precisely

Mid-market organisations — 50 to 5,000 seats — run somewhere between six and fourteen
separate security products. Each has its own console, its own notion of a user, its own
policy store and its own log format. The consequences are structural, not cosmetic:

1. **Nobody can answer "who did what, where, when, on which device."** Answering it
   requires correlating four exports by hand.
2. **Policy is per-server, not per-person.** Changing a rule for the Finance team means
   touching every machine Finance touches.
3. **Audit evidence is assembled retrospectively** from logs that were never designed to
   be evidence, and which a local administrator could have edited.
4. **Cost scales with the number of tools**, not with the amount of risk reduced.

The incumbent responses are equally unsatisfying. Point tools are cheap and prove nothing.
Enterprise suites prove a great deal and cost twelve times as much, with a deployment
timeline measured in quarters.

## What CITADEL is

A single platform with **one core and many modules**. The core is not a dashboard that
aggregates other products — it is an identity graph, a policy resolver and an event bus
that every module is built on top of. This is the difference between integration and
unification, and it is the whole basis of the product.

Because config resolution and audit are properties of the core rather than each module:

- A policy written once applies to endpoint, access, browser and cloud consistently.
- An event from any module lands in the same hash-chained ledger.
- A permission check has the same semantics whether you are killing a process or issuing
  a licence.
- Adding a module is additive; it does not create a new silo.

## What CITADEL refuses to be

Deliberate exclusions matter as much as inclusions. We will not build:

- **A SIEM that only ingests.** If we store the data we will correlate it and act on it.
- **A platform that requires professional services to deploy.** If it needs a consultant,
  the design has failed.
- **A tool that logs successes and shrugs at failures.** Blocked attempts, denied
  permissions and refused policies are first-class events.
- **An AI feature that cannot cite its evidence.** Ungrounded output is worse than none.
- **A product where the UI can do something the API cannot.**

## Design principles

${numbered([
'**Config follows the identity, not the server.** Policy resolves per person, per device, per context — never per box.',
'**Everything is provable.** Every value shows where it came from; every event chains to the last.',
'**Failures are logged as richly as successes.** The denial is the interesting event.',
'**Critical actions need two people.** Separation of duties is enforced in the data model, not in a process document.',
'**The API is the product.** The console is its first client.',
'**Fail closed on security, fail open on availability.** Never the reverse.',
'**No silent behaviour.** Degraded coverage is reported, never hidden behind a green tick.',
'**Cross-platform means equal, not tolerated.** Linux and macOS get first-class treatment, not a compatibility note.'
])}

## Three-year outcome

By the end of year three CITADEL should be the obvious answer to a specific question:
*"We need real security governance, we have a compliance deadline, and we cannot afford
Palo Alto."* Success looks like:

${table(['Horizon', 'Outcome', 'Measure'], [
['Year 1', 'Credible unified platform for the core modules', '100 paying tenants, 3 reference customers in regulated sectors'],
['Year 2', 'Full detection stack; MSP channel established', '500 tenants, 40% of revenue through partners'],
['Year 3', 'Category-recognised mid-market alternative', '2,000 tenants, analyst recognition, 90% gross retention']
])}

## Why now

${bullets([
'**Regulatory pressure has reached the mid-market.** India\'s DPDP Act, NIS2 in Europe and SEC disclosure rules have pushed evidence requirements down to organisations that previously had none.',
'**Tool consolidation is the dominant buying pattern.** Budgets are flat while the number of required controls grows; buyers are actively cutting vendor count.',
'**AI has made detection affordable.** Behavioural models that needed a data-science team five years ago now ship as an artefact.',
'**Remote work made identity the perimeter.** The control point moved from the network to the person, which is exactly where a policy-resolution engine is strongest.'
])}
`}));

  /* ---------------------------------------------------- 1.2 Business Goals */
  write('01_Product/02-business-goals.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Business Goals & Success Metrics',
    owner: 'Product',
    body: `
## Strategic objectives

${table(['#', 'Objective', 'Rationale', 'Owner'], [
['G1', 'Reach $5M ARR by end of year three', 'The threshold at which the platform funds its own R&D and becomes fundable on favourable terms', 'CEO'],
['G2', 'Achieve 90% gross revenue retention', 'Retention is the only honest measure of whether the product solves the problem', 'Customer Success'],
['G3', 'Deliver 40% of revenue through partners by year two', 'Direct sales cannot cover the mid-market economically; partners must', 'Channel'],
['G4', 'Keep gross margin above 78%', 'Below this, the platform cannot fund the module roadmap', 'Finance'],
['G5', 'Deploy in under 60 minutes with no professional services', 'Deployment friction is the primary mid-market objection', 'Engineering'],
['G6', 'Pass SOC 2 Type II in year one', 'Regulated buyers cannot purchase without it', 'Security'],
['G7', 'Maintain a Net Promoter Score above 40', 'Word of mouth is the cheapest channel in this segment', 'Product']
])}

## Key results by year

### Year 1 — Prove the core

${table(['Metric', 'Target', 'Stretch'], [
['Paying tenants', '100', '150'],
['ARR', '$600K', '$900K'],
['Modules generally available', '8', '10'],
['Median time to first value', '< 60 min', '< 30 min'],
['Gross revenue retention', '85%', '90%'],
['Reference customers in regulated sectors', '3', '5'],
['SOC 2 Type II', 'Achieved', 'Plus ISO 27001 in progress']
])}

### Year 2 — Build the channel

${table(['Metric', 'Target', 'Stretch'], [
['Paying tenants', '500', '700'],
['ARR', '$2.4M', '$3.2M'],
['Partner-sourced revenue', '40%', '50%'],
['Active MSP partners', '35', '60'],
['Modules generally available', '16', '18'],
['Gross revenue retention', '88%', '92%'],
['Net revenue retention', '105%', '115%']
])}

### Year 3 — Reach category relevance

${table(['Metric', 'Target', 'Stretch'], [
['Paying tenants', '2,000', '2,800'],
['ARR', '$5M', '$7M'],
['Modules generally available', '21', '21 plus 3 new'],
['Gross revenue retention', '90%', '93%'],
['Net revenue retention', '115%', '125%'],
['Analyst recognition', 'Named in one major report', 'Two reports'],
['Countries with paying tenants', '15', '25']
])}

## Unit economics targets

${table(['Metric', 'Direct', 'Partner', 'Notes'], [
['Customer acquisition cost', '$4,200', '$1,100', 'Partner CAC excludes partner margin'],
['Average contract value (year 1)', '$6,400', '$4,800', 'Partners discount for volume'],
['CAC payback period', '9 months', '4 months', 'Below 12 months is the viability threshold'],
['Lifetime value to CAC ratio', '4.1x', '6.8x', 'Target is above 3x'],
['Gross margin', '79%', '61%', 'Partner margin is 22–30 points'],
['Support cost per tenant per month', '$34', '$9', 'Partners provide tier-1 support']
])}

## Constraints we accept

${bullets([
'**We will not win on feature count.** Enterprise suites will always have more. We win on coherence and cost.',
'**We will lose the very large enterprise.** Above roughly 10,000 seats the incumbents\' ecosystems dominate. That is acceptable.',
'**We will not compete on price alone.** A cheaper point tool always exists. We compete on total cost of ownership across the consolidated stack.',
'**Channel margin compresses gross margin.** We accept 61% partner gross margin because partner CAC is a quarter of direct.'
])}

## Leading indicators

These are watched weekly because they move before revenue does:

${table(['Indicator', 'Healthy', 'Warning', 'Action threshold'], [
['Trial-to-paid conversion', '> 22%', '15–22%', '< 15%'],
['Time to first policy created', '< 2 days', '2–5 days', '> 5 days'],
['Modules active per tenant', '> 3.5', '2.5–3.5', '< 2.5'],
['Weekly active admin ratio', '> 60%', '40–60%', '< 40%'],
['Support tickets per tenant per month', '< 1.2', '1.2–2.5', '> 2.5'],
['Partner-registered deals per month', '> 25', '12–25', '< 12']
])}
`}));

  /* ------------------------------------------------- 1.3 Product Strategy */
  write('01_Product/03-product-strategy.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Product Strategy',
    owner: 'Product',
    body: `
## Strategic thesis

The mid-market does not have a security *tooling* problem. It has a security *evidence*
problem. Organisations of this size can buy adequate prevention cheaply; what they cannot
buy cheaply is the ability to prove that prevention was configured correctly, applied to
the right people, and remained in force.

CITADEL therefore leads with **governance and provability**, and treats the security
controls themselves as the delivery vehicle. This inverts the usual order — most platforms
build controls first and bolt reporting on afterwards, which is precisely why their audit
data is unconvincing.

## Wedge, expand, defend

### Wedge — Remote Access with provable policy

Remote access is the entry point because it is:

${bullets([
'**Urgently needed** — every organisation has remote workers and most are unhappy with what they have',
'**Immediately demonstrable** — the provenance chain shows value in the first five minutes of a demo',
'**Adjacent to compliance** — access control is the first thing every framework asks about',
'**Low switching cost** — it can run alongside an incumbent during evaluation'
])}

### Expand — Add modules on the same core

Once the identity graph and policy engine hold a customer's data, each additional module
is a configuration change rather than a deployment project. Expansion economics are
excellent: the marginal cost of selling Endpoint Security to an existing Remote Access
tenant is a fraction of the initial sale.

Expansion sequence, chosen by dependency and demand:

${table(['Order', 'Module', 'Why this order'], [
['1', 'Identity Security', 'Already partly present; formalising it unlocks everything else'],
['2', 'Endpoint Security + AI Antivirus', 'Highest standalone demand; replaces an existing line item'],
['3', 'Patch & Vulnerability Management', 'Natural pairing; strong compliance pull'],
['4', 'EDR', 'The step up from prevention to detection; significant price uplift'],
['5', 'SIEM + Threat Intelligence', 'Required for the detection stack to be credible'],
['6', 'XDR + SOAR + SOC', 'The full detection and response suite'],
['7', 'Cloud, Browser, Web, WAF, MDM, Device Control', 'Coverage completion'],
['8', 'AI Copilot', 'Differentiator once there is enough data to ground it']
])}

### Defend — The switching cost is the audit chain

Once a tenant has two years of hash-chained audit history and their compliance evidence
depends on it, migration means abandoning provable history. This is a genuine moat and,
importantly, an honest one: it exists because the product did something valuable, not
because of contractual lock-in or proprietary formats. We publish export tooling precisely
because we are confident the retention argument holds anyway.

## Build, buy, partner

${table(['Capability', 'Decision', 'Reasoning'], [
['Policy engine, audit chain, identity graph', 'Build', 'This is the product; it cannot be outsourced'],
['Endpoint sensor', 'Build', 'Core telemetry quality determines every downstream module'],
['Malware signatures', 'Partner', 'Commodity; licensing beats maintaining a research team'],
['ML detection models', 'Build on open foundations', 'Differentiation is in the fusion and explainability, not the base model'],
['Threat intelligence feeds', 'Partner', 'Multi-source aggregation is the value; producing feeds is not'],
['URL categorisation', 'Partner', 'Enormous corpus, thin differentiation'],
['LLM inference', 'Partner with private option', 'Model quality moves too fast to own; the gateway and guardrails are ours'],
['Log storage engine', 'Buy (ClickHouse)', 'Best-in-class open source; building it would be vanity'],
['Certificate authority', 'Partner', 'Regulated, commoditised, high liability']
])}

## Competitive posture by segment

${table(['Segment', 'Primary competitor', 'Our position'], [
['Under 100 seats', 'Point tools and Microsoft Defender', 'Consolidation and evidence they cannot produce'],
['100–1,000 seats', 'Sophos, SentinelOne, CrowdStrike Falcon Go', 'Governance depth at a comparable price'],
['1,000–5,000 seats', 'CrowdStrike, Palo Alto Cortex', 'One-third the cost, 80% of the capability, faster deployment'],
['MSP channel', 'ConnectWise, N-able, Sophos Central', 'True multi-tenancy and cross-tenant threat correlation'],
['Above 5,000 seats', 'CrowdStrike, Microsoft E5, Palo Alto', 'We do not lead here; we participate only where governance is the deciding factor']
])}

## Platform bets

Three technical bets underpin the strategy. If any proves wrong the strategy needs revision:

${numbered([
'**A single policy engine can serve every security domain.** If endpoint, network and cloud policy turn out to be irreducibly different, the unification argument weakens substantially.',
'**Provable audit is worth paying for in the mid-market.** If buyers treat compliance as a checkbox rather than a genuine requirement, the differentiation evaporates and we compete on price.',
'**Cross-platform parity is achievable at reasonable cost.** If Linux and macOS support consumes disproportionate engineering, we lose the coverage advantage.'
])}

Each bet has an explicit review point in the roadmap and a documented fallback.
`}));

  /* --------------------------------------------- 1.4 Competitor Analysis */
  write('01_Product/04-competitor-analysis.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Competitor Analysis',
    owner: 'Product Marketing',
    body: `
## Method

Competitors are assessed on publicly available information: documentation, pricing pages,
analyst reports and hands-on evaluation where a trial is obtainable. Assessments are
deliberately generous to competitors — a strategy built on flattering comparisons fails
on first contact with a real evaluation.

## Direct competitors

### CrowdStrike Falcon

${table(['Dimension', 'Assessment'], [
['Strengths', 'Best-in-class EDR telemetry and threat hunting. Exceptional threat intelligence. Strong brand trust with boards. Genuinely good agent performance.'],
['Weaknesses', 'Price escalates steeply with modules. Complex SKU structure. Limited native remote access. Governance and policy provenance are shallow.'],
['Typical cost', '$60–185 per endpoint per year depending on modules'],
['Where we win', 'Total cost across a consolidated stack; policy provenance; native remote access; MSP multi-tenancy'],
['Where we lose', 'Pure EDR depth; threat intelligence breadth; enterprise references above 10,000 seats'],
['Honest verdict', 'Superior detection product. We compete on scope and cost, not on out-detecting them.']
])}

### SentinelOne Singularity

${table(['Dimension', 'Assessment'], [
['Strengths', 'Strong autonomous response and rollback. Good Linux support. Storyline correlation is genuinely useful. Competitive pricing versus CrowdStrike.'],
['Weaknesses', 'Console complexity. Identity and access governance are thin. Reporting requires significant configuration.'],
['Typical cost', '$45–130 per endpoint per year'],
['Where we win', 'Unified identity and access; audit provability; simpler operation'],
['Where we lose', 'Autonomous rollback maturity; established EDR reputation'],
['Honest verdict', 'The closest technical competitor in the mid-market. Differentiation must be governance, not detection claims.']
])}

### Sophos Central

${table(['Dimension', 'Assessment'], [
['Strengths', 'Broad module coverage in one console. Excellent MSP programme. Strong mid-market channel presence. Reasonable pricing.'],
['Weaknesses', 'Modules integrate at the console rather than at the data layer. Policy is per-product. Audit trail is fragmented across modules.'],
['Typical cost', '$30–90 per endpoint per year'],
['Where we win', 'Genuine unification versus console aggregation; provenance; cross-module policy'],
['Where we lose', 'Channel maturity; breadth of existing integrations; brand recognition'],
['Honest verdict', 'The most similar in ambition. Our claim must be that unification at the data layer is materially different from unification at the UI layer — and we must be able to demonstrate it.']
])}

### Microsoft Defender for Business / E5

${table(['Dimension', 'Assessment'], [
['Strengths', 'Effectively free if E5 is already licensed. Deep Windows integration. Improving rapidly. Identity integration through Entra is excellent.'],
['Weaknesses', 'Weak on Linux and macOS. Licensing complexity is notorious. Multi-tenancy for MSPs is awkward. Difficult to extract evidence for non-Microsoft auditors.'],
['Typical cost', 'Bundled, or $3–12 per user per month standalone'],
['Where we win', 'Cross-platform parity; MSP multi-tenancy; independence from Microsoft licensing; unified evidence'],
['Where we lose', 'Price when E5 is already owned; Windows depth; Entra integration'],
['Honest verdict', 'The hardest competitor to displace when E5 is already purchased. Target organisations with meaningful Linux or macOS estates, or those wanting independence from a single vendor.']
])}

### TSplus (remote access incumbent)

${table(['Dimension', 'Assessment'], [
['Strengths', 'Very low cost with perpetual licensing. Fast deployment. Large installed base. Simple for basic scenarios.'],
['Weaknesses', 'Five separate products with separate config stores and separate logs. No public API. No RBAC beyond AD group mapping. No per-user configuration. Windows only.'],
['Typical cost', '$180–600 perpetual per server'],
['Where we win', 'Everything on governance: per-user policy, unified audit, RBAC, API, cross-platform'],
['Where we lose', 'Absolute price; perpetual licensing preference; simplicity for very small deployments'],
['Honest verdict', 'Not a competitor so much as a migration source. The buyer who has outgrown TSplus is our ideal early customer.']
])}

## Adjacent competitors

${table(['Vendor', 'Category', 'Overlap', 'Threat level'], [
['Palo Alto Cortex XSIAM', 'XDR/SIEM', 'Detection stack', 'High at the top of our range'],
['Wazuh', 'Open-source SIEM/XDR', 'SIEM, EDR basics', 'Medium — free, but operationally expensive'],
['ConnectWise / N-able', 'MSP RMM + security', 'MSP channel', 'High in the channel'],
['Citrix / Parallels RAS', 'Remote access', 'Access module only', 'Medium'],
['Rapid7 InsightIDR', 'SIEM/VM', 'SIEM, vulnerability', 'Medium'],
['Splunk', 'SIEM', 'SIEM only', 'Low in mid-market on price'],
['Okta / JumpCloud', 'Identity', 'Identity module', 'Medium'],
['Wiz / Orca', 'CSPM', 'Cloud module', 'Medium — deeper but cloud-only']
])}

## Structural advantages and their durability

${table(['Advantage', 'Durability', 'How it could be eroded'], [
['Policy provenance chain', 'High — 18+ months to replicate', 'A competitor rebuilding their config layer from scratch'],
['Hash-chained audit', 'Medium — 9 months', 'Straightforward to copy once someone decides it matters'],
['Two-axis RBAC', 'Medium — 6 months', 'Copyable, but requires a data-model change'],
['Cross-platform parity', 'High — sustained investment', 'A competitor committing equivalent Linux/macOS engineering'],
['Cross-tenant herd immunity', 'High — network effect', 'Only replicable at comparable tenant scale'],
['Price position', 'Low', 'Any competitor can discount']
])}

The honest reading: our defensible advantages are provenance, cross-platform parity and
the MSP network effect. Everything else is a head start rather than a moat, and the
roadmap must keep extending the durable three.

## Objection handling

${table(['Objection', 'Response'], [
['"CrowdStrike detects more"', 'Probably true for pure EDR. Compare total controls at total cost, and ask them to produce a provenance chain for a policy value.'],
['"We already have Microsoft E5"', 'Then keep it for Windows. Ask what your Linux and macOS coverage looks like, and how you produce cross-platform evidence for an auditor.'],
['"You are a small vendor"', 'Correct. Here is our SOC 2 report, our escrow arrangement, and our data export tooling. Evaluate the risk honestly.'],
['"Sophos already does everything in one console"', 'One console, several databases. Ask to see one audit query spanning three of their modules.'],
['"Too good to be true at this price"', 'Our cost base is lower: one data layer instead of six, no acquired-product integration debt, and channel-led distribution.']
])}
`}));

  /* ------------------------------------------------- 1.5 Feature Matrix */
  const featureRows = MODULES.map(m => [
    m.name, m.code, PILLARS[m.pillar], m.edition, m.priority, `Phase ${m.phase}`,
    m.functional.filter(f => f[2] === 'MUST').length,
    m.functional.length
  ]);

  write('01_Product/05-feature-matrix.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Feature Matrix',
    owner: 'Product',
    body: `
## Module coverage by edition

${table(['Module', 'Code', 'Pillar', 'Minimum edition', 'Priority', 'Delivery', 'MUST reqs', 'Total reqs'], featureRows)}

## Edition entitlement matrix

${table(['Capability', ...EDITIONS], [
['Remote access and application publishing', '✔', '✔', '✔', '✔'],
['Identity security and two-axis RBAC', '✔', '✔', '✔', '✔'],
['Policy provenance and simulation', '✔', '✔', '✔', '✔'],
['Hash-chained audit', '✔', '✔', '✔', '✔'],
['Cross-platform local user provisioning', '✔', '✔', '✔', '✔'],
['Endpoint security and AI antivirus', '✔', '✔', '✔', '✔'],
['Dashboard and standard reports', '✔', '✔', '✔', '✔'],
['Patch management', '—', '✔', '✔', '✔'],
['Vulnerability management', '—', '✔', '✔', '✔'],
['Device control', '—', '✔', '✔', '✔'],
['Mobile device management', '—', '✔', '✔', '✔'],
['Browser and web control', '—', '✔', '✔', '✔'],
['Threat intelligence', '—', '✔', '✔', '✔'],
['EDR', '—', 'Add-on', '✔', '✔'],
['SIEM', '—', '—', '✔', '✔'],
['XDR', '—', '—', '✔', '✔'],
['SOAR', '—', '—', '✔', '✔'],
['SOC operations', '—', '—', '✔', '✔'],
['Cloud security posture', '—', '—', '✔', '✔'],
['Web application firewall', '—', '—', '✔', '✔'],
['AI Copilot', '—', '—', 'Add-on', '✔'],
['MSP multi-tenancy', '—', '—', '✔', '✔'],
['White-label branding', '—', '—', '—', '✔'],
['Private or on-premises AI', '—', '—', '—', '✔'],
['Telemetry retention', '7 days', '30 days', '90 days', '365 days'],
['Support', 'Business hours', 'Business hours', '24×5', '24×7'],
['API rate limit (req/min)', '600', '1,200', '6,000', 'Unlimited']
])}

## Capability comparison against competitors

${table(['Capability', 'CITADEL', 'CrowdStrike', 'SentinelOne', 'Sophos', 'Microsoft', 'TSplus'], [
['Unified data layer', 'Full', 'Partial', 'Partial', 'Console only', 'Partial', 'None'],
['Policy provenance chain', 'Full', 'None', 'None', 'None', 'None', 'None'],
['Two-axis RBAC', 'Full', 'Partial', 'Partial', 'Partial', 'Full', 'None'],
['Hash-chained audit', 'Full', 'None', 'None', 'None', 'None', 'None'],
['Policy simulation with blast radius', 'Full', 'None', 'None', 'None', 'Partial', 'None'],
['Point-in-time config reconstruction', 'Full', 'None', 'None', 'None', 'None', 'None'],
['Native remote access', 'Full', 'None', 'None', 'Partial', 'Partial', 'Full'],
['Cross-platform local user provisioning', 'Full', 'None', 'None', 'None', 'Partial', 'None'],
['Linux parity', 'Full', 'Full', 'Full', 'Partial', 'Partial', 'None'],
['macOS parity', 'Full', 'Full', 'Partial', 'Partial', 'Partial', 'None'],
['EDR depth', 'Good', 'Excellent', 'Excellent', 'Good', 'Good', 'None'],
['Threat intelligence breadth', 'Good', 'Excellent', 'Good', 'Good', 'Excellent', 'None'],
['MSP multi-tenancy', 'Full', 'Partial', 'Partial', 'Full', 'Partial', 'None'],
['Cross-tenant threat correlation', 'Full', 'Partial', 'None', 'Partial', 'None', 'None'],
['Public API completeness', 'Full', 'Full', 'Full', 'Partial', 'Full', 'None'],
['Terraform provider', 'Full', 'Partial', 'None', 'None', 'Full', 'None'],
['AI with citation grounding', 'Full', 'Partial', 'Partial', 'None', 'Partial', 'None'],
['On-premises AI option', 'Full', 'None', 'None', 'None', 'None', 'None']
])}

Ratings: **Full** = complete and documented · **Good** = production-capable, not category-leading ·
**Partial** = present with material gaps · **None** = absent.

## Requirement statistics

${(() => { const c = counts(); return table(['Artefact', 'Count'], [
['Modules specified', c.modules],
['Business rules', c.businessRules],
['User stories', c.stories],
['Functional requirements', c.functional],
['Acceptance criteria', c.acceptance],
['Permissions', c.permissions],
['Error conditions', c.errors],
['Notification types', c.notifications],
['Standard reports', c.reports],
['Audit event types', c.events],
['API operations', c.apis],
['Future enhancements', c.future],
['Success metrics', c.metrics],
['**Total specification items**', Object.values(c).reduce((a,b)=>a+b,0)]
]); })()}
`}));

  /* -------------------------------------------- 1.6 Market Positioning */
  write('01_Product/06-market-positioning.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Market Positioning',
    owner: 'Product Marketing',
    body: `
## Positioning statement

> For **mid-market organisations with compliance obligations and constrained security budgets**,
> who **need to prove their controls work, not merely run them**,
> CITADEL is a **unified security fabric**
> that **resolves policy per identity and records every decision in a tamper-evident chain**.
> Unlike **suites that integrate at the console while remaining separate underneath**,
> CITADEL **shares one identity graph, one policy engine and one audit ledger across every module**.

## Category

We enter as **"Unified Security Fabric"** rather than claiming an existing category:

${bullets([
'**Not XDR** — XDR implies detection-first; we lead with governance.',
'**Not a security platform** — too vague, and every vendor claims it.',
'**Not SASE** — network-centric, and we are identity-centric.',
'**Unified Security Fabric** — signals both consolidation and the shared substrate that makes it real.'
])}

The risk of category creation is that nobody searches for it. Mitigation: we describe
ourselves in category terms buyers already use ("EDR", "remote access", "compliance
evidence") in demand-generation content, and reserve the fabric language for the
positioning conversation once we have their attention.

## Messaging hierarchy

### Primary message
**"Prove it."** — Every control, every policy value, every access decision, evidenced.

### Supporting pillars

${table(['Pillar', 'Claim', 'Proof point'], [
['Provable', 'Every policy value shows where it came from', 'Live provenance chain in the console; point-in-time reconstruction'],
['Unified', 'One identity, one policy, one audit chain', 'A single query spanning access, endpoint and cloud events'],
['Complete', 'Windows, Linux and macOS treated equally', 'Identical API provisions accounts on all three'],
['Affordable', 'One-third the cost of a comparable stack', 'Published pricing; TCO comparison worksheet']
])}

## Audience-specific framing

${table(['Audience', 'Their concern', 'Our framing'], [
['CISO', 'Can I defend our posture to the board and the regulator?', 'Evidence you can hand to an auditor without assembling it first'],
['IT Director', 'How many tools must my team learn and maintain?', 'One console, one API, one agent, three operating systems'],
['SOC Manager', 'Are my analysts drowning in alerts?', 'Cross-domain correlation reduces alert volume by 80%'],
['Compliance Officer', 'Can I evidence control effectiveness for the period?', 'Reproducible compliance packs from a tamper-evident ledger'],
['MSP Owner', 'Can I run 40 clients profitably from one console?', 'True multi-tenancy, scoped delegation, herd immunity, consolidated billing'],
['CFO', 'Why is security spend rising every year?', 'Consolidation of six line items into one, with published pricing']
])}

## Geographic prioritisation

${table(['Market', 'Priority', 'Rationale', 'Entry route'], [
['India', 'Primary', 'DPDP Act creates urgency; price sensitivity favours us; strong MSP ecosystem; local presence', 'Direct plus MSP channel'],
['Middle East (UAE, Saudi)', 'Primary', 'Regulatory build-out; budget availability; underserved mid-market', 'MSP and distributor'],
['Southeast Asia', 'Secondary', 'Growing compliance requirements; price-sensitive; fragmented', 'Distributor'],
['United Kingdom and Ireland', 'Secondary', 'NIS2 and strong compliance culture; competitive but large', 'MSP channel'],
['European Union', 'Secondary', 'NIS2 driving spend; data residency favours our on-premises AI option', 'Partner-led with EU hosting'],
['United States', 'Tertiary', 'Largest market but most competitive; expensive to enter', 'Opportunistic and inbound only'],
['Australia and New Zealand', 'Tertiary', 'Essential Eight alignment; small but high-value', 'Partner-led']
])}

## Proof assets required

${table(['Asset', 'Purpose', 'Priority'], [
['Interactive provenance demo', 'Shows the core differentiator in under two minutes', 'P0'],
['TCO comparison worksheet', 'Converts the cost argument into a customer-specific number', 'P0'],
['SOC 2 Type II report', 'Removes the small-vendor objection', 'P0'],
['Cross-platform provisioning demo', 'Proves the parity claim concretely', 'P1'],
['Compliance pack samples (ISO, SOC 2, DPDP)', 'Shows the audit output before purchase', 'P1'],
['Reference customers in regulated sectors', 'Third-party validation', 'P1'],
['Independent detection efficacy test', 'Neutralises "your detection is unproven"', 'P2'],
['Analyst briefing programme', 'Category legitimacy', 'P2']
])}
`}));

  /* ------------------------------------------------ 1.7 Product Editions */
  write('01_Product/07-product-editions.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Product Editions',
    owner: 'Product',
    body: `
## Edition design principles

${numbered([
'**Every edition includes the core.** Identity, policy provenance and audit are never withheld — they are what makes the product coherent.',
'**Editions gate scope, not safety.** We never sell a less secure version; we sell fewer modules.',
'**Upgrade must be instantaneous.** Changing edition is a licence change, never a redeployment.',
'**Downgrade must be honest.** Data inside a paid retention window is never deleted early.'
])}

## Editions

### Essentials — "Protect and prove"
**Target:** 25–250 seats, no dedicated security team, first formal compliance requirement.

${bullets([
'Remote access with per-identity policy and full provenance',
'Identity security with two-axis RBAC and JIT elevation',
'Endpoint security and AI antivirus across Windows, Linux and macOS',
'Cross-platform local user provisioning',
'Hash-chained audit with 7-day telemetry retention',
'Dashboard and standard reports',
'Business-hours support'
])}

### Professional — "Manage the estate"
**Target:** 100–1,000 seats, small IT team, active compliance programme.

Everything in Essentials, plus:

${bullets([
'Patch management with ring-based rollout',
'Vulnerability management with risk-based prioritisation',
'Device control and MDM',
'Browser and web control',
'Threat intelligence',
'EDR available as an add-on',
'30-day telemetry retention'
])}

### Enterprise — "Detect and respond"
**Target:** 500–5,000 seats, dedicated security function or MSP-supported.

Everything in Professional, plus:

${bullets([
'EDR included',
'SIEM with 90-day hot retention',
'XDR cross-domain correlation',
'SOAR playbook automation',
'SOC case management with SLA tracking',
'Cloud security posture management',
'Web application firewall',
'MSP multi-tenancy',
'24×5 support'
])}

### Ultimate — "Everything, private"
**Target:** Regulated organisations, MSPs, and anyone needing data-residency guarantees.

Everything in Enterprise, plus:

${bullets([
'AI Copilot with grounded citations',
'Private and on-premises AI model deployment',
'White-label branding',
'365-day telemetry retention',
'Dedicated tenant infrastructure option',
'24×7 support with a named technical account manager',
'Unlimited API rate'
])}

## Edition comparison

${table(['', 'Essentials', 'Professional', 'Enterprise', 'Ultimate'], [
['Modules included', '7', '13', '20', '21'],
['Telemetry retention', '7 days', '30 days', '90 days', '365 days'],
['Audit retention', '1 year', '3 years', '7 years', '7 years + archive'],
['Support', 'Business hours', 'Business hours', '24×5', '24×7 + TAM'],
['Response SLA (critical)', '8 hours', '4 hours', '1 hour', '30 minutes'],
['API rate (req/min)', '600', '1,200', '6,000', 'Unlimited'],
['Multi-tenancy', '—', '—', '✔', '✔'],
['White label', '—', '—', '—', '✔'],
['On-premises AI', '—', '—', '—', '✔'],
['Minimum seats', '10', '25', '100', '250']
])}

## Add-ons available to any edition

${table(['Add-on', 'Description', 'Availability'], [
['EDR', 'Full endpoint detection and response', 'Professional and above'],
['AI Copilot', 'Grounded natural-language interface', 'Enterprise and above'],
['Extended retention', 'Additional telemetry retention in 90-day increments', 'All editions'],
['Dedicated infrastructure', 'Single-tenant deployment', 'Enterprise and above'],
['Premium support', 'Upgrade to the next support tier', 'All editions'],
['Managed SOC', 'CITADEL-operated monitoring', 'Enterprise and above']
])}

## Migration between editions

${table(['Transition', 'Effect', 'Data handling'], [
['Upgrade', 'Immediate; new modules activate on next agent check-in', 'No data change; retention extends prospectively'],
['Downgrade', 'Effective at renewal, never mid-term', 'Data inside the previously paid retention window is preserved until it naturally expires'],
['Trial to paid', 'Immediate; all trial configuration and data are preserved', 'No reset'],
['Cancellation', '90-day read-only grace period', 'Full export available throughout; deletion only after explicit confirmation']
])}
`}));

  /* ------------------------------------------------- 1.8 Licensing Model */
  write('01_Product/08-licensing-model.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Licensing Model',
    owner: 'Finance & Product',
    body: `
## Licensing principles

${numbered([
'**Count what the customer understands.** Seats and endpoints, never obscure units like "protected workloads" or "compute hours".',
'**Never disable protection for a licence dispute.** Overage warns and escalates commercially; it does not turn off security.',
'**Enforcement is transparent.** The tenant always sees current consumption against entitlement.',
'**Offline operation is a right, not a concession.** 30 days without contacting the licence service is normal, not degraded.'
])}

## Units of measurement

${table(['Unit', 'Definition', 'Applies to'], [
['Seat', 'A named human who authenticates to the platform in a 30-day window', 'Remote access, identity, Copilot'],
['Endpoint', 'A device running the agent', 'Endpoint security, EDR, patch, vulnerability, device control'],
['Managed device', 'A device enrolled in MDM', 'MDM only'],
['Ingestion GB/day', 'Compressed volume ingested into SIEM', 'SIEM overage beyond the included allowance'],
['Cloud account', 'A connected AWS, Azure or GCP account', 'Cloud security'],
['Protected application', 'A web application behind the WAF', 'WAF']
])}

## Commercial models

${table(['Model', 'Terms', 'Best suited to'], [
['Subscription (annual)', 'Paid annually in advance; 12, 24 or 36 months', 'Most customers; the default'],
['Subscription (monthly)', 'Monthly, 15% premium, 30-day cancellation', 'Trials converting; uncertain scale'],
['Perpetual + maintenance', 'One-off licence, 22% annual maintenance', 'Public sector and organisations with capex budgets'],
['MSP consumption', 'Monthly in arrears on peak concurrent usage', 'Managed service providers'],
['OEM royalty', 'Per-unit royalty against a minimum commitment', 'Embedded and white-label partners']
])}

## Enforcement behaviour

Three enforcement modes, configurable per licence:

${table(['Mode', 'At 100% of entitlement', 'At 110%', 'Default for'], [
['Monitor', 'Record only', 'Record only', 'Trials and pilots'],
['Soft', 'Warn administrators daily', 'Block new sessions; existing continue', 'All standard commercial licences'],
['Hard', 'Block new sessions immediately', 'Block new sessions', 'Only on explicit customer request']
])}

**Security controls are never disabled by licence state.** An expired endpoint licence
stops reporting to the console; it does not stop protecting the endpoint. This is a
deliberate commercial cost we accept, because the alternative — a customer being breached
because of an invoice dispute — is unacceptable and would be reputationally fatal.

## Concurrency and reclamation

${bullets([
'Seats are counted as **concurrent**, not named, unless the contract specifies otherwise.',
'An idle session is reclaimed after 15 minutes and returns its seat to the pool.',
'Peak concurrency is sampled every 5 minutes and retained for 13 months for true-up.',
'A tenant reaching 50 assigned users on an unlimited-eligible SKU is treated as unlimited.'
])}

## Activation and offline behaviour

${table(['Aspect', 'Behaviour'], [
['Activation', 'Licence key binds to a tenant GUID and up to N host fingerprints'],
['Rehosting', 'Two self-service rehosts per year; further rehosts require support'],
['Offline grace', '30 days without contacting the licence service'],
['Grace expiry', 'Console becomes read-only; agents continue enforcing policy indefinitely'],
['Reconnection', 'Full function restores immediately; spooled telemetry replays']
])}

## True-up and compliance

${bullets([
'Consumption is reported monthly to the tenant administrator.',
'Annual true-up reconciles peak concurrency against entitlement.',
'Overage is billed at list price without penalty multipliers.',
'A tenant consistently below 60% of entitlement is proactively offered a reduction at renewal — retention is worth more than the short-term revenue.'
])}

## Anti-patterns we reject

${table(['Common industry practice', 'Why we reject it'], [
['Disabling protection on licence lapse', 'Creates a security incident from a billing event'],
['Auditing customers punitively', 'Adversarial; destroys the partner relationship'],
['Hidden per-feature metering', 'Makes cost unpredictable and erodes trust'],
['Charging for data egress on cancellation', 'Holding data hostage; we publish export tooling instead'],
['Automatic uplift above inflation at renewal', 'The single most common cause of mid-market churn']
])}
`}));

  /* ------------------------------------------------------ 1.9 OEM Model */
  write('01_Product/09-oem-model.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'OEM Model',
    owner: 'Business Development',
    body: `
## Purpose

OEM partnerships embed CITADEL capability inside another vendor's product. The partner's
customer may never know CITADEL exists. This is a distinct motion from reselling and
requires different contracts, engineering commitments and support paths.

## OEM tiers

${table(['Tier', 'Scope', 'Branding', 'Minimum annual commitment'], [
['Component OEM', 'One or two modules embedded (typically endpoint or access)', 'Fully white-labelled', '$75,000'],
['Platform OEM', 'Substantial platform embedded', 'Fully white-labelled', '$250,000'],
['Technology licence', 'Specific engine licensed (for example the policy resolver)', 'Attribution required', '$150,000']
])}

## What the OEM partner receives

${bullets([
'Headless API access to the contracted modules with no CITADEL console requirement',
'Rebrandable agent binaries with partner code-signing certificates',
'Removal of all CITADEL branding from API responses, notifications and reports',
'A dedicated technical account manager and quarterly engineering reviews',
'Access to the module roadmap 6 months ahead of general availability',
'Joint escalation path with a 4-hour response target for production issues'
])}

## What the OEM partner commits to

${bullets([
'Minimum annual royalty commitment, paid quarterly in advance',
'Tier-1 and tier-2 support for their own customers; CITADEL provides tier-3 only',
'No resale of the raw platform under CITADEL branding',
'Security incident notification within 24 hours',
'Annual security review of their integration',
'Version currency: no more than two minor versions behind'
])}

## Technical model

${table(['Concern', 'Approach'], [
['Isolation', 'Each OEM partner is a top-level tenant with child tenants for their customers'],
['Authentication', 'Partner issues its own tokens; CITADEL validates via a partner-specific JWKS endpoint'],
['Branding', 'Branding is a tenant property; API responses carry no platform identifiers'],
['Agent identity', 'Agent binaries are rebuilt with partner metadata and signed with partner certificates'],
['Telemetry', 'Partner may opt out of aggregate telemetry entirely'],
['Updates', 'Partner controls the update cadence within the supported version window'],
['Data residency', 'Partner may require a dedicated region or on-premises deployment']
])}

## Royalty structure

${table(['Volume band (units/year)', 'Royalty per unit', 'Notes'], [
['1 – 5,000', '$14.00', 'Entry band'],
['5,001 – 25,000', '$10.50', ''],
['25,001 – 100,000', '$7.80', ''],
['100,001 – 500,000', '$5.60', ''],
['500,001+', 'Negotiated', 'Typically $3.50–4.50']
])}

Bands are cumulative within a contract year and reset annually. Unused commitment does
not carry forward.

## Engagement process

${numbered([
'**Qualification** — technical fit, volume projection, competitive conflict check (2 weeks)',
'**Technical evaluation** — sandbox tenant, integration proof of concept (4–6 weeks)',
'**Commercial negotiation** — royalty bands, commitment, term (3–4 weeks)',
'**Integration build** — partner engineering with CITADEL support (8–16 weeks)',
'**Certification** — security review, load validation, support runbook sign-off (2 weeks)',
'**Launch** — phased rollout with joint monitoring',
'**Quarterly business review** — volume, roadmap, escalations'
])}

## Conflict management

OEM partners frequently compete with our direct business or with each other. Rules:

${bullets([
'**Territory and segment exclusivity is available** but priced at a premium and time-limited.',
'**Named-account protection** is granted for accounts the partner registers and is actively working.',
'**Where a direct opportunity conflicts with an OEM partner**, the partner takes precedence if the account is registered and active.',
'**We disclose competing OEM relationships at a category level**, not by name.'
])}

## Exit provisions

${table(['Scenario', 'Provision'], [
['Partner terminates', '12-month wind-down; existing deployments continue; no new units'],
['CITADEL terminates for cause', '6-month wind-down; support continues throughout'],
['CITADEL acquired', 'Contract assigns to the acquirer; partner has a 90-day termination right'],
['Source escrow', 'Available at Platform OEM tier; releases on insolvency or sustained support failure'],
['Data', 'Partner data exported in open formats within 30 days of termination']
])}
`}));

  /* -------------------------------------------- 1.10 White Label Strategy */
  write('01_Product/10-white-label-strategy.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'White Label Strategy',
    owner: 'Channel',
    body: `
## Rationale

MSPs and distributors build businesses on their own brand. A platform that forces the
vendor's brand into the client relationship limits how deeply the partner can invest.
White labelling removes that ceiling and, in exchange, dramatically increases partner
switching cost — a partner who has built their service brand on our platform does not
migrate lightly.

## Levels of white labelling

${table(['Level', 'What changes', 'Available from'], [
['Co-branded', 'Partner logo alongside CITADEL branding', 'Enterprise'],
['White label', 'All CITADEL branding replaced by partner branding', 'Ultimate'],
['Full OEM', 'No indication CITADEL exists anywhere in the product', 'OEM contract']
])}

## Brandable surfaces

${table(['Surface', 'Co-branded', 'White label', 'Full OEM'], [
['Console logo and colours', '✔', '✔', '✔'],
['Login page and boot sequence', '✔', '✔', '✔'],
['Product name in the interface', '—', '✔', '✔'],
['Email notifications', '✔', '✔', '✔'],
['Report headers and footers', '✔', '✔', '✔'],
['PDF metadata', '—', '✔', '✔'],
['Custom domain (console and API)', '✔', '✔', '✔'],
['Agent display name and service name', '—', '✔', '✔'],
['Agent code signing certificate', '—', '—', '✔'],
['API response headers', '—', '✔', '✔'],
['Documentation portal', '—', '✔', '✔'],
['Mobile application', '—', 'Partner store listing', '✔'],
['Support contact routing', '✔', '✔', '✔']
])}

## Technical implementation

Branding is a first-class tenant property resolved at request time, not a build-time
configuration. This means:

${bullets([
'A partner can change branding without a redeployment',
'Sub-tenants inherit partner branding by default and may override with permission',
'The API returns branding with the session so the client renders correctly on first paint',
'Emails and reports resolve branding at generation time, so historical documents keep the branding in force when they were produced'
])}

## Constraints and obligations

${table(['Constraint', 'Reason'], [
['Partner must not misrepresent the security architecture', 'Misstatements create liability for both parties'],
['Security advisories must be passed to end customers within 72 hours', 'Regulatory and ethical obligation'],
['CITADEL attribution is required in security certifications', 'SOC 2 and ISO reports name the actual processor'],
['Partner must maintain a support capability appropriate to the tier', 'A white-label partner is the customer\'s only visible support path'],
['Version currency within two minor versions', 'Unsupported versions create security exposure'],
['Sub-processor disclosure to end customers', 'GDPR and DPDP requirement']
])}

## Pricing

${table(['Level', 'Fee', 'Notes'], [
['Co-branded', 'Included with Enterprise', 'No additional charge'],
['White label', '$1,200 per month per partner', 'Flat, regardless of tenant count'],
['Custom domain', '$150 per month per domain', 'Includes certificate management'],
['Branded mobile application', '$8,000 one-off plus $400 per month', 'Partner owns the store listing'],
['Branded agent with partner signing', '$15,000 one-off plus $900 per month', 'OEM tier only']
])}

## Support model under white label

The partner is the customer's only visible support contact. Escalation therefore runs:

${numbered([
'End customer contacts the partner',
'Partner tier-1 and tier-2 resolve, or escalate to CITADEL with full diagnostic context',
'CITADEL tier-3 works with the partner, never directly with the end customer unless the partner explicitly introduces us',
'Resolution is communicated by the partner in their own voice'
])}

Direct end-customer contact by CITADEL under white label is a contract breach except
where the partner has introduced us or where a critical security matter requires it and
the partner is unreachable within the agreed window.
`}));

  /* -------------------------------------------------------- 1.11 MSP Model */
  write('01_Product/11-msp-model.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'MSP Model',
    owner: 'Channel',
    body: `
## Why MSPs matter disproportionately

The mid-market largely does not buy security directly. It buys IT services, and security
arrives inside them. A platform that cannot be operated profitably by an MSP across
dozens of clients is structurally excluded from most of the segment.

MSP economics also favour us: partner CAC is roughly a quarter of direct CAC, and support
cost per tenant is a third, because the partner absorbs tier-1. We accept lower gross
margin per tenant in exchange for far better acquisition efficiency.

## Partner tiers

${table(['Tier', 'Requirement', 'Discount', 'Benefits'], [
['Registered', 'Signed agreement', '15%', 'Portal access, deal registration, standard support'],
['Silver', '10 active tenants or $25K annual', '25%', 'Co-branding, marketing development funds, priority support'],
['Gold', '40 active tenants or $100K annual', '32%', 'White label, named partner manager, roadmap access, 24×5 support'],
['Platinum', '150 active tenants or $400K annual', '40%', 'All of the above plus custom domain, quarterly business reviews, joint marketing, 24×7']
])}

## Platform capabilities for MSPs

${table(['Capability', 'Description'], [
['Hierarchical tenancy', 'Partner tenant with unlimited child tenants, isolated at the database layer by row-level security'],
['Scoped delegation', 'An engineer can be granted access to a subset of clients; they cannot see the others at query level, not merely in the interface'],
['Cross-tenant threat correlation', 'An indicator seen at one client is evaluated across all clients under the partner'],
['Herd immunity', 'Blocking an indicator once propagates it to every managed tenant in a single action'],
['Consolidated billing', 'One invoice to the partner; per-client consumption breakdown for their own billing'],
['Baseline policy templates', 'A partner-defined standard applied automatically at client onboarding'],
['Bulk operations', 'Policy change, patch approval or report generation across selected clients'],
['White-label branding', 'Per-partner branding inherited by all child tenants'],
['Client portal', 'Optional read-only portal for the partner\'s clients, partner-branded']
])}

## Onboarding a new client

Target: **under 30 minutes** from contract to first protected endpoint.

${numbered([
'Partner creates the tenant in the MSP portal (2 minutes)',
'Baseline policy template applies automatically (instant)',
'Licence is issued from the partner pool (instant)',
'Partner downloads the branded agent installer (2 minutes)',
'Agent deploys via the partner RMM (10–20 minutes for a typical estate)',
'Verification: first heartbeat, first policy application, first audit event (5 minutes)'
])}

## Commercial mechanics

${table(['Aspect', 'Treatment'], [
['Billing basis', 'Monthly in arrears on peak concurrent usage per client'],
['Minimum commitment', 'None at Registered; tier thresholds are performance-based, not prepaid'],
['Payment terms', 'Net 30 from invoice'],
['Client churn', 'Billing stops at the end of the month in which the tenant is deactivated'],
['Price protection', 'Locked for 12 months from tier attainment'],
['Deal registration', 'Protects a named opportunity for 90 days, renewable once'],
['Direct conflict', 'A registered and active partner opportunity takes precedence over direct sales']
])}

## Partner enablement

${table(['Programme', 'Content', 'Duration'], [
['Technical certification', 'Platform architecture, deployment, policy design, troubleshooting', '2 days'],
['Sales certification', 'Positioning, objection handling, TCO modelling, demo delivery', '1 day'],
['SOC operations', 'Detection triage, incident response, playbook authoring', '3 days'],
['Quarterly product update', 'New modules, roadmap, competitive changes', 'Half day'],
['Annual partner summit', 'Strategy, deep dives, peer networking', '2 days']
])}

Certification is free. Recertification is required annually and after any major version.

## What we ask of partners

${bullets([
'Maintain at least one certified engineer per 25 managed tenants',
'Provide tier-1 and tier-2 support to their clients',
'Register opportunities before engaging',
'Keep tenants within two minor versions of current',
'Pass security advisories to clients within 72 hours',
'Participate in an annual business review at Gold and above'
])}

## Failure modes we design against

${table(['Risk', 'Mitigation'], [
['Partner sees another partner\'s clients', 'Row-level security enforced at the database, not the application; tested in CI on every build'],
['Partner engineer accesses an out-of-scope client', 'Scoped delegation; every access attempt audited; denials are first-class events'],
['A single client\'s incident consumes partner-wide resources', 'Per-tenant resource quotas and query budgets'],
['Partner churns and clients are stranded', 'Clients may be migrated to direct or to another partner with data intact; we commit to this contractually'],
['Partner under-invests in support and clients suffer', 'Support quality metrics reviewed at each tier renewal; demotion is possible']
])}
`}));

  /* -------------------------------------------------- 1.12 Customer Personas */
  write('01_Product/12-customer-personas.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Customer Personas',
    owner: 'Product',
    body: `
Personas are drawn from discovery interviews and are deliberately specific. Generic
personas produce generic products.

---

## Priya Nair — Head of IT & Security, mid-size financial services (India)

${table(['Attribute', 'Detail'], [
['Organisation', '600 employees, regulated financial services, Mumbai'],
['Team', '4 IT staff, no dedicated security specialist'],
['Budget authority', 'Up to $80,000 annually without board approval'],
['Current stack', 'TSplus for remote access, a legacy antivirus, manual patching, spreadsheet-based access reviews'],
['Reports to', 'CFO']
])}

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

${table(['Attribute', 'Detail'], [
['Organisation', 'MSSP with 45 clients, 2,000–15,000 endpoints under management'],
['Team', '12 analysts across three shifts'],
['Budget authority', 'Recommends; the managing director approves'],
['Current stack', 'Sophos Central, a separate SIEM, ConnectWise for RMM'],
['Reports to', 'Managing Director']
])}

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

${table(['Attribute', 'Detail'], [
['Organisation', '1,800 employees, SaaS company, hybrid cloud'],
['Team', '6 in the security function'],
['Budget authority', 'Influences a $400,000 security budget'],
['Current stack', 'CrowdStrike, Okta, Wiz, a home-grown SOAR'],
['Reports to', 'CTO']
])}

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

${table(['Attribute', 'Detail'], [
['Organisation', '3,200 employees across 14 clinics'],
['Team', '3 in compliance; no direct IT reports'],
['Budget authority', 'Veto power over security purchases; does not hold the budget'],
['Current stack', 'Whatever IT chose; she consumes the reports'],
['Reports to', 'General Counsel']
])}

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

${table(['Attribute', 'Detail'], [
['Organisation', 'MSP with 60 SMB clients, 20 staff'],
['Team', '12 technical, 4 sales, 4 admin'],
['Budget authority', 'Complete'],
['Current stack', 'N-able RMM, a bundled antivirus, no formal security offering'],
['Reports to', 'Himself']
])}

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

${table(['Persona', 'Segment value', 'Acquisition difficulty', 'Priority'], [
['Priya (mid-market IT lead)', 'High', 'Medium', 'P0 — primary buyer'],
['Dev (small MSP)', 'High in aggregate', 'Low', 'P0 — channel volume'],
['Marcus (MSSP SOC manager)', 'Very high', 'High', 'P1 — high value, long cycle'],
['Arjun (security architect)', 'Medium', 'Medium', 'P1 — technical validator, influences others'],
['Sarah (compliance officer)', 'Low direct', 'Low', 'P2 — veto holder, not budget holder']
])}

Sarah is listed as P2 not because she is unimportant but because she rarely initiates a
purchase. She can, however, stop one — so the compliance reporting must satisfy her even
though she is not the primary target.
`}));

  /* --------------------------------------------------- 1.13 Product Roadmap */
  const phaseRows = [1,2,3,4,5,6].map(p => {
    const mods = MODULES.filter(m => m.phase === p);
    return [`Phase ${p}`, mods.map(m => m.name).join(', ') || '—', mods.length];
  });

  write('01_Product/13-product-roadmap.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Product Roadmap',
    owner: 'Product',
    body: `
## Sequencing logic

Modules are sequenced by three criteria in priority order:

${numbered([
'**Dependency** — a module cannot ship before what it depends on',
'**Revenue unlock** — modules that open a new edition tier come earlier',
'**Evidence value** — modules that strengthen the governance story are favoured over those that add coverage breadth'
])}

## Phase overview

${table(['Phase', 'Modules', 'Count'], phaseRows)}

## Detailed roadmap

### Phase 1 — Foundation (months 0–6)
**Theme:** The core plus enough capability to sell Essentials.

${table(['Module', 'Deliverable', 'Exit criterion'], [
['Identity Security', 'Directory integration, two-axis RBAC, JIT elevation, MFA', 'Separation of duties enforced at the database layer'],
['Remote Access', 'HTML5 and native clients, policy provenance, cross-platform provisioning', 'Point-in-time config reconstruction demonstrable'],
['Endpoint Security', 'Agent for Windows, Linux, macOS with real-time protection', 'Agent survives local administrator tamper attempts'],
['AI Antivirus', 'Static ML classification with explainability', 'Blocks a novel sample and explains why'],
['Dashboard', 'Role-based defaults with drill-through', 'Renders in under 2 seconds at p95']
])}

**Phase 1 gate:** 10 design-partner tenants in production, SOC 2 Type I achieved.

### Phase 2 — Hygiene (months 6–11)
**Theme:** The controls auditors ask about first.

${table(['Module', 'Deliverable', 'Exit criterion'], [
['Patch Management', 'Ring-based rollout with automatic halt and rollback', 'Zero patch-caused outages across the design-partner fleet'],
['Vulnerability Management', 'Continuous assessment with risk-based prioritisation', 'Findings reconcile automatically with available patches'],
['EDR', 'Telemetry collection, hunt, process tree, response actions', '30-day search returns in under 5 seconds'],
['Reports', 'Compliance packs and scheduled delivery', 'Reproducible output for an identical period']
])}

**Phase 2 gate:** 100 paying tenants, SOC 2 Type II achieved, Professional edition launched.

### Phase 3 — Detection (months 11–17)
**Theme:** Credible detection and response.

${table(['Module', 'Deliverable', 'Exit criterion'], [
['SIEM', 'Multi-source ingestion, tiered retention, correlation', '100,000 EPS sustained with sub-30-second lag'],
['Threat Intelligence', 'Multi-source aggregation, scoring, retro-hunt', 'Distribution to enforcement in under 5 minutes'],
['XDR', 'Cross-domain correlation into incidents', '80% alert reduction demonstrated'],
['Device Control', 'Peripheral policy and transfer logging', 'Full transfer log with hashes']
])}

**Phase 3 gate:** Enterprise edition launched, first MSSP partner in production.

### Phase 4 — Response and web (months 17–23)
**Theme:** Close the loop and cover the browser.

${table(['Module', 'Deliverable', 'Exit criterion'], [
['SOAR', 'Visual playbooks, dry-run, approval steps', '60% of tier-1 actions automated at a reference customer'],
['SOC Operations', 'Case management, SLA, shift handover', '95% SLA attainment at a reference MSSP'],
['Browser Security', 'Phishing block, credential reuse prevention, extension control', 'Credential reuse blocked without transmitting passwords'],
['Web Control', 'Category filtering on and off network', 'Under 20 ms added latency']
])}

### Phase 5 — Coverage (months 23–30)
**Theme:** Complete the estate and add the Copilot.

${table(['Module', 'Deliverable', 'Exit criterion'], [
['Cloud Security', 'CSPM for AWS, Azure, GCP with benchmark mapping', 'Drift detected within 15 minutes'],
['MDM', 'Enrolment, profiles, compliance, selective wipe', 'BYOD selective wipe verified to leave personal data intact'],
['AI Copilot', 'Grounded natural language with citations', '100% of factual claims cited; zero cross-tenant leakage']
])}

**Phase 5 gate:** Ultimate edition launched, 500 tenants.

### Phase 6 — Perimeter (months 30–36)
**Theme:** Application protection and platform maturity.

${table(['Module', 'Deliverable', 'Exit criterion'], [
['WAF', 'OWASP rule set, virtual patching, bot control', 'Under 10 ms added latency, sub-0.1% false positives']
])}

## Cross-cutting workstreams

These run continuously rather than in phases:

${table(['Workstream', 'Cadence', 'Owner'], [
['Cross-platform parity', 'Every module ships all three platforms or does not ship', 'Engineering'],
['API completeness', 'Every console action has an API; enforced in CI', 'Platform'],
['Audit coverage', 'Every mutation emits an event; enforced by test', 'Platform'],
['Performance budgets', 'Regression gates in CI', 'Engineering'],
['Compliance certification', 'SOC 2 Type I → Type II → ISO 27001 → sector-specific', 'Security'],
['Accessibility', 'WCAG 2.2 AA on every new screen', 'Design']
])}

## What we have explicitly deferred

${table(['Capability', 'Why deferred', 'Revisit'], [
['Email security', 'Crowded, and Microsoft bundles it effectively', 'Year 3 if channel demand justifies it'],
['Data loss prevention (full)', 'Requires content classification we do not yet have', 'Phase 6 as an extension of device and web control'],
['Network detection and response', 'Requires network appliances; different deployment motion', 'Year 3 via partnership'],
['Deception technology', 'Narrow demand in the mid-market', 'Opportunistic'],
['Attack surface management', 'Adjacent to vulnerability management; overlapping value', 'Year 3'],
['Physical security integration', 'Outside our competence', 'Never']
])}
`}));

  /* -------------------------------------------------- 1.14 Pricing Strategy */
  write('01_Product/14-pricing-strategy.md', doc({
    vol: 'Volume 1 — Product Vision & Business Requirements',
    title: 'Pricing Strategy',
    owner: 'Finance & Product',
    body: `
## Pricing philosophy

${numbered([
'**Published pricing.** Mid-market buyers will not enter a sales process to learn a price. Hiding pricing signals that we intend to charge what we think each buyer can bear.',
'**Price against the consolidated stack, not per module.** Our value is replacing six line items; the comparison must be total.',
'**No renewal uplift above inflation.** The single most common cause of mid-market churn is a surprise increase.',
'**The floor is real.** We will lose deals on price. Discounting below the floor destroys the reference value of published pricing.'
])}

## List pricing

### Per-seat, per-month, billed annually

${table(['Edition', 'List', '100 seats', '500 seats', '1,000 seats'], [
['Essentials', '$4.50', '$4.50', '$4.05', '$3.83'],
['Professional', '$8.90', '$8.90', '$8.01', '$7.57'],
['Enterprise', '$16.50', '$16.50', '$14.85', '$14.03'],
['Ultimate', '$24.90', '$24.90', '$22.41', '$21.17']
])}

Volume discount applies automatically: 10% from 250 seats, 15% from 500, 20% from 1,000,
negotiated above 2,500.

### Add-ons

${table(['Add-on', 'Price', 'Unit'], [
['EDR (on Professional)', '$5.20', 'per endpoint per month'],
['AI Copilot (on Enterprise)', '$3.80', 'per seat per month'],
['Extended retention', '$0.90', 'per 90 days per seat per month'],
['Dedicated infrastructure', '$2,400', 'per month flat'],
['Managed SOC', '$11.00', 'per endpoint per month'],
['SIEM ingestion overage', '$2.10', 'per GB per day beyond allowance'],
['Additional cloud account', '$85', 'per account per month'],
['Protected application (WAF)', '$120', 'per application per month']
])}

## Total cost comparison

A 500-seat organisation requiring endpoint protection, EDR, patch management,
vulnerability management, remote access and SIEM:

${table(['Vendor stack', 'Annual cost', 'Consoles', 'Notes'], [
['CITADEL Enterprise', '$89,100', '1', 'Everything included'],
['CrowdStrike + Ivanti + Splunk + Citrix', '$294,000', '4', 'Falcon Enterprise, Ivanti patch, Splunk 50GB/day, Citrix DaaS'],
['SentinelOne + Automox + Rapid7 + Parallels', '$221,000', '4', 'Complete tier, Automox, InsightIDR, RAS'],
['Sophos Central full + separate SIEM', '$168,000', '2', 'Intercept X Advanced with XDR plus a SIEM'],
['Microsoft E5 + Citrix', '$312,000', '3', 'E5 at list plus Citrix DaaS; assumes E5 not already owned']
])}

CITADEL is 46–70% below the comparable stack. This is the central commercial argument and
it must be defensible line by line — the TCO worksheet is a sales asset, not a marketing claim.

## Discount governance

${table(['Discount', 'Approval', 'Typical justification'], [
['0–10%', 'Sales representative', 'Multi-year commitment'],
['11–20%', 'Sales manager', 'Competitive displacement, reference commitment'],
['21–30%', 'VP Sales', 'Strategic logo, large volume'],
['31–40%', 'CEO', 'Market entry, flagship reference'],
['Above 40%', 'Prohibited', 'Erodes published pricing credibility']
])}

Partner discounts are separate from end-customer discounts and are governed by tier.
Stacking partner tier discount with end-customer discount above 15% requires VP approval.

## Regional pricing

${table(['Region', 'Index', 'Rationale'], [
['North America, UK, Western Europe, Australia', '100%', 'Reference pricing'],
['Middle East (UAE, Saudi, Qatar)', '95%', 'Competitive but budget-rich'],
['India, Southeast Asia', '62%', 'Purchasing power; also our largest early market'],
['Eastern Europe', '72%', 'Purchasing power'],
['Latin America', '68%', 'Purchasing power'],
['Africa', '58%', 'Market development']
])}

Regional pricing is enforced by billing entity, not by user location, to prevent arbitrage.

## Perpetual licensing

Offered because public sector and some Indian enterprises have capex budgets and no opex
authority. Structure:

${bullets([
'Perpetual licence at 2.8× the annual subscription price',
'Mandatory maintenance at 22% of licence value annually, including all updates and support',
'Maintenance lapse means no updates; the software continues to run',
'Maintenance reinstatement requires back-payment of lapsed periods plus 15%'
])}

Perpetual is deliberately priced so that subscription is better value below four years.
We offer it to remove a procurement objection, not to encourage it.

## Price change policy

${table(['Situation', 'Policy'], [
['Annual renewal', 'No increase above the prior year CPI in the billing region'],
['Mid-term', 'Never'],
['Edition upgrade', 'Prorated to the existing term end date'],
['New module in an existing edition', 'No charge; included'],
['List price increase', 'Existing customers protected for 24 months from their next renewal'],
['Currency movement', 'Absorbed within a 7% band; beyond that renegotiated at renewal']
])}

## Free tier and trial

${table(['Offer', 'Scope', 'Duration', 'Conversion mechanism'], [
['Free trial', 'Ultimate, all modules, 25 seats', '21 days', 'No credit card; converts by adding payment'],
['Free forever', 'Essentials, 5 seats, 7-day retention', 'Unlimited', 'Upgrade prompts at seat and retention limits'],
['Partner sandbox', 'Ultimate, 50 seats, non-production', 'Unlimited while partner is active', 'Enablement, not conversion'],
['Non-profit', 'Professional at 60% discount', 'Annual, renewable', 'Verification required']
])}

The free-forever tier exists to seed the MSP channel: small MSPs trial on their own
infrastructure before selling to clients.
`}));

  /* --------------------------------------------------------- Deliverables */
  write('01_Product/15-prd.md', doc({
    vol: 'Volume 1 — Deliverable',
    title: 'Product Requirements Document (PRD)',
    owner: 'Product',
    body: `
## 1. Overview

${table(['Field', 'Value'], [
['Product', 'CITADEL — Unified Security Fabric'],
['Document type', 'Product Requirements Document'],
['Scope', 'Full platform, 21 modules'],
['Target release', 'Phased over 36 months, six phases'],
['Primary market', 'Mid-market (50–5,000 seats) with compliance obligations'],
['Status', 'Approved for Phase 1 execution']
])}

## 2. Problem statement

Mid-market organisations operate 6–14 disconnected security products. Each maintains its
own identity model, policy store and log format. The measurable consequences:

${table(['Consequence', 'Evidence from discovery'], [
['Cannot answer basic audit questions', '9 of 12 interviewed organisations needed over 3 days to answer "who accessed X from where"'],
['Policy applied per server, not per person', '11 of 12 managed access policy at machine granularity'],
['Audit evidence assembled manually', '12 of 12 produced compliance evidence by manual export and spreadsheet'],
['Cost grows with tool count', 'Median 7 security products, median annual spend $142K for a 500-seat organisation']
])}

## 3. Goals and non-goals

### Goals
${bullets([
'Unify identity, policy and audit across every security control',
'Make every policy value provable, including retrospectively',
'Achieve cross-platform parity for Windows, Linux and macOS',
'Deploy in under 60 minutes with no professional services',
'Deliver comparable coverage at 40–60% of the incumbent stack cost'
])}

### Non-goals
${bullets([
'Out-detecting best-in-class single-purpose EDR',
'Serving organisations above 10,000 seats as a primary market',
'Network hardware or appliance-based controls',
'Email security',
'Being the cheapest option available'
])}

## 4. Requirements summary

${(() => { const c = counts(); return table(['Category', 'Count', 'Reference'], [
['Modules', c.modules, 'Volume 2, all sections'],
['Business rules', c.businessRules, 'Volume 2, per module section 2'],
['User stories', c.stories, 'Volume 2, per module section 3'],
['Functional requirements', c.functional, 'Volume 2, per module section 4'],
['Acceptance criteria', c.acceptance, 'Volume 2, per module section 5'],
['Permissions', c.permissions, 'Volume 2 and the permission catalogue'],
['Audit events', c.events, 'Volume 2 and the event catalog'],
['API operations', c.apis, 'Volume 7']
]); })()}

## 5. Success criteria

${table(['Criterion', 'Measure', 'Threshold'], [
['Deployment speed', 'Time from signup to first protected endpoint', '< 60 minutes'],
['Audit answerability', 'Time to answer a standard access question', '< 60 seconds'],
['Cross-platform parity', 'Modules with equal Windows, Linux, macOS capability', '100% of shipped modules'],
['Cost advantage', 'Versus the comparable competitor stack', '≥ 40% lower'],
['Retention', 'Gross revenue retention', '≥ 90% by year 3'],
['Reliability', 'Control plane availability', '≥ 99.9%']
])}

## 6. Release criteria

A module is releasable only when all of the following hold:

${numbered([
'Every MUST requirement is implemented and tested',
'Every acceptance criterion passes in automated tests',
'Windows, Linux and macOS are all supported where the module is host-resident',
'Every permission is enforced and every denial is audited',
'Every mutation emits an audit event, verified by test',
'API coverage matches console capability, verified in CI',
'Performance budgets are met and regression-gated',
'Documentation is complete: FRS section, API reference, runbook',
'Accessibility WCAG 2.2 AA verified on new screens',
'Security review completed with no open high or critical findings'
])}

## 7. Open questions

${table(['#', 'Question', 'Owner', 'Needed by'], [
['Q1', 'Do we build or partner for URL categorisation at scale?', 'Engineering', 'Phase 4 start'],
['Q2', 'Which LLM provider for the default Copilot deployment?', 'Architecture', 'Phase 5 start'],
['Q3', 'Do we pursue FedRAMP, and if so when?', 'Executive', 'Year 2 planning'],
['Q4', 'Is managed SOC a product or a services line?', 'Executive', 'Phase 4 start'],
['Q5', 'Should the free-forever tier include the AI antivirus?', 'Product', 'Phase 1 launch']
])}
`}));

  write('01_Product/16-brd.md', doc({
    vol: 'Volume 1 — Deliverable',
    title: 'Business Requirements Document (BRD)',
    owner: 'Business',
    body: `
## 1. Business context

CITADEL addresses a structural gap: mid-market organisations face enterprise-grade
compliance obligations with small-business budgets and headcount. The addressable problem
is not insufficient security capability — adequate controls are cheaply available — but
the inability to *demonstrate* that those controls are correctly configured and
consistently applied.

## 2. Business objectives

${table(['#', 'Objective', 'Measure', 'Target', 'Timeframe'], [
['BO1', 'Establish a sustainable revenue base', 'ARR', '$5M', '36 months'],
['BO2', 'Prove product-market fit', 'Gross revenue retention', '≥ 90%', '30 months'],
['BO3', 'Build a scalable distribution channel', 'Partner-sourced revenue share', '≥ 40%', '24 months'],
['BO4', 'Maintain healthy unit economics', 'LTV:CAC', '≥ 4:1', 'Continuous'],
['BO5', 'Achieve credibility with regulated buyers', 'SOC 2 Type II and ISO 27001', 'Both achieved', '24 months'],
['BO6', 'Reduce cost to serve', 'Support cost per tenant per month', '< $20 blended', '30 months']
])}

## 3. Stakeholders

${table(['Stakeholder', 'Interest', 'Influence', 'Engagement'], [
['CEO / founders', 'Company viability and valuation', 'Decisive', 'Weekly'],
['Engineering', 'Technical feasibility and quality', 'High', 'Daily'],
['Sales', 'Sellability and competitive position', 'High', 'Weekly'],
['Channel partners', 'Margin and operability', 'High', 'Monthly'],
['Design partners', 'Fitness for their actual problems', 'High', 'Fortnightly'],
['Investors', 'Growth and capital efficiency', 'Medium', 'Quarterly'],
['Compliance auditors', 'Control effectiveness', 'Medium', 'Annually'],
['End users', 'Not being obstructed by security', 'Low individually, high collectively', 'Via design partners']
])}

## 4. Scope

### In scope
${bullets([
'21 security and platform modules as specified in Volume 2',
'Windows, Linux and macOS agent support',
'Multi-tenant SaaS with an on-premises option at Ultimate',
'MSP hierarchical tenancy and white labelling',
'Public REST and GraphQL APIs with a Terraform provider',
'Compliance evidence for ISO 27001, SOC 2, PCI-DSS, HIPAA, GDPR and India\'s DPDP Act'
])}

### Out of scope
${bullets([
'Network hardware, firewalls and appliances',
'Email security gateways',
'Physical security systems',
'Managed services delivery (partner-provided)',
'Custom development for individual customers'
])}

## 5. Business rules (platform-wide)

${table(['#', 'Rule'], [
['BR-01', 'Security controls MUST NOT be disabled by licence state; commercial disputes never create security incidents.'],
['BR-02', 'Every mutation MUST emit an audit event; there are no unaudited state changes.'],
['BR-03', 'Critical actions MUST require two distinct people; self-approval is impossible by construction.'],
['BR-04', 'Tenant data MUST be isolated at the database layer, not the application layer.'],
['BR-05', 'Customer data MUST NOT be used for model training without explicit, revocable opt-in.'],
['BR-06', 'Data export MUST be available in open formats at any time, including after cancellation.'],
['BR-07', 'Every console capability MUST have an API equivalent.'],
['BR-08', 'Degraded coverage MUST be reported explicitly; the interface never implies completeness it cannot verify.'],
['BR-09', 'Retention commitments are contractual; data MUST NOT expire early under operational pressure.'],
['BR-10', 'Every module MUST support Windows, Linux and macOS equally where it is host-resident.']
])}

## 6. Assumptions

${table(['#', 'Assumption', 'Risk if false'], [
['A1', 'Compliance pressure on the mid-market continues to increase', 'Core differentiation loses urgency; compete on price'],
['A2', 'Buyers will consolidate vendors when given a credible option', 'Longer sales cycles; expansion revenue weakens'],
['A3', 'MSPs will adopt a new platform if margin and operability are right', 'Channel strategy fails; direct-only economics do not work'],
['A4', 'Cross-platform parity is achievable within budget', 'Coverage advantage lost; higher engineering cost'],
['A5', 'Open-source components remain available under current licences', 'Storage and search costs increase materially']
])}

## 7. Constraints

${table(['Type', 'Constraint'], [
['Budget', 'Engineering headcount limits parallel module development to roughly three concurrent'],
['Time', 'SOC 2 Type II must complete before enterprise sales can scale'],
['Technical', 'Agent must operate within 1% CPU on the oldest supported hardware'],
['Regulatory', 'Data residency required for EU and Indian tenants'],
['Commercial', 'Cannot discount below 60% of list without destroying published-pricing credibility'],
['Organisational', 'No professional services team; the product must deploy itself']
])}

## 8. Risks

${table(['#', 'Risk', 'Probability', 'Impact', 'Mitigation'], [
['R1', 'A major vendor adds provenance and audit chaining', 'Medium', 'High', 'Extend the lead into cross-platform and MSP network effects'],
['R2', 'Scope explosion across 21 modules', 'High', 'High', 'Phase gates with explicit go/no-go; deferred list is published and defended'],
['R3', 'Cross-platform engineering exceeds budget', 'Medium', 'High', 'Shared abstraction layer built once in Phase 1; parity enforced by test'],
['R4', 'Detection efficacy is publicly questioned', 'Medium', 'High', 'Independent third-party testing before Phase 3 launch'],
['R5', 'Channel does not adopt', 'Medium', 'High', 'Free partner sandbox; no minimum commitment at entry tier'],
['R6', 'Key person dependency in architecture', 'Medium', 'Medium', 'Architecture decision records; pair design on all core components'],
['R7', 'Cloud infrastructure cost outpaces revenue', 'Medium', 'Medium', 'Tiered storage from day one; per-tenant cost telemetry'],
['R8', 'A security incident in our own platform', 'Low', 'Critical', 'The platform secures itself with its own controls; annual penetration testing; bug bounty']
])}

## 9. Dependencies

${table(['Dependency', 'Type', 'Owner', 'Criticality'], [
['Supabase or equivalent managed Postgres', 'Technical', 'Engineering', 'High'],
['ClickHouse for telemetry storage', 'Technical', 'Engineering', 'High'],
['Malware signature feed licensing', 'Commercial', 'Business Development', 'High'],
['Threat intelligence feed licensing', 'Commercial', 'Business Development', 'Medium'],
['URL categorisation provider', 'Commercial', 'Business Development', 'Medium'],
['LLM provider agreement', 'Commercial', 'Business Development', 'Medium'],
['Code signing certificates (three platforms)', 'Operational', 'Engineering', 'High'],
['Apple MDM vendor enrolment', 'Operational', 'Engineering', 'Medium'],
['SOC 2 auditor engagement', 'Commercial', 'Security', 'High']
])}
`}));

  console.log('  Volume 1 written');
}

/* ════════════════════════════════════════════════════════════════════════
   VOLUME 2 — FUNCTIONAL REQUIREMENTS SPECIFICATION
   ═══════════════════════════════════════════════════════════════════════ */

export async function volume2() {
  const STATUS = await statusBanners();
  const LIVE = await deliveryStatus();
  // Index
  write('01_Product/../02_Architecture/.keep', '');

  const idxRows = MODULES.map(m => [
    `[${m.name}](./modules/${m.id}.md)`, m.code, PILLARS[m.pillar], m.edition,
    m.priority, `Phase ${m.phase}`,
    m.functional.length, m.acceptance.length, m.events.length, m.apis.length
  ]);

  write('04_Backend/FRS/README.md', doc({
    vol: 'Volume 2 — Functional Requirements Specification',
    title: 'FRS Index',
    subtitle: 'Every module specified against a fixed 13-section template.',
    owner: 'Product & Engineering',
    body: `
## How to read this volume

Each module is documented in its own file using an identical structure, so a reader who
learns one module knows how to navigate all of them. The sections are:

${numbered([
'**Purpose** — why the module exists and what it is accountable for',
'**Business Rules** — invariants that MUST hold regardless of implementation',
'**User Stories** — who needs what, and why',
'**Functional Requirements** — what the system does, with MUST/SHOULD/COULD priority',
'**Acceptance Criteria** — given/when/then statements that gate release',
'**Navigation** — where the capability lives in the interface',
'**Permissions** — the permission keys the module introduces, with risk classification',
'**Error Handling** — every error condition and the required behaviour',
'**Notifications** — what the system tells whom, through which channel',
'**Reporting** — the standard reports the module provides',
'**Audit Events** — every event the module emits',
'**API Requirements** — the operations the module exposes',
'**Future Enhancements** — deliberately deferred capability'
])}

## Module index

${table(['Module', 'Code', 'Pillar', 'Edition', 'Priority', 'Delivery', 'Reqs', 'AC', 'Events', 'APIs'], idxRows)}

## Requirement priority definitions

${table(['Priority', 'Meaning', 'Release impact'], [
['MUST', 'Mandatory. The module cannot ship without it.', 'Blocks release'],
['SHOULD', 'Expected. Omission requires documented justification.', 'Blocks GA, not beta'],
['COULD', 'Desirable. Included if capacity allows.', 'No release impact']
])}

## Permission risk classification

${table(['Risk', 'Meaning', 'Enforcement'], [
['normal', 'Routine operation', 'Permission check only'],
['sensitive', 'Meaningful consequence; audited prominently', 'Permission check plus audit'],
['critical', 'Severe or irreversible consequence', 'Permission check, four-eyes approval, durable audit']
])}

## Volume statistics

${(() => { const c = counts(); return table(['Artefact', 'Count'], Object.entries(c).map(([k,v]) => [k, v])); })()}
`}));

  // Per-module FRS
  for (const m of MODULES) {
    const live = LIVE.find(x => x.id === m.id);
    const body = `
${STATUS[m.id] ?? ''}

## 1. Purpose

${m.purpose}

### Intended outcomes

${bullets(m.outcomes)}

### Module facts

${table(['Attribute', 'Value'], [
['Module code', m.code],
['Pillar', PILLARS[m.pillar]],
['Minimum edition', m.edition],
['Priority', m.priority],
['Delivery phase', `Phase ${m.phase}`],
['Depends on', m.deps.length ? m.deps.map(d => MODULES.find(x=>x.id===d)?.name ?? d).join(', ') : 'No module dependencies'],
['Functional requirements', m.functional.length],
['Acceptance criteria', m.acceptance.length],
['Audit events', m.events.length],
['API operations specified', m.apis.length],
['**API operations built**', `**${live?.routes ?? 0}**`],
['**Permissions seeded**', `**${live?.permissionsSeeded ?? 0} of ${live?.permissionsDeclared ?? 0}**`],
['**Rules referenced by tests**', `**${live?.rulesTested ?? 0} of ${live?.rulesTotal ?? 0}**`]
])}

${live && live.state !== 'shipped' ? `
> **This module is ${live.state}.** The requirements below describe the intended
> system. See [Delivery Status](../../../01_Product/16-delivery-status.md) for what is
> actually built.
` : ''}

---

## 2. Business Rules

Invariants that MUST hold regardless of implementation choice. A violation is a defect,
not a design decision.

${table(['#', 'Rule'], m.businessRules)}

---

## 3. User Stories

${table(['#', 'As a…', 'I want to…', 'So that…'], m.stories.map(s => [s[0], s[1], s[2], s[3]]))}

---

## 4. Functional Requirements

${table(['#', 'Requirement', 'Priority'], m.functional)}

### Priority distribution

${table(['Priority', 'Count'], [
['MUST', m.functional.filter(f => f[2] === 'MUST').length],
['SHOULD', m.functional.filter(f => f[2] === 'SHOULD').length],
['COULD', m.functional.filter(f => f[2] === 'COULD').length]
])}

---

## 5. Acceptance Criteria

Every criterion below must pass in automated tests before the module is releasable.

${m.acceptance.map(a => `**${a[0]}** — ${a[1]}`).join('\n\n')}

---

## 6. Navigation

Where this module's capability appears in the console.

${bullets(m.navigation)}

---

## 7. Permissions

${table(['Permission key', 'Risk', 'Description'], m.permissions)}

${m.permissions.some(p => p[1] === 'critical') ? `
### Critical permissions in this module

The following require **four-eyes approval**. A request returns HTTP 202 and queues for a
second approver; the requester cannot approve their own request — this is enforced by a
database constraint, not application logic.

${bullets(m.permissions.filter(p => p[1] === 'critical').map(p => `\`${p[0]}\` — ${p[2]}`))}
` : ''}

---

## 8. Error Handling

${table(['#', 'Code', 'Condition', 'Required behaviour'], m.errors)}

### General error principles for this module

${bullets([
'Errors state what happened, why, and what the operator can do next',
'Partial success is never reported as success',
'Security-relevant failures are audited durably, surviving transaction rollback',
'No error message leaks data the caller is not permitted to see'
])}

---

## 9. Notifications

${table(['Event', 'Severity', 'Channels'], m.notifications)}

---

## 10. Reporting

${bullets(m.reports)}

---

## 11. Audit Events

Every event below carries the standard envelope: sequence number, timestamp, tenant,
actor, target, source, policy decision, and the hash chain linking it to the previous event.

${table(['Event', 'Category'], m.events.map(e => [`\`${e}\``, e.split('.')[0]]))}

---

## 12. API Requirements

${table(['Method', 'Path', 'Summary'], m.apis.map(a => [a[0], `\`${a[1]}\``, a[2]]))}

### API conventions

${bullets([
'All operations are tenant-scoped through the `X-Tenant-Id` header',
'All mutations require an `Idempotency-Key`',
'All list operations are cursor-paginated',
'All errors return RFC 9457 `application/problem+json`',
'Every operation emits at least one audit event'
])}

---

## 13. Future Enhancements

Deliberately deferred. Listed so that the omission is visible and intentional.

${bullets(m.future)}

---

## 14. Success Metrics

${table(['Metric', 'Target', 'Measurement cadence'], m.metrics)}
`;

    write(`04_Backend/FRS/modules/${m.id}.md`, doc({
      vol: 'Volume 2 — Functional Requirements Specification',
      title: `${m.name} (${m.code})`,
      subtitle: m.purpose.split('.')[0] + '.',
      owner: 'Product & Engineering',
      body
    }));
  }

  console.log(`  Volume 2 written (${MODULES.length} module specifications)`);
}
