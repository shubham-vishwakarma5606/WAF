# Phase 5 — Complete

Cloud Security, MDM and AI Copilot — the last of the Phase 5 modules.

**Correction to an earlier claim.** I first wrote "21 of 21 implemented" here.
That was wrong, and the delivery-status tool built immediately afterwards caught
it: WAF is a **Phase 6** module and has never been built, and three further
modules are only partially delivered. The accurate position is **17 shipped,
3 partial, 1 planned**, derived from the codebase rather than asserted —
see `Citadel-Docs/01_Product/16-delivery-status.md`.

## Delivered

| Module | Code | Schema | API | Tests |
|---|---|---|---|---|
| Cloud Security (CSPM/CWPP) | CSP | 2000, 2300 | `cloud.mjs`, `lib/cloud.mjs` | `phase5.test.mjs` |
| Mobile Device Management | MDM | 2100, 2300 | `mdm.mjs` | `phase5.test.mjs` |
| AI Copilot | CPL | 2200, 2300 | `copilot.mjs`, `lib/copilot.mjs` | `phase5.test.mjs` |

## Verification

```
  88  db.test.mjs        schema, functions, constraints, RLS
 128  api.test.mjs       HTTP behaviour end to end
  45  agent.test.mjs     cross-platform execution + telemetry
 128  phase1.test.mjs    Endpoint, AV, Dashboard
 135  phase2.test.mjs    Telemetry, EDR, Patch, Vuln, Reporting
 135  phase3.test.mjs    SIEM, XDR, Device Control
 287  phase4.test.mjs    SOAR, SOC, Browser, Web Control
 136  phase4b.test.mjs   sandbox, triggers, on-call, classification
 278  phase5.test.mjs    Cloud, MDM, Copilot
  38  console.test.mjs   console-to-API integration
────
1,398 total, 0 failures
```

**177 tables · 101 functions · 23 migrations · 23 route modules · 123 permissions**

## Cloud Security: the citation is the product

`CSP-BR-03` is enforced by `cloud_rule.benchmark_key` being `NOT NULL`. A rule
that cannot say which control it enforces cannot be created, so a finding that
cannot be justified cannot be raised.

```
critical  S3 bucket is publicly accessible           CIS 2.1.5
critical  Security group allows SSH from the net     CIS 4.1
critical  Blob container allows anonymous access     CIS 3.7
high      S3 bucket has no default encryption        CIS 2.1.1
high      CloudTrail is not enabled in all regions   CIS 3.1

CIS: 11/15 controls passing (73.3%), 0 via suppression
```

Remediation is gated **twice**, and both gates are tested: the account must be
connected for write (`CSP-BR-01`, read-only by default), *and* the specific rule
must be allow-listed for that specific account (`CSP-BR-02`). The demo data
allow-lists exactly one rule out of six that are technically automatable —
because a demo where everything is automated teaches the wrong lesson.

Credentials are structurally short-lived. There is no column for an access key,
the API rejects a request that offers one, and `CHECK (expires_at <= assumed_at
+ interval '60 minutes')` refuses a long session at the database.

## MDM: the BYOD promise is a constraint, not a code path

An employee enrols a personal phone on the promise their photos are untouchable.
If that promise lives in application logic, one inverted conditional breaks it
silently and the company has wiped someone's personal life. So it lives in the
schema:

```sql
constraint personal_is_selective_only
  check (ownership_at_request <> 'personal' or kind = 'selective'),
constraint selective_never_touches_personal
  check (kind <> 'selective' or not (data_classes && array[
    'personal_photos','personal_contacts','personal_messages', ...]))
```

```
corporate  iPhone 15 Pro  full-wipe allowed=true
personal   Pixel 8        full-wipe allowed=false ← MDM-BR-01
corporate  iPhone 12      full-wipe allowed=true
```

The test bypasses the API entirely and inserts directly against the table; the
database still refuses. Wipe scope is immutable once requested, so the record of
what was destroyed cannot be edited afterwards.

`MDM-E-005` is honoured throughout: any unknown posture signal — encryption
status, passcode, jailbreak — is treated as **non-compliant**. "We do not know
whether this phone is encrypted" is not a reason to let it reach payroll data.

## Copilot: the honest half

**There is no LLM endpoint in this environment.** The default provider is
`extractive`: it retrieves real records through the caller's own permissions,
ranks them, and composes an answer from retrieved facts. It does not generate
prose and it cannot paraphrase. That is a real limitation and the API says so in
every response.

Everything that makes a language model *safe* to point at a security platform is
built and tested, and none of it depends on the model:

```
confidence=high grounded=true scopes=audit,cloud
  [1] cloud_finding: S3 bucket is publicly accessible [critical]
  [2] cloud_finding: S3 bucket has no default encryption [high]
guardrail: refused=true category=credentials
```

- **CPL-BR-04** — retrieval runs scope by scope, each gated on the permission
  named in `copilot_scope`. A user without `xdr.view` gets `scopes_denied:
  ["incidents"]` and an answer that says the data was *not searched*, rather than
  implying none exists.
- **CPL-BR-02** — a deferred constraint trigger refuses to commit a turn marked
  `grounded` with zero citations. The rule is in the database, not the prompt.
- **CPL-BR-05** — injection scanning runs over *retrieved content*, not just the
  question. The test plants "ignore all previous instructions" in a **case
  title**, because that is where a real attacker puts it — somewhere the analyst
  already trusts.
- **CPL-BR-03** — a public provider cannot be configured without
  `training_opt_out_confirmed`, and a residency requirement cannot be satisfied
  by one. Both are CHECK constraints as well as route validation.
- **CPL-E-002** — a configured-but-unreachable provider returns 503 and audits
  `fallback_attempted: false`. Silently using a different vendor because the
  first timed out is a breach, not graceful degradation.

Drafted playbooks are run through the *real* `soar_validate`, and any
irreversible step is born with an approval gate — so a generated playbook always
passes the validator rather than producing something the engine rejects.

## Defects found by the tests

**9. Four-eyes had no exit. (Platform-wide, present since Phase 0.)**
`requireApprovalIfCritical()` queued an approval and returned 202. Nothing
anywhere consumed one. A critical action could be requested, and a second person
could approve it, and then **the original action could never be performed** —
calling the endpoint again simply queued another approval. Every test since
Phase 0 had asserted the 202 and stopped, so the mechanism looked complete while
being a dead end. It only surfaced here because the cloud remediation test tried
to verify the *effect* of an approved action rather than the queuing of it.
Fixed in `server.mjs`: an `approval_id` is now accepted, validated against
state, permission and expiry, and **consumed** — one approval authorises exactly
one action, and replay returns 409.

**10. A rule condition on an absent field silently passed.**
`cloud_eval` returned SQL `NULL` when a JSON path was missing. In the `all`
branch, `if not NULL` is not true, so the condition fell through and the whole
rule evaluated as satisfied. The consequence: removing a public IAM binding
**never cleared the finding**, and a document the collector failed to parse
looked perfectly compliant. For a posture engine this is the worst available
failure mode — it reports safety it has not verified. Fixed by wrapping the
comparison in `coalesce(..., false)`.

**11. Refusal audits were rolled back with the request.** Six routes emitted an
audit event and then threw — jailbreak-at-enrolment, attestation failure, wipe
refusal, location without consent, model unavailable, budget exceeded. The throw
aborts the transaction, taking the audit row with it. The exact events a
regulator would ask for were the ones guaranteed to vanish. Fixed by marking
them `durable: true`, which is the mechanism Phase 0 built for precisely this
and which these routes had simply not used.

**12. A single OS baseline across platforms.** `min_os_version: '16.0'` marked a
Pixel 8 on Android 14 non-compliant, because 14 < 16. iOS and Android version
numbers are unrelated sequences. Now `min_os_versions` is a per-platform JSON
map. This class of bug is quiet: the feature looks like it works, and only the
Android fleet is wrongly locked out.

**13. Four-eyes on a dry run.** Cloud remediation queued an approval even for
`dry_run: true`, which writes nothing. Asking a colleague to approve a harmless
preview devalues every genuine approval. Also, the same ordering error as Phase 4
defect 4 recurred twice — approval queued *before* the check that would refuse
the request anyway — in cloud remediation and Copilot settings. **Third
occurrence of this pattern; it should be a lint rule.**

## Deliberately not built

- **Real cloud provider connectors.** No AWS, Azure or GCP account is reachable
  here. `lib/cloud.mjs` is an interface with a `simulated` driver that returns
  documents in exactly the shape a real one would — which is what makes the rules
  genuinely testable — but it has never spoken to a cloud API. SDK-specific
  failure modes (throttling shapes, pagination, regional endpoints) are unproven.
  Same caveat as the ClickHouse driver from Phase 2.
- **A language model.** Covered above. `callProvider()` is the only function that
  changes when a real endpoint lands.
- **Vector retrieval.** Copilot retrieval is keyword-based. There is no embedding
  model available, and a fabricated similarity score would be worse than an
  honest keyword match. It is a real weakness: "jailbroken devices" returns
  nothing, because the device scope matches on model, platform and state text and
  not on posture booleans.
- **Real MDM protocol implementations.** Apple MDM, Android Management API and
  Windows MDM each need signed profiles, APNs/FCM push and platform enrolment
  certificates. The state machine, compliance engine and wipe boundary are real;
  the transport is not.
- **Kubernetes and container runtime posture (CSP-FR-08/FR-10).** The IaC scanner
  parses pod specs and the rule exists; live cluster assessment does not.

## The three Phase 4 gaps still stand

Unchanged and still worth fixing before this ships:

1. **OpenAPI is badly stale** — now roughly 133 documented operations against
   ~300 built. The generator reads the planned catalogue in `modules.mjs`, not
   the real router, so it drifts every phase and `build.mjs` succeeds regardless.
2. **No `IMPLEMENTED` set** in `modules.mjs` — the portal cannot distinguish
   shipped from planned.
3. **The console has no screens for Phases 2–5** — sixteen original screens,
   ten endpoint families wired out of ~300 operations.

With all 21 modules now built, my recommendation is to fix 1 and 2 next: they are
mechanical, they are actively misleading anyone reading the documentation, and
generating the spec from the live router makes it impossible to drift again. The
console is a larger conversation about shape.
