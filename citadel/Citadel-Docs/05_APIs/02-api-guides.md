---
title: "API Integration Guides"
volume: "Volume 7 — API Documentation"
status: Approved
version: 1.0
owner: Developer Relations
updated: 2026-07-29
classification: Internal
---

# API Integration Guides

| | |
|---|---|
| **Volume** | Volume 7 — API Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Developer Relations |
| **Last updated** | 2026-07-29 |

---


## Getting started

1. Create a personal access token: Console → Settings → API → New token
2. Note your tenant UUID from the same page
3. Test connectivity against `/health`
4. Make your first authenticated call to `/v1/me/permissions`
5. Explore the OpenAPI specification or import the Postman collection

```bash
export CITADEL_TOKEN="ctdl_pat_..."
export CITADEL_TENANT="..."

curl -s https://api.citadel.io/v1/me/permissions \
  -H "Authorization: Bearer $CITADEL_TOKEN" \
  -H "X-Tenant-Id: $CITADEL_TENANT" | jq
```

## Guide: prove what policy applied to a user last March

The question every auditor asks, answered in one call.

```bash
curl -s "https://api.citadel.io/v1/policy/as-of?at=2026-03-14T10:00:00Z" \
  -H "Authorization: Bearer $CITADEL_TOKEN" \
  -H "X-Tenant-Id: $CITADEL_TENANT" | jq '.bindings[] |
    select(.setting_key=="dlp.file_download")'
```

For a specific person's *effective* value including the provenance chain:

```bash
curl -s "https://api.citadel.io/v1/settings/effective?principal=$PRINCIPAL" \
  -H "Authorization: Bearer $CITADEL_TOKEN" \
  -H "X-Tenant-Id: $CITADEL_TENANT" \
  | jq '.settings["dlp.file_download"]'
```

## Guide: test a policy change before committing it

```bash
curl -s -X POST https://api.citadel.io/v1/settings/simulate \
  -H "Authorization: Bearer $CITADEL_TOKEN" \
  -H "X-Tenant-Id: $CITADEL_TENANT" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": "'$PRINCIPAL'",
    "context": { "country": "AE" },
    "proposed_changes": [{
      "setting_key": "security.allowed_countries",
      "scope_kind": "access_role",
      "scope_id": "'$ROLE_ID'",
      "value": ["IN"]
    }]
  }' | jq
```

Read `impact.active_sessions_that_would_break` before you commit. Three disconnected
users at 3pm is better discovered here.

## Guide: provision a local account on any platform

The same request works for Windows, Linux and macOS — the platform renders the correct
commands from the target host's OS.

```bash
curl -s -X POST https://api.citadel.io/v1/local-users \
  -H "Authorization: Bearer $CITADEL_TOKEN" \
  -H "X-Tenant-Id: $CITADEL_TENANT" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "svc_pipeline",
    "full_name": "Build Pipeline Service",
    "host": "LNX-BUILD-01",
    "access_role": "Contractors",
    "expires_on": "2026-12-31",
    "mfa_required": true
  }' | jq '.users[0].plan'
```

To preview the commands without creating anything:

```bash
curl -s -X POST https://api.citadel.io/v1/local-users/plan \
  -H "Authorization: Bearer $CITADEL_TOKEN" \
  -H "X-Tenant-Id: $CITADEL_TENANT" \
  -d '{"os":"macos","operation":"create_user","username":"ci_runner"}' | jq
```

## Guide: handle a 202 approval response

Critical permissions do not execute inline.

```bash
RESP=$(curl -s -w '\n%{http_code}' -X POST https://api.citadel.io/v1/local-users \
  -H "Authorization: Bearer $CITADEL_TOKEN" -H "X-Tenant-Id: $CITADEL_TENANT" \
  -d '{"username":"admin_svc","host":"SRV-01","primary_group":"Administrators",
       "justification":"break-glass service account per CHG-1234"}')

CODE=$(echo "$RESP" | tail -1)
if [ "$CODE" = "202" ]; then
  echo "Queued for approval:"
  echo "$RESP" | head -n -1 | jq '.queued_for_approval.id'
fi
```

**You cannot approve your own request.** A different principal must call
`POST /v1/approvals/{id}/approve`.

## Guide: verify the audit chain

```bash
curl -s https://api.citadel.io/v1/audit/verify \
  -H "Authorization: Bearer $CITADEL_TOKEN" \
  -H "X-Tenant-Id: $CITADEL_TENANT" | jq
# { "ok": true, "checked": 8847213, "broken_at": null }
```

If `ok` is false, stop and escalate. Do not remediate before preserving evidence.

## Guide: stream live sessions

```javascript
const es = new EventSource(
  'https://api.citadel.io/v1/stream/sessions',
  { headers: { Authorization: `Bearer ${token}`, 'X-Tenant-Id': tenant } }
);
es.addEventListener('session.metrics', e => {
  const m = JSON.parse(e.data);
  console.log(m.session_id, m.rtt_ms, m.dex_score);
});
```

## Guide: policy as code with Terraform

```hcl
terraform {
  required_providers {
    citadel = { source = "citadel-io/citadel", version = "~> 1.3" }
  }
}

provider "citadel" {
  api_url   = "https://api.citadel.io/v1"
  token     = var.citadel_token
  tenant_id = var.tenant_id
}

resource "citadel_access_role" "contractors" {
  name     = "Contractors"
  parent   = "Base-User"
  priority = 200

  settings = {
    "session.idle_timeout_min"      = 10
    "session.max_concurrent"        = 1
    "security.trusted_devices_only" = true
    "dlp.file_download"             = false
    "linux.allow_sudo"              = false
  }

  dynamic_rule {
    all { attr = "employee_type"  op = "eq"  value = "contractor" }
  }
}

resource "citadel_setting_binding" "no_drives" {
  setting_key = "redirect.drives"
  scope_kind  = "system"
  value       = false
  locked      = true
  reason      = "estate-wide prohibition, ISO 27001 A.8.3"
}
```

## Pagination

```bash
CURSOR=""
while :; do
  R=$(curl -s "https://api.citadel.io/v1/sessions?limit=100&cursor=$CURSOR" \
      -H "Authorization: Bearer $CITADEL_TOKEN" -H "X-Tenant-Id: $CITADEL_TENANT")
  echo "$R" | jq -r '.data[].session_id'
  CURSOR=$(echo "$R" | jq -r '.next_cursor // empty')
  [ -z "$CURSOR" ] && break
done
```

## Rate limit handling

```python
import time, requests

def call(method, url, **kw):
    for attempt in range(5):
        r = requests.request(method, url, **kw)
        if r.status_code != 429:
            return r
        wait = int(r.headers.get('Retry-After', 2 ** attempt))
        time.sleep(wait)
    raise RuntimeError('rate limited after 5 attempts')
```

## Common mistakes

| Mistake | Symptom | Fix |
| --- | --- | --- |
| Missing X-Tenant-Id | 401 or empty results | Always send the header |
| Reusing an Idempotency-Key | Original response returned, no action taken | Generate a fresh UUID per logical operation |
| Treating 202 as an error | Automation appears to fail on critical actions | Handle 202 as "queued", poll the approval |
| Offset pagination | Duplicate or missing rows under concurrent writes | Use the cursor |
| Polling instead of streaming | Rate limits, stale data | Use SSE for live views |
| Ignoring the provenance chain | Confusion about why a value applies | Read the chain before raising a ticket |

