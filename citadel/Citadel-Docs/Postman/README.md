---
title: "Postman Collection"
volume: "Volume 7 — API Documentation"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Postman Collection

| | |
|---|---|
| **Volume** | Volume 7 — API Documentation |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Import

```
File → Import → citadel-v1.postman_collection.json
```

## Variables

| Variable | Value |
| --- | --- |
| `baseUrl` | `https://api.citadel.io/v1` or your region |
| `token` | Personal access token from Settings → API |
| `tenantId` | Your tenant UUID |

## Notes

- Requests are grouped by module
- Mutations expect an `Idempotency-Key` header for production use
- A 202 response means the action queued for four-eyes approval — this is expected behaviour for critical permissions, not an error

