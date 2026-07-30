---
title: "API Gateway, Authentication & Authorization"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# API Gateway, Authentication & Authorization

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Gateway responsibilities

1. TLS termination (1.3 preferred, 1.2 minimum)
2. Request authentication and principal resolution
3. Tenant context establishment
4. Rate limiting by tenant, principal and token
5. Request and response logging to the audit stream
6. Circuit breaking and retry to upstream services
7. Request size limits and body validation
8. CORS policy enforcement

The gateway does **not** perform authorization. Permission checks happen inside services
where the resource context is known, because a gateway cannot know whether a specific
principal may act on a specific object.

## Authentication methods

| Method | Used by | Credential | Lifetime |
| --- | --- | --- | --- |
| OIDC / JWT | Console users | Bearer token from the identity provider | 1 hour, refresh 8 hours |
| Personal access token | Automation, CLI | Opaque token, hashed at rest | Configurable, max 1 year |
| Service token + mTLS | Host agents | Token plus client certificate | Token 90 days, cert 1 year |
| Partner JWT | OEM partners | Partner-signed JWT validated against their JWKS | Partner-defined, max 1 hour |
| Session cookie | Console (browser) | HttpOnly, Secure, SameSite=Strict | 8 hours idle, 24 hours absolute |

## Token validation sequence

1. Extract the bearer token or client certificate
2. Verify signature against the configured JWKS, or hash-compare the opaque token
3. Check expiry, not-before and issuer
4. Resolve the principal from the subject claim
5. Confirm the principal is enabled and the tenant is active
6. Establish tenant context by setting the `citadel.tenant_id` session variable
7. Establish principal context by setting `citadel.principal_id`
8. Attach a correlation id and pass upstream

Steps 6 and 7 are the critical ones: they are what make row-level security work. Every
subsequent query in that transaction is automatically constrained to the tenant.

## Authorization model

Two independent axes, deliberately never merged:

| Axis | Question it answers | Primitive | Example |
| --- | --- | --- | --- |
| Entitlement | What does this **user get**? | `access_role` | Finance role grants a 15-minute idle timeout and blocks clipboard egress |
| Administrative | What may this **admin do**? | `admin_role` | Security Officer may write policy but may not delegate roles |

Conflating these is the most common RBAC design error. It produces systems where granting
someone the ability to *manage* firewall rules accidentally grants them a firewall
*exemption*.

## Permission evaluation

```
has_permission(principal, permission, scope_kind, scope_id) →
    for each active admin_role_assignment of the principal:
        if the assignment scope covers the requested scope:
            collect the effect (allow | deny) for that permission
    result = any(allow) AND NOT any(deny)
```

**Deny always wins.** An explicit deny on any held role overrides every allow. This is
what makes separation of duties expressible: the Security Officer role carries
`policy.write: allow` alongside `rbac.delegate: deny`.

## Scoped delegation

An administrative assignment carries a scope, so an MSP engineer can be granted
`session.view` limited to a specific set of tenants or host pools. Crucially, the scope
is applied in the **query**, not in the interface — an out-of-scope object is not merely
hidden, it is unreachable.

## Four-eyes approval

Any permission classified `critical` cannot execute inline. The API returns **202
Accepted** with an approval identifier, and the action queues. The requester cannot
approve their own request, enforced by:

```sql
constraint no_self_approval check (decided_by is null or decided_by <> requested_by)
```

This is a database constraint deliberately, not application logic. Application logic can
be bypassed by a bug or a direct database write; a constraint cannot.

## Rate limiting

| Scope | Essentials | Professional | Enterprise | Ultimate |
| --- | --- | --- | --- | --- |
| Requests per minute | 600 | 1,200 | 6,000 | Unlimited |
| Concurrent requests | 20 | 50 | 200 | 1,000 |
| Search queries per minute | 10 | 30 | 120 | 600 |
| Bulk operations per hour | 5 | 20 | 100 | Unlimited |
| Agent check-ins per minute | Unmetered | Unmetered | Unmetered | Unmetered |

Agent traffic is never rate-limited. Throttling an agent would create a security gap to
solve a commercial problem.

