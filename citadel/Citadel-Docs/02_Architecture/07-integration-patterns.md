---
title: "Integration Patterns"
volume: "Volume 3 — Software Requirements Specification"
status: Approved
version: 1.0
owner: Platform Architecture
updated: 2026-07-29
classification: Internal
---

# Integration Patterns

| | |
|---|---|
| **Volume** | Volume 3 — Software Requirements Specification |
| **Status** | Approved |
| **Version** | 1.0 |
| **Owner** | Platform Architecture |
| **Last updated** | 2026-07-29 |

---


## Inbound integrations

| Integration | Protocol | Auth | Direction |
| --- | --- | --- | --- |
| Active Directory | LDAP/LDAPS | Service account or Kerberos | Read |
| Entra ID | Graph API + OIDC | App registration | Read + auth |
| Okta | SCIM + OIDC | API token | Read + auth |
| Generic SAML | SAML 2.0 | Certificate | Auth |
| Syslog sources | Syslog over TLS | Per-source credential | Ingest |
| Cloud audit logs | Provider API | Assumed role | Ingest |
| Threat feeds | STIX/TAXII, HTTPS | API key | Ingest |
| RMM platforms | REST webhook | HMAC | Bidirectional |

## Outbound integrations

| Target | Protocol | Content | Guarantee |
| --- | --- | --- | --- |
| Splunk | HTTP Event Collector | Audit and detection events | At-least-once |
| Microsoft Sentinel | Data Collection Endpoint | Audit and detection events | At-least-once |
| Generic SIEM | Syslog CEF | Audit events | At-least-once |
| Elastic | Bulk API | Audit and telemetry | At-least-once |
| PagerDuty | Events API v2 | Critical alerts | At-least-once |
| Slack / Teams | Incoming webhook | Notifications | Best effort |
| ServiceNow | Table API | Incident creation | At-least-once |
| Jira | REST API | Issue creation | At-least-once |
| Customer webhook | HTTPS POST | Subscribed events | At-least-once with replay |

## Webhook contract

| Property | Value |
| --- | --- |
| Method | POST |
| Content type | application/json |
| Signature header | X-Citadel-Signature: sha256=<hmac> |
| Timestamp header | X-Citadel-Timestamp (reject if skew > 5 min) |
| Delivery ID | X-Citadel-Delivery (idempotency key for the receiver) |
| Timeout | 10 seconds |
| Retry | 0s, 30s, 2m, 10m, 1h, 6h then dead-letter |
| Success | Any 2xx |
| Replay | POST /v1/webhooks/{id}/replay?from={deliveryId} |

## Connector framework

Third-party signal sources plug in through a connector interface rather than bespoke code:

1. **Declare** the source schema and authentication method
2. **Map** source fields to the common information model
3. **Validate** with sample data through the parser test harness
4. **Deploy** with health monitoring and parse-failure tracking
5. **Monitor** — a connector with a rising failure rate raises an alert

## Idempotency

Every mutation accepts `Idempotency-Key`. The platform stores the key and its response
for 24 hours; a repeat with the same key returns the original response without re-executing.

This matters most for agents on unreliable networks: a job result reported twice must not
create two audit events.

