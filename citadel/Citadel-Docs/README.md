# CITADEL Documentation Portal

> **Unified Security Fabric** — living documentation for the platform, its product
> strategy, its architecture and the code that implements it.

```
154 documents · 52,931 lines · ~1,151 pages
21 modules · 216 functional requirements · 109 acceptance criteria
126 permissions · 219 audit events · 138 API operations
248 passing tests in the reference implementation
```

## Start here

| If you are… | Read |
|---|---|
| New to the project | [Engineering Handbook](./ENGINEERING-HANDBOOK.md) |
| A product stakeholder | [Product Vision](./01_Product/01-product-vision.md) → [Roadmap](./01_Product/13-product-roadmap.md) |
| An engineer starting a module | [FRS Index](./04_Backend/FRS/README.md) → [AI Coding Package](./Prompts/01-ai-coding-package.md) |
| An architect | [System Architecture](./02_Architecture/01-system-architecture.md) → [ADRs](./ADR/README.md) |
| A designer | [Design System](./12_UI_UX/01-design-system.md) → [Wireframes](./Wireframes/README.md) |
| Integrating via API | [API Documentation](./05_APIs/01-api-documentation.md) → [OpenAPI](./OpenAPI/citadel-v1.json) |
| On call | [Runbook Index](./13_Runbooks/README.md) |
| A partner | [Partner Guide](./14_User_Guides/partner/01-partner-guide.md) |

## The fifteen volumes

| # | Volume | Location | Files | Pages | Scope |
|---|---|---|---:|---:|---|
| 01 | **Product Vision & Business Requirements** | `01_Product/` | 17 | 46 | Vision, strategy, competitors, editions, licensing, OEM, MSP, personas, roadmap, pricing, PRD, BRD |
| 02 | **Functional Requirements Specification** | `04_Backend/FRS/` | 22 | 124 | 21 modules, each with 13 mandated sections |
| 03 | **Software Requirements Specification** | `02_Architecture/` | 7 | 19 | Architecture, microservices, gateway, data platform, non-functional requirements |
| 04 | **UI/UX Design System** | `12_UI_UX/` | 3 | 9 | Tokens, components, accessibility, responsive, theming |
| 05 | **Wireframes** | `Wireframes/` | 42 | 80 | 41 screens with states, interactions and responsive behaviour |
| 06 | **Database Design** | `06_Database/` | 2 | 243 | ER model, tables, functions, RLS, indexing, retention |
| 07 | **API Documentation** | `05_APIs/` | 2 | 15 | REST, GraphQL, OpenAPI, Postman, errors, webhooks, SDKs |
| 08 | **Security Architecture** | `09_Security/` | 2 | 7 | Zero trust, encryption, permissions, secrets, threat model |
| 09 | **AI Architecture** | `08_AI/` | 1 | 4 | Copilot, LLM gateway, guardrails, detection models, private AI |
| 10 | **DevOps Architecture** | `10_DevOps/` | 2 | 7 | Containers, CI/CD, deployment, observability, cost |
| 11 | **Testing Documentation** | `11_Testing/` | 2 | 7 | Strategy, pyramid, load, chaos, bug workflow, definition of done |
| 12 | **Operations Guide** | `13_Runbooks/` | 15 | 24 | 14 runbooks, health checks, escalation |
| 13 | **Partner Documentation** | `14_User_Guides/partner/` | 2 | 6 | OEM, MSP, distributor, white label, licence management |
| 14 | **User Documentation** | `14_User_Guides/` | 5 | 15 | Administrator, analyst, FAQ and troubleshooting |
| 15 | **AI Coding Package** | `Prompts/` | 1 | 8 | Structure, standards, DDD, event catalog, prompts, sprints, definition of done |

## Cross-cutting references

| Reference | Location | Contents |
|---|---|---|
| Architecture Decision Records | [ADR/](./ADR/README.md) | 15 decisions with honest consequences |
| Request for Comments | [RFC/](./RFC/) | Process proposals |
| Event Catalog | [event-catalog.md](./04_Backend/event-catalog.md) | All 219 audit events |
| OpenAPI 3.1 | [OpenAPI/](./OpenAPI/README.md) | Machine-readable API contract |
| GraphQL Schema | [schema.md](./GraphQL/schema.md) | Composite read layer |
| Postman Collection | [Postman/](./Postman/README.md) | Importable request collection |
| Diagrams | [Diagrams/](./Diagrams/README.md) | Mermaid source, version-controlled |
| Figma Structure | [Figma/](./Figma/README.md) | Design library organisation |
| Engineering Handbook | [ENGINEERING-HANDBOOK.md](./ENGINEERING-HANDBOOK.md) | How we work |

## Module index

| Module | Code | Pillar | Edition | Phase | FRS |
|---|---|---|---|---|---|
| Endpoint Security | `EPS` | Endpoint Protection | Essentials | 1 | [spec](./04_Backend/FRS/modules/endpoint-security.md) |
| AI Antivirus | `AAV` | Endpoint Protection | Essentials | 1 | [spec](./04_Backend/FRS/modules/ai-antivirus.md) |
| Endpoint Detection & Response | `EDR` | Detection & Response | Professional | 2 | [spec](./04_Backend/FRS/modules/edr.md) |
| Extended Detection & Response | `XDR` | Detection & Response | Enterprise | 3 | [spec](./04_Backend/FRS/modules/xdr.md) |
| SIEM | `SIM` | Detection & Response | Enterprise | 3 | [spec](./04_Backend/FRS/modules/siem.md) |
| SOAR | `SOR` | Detection & Response | Enterprise | 4 | [spec](./04_Backend/FRS/modules/soar.md) |
| SOC Operations | `SOC` | Detection & Response | Enterprise | 4 | [spec](./04_Backend/FRS/modules/soc.md) |
| Cloud Security (CSPM/CWPP) | `CSP` | Posture & Hygiene | Enterprise | 5 | [spec](./04_Backend/FRS/modules/cloud-security.md) |
| Identity Security | `IDS` | Identity & Access | Essentials | 1 | [spec](./04_Backend/FRS/modules/identity-security.md) |
| Patch Management | `PTM` | Posture & Hygiene | Professional | 2 | [spec](./04_Backend/FRS/modules/patch-management.md) |
| Vulnerability Management | `VLM` | Posture & Hygiene | Professional | 2 | [spec](./04_Backend/FRS/modules/vulnerability-management.md) |
| Mobile Device Management | `MDM` | Endpoint Protection | Professional | 5 | [spec](./04_Backend/FRS/modules/mdm.md) |
| Remote Access | `RMA` | Identity & Access | Essentials | 1 | [spec](./04_Backend/FRS/modules/remote-access.md) |
| Device Control | `DVC` | Endpoint Protection | Professional | 3 | [spec](./04_Backend/FRS/modules/device-control.md) |
| Browser Security | `BRW` | Network & Web | Professional | 4 | [spec](./04_Backend/FRS/modules/browser-security.md) |
| Web Control | `WEB` | Network & Web | Professional | 4 | [spec](./04_Backend/FRS/modules/web-control.md) |
| Web Application Firewall | `WAF` | Network & Web | Enterprise | 6 | [spec](./04_Backend/FRS/modules/waf.md) |
| Reporting | `RPT` | Platform Services | Essentials | 2 | [spec](./04_Backend/FRS/modules/reports.md) |
| Dashboard | `DSH` | Platform Services | Essentials | 1 | [spec](./04_Backend/FRS/modules/dashboard.md) |
| Threat Intelligence | `TIP` | Detection & Response | Professional | 3 | [spec](./04_Backend/FRS/modules/threat-intelligence.md) |
| AI Copilot | `CPL` | Platform Services | Ultimate | 5 | [spec](./04_Backend/FRS/modules/ai-copilot.md) |

## How this documentation is maintained

The technical volumes are **generated from a single module registry**
(`_generators/modules.mjs`) and from the working codebase. This is deliberate:
hand-maintained specifications drift from the implementation within weeks.

```bash
node _generators/build.mjs        # regenerate every volume
```

If you add a permission, an audit event or an API operation, update the registry.
The FRS, catalogues, OpenAPI specification and Postman collection all regenerate
from it. Editing a generated file directly means your change is lost on the next build.

Volumes 1 and the strategic sections are hand-written and edited directly.

## Reference implementation

The working code these documents describe lives in `/home/user/citadel`:

| Artefact | Count |
|---|---:|
| Database migrations | 5 |
| Tables | 49 |
| PL/pgSQL functions | 19 |
| API route modules | 9 |
| Cross-platform agent | Windows, Linux, macOS |
| Passing tests | 248 |

## Search

```bash
grep -ri "provenance" --include="*.md" .
grep -rl "four-eyes" --include="*.md" .
```

Or open [_portal/index.html](./_portal/index.html) for a browsable, searchable index.
