# AI-NGFW Control Plane API Reference (Phase 8)

Base URL: `/api/v1` (rate-limited at 60 req/min).

External host access is provided by the **AI-NGFW API WAF** reverse proxy on `http://127.0.0.1:8080`. The Laravel container (`control-plane-api:8080`) has no host port and is reachable only inside the Compose network. The WAF inspects API requests, blocks SQL injection/XSS/path traversal attempts, forwards safe traffic upstream, and ships attack telemetry + ML flow scores to the control plane using the gateway token.

## Authentication & RBAC

- **Human operators** authenticate via `POST /api/v1/auth/login` and send `Authorization: Bearer <token>`.
  - Roles: `admin`, `secops` (full policy/node management), `analyst` (AI predict/analyze + read), `viewer` (read-only).
- **Gateway nodes** authenticate separately via `X-Gateway-Token: <gateway_token>` and cannot access human policy approval/deployment endpoints.

## Endpoints

| Method | Path | Auth / Role | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | Public | Issue revocable 12h operator bearer token |
| `POST` | `/api/v1/auth/logout` | `auth.human` | Revoke active operator token |
| `GET` | `/api/v1/auth/me` | `auth.human` | Return current user and role |
| `GET` | `/api/v1/overview` | `auth.human` | Command center counts and active policy |
| `POST` | `/api/v1/nodes/register` | `admin,secops` | Register gateway identity & issue scoped token; node remains `registered` until its first heartbeat |
| `GET` | `/api/v1/nodes` | `auth.human` | List gateway nodes |
| `DELETE` | `/api/v1/nodes/{id}` | `admin,secops` | Revoke a gateway token and delete its node record; linked network segments become unassigned and historical events remain |
| `GET` | `/api/v1/nodes/{id}/health` | `auth.human` | Node health & enforced policy version |
| `POST` | `/api/v1/gateway/nodes/{id}/heartbeat` | `auth.gateway` | Gateway heartbeat & policy sync status |
| `POST` | `/api/v1/events/ingest` | `auth.gateway` | Ingest normalized telemetry & open incidents |
| `POST` | `/api/v1/gateway/ai/predict` | `auth.gateway` | Persist a live WAF flow score and raise a deduplicated advisory alert when suspicious |
| `GET` | `/api/v1/events` | `auth.human` | Paginated security events (`?page=&per_page=&sensor=&severity_min=&q=`) plus all-time sensor summary |
| `GET` | `/api/v1/incidents` | `auth.human` | Paginated correlated incidents |
| `GET` | `/api/v1/incidents/{id}` | `auth.human` | Incident detail & related events |
| `GET` | `/api/v1/networks` | `auth.human` | Paginated protected subnet inventory |
| `POST` | `/api/v1/networks` | `admin,secops` | Register protected subnet (`name`, `cidr`, `zone`, optional `firewall_node_id`) |
| `GET` | `/api/v1/threat-intel` | `auth.human` | Paginated threat intelligence indicators |
| `POST` | `/api/v1/ai/predict` | `admin,secops,analyst` | Run ML prediction (FastAPI proxy or fallback) |
| `GET` | `/api/v1/predictions` | `auth.human` | Paginated ML prediction history (`?page=&per_page=1-100`, newest first) plus all-time live/suspicious stats |
| `POST` | `/api/v1/ai/analyze` | `admin,secops,analyst` | Run constrained LLM incident analysis |
| `GET` | `/api/v1/policies` | `auth.human` | Paginated firewall policies with pending-approval stats |
| `POST` | `/api/v1/policies` | `admin,secops` | Draft new policy (`pending_approval`) |
| `POST` | `/api/v1/policies/{id}/approve` | `admin,secops` | Approve & SHA-256 sign policy |
| `POST` | `/api/v1/policies/{id}/deploy` | `admin,secops` | Deploy approved policy to gateway nodes |
| `POST` | `/api/v1/policies/{id}/rollback` | `admin,secops` | Roll back to previous known-good policy |
| `GET` | `/api/v1/audit-logs` | `auth.human` | Paginated immutable control-plane audit trail |
| `GET` | `/api/v1/reports/export` | `auth.human` | Export incidents, policies, and model registry JSON |

