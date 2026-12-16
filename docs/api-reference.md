# AI-NGFW Control Plane API Reference (Phase 8)

Base URL: `/api/v1` (rate-limited at 60 req/min).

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
| `POST` | `/api/v1/nodes/register` | `admin,secops` | Register gateway node & issue scoped gateway token |
| `GET` | `/api/v1/nodes` | `auth.human` | List gateway nodes |
| `GET` | `/api/v1/nodes/{id}/health` | `auth.human` | Node health & enforced policy version |
| `POST` | `/api/v1/gateway/nodes/{id}/heartbeat` | `auth.gateway` | Gateway heartbeat & policy sync status |
| `POST` | `/api/v1/events/ingest` | `auth.gateway` | Ingest normalized telemetry & open incidents |
| `GET` | `/api/v1/events` | `auth.human` | Query normalized events (`?sensor=&event_type=`) |
| `GET` | `/api/v1/incidents` | `auth.human` | List correlated incidents |
| `GET` | `/api/v1/incidents/{id}` | `auth.human` | Incident detail & related events |
| `POST` | `/api/v1/ai/predict` | `admin,secops,analyst` | Run ML prediction (FastAPI proxy or fallback) |
| `POST` | `/api/v1/ai/analyze` | `admin,secops,analyst` | Run constrained LLM incident analysis |
| `GET` | `/api/v1/policies` | `auth.human` | List policies |
| `POST` | `/api/v1/policies` | `admin,secops` | Draft new policy (`pending_approval`) |
| `POST` | `/api/v1/policies/{id}/approve` | `admin,secops` | Approve & SHA-256 sign policy |
| `POST` | `/api/v1/policies/{id}/deploy` | `admin,secops` | Deploy approved policy to gateway nodes |
| `POST` | `/api/v1/policies/{id}/rollback` | `admin,secops` | Roll back to previous known-good policy |
| `GET` | `/api/v1/audit-logs` | `auth.human` | View immutable control-plane audit trail |
| `GET` | `/api/v1/reports/export` | `auth.human` | Export incidents, policies, and model registry JSON |

