import { useState } from "react";
import { ShieldCheck } from "lucide-react";

const GRAPH_NODES = [
  {
    id: "external",
    label: "Untrusted Segment",
    sub: "172.28.10.0/24",
    plane: "External Traffic",
    x: 24,
    y: 135,
    w: 165,
    h: 72,
    details: "Simulated untrusted network or public internet ingress. All traffic from this zone must pass through the AI-NGFW Gateway.",
    controls: ["Unprivileged source zone", "No direct access to protected subnet"],
  },
  {
    id: "gateway",
    label: "AI-NGFW Gateway",
    sub: "nftables + Suricata + Zeek",
    plane: "Data Plane",
    x: 250,
    y: 125,
    w: 195,
    h: 92,
    details: "Enforces deterministic nftables rules (policy drop, conntrack, rate limiting) and generates Suricata EVE + Zeek telemetry.",
    controls: ["Fail-secure local known_good.nft", "HMAC signature check before nft -f", "Survives control-plane outages"],
  },
  {
    id: "protected",
    label: "Protected App Subnet",
    sub: "172.28.20.0/24",
    plane: "Protected Assets",
    x: 510,
    y: 135,
    w: 175,
    h: 72,
    details: "Authorized protected test application (`web-app:80`). Default route removed so all return traffic flows back through the gateway.",
    controls: ["HTTP port 80 allowed by policy", "Non-approved ports dropped & logged"],
  },
  {
    id: "ml",
    label: "ML Anomaly Engine",
    sub: "Isolation Forest / RF",
    plane: "Intelligence Plane",
    x: 150,
    y: 265,
    w: 185,
    h: 70,
    details: "Scores 13 flow features using HMAC-signed .joblib models (`confidence: null` for uncalibrated anomaly scores) and monitors drift.",
    controls: ["Dataset SHA-256 governance", "API key + rate limit", "Cannot directly modify nftables"],
  },
  {
    id: "llm",
    label: "LLM Incident Analyst",
    sub: "Redacted + Delimited",
    plane: "Intelligence Plane",
    x: 390,
    y: 265,
    w: 195,
    h: 70,
    details: "Correlates evidence IDs and drafts mitigation proposals inside strict <untrusted_network_evidence> trust boundaries.",
    controls: ["Secret & PII redaction", "Prompt-injection indicator scan", "Human approval mandatory"],
  },
  {
    id: "control",
    label: "Laravel Control Plane",
    sub: "RBAC + Signed Rollout",
    plane: "Control Plane",
    x: 250,
    y: 18,
    w: 195,
    h: 68,
    details: "Manages operator RBAC (`secops` vs `viewer`), separate gateway tokens, policy approval gates, and immutable audit logs.",
    controls: ["Operator/Gateway auth separation", "Approval -> Deploy -> Rollback", "Audit trail on every change"],
  },
];

const GRAPH_EDGES = [
  { from: "external", to: "gateway", label: "Raw Ingress" },
  { from: "gateway", to: "protected", label: "Filtered Traffic" },
  { from: "gateway", to: "control", label: "Signed Sync / Heartbeat" },
  { from: "gateway", to: "ml", label: "Normalized Flows" },
  { from: "ml", to: "llm", label: "Advisory Alerts" },
  { from: "llm", to: "control", label: "Pending Recommendation" },
];

export default function TopologyGraph({ nodes = [], activePolicy }) {
  const [selectedId, setSelectedId] = useState("gateway");
  const selected = GRAPH_NODES.find((n) => n.id === selectedId) || GRAPH_NODES[1];

  function centerOf(n) {
    return { cx: n.x + n.w / 2, cy: n.y + n.h / 2 };
  }

  return (
    <div className="graph-shell">
      <div className="graph-canvas">
        <svg viewBox="0 0 710 360" width="100%" height="100%">
          <defs>
            <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--primary)" />
            </marker>
          </defs>

          {GRAPH_EDGES.map((edge) => {
            const src = GRAPH_NODES.find((n) => n.id === edge.from);
            const dst = GRAPH_NODES.find((n) => n.id === edge.to);
            const p1 = centerOf(src);
            const p2 = centerOf(dst);
            const active = edge.from === selectedId || edge.to === selectedId;
            return (
              <g key={`${edge.from}-${edge.to}`}>
                <line
                  x1={p1.cx}
                  y1={p1.cy}
                  x2={p2.cx}
                  y2={p2.cy}
                  className={`graph-edge ${active ? "active" : ""}`}
                  markerEnd={active ? "url(#arrow)" : undefined}
                />
              </g>
            );
          })}

          {GRAPH_NODES.map((n) => (
            <g
              key={n.id}
              className={`graph-node ${selectedId === n.id ? "selected" : ""}`}
              onClick={() => setSelectedId(n.id)}
            >
              <rect x={n.x} y={n.y} width={n.w} height={n.h} />
              <text x={n.x + 12} y={n.y + 22} fill="var(--primary)" fontSize="10" fontWeight="700">
                {n.plane.toUpperCase()}
              </text>
              <text x={n.x + 12} y={n.y + 42} fill="var(--text)" fontSize="13" fontWeight="700">
                {n.label}
              </text>
              <text x={n.x + 12} y={n.y + 59} fill="var(--muted)" fontSize="11">
                {n.sub}
              </text>
            </g>
          ))}
        </svg>
      </div>

      <div className="card" style={{ marginBottom: 0 }}>
        <div className="card-header">
          <h3 className="card-title">
            <ShieldCheck size={16} color="var(--primary)" />
            <span>{selected.label}</span>
          </h3>
          <span className="badge primary">{selected.plane}</span>
        </div>
        <p className="muted" style={{ lineHeight: 1.55, marginTop: 0 }}>{selected.details}</p>
        <div className="muted" style={{ fontWeight: 600, marginBottom: 8 }}>Enforced Security Boundaries</div>
        <div style={{ display: "grid", gap: 6, marginBottom: 14 }}>
          {selected.controls.map((c) => (
            <div key={c} className="badge" style={{ justifyContent: "flex-start", borderRadius: 8, padding: "6px 10px" }}>
              <span className="dot" style={{ color: "var(--good)" }} />
              <span>{c}</span>
            </div>
          ))}
        </div>
        <div className="dropdown-divider" />
        <div className="muted" style={{ marginTop: 10 }}>
          Live Gateways Online: <strong>{nodes.length}</strong> | Active Policy:{" "}
          <code className="mono">{activePolicy ? `${activePolicy.policy_id} v${activePolicy.version}` : "baseline"}</code>
        </div>
      </div>
    </div>
  );
}

