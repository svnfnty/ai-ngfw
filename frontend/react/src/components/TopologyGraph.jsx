import { useMemo, useState } from "react";
import { Background, Controls, MiniMap, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Play, ShieldCheck } from "lucide-react";

const NODE_META = {
  external: {
    label: "Untrusted Segment",
    sub: "172.28.10.0/24",
    plane: "External Traffic",
    details: "Simulated untrusted network or public internet ingress. All traffic from this zone must pass through the AI-NGFW Gateway.",
    controls: ["Unprivileged source zone", "No direct access to protected subnet"],
  },
  gateway: {
    label: "AI-NGFW Gateway",
    sub: "nftables + Suricata + Zeek",
    plane: "Data Plane",
    details: "Enforces deterministic nftables rules (policy drop, conntrack, rate limiting) and generates Suricata EVE + Zeek telemetry.",
    controls: ["Fail-secure local known_good.nft", "HMAC signature check before nft -f", "Survives control-plane outages"],
  },
  protected: {
    label: "Protected App Subnet",
    sub: "172.28.20.0/24",
    plane: "Protected Assets",
    details: "Authorized protected test application (web-app:80). Default route removed so all return traffic flows back through the gateway.",
    controls: ["HTTP port 80 allowed by policy", "Non-approved ports dropped & logged"],
  },
  ml: {
    label: "ML Anomaly Engine",
    sub: "Isolation Forest / RF",
    plane: "Intelligence Plane",
    details: "Scores 13 flow features using HMAC-signed .joblib models (confidence=null for uncalibrated anomaly scores) and monitors drift.",
    controls: ["Dataset SHA-256 governance", "API key + rate limit", "Cannot directly modify nftables"],
  },
  llm: {
    label: "LLM Incident Analyst",
    sub: "Redacted + Delimited",
    plane: "Intelligence Plane",
    details: "Correlates evidence IDs and drafts mitigation proposals inside strict <untrusted_network_evidence> trust boundaries.",
    controls: ["Secret & PII redaction", "Prompt-injection indicator scan", "Human approval mandatory"],
  },
  control: {
    label: "Laravel Control Plane",
    sub: "RBAC + Signed Rollout",
    plane: "Control Plane",
    details: "Manages operator RBAC (secops vs viewer), separate gateway tokens, policy approval gates, and immutable audit logs.",
    controls: ["Operator/Gateway auth separation", "Approval -> Deploy -> Rollback", "Audit trail on every change"],
  },
};

const FLOW_WALKTHROUGH = [
  { node: "external", step: "1. Ingress Packet", desc: "Traffic arrives from untrusted network 172.28.10.0/24 toward the protected subnet." },
  { node: "gateway", step: "2. nftables & Sensors", desc: "Gateway checks deterministic nftables rules first (fail-secure), while Suricata & Zeek inspect packets." },
  { node: "protected", step: "3. Protected Delivery", desc: "Only explicitly allowed ports (HTTP 80) reach 172.28.20.10; unauthorized ports are dropped." },
  { node: "ml", step: "4. ML Behavioral Scoring", desc: "Normalized flows are scored by HMAC-verified Isolation Forest / Random Forest without touching firewall rules." },
  { node: "llm", step: "5. Constrained LLM Analyst", desc: "Redacted telemetry inside <untrusted_network_evidence> is summarized with real event_id citations." },
  { node: "control", step: "6. Human Approval & Sync", desc: "SecOps approves & signs a policy update in Laravel; the gateway pulls, verifies HMAC, dry-runs nft -c, and applies." },
];

export default function TopologyGraph({ nodes = [], activePolicy }) {
  const [selectedId, setSelectedId] = useState("gateway");
  const [walkIdx, setWalkIdx] = useState(0);

  const selected = NODE_META[selectedId] || NODE_META.gateway;

  const rfNodes = useMemo(
    () => [
      { id: "control", position: { x: 250, y: 10 }, data: { label: "Control Plane\nLaravel + PostgreSQL" } },
      { id: "external", position: { x: 20, y: 145 }, data: { label: "Untrusted Segment\n172.28.10.0/24" } },
      { id: "gateway", position: { x: 250, y: 140 }, data: { label: "AI-NGFW Gateway\nnftables + Suricata + Zeek" } },
      { id: "protected", position: { x: 500, y: 145 }, data: { label: "Protected Subnet\n172.28.20.0/24" } },
      { id: "ml", position: { x: 135, y: 275 }, data: { label: "ML Engine\nIsolation Forest / RF" } },
      { id: "llm", position: { x: 375, y: 275 }, data: { label: "LLM Analyst\nRedacted + Grounded" } },
    ].map((n) => ({
      ...n,
      style: {
        background: n.id === selectedId ? "var(--accent)" : "var(--card)",
        color: "var(--foreground)",
        border: n.id === selectedId ? "2px solid var(--primary)" : "1px solid var(--border)",
        borderRadius: "10px",
        padding: "10px 12px",
        fontSize: "12px",
        fontWeight: 600,
        whiteSpace: "pre-line",
        textAlign: "center",
        width: 185,
      },
    })),
    [selectedId]
  );

  const rfEdges = useMemo(
    () => [
      { id: "e-ext-gw", source: "external", target: "gateway", label: "Ingress", animated: selectedId === "external" || selectedId === "gateway" },
      { id: "e-gw-prot", source: "gateway", target: "protected", label: "Filtered", animated: selectedId === "gateway" || selectedId === "protected" },
      { id: "e-ctrl-gw", source: "control", target: "gateway", label: "Signed Sync", animated: selectedId === "control" || selectedId === "gateway" },
      { id: "e-gw-ml", source: "gateway", target: "ml", label: "Flows", animated: selectedId === "ml" },
      { id: "e-ml-llm", source: "ml", target: "llm", label: "Alerts", animated: selectedId === "ml" || selectedId === "llm" },
      { id: "e-llm-ctrl", source: "llm", target: "control", label: "Draft Rec", animated: selectedId === "llm" || selectedId === "control" },
    ],
    [selectedId]
  );

  function advanceWalkthrough() {
    const next = (walkIdx + 1) % FLOW_WALKTHROUGH.length;
    setWalkIdx(next);
    setSelectedId(FLOW_WALKTHROUGH[next].node);
  }

  const currentStep = FLOW_WALKTHROUGH[walkIdx];

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="status-row" style={{ background: "var(--card)" }}>
        <div style={{ fontSize: 12.5 }}>
          <strong>{currentStep.step}:</strong>{" "}
          <span className="muted">{currentStep.desc}</span>
        </div>
        <button type="button" className="btn" onClick={advanceWalkthrough}>
          <Play size={13} /> Next Flow Step
        </button>
      </div>

      <div className="graph-shell">
        <div className="graph-canvas" style={{ height: 390, padding: 0, overflow: "hidden" }}>
          <ReactFlow
            nodes={rfNodes}
            edges={rfEdges}
            fitView
            onNodeClick={(_evt, node) => setSelectedId(node.id)}
          >
            <Background gap={20} size={1} />
            <MiniMap style={{ background: "var(--card)", border: "1px solid var(--border)" }} />
            <Controls />
          </ReactFlow>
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
    </div>
  );
}
