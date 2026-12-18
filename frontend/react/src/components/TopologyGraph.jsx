import { useMemo, useState } from "react";
import { Background, Controls, MiniMap, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Play, ShieldCheck } from "lucide-react";

const NODE_META = {
  client: {
    label: "Browser / Client",
    sub: "Public HTTPS request",
    plane: "Request origin",
    details: "A visitor opens the public URL for the protected application. DNS should point that hostname to the AI-NGFW WAF entry point.",
    controls: ["HTTPS entry point", "No direct origin exposure when DNS and origin access are configured correctly"],
  },
  waf: {
    label: "AI-NGFW App WAF",
    sub: "Hosted HTTP(S) reverse proxy",
    plane: "Inline request path",
    details: "The WAF inspects each HTTP request before it reaches the configured upstream. Blocked requests receive a denial response; allowed requests are proxied to the origin.",
    controls: ["Request inspection and blocking", "Alert-mode telemetry for blocked or flagged traffic", "WAF rules make the allow/block decision"],
  },
  origin: {
    label: "Protected App Origin",
    sub: "Customer's HTTP(S) application",
    plane: "Protected application",
    details: "The origin is the actual web app configured as the WAF upstream. The WAF can be hosted separately; proxying an origin does not create a private subnet around it.",
    controls: ["Allowed requests are forwarded", "Keep the origin URL configured as the WAF upstream", "Restrict direct-origin access where the host supports it"],
  },
  api: {
    label: "Control Plane API",
    sub: "Laravel + PostgreSQL",
    plane: "Management and telemetry",
    details: "The WAF sends security events and selected flow data to the authenticated Laravel API. This service stores incidents and predictions and serves the dashboard; it is outside the app request path.",
    controls: ["Gateway-token authentication", "Event, prediction, and audit storage", "The control plane stays outside the WAF-to-origin request path"],
  },
  ml: {
    label: "ML Anomaly Engine",
    sub: "Optional private inference service",
    plane: "Advisory analytics",
    details: "The control plane sends selected WAF flows to the ML inference service. Scores help prioritize investigation; the model does not decide whether the WAF blocks a request.",
    controls: ["Alert-mode scores blocked or flagged flows", "Advisory output only", "Fallback scoring is shown when inference is unavailable"],
  },
  analyst: {
    label: "LLM Incident Analyst",
    sub: "Redacted incident evidence",
    plane: "Assisted investigation",
    details: "The analyst can summarize recorded evidence and draft an explanation. It is not an enforcement gateway and does not make the WAF's allow/block decision.",
    controls: ["Evidence is redacted and bounded", "Generated analysis is advisory", "No direct policy deployment"],
  },
  dashboard: {
    label: "Operator Dashboard",
    sub: "Events · incidents · predictions",
    plane: "Human review",
    details: "Operators review telemetry and ML results from the control plane. The dashboard is for visibility and administration; app traffic does not pass through it.",
    controls: ["Authenticated operator access", "Review and audit trail", "Separate from the public app request path"],
  },
};

const FLOW_WALKTHROUGH = [
  { node: "client", step: "1. Client request", desc: "A visitor opens the protected app's public HTTPS URL." },
  { node: "waf", step: "2. WAF inspection", desc: "AI-NGFW evaluates the HTTP request; blocked requests stop here and receive a denial response." },
  { node: "origin", step: "3. Protected origin", desc: "Only allowed requests are forwarded to the configured upstream app, wherever it is hosted." },
  { node: "api", step: "4. Security telemetry", desc: "The WAF reports events and selected flow data to the Laravel control plane outside the request path." },
  { node: "ml", step: "5. ML scoring", desc: "Selected flows receive advisory anomaly scores; the model does not block traffic." },
  { node: "analyst", step: "6. Incident analysis", desc: "The optional LLM analyst summarizes redacted evidence for investigation or a generated denial message." },
  { node: "dashboard", step: "7. Operator review", desc: "The dashboard presents recorded events, incidents, and predictions for a human operator." },
];

const SENSOR_PURPOSES = ["app_waf", "live_waf_sensor"];

export default function TopologyGraph({ nodes = [], activePolicy }) {
  const [selectedId, setSelectedId] = useState("waf");
  const [walkIdx, setWalkIdx] = useState(0);
  const selected = NODE_META[selectedId] || NODE_META.waf;

  const appWafSensorCount = nodes.filter((node) =>
    node.metadata && typeof node.metadata === "object" && SENSOR_PURPOSES.includes(node.metadata.purpose)
  ).length;
  const networkGatewayCount = Math.max(0, nodes.length - appWafSensorCount);

  const rfNodes = useMemo(
    () => [
      { id: "client", position: { x: 0, y: 95 }, data: { label: "Browser / Client\nHTTPS" } },
      { id: "waf", position: { x: 235, y: 95 }, data: { label: "AI-NGFW App WAF\nHosted HTTP(S) reverse proxy" } },
      { id: "origin", position: { x: 485, y: 95 }, data: { label: "Protected App Origin\nCustomer's web application" } },
      { id: "dashboard", position: { x: 0, y: 285 }, data: { label: "Operator Dashboard\nEvents / incidents / scores" } },
      { id: "api", position: { x: 235, y: 285 }, data: { label: "Control Plane API\nLaravel + PostgreSQL" } },
      { id: "ml", position: { x: 485, y: 245 }, data: { label: "ML Anomaly Engine\nAdvisory scoring" } },
      { id: "analyst", position: { x: 485, y: 350 }, data: { label: "LLM Incident Analyst\nRedacted evidence" } },
    ].map((node) => ({
      ...node,
      style: {
        background: node.id === selectedId ? "var(--accent)" : "var(--card)",
        color: "var(--foreground)",
        border: node.id === selectedId ? "2px solid var(--primary)" : "1px solid var(--border)",
        borderRadius: "10px",
        padding: "10px 12px",
        fontSize: "12px",
        fontWeight: 600,
        whiteSpace: "pre-line",
        textAlign: "center",
        width: 195,
      },
    })),
    [selectedId]
  );

  const rfEdges = useMemo(
    () => [
      { id: "e-client-waf", source: "client", target: "waf", label: "HTTPS request", animated: selectedId === "client" || selectedId === "waf" },
      { id: "e-waf-origin", source: "waf", target: "origin", label: "Allowed only", animated: selectedId === "waf" || selectedId === "origin" },
      { id: "e-waf-api", source: "waf", target: "api", label: "Events + selected flows", animated: selectedId === "api" },
      { id: "e-dashboard-api", source: "dashboard", target: "api", label: "Authenticated API", animated: selectedId === "dashboard" || selectedId === "api" },
      { id: "e-api-ml", source: "api", target: "ml", label: "Flow scoring", animated: selectedId === "ml" },
      { id: "e-api-analyst", source: "api", target: "analyst", label: "Incident evidence", animated: selectedId === "analyst" },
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
        <div className="graph-canvas" style={{ height: 440, padding: 0, overflow: "hidden" }}>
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
          <div className="muted" style={{ fontWeight: 600, marginBottom: 8 }}>Role and boundaries</div>
          <div style={{ display: "grid", gap: 6, marginBottom: 14 }}>
            {selected.controls.map((control) => (
              <div key={control} className="badge" style={{ justifyContent: "flex-start", borderRadius: 8, padding: "6px 10px" }}>
                <span className="dot" style={{ color: "var(--good)" }} />
                <span>{control}</span>
              </div>
            ))}
          </div>
          <div className="dropdown-divider" />
          <div className="muted" style={{ marginTop: 10 }}>
            App WAF telemetry sources: <strong>{appWafSensorCount}</strong> | Network policy gateways: <strong>{networkGatewayCount}</strong> | Control-plane policy:{" "}
            <code className="mono">{activePolicy ? `${activePolicy.policy_id} v${activePolicy.version}` : "none deployed"}</code>
          </div>
        </div>
      </div>
    </div>
  );
}
