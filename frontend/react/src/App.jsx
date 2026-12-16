import { useEffect, useState } from "react";
import { apiRequest } from "./api.js";

const MODULES = [
  { id: "command", label: "Command Center" },
  { id: "topology", label: "Network Topology" },
  { id: "nodes", label: "Gateway Nodes" },
  { id: "networks", label: "Protected Networks" },
  { id: "events", label: "Network Events" },
  { id: "incidents", label: "Security Incidents" },
  { id: "predictions", label: "AI Predictions" },
  { id: "intel", label: "Threat Intelligence" },
  { id: "analyst", label: "LLM Incident Analyst" },
  { id: "policies", label: "Policies & Approvals" },
  { id: "models", label: "Model Registry" },
  { id: "audit", label: "Audit Logs" },
  { id: "reports", label: "Reports & Exports" },
];

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("ngfw_token") || "");
  const [user, setUser] = useState(null);
  const [email, setEmail] = useState("secops@ai-ngfw.lab");
  const [password, setPassword] = useState("AiNgfwLab2026!");
  const [tab, setTab] = useState("command");
  const [error, setError] = useState("");
  const [data, setData] = useState({
    overview: null,
    nodes: [],
    networks: [],
    events: [],
    incidents: [],
    predictions: [],
    intel: [],
    policies: [],
    models: [],
    audit: [],
  });
  const [analystResult, setAnalystResult] = useState(null);
  const [newNodeName, setNewNodeName] = useState("");
  const [newPolicyVersion, setNewPolicyVersion] = useState("0.7.1");

  const canEnforce = user && (user.role === "admin" || user.role === "secops");

  async function loadAll(activeToken) {
    try {
      setError("");
      const [me, overview, nodes, networks, events, incidents, predictions, intel, policies, models, audit] =
        await Promise.all([
          apiRequest("/api/v1/auth/me", { token: activeToken }),
          apiRequest("/api/v1/overview", { token: activeToken }),
          apiRequest("/api/v1/nodes", { token: activeToken }),
          apiRequest("/api/v1/networks", { token: activeToken }),
          apiRequest("/api/v1/events", { token: activeToken }),
          apiRequest("/api/v1/incidents", { token: activeToken }),
          apiRequest("/api/v1/predictions", { token: activeToken }),
          apiRequest("/api/v1/threat-intel", { token: activeToken }),
          apiRequest("/api/v1/policies", { token: activeToken }),
          apiRequest("/api/v1/models", { token: activeToken }),
          apiRequest("/api/v1/audit-logs", { token: activeToken }),
        ]);
      setUser(me);
      setData({
        overview,
        nodes: nodes.nodes || [],
        networks: networks.networks || [],
        events: events.events || [],
        incidents: incidents.incidents || [],
        predictions: predictions.predictions || [],
        intel: intel.indicators || [],
        policies: policies.policies || [],
        models: models.models || [],
        audit: audit.audit_logs || [],
      });
    } catch (err) {
      setError(err.message);
      if (String(err.message).includes("401")) {
        localStorage.removeItem("ngfw_token");
        setToken("");
        setUser(null);
      }
    }
  }

  useEffect(() => {
    if (token) loadAll(token);
  }, [token]);

  async function handleLogin(e) {
    e.preventDefault();
    try {
      setError("");
      const res = await apiRequest("/api/v1/auth/login", {
        method: "POST",
        body: { email, password },
      });
      localStorage.setItem("ngfw_token", res.token);
      setToken(res.token);
      setUser(res.user);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleLogout() {
    try {
      await apiRequest("/api/v1/auth/logout", { method: "POST", token });
    } catch { /* ignore */ }
    localStorage.removeItem("ngfw_token");
    setToken("");
    setUser(null);
  }

  async function handlePolicyAction(id, action) {
    try {
      await apiRequest(`/api/v1/policies/${id}/${action}`, { method: "POST", token });
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleCreatePolicy(e) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/policies", {
        method: "POST",
        token,
        body: {
          policy_id: "lab-policy",
          version: newPolicyVersion,
          description: "Dashboard drafted deterministic policy",
          rules: [
            {
              rule_id: "allow-http-80",
              action: "accept",
              protocol: "tcp",
              src_cidr: "172.28.10.0/24",
              dst_cidr: "172.28.20.0/24",
              dst_port: 80,
            },
          ],
        },
      });
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleRegisterNode(e) {
    e.preventDefault();
    if (!newNodeName.trim()) return;
    try {
      await apiRequest("/api/v1/nodes/register", {
        method: "POST",
        token,
        body: { name: newNodeName.trim(), hostname: `${newNodeName.trim()}.local`, region: "local-lab" },
      });
      setNewNodeName("");
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleRunPredict() {
    try {
      await apiRequest("/api/v1/ai/predict", {
        method: "POST",
        token,
        body: { flow_id: `flow_${Date.now().toString().slice(-5)}`, failed_conn_ratio: 0.9, conn_freq_window: 160, dst_port: 8080, protocol: "tcp" },
      });
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleRunAnalyze(incidentKey) {
    try {
      const res = await apiRequest("/api/v1/ai/analyze", {
        method: "POST",
        token,
        body: { incident_id: incidentKey },
      });
      setAnalystResult(res);
      setTab("analyst");
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleExport() {
    try {
      const report = await apiRequest("/api/v1/reports/export", { token });
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "ai-ngfw-report.json";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    }
  }

  if (!token) {
    return (
      <div className="login-box">
        <h2 style={{ marginTop: 0 }}>AI-NGFW Control Plane</h2>
        <p className="muted">Sign in with your operator account (SecOps or Viewer).</p>
        {error && <div className="error-banner">{error}</div>}
        <form onSubmit={handleLogin} style={{ display: "grid", gap: 10 }}>
          <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" />
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password" />
          <button className="btn" type="submit">Sign In</button>
        </form>
      </div>
    );
  }

  const counts = data.overview?.counts || {};

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          AI-NGFW <small>Hybrid Control Plane v0.7</small>
        </div>
        {MODULES.map((m) => (
          <button key={m.id} className={`nav-btn ${tab === m.id ? "active" : ""}`} onClick={() => setTab(m.id)}>
            {m.label}
          </button>
        ))}
      </aside>

      <main className="main">
        <div className="topbar">
          <div>
            <h2 style={{ margin: 0 }}>{MODULES.find((m) => m.id === tab)?.label}</h2>
            <span className="muted">
              Signed in as {user?.email} (<span className="badge">{user?.role}</span>)
            </span>
          </div>
          <div className="row">
            <button className="btn secondary" onClick={() => loadAll(token)}>Refresh</button>
            <button className="btn secondary" onClick={handleLogout}>Sign Out</button>
          </div>
        </div>

        {error && <div className="error-banner">{error}</div>}

        {tab === "command" && (
          <>
            <div className="grid-4">
              <div className="card"><div className="muted">Gateways Online</div><div className="metric-val">{counts.nodes_online ?? 0}</div></div>
              <div className="card"><div className="muted">Security Events</div><div className="metric-val">{counts.events_total ?? 0}</div></div>
              <div className="card"><div className="muted">Open Incidents</div><div className="metric-val">{counts.open_incidents ?? 0}</div></div>
              <div className="card"><div className="muted">Response Level</div><div className="metric-val">Level {data.overview?.graduated_response_level ?? 0}</div></div>
            </div>
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Enforced Baseline Policy</h3>
              <p className="muted">Gateways enforce their local signed ruleset independently of AI/control-plane availability.</p>
              <code>{data.overview?.active_policy ? `${data.overview.active_policy.policy_id} v${data.overview.active_policy.version}` : "None deployed"}</code>
            </div>
          </>
        )}

        {tab === "topology" && (
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Three-Plane Architecture</h3>
            <pre>{`Untrusted Segment (172.28.10.0/24)
   │
   ▼
AI-NGFW Gateway (nftables + Suricata + Zeek)
   ├──► Protected Subnet (172.28.20.0/24)
   └──► Control & Intelligence Plane (Laravel API -> FastAPI ML + LLM Analyst)`}</pre>
          </div>
        )}

        {tab === "nodes" && (
          <div className="card">
            {canEnforce && (
              <form className="row" style={{ marginBottom: 14 }} onSubmit={handleRegisterNode}>
                <input value={newNodeName} onChange={(e) => setNewNodeName(e.target.value)} placeholder="New gateway name (e.g. gw-cloud-01)" />
                <button className="btn" type="submit">Register Gateway</button>
              </form>
            )}
            <table>
              <thead><tr><th>Name</th><th>Hostname</th><th>Region</th><th>Status</th><th>Enforced Policy</th><th>Last Heartbeat</th></tr></thead>
              <tbody>
                {data.nodes.map((n) => (
                  <tr key={n.id}>
                    <td>{n.name}</td><td>{n.hostname}</td><td>{n.region}</td>
                    <td><span className="badge good">{n.status}</span></td>
                    <td>{n.enforced_policy_version}</td><td>{n.last_heartbeat_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "networks" && (
          <div className="card">
            <table>
              <thead><tr><th>Name</th><th>CIDR</th><th>Zone</th></tr></thead>
              <tbody>
                {data.networks.map((net) => (
                  <tr key={net.id}><td>{net.name}</td><td><code>{net.cidr}</code></td><td><span className="badge">{net.zone}</span></td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "events" && (
          <div className="card">
            <table>
              <thead><tr><th>Sensor</th><th>Type</th><th>Severity</th><th>Source</th><th>Destination</th><th>Signature</th></tr></thead>
              <tbody>
                {data.events.map((ev) => (
                  <tr key={ev.event_id}>
                    <td>{ev.source_sensor}</td><td>{ev.event_type}</td><td>{ev.severity}</td>
                    <td>{ev.src_ip}:{ev.src_port ?? "-"}</td><td>{ev.dst_ip}:{ev.dst_port ?? "-"}</td>
                    <td>{ev.signature || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "incidents" && (
          <div className="card">
            <table>
              <thead><tr><th>Key</th><th>Title</th><th>Severity</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                {data.incidents.map((inc) => (
                  <tr key={inc.id}>
                    <td><code>{inc.incident_key}</code></td><td>{inc.title}</td>
                    <td><span className="badge warn">{inc.severity}</span></td><td>{inc.status}</td>
                    <td><button className="btn" onClick={() => handleRunAnalyze(inc.incident_key)}>Analyze with LLM</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "predictions" && (
          <div className="card">
            <div className="row" style={{ marginBottom: 12 }}>
              <button className="btn" onClick={handleRunPredict}>Test Anomaly Prediction</button>
              <span className="muted">Note: Uncalibrated anomaly scores keep confidence=null.</span>
            </div>
            <table>
              <thead><tr><th>Flow ID</th><th>Model</th><th>Score</th><th>Classification</th><th>Confidence</th><th>Action</th></tr></thead>
              <tbody>
                {data.predictions.map((p) => (
                  <tr key={p.id}>
                    <td><code>{p.flow_id}</code></td><td>{p.model} ({p.model_version})</td>
                    <td>{p.anomaly_score}</td><td><span className={`badge ${p.classification === "suspicious" ? "bad" : "good"}`}>{p.classification}</span></td>
                    <td>{p.confidence ?? "null"}</td><td>{p.action}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "intel" && (
          <div className="card">
            <table>
              <thead><tr><th>Indicator</th><th>Type</th><th>Source</th><th>Severity</th></tr></thead>
              <tbody>
                {data.intel.map((i) => (
                  <tr key={i.id}><td><code>{i.indicator}</code></td><td>{i.indicator_type}</td><td>{i.source}</td><td>{i.severity}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "analyst" && (
          <div className="card">
            <p className="muted">LLM Analyst outputs are evidence-grounded and require human approval before enforcement.</p>
            <pre>{JSON.stringify(analystResult || data.incidents.find((i) => i.llm_report)?.llm_report || { note: "Select an incident and click Analyze with LLM." }, null, 2)}</pre>
          </div>
        )}

        {tab === "policies" && (
          <div className="card">
            {canEnforce && (
              <form className="row" style={{ marginBottom: 14 }} onSubmit={handleCreatePolicy}>
                <input value={newPolicyVersion} onChange={(e) => setNewPolicyVersion(e.target.value)} placeholder="Version" />
                <button className="btn" type="submit">Draft Candidate Policy</button>
              </form>
            )}
            <table>
              <thead><tr><th>Policy</th><th>Version</th><th>Status</th><th>SHA-256</th><th>Actions</th></tr></thead>
              <tbody>
                {data.policies.map((pol) => (
                  <tr key={pol.id}>
                    <td>{pol.policy_id}</td><td>{pol.version}</td>
                    <td><span className={`badge ${pol.status === "deployed" ? "good" : "warn"}`}>{pol.status}</span></td>
                    <td><code>{pol.signature_sha256 ? pol.signature_sha256.slice(0, 12) + "..." : "-"}</code></td>
                    <td className="row">
                      <button className="btn" disabled={!canEnforce || !["draft", "pending_approval"].includes(pol.status)} onClick={() => handlePolicyAction(pol.id, "approve")}>Approve</button>
                      <button className="btn" disabled={!canEnforce || pol.status !== "approved"} onClick={() => handlePolicyAction(pol.id, "deploy")}>Deploy</button>
                      <button className="btn danger" disabled={!canEnforce || pol.status !== "deployed"} onClick={() => handlePolicyAction(pol.id, "rollback")}>Rollback</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "models" && (
          <div className="card">
            <table>
              <thead><tr><th>Model</th><th>Version</th><th>Verified</th><th>Status</th><th>Metrics</th></tr></thead>
              <tbody>
                {data.models.map((m) => (
                  <tr key={m.id}>
                    <td>{m.name}</td><td>{m.version}</td>
                    <td><span className="badge good">{m.signature_verified ? "HMAC Verified" : "Unverified"}</span></td>
                    <td>{m.status}</td><td><code>{JSON.stringify(m.metrics)}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "audit" && (
          <div className="card">
            <table>
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
              <tbody>
                {data.audit.map((a) => (
                  <tr key={a.id}>
                    <td>{a.created_at}</td><td>{a.actor_type}:{a.actor_id}</td><td><code>{a.action}</code></td>
                    <td>{a.target_type}:{a.target_id}</td><td><code>{JSON.stringify(a.details)}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "reports" && (
          <div className="card">
            <p className="muted">Export incidents, policy lifecycle history, and verified model metadata as JSON.</p>
            <button className="btn" onClick={handleExport}>Download JSON Report</button>
          </div>
        )}
      </main>
    </div>
  );
}

