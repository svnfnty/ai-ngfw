import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bot,
  BrainCircuit,
  Download,
  Network,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiRequest } from "./api.js";
import ApprovalFocusPanel from "./components/ApprovalFocusPanel.jsx";
import ChangePasswordDialog from "./components/ChangePasswordDialog.jsx";
import EventDrawer from "./components/EventDrawer.jsx";
import Sidebar, { flatNavItems } from "./components/Sidebar.jsx";
import TelemetryChart from "./components/TelemetryChart.jsx";
import Topbar from "./components/Topbar.jsx";
import TopologyGraph from "./components/TopologyGraph.jsx";
import { applyPreferencesToDom, loadPreferences, PREFERENCE_DEFAULTS, savePreferences } from "./preferences.js";

const PAGE_DESCRIPTIONS = {
  command: "Overview of active gateways, telemetry ingestion, open incidents, and pending policy approvals.",
  topology: "Interactive Three-Plane Architecture graph. Click any node to inspect its trust boundary, enforced controls, and network role.",
  nodes: "Registered data-plane gateways enforcing signed nftables rulesets and reporting periodic heartbeats.",
  networks: "Network segments routed through AI-NGFW gateways (untrusted ingress vs protected application subnets).",
  events: "Normalized Suricata, Zeek, and gateway telemetry. Filter with dropdowns and click any row to inspect metadata.",
  incidents: "Correlated multi-sensor alerts grouped into investigable security incidents. Trigger the constrained LLM analyst from any incident.",
  intel: "Watchlisted IPs, domains, and User-Agents used to enrich network telemetry.",
  predictions: "Test and review ML anomaly scores from Isolation Forest. Uncalibrated anomaly scores intentionally report confidence=null.",
  analyst: "Constrained LLM security analyst reports. Telemetry is secret-redacted and wrapped in <untrusted_network_evidence> delimiters.",
  models: "HMAC-signed ML model registry tracking SHA-256 verification status and held-out benchmark metrics.",
  policies: "Human-in-the-loop approval gate. Draft rules, sign with SHA-256, deploy to gateways, or roll back to known-good.",
  audit: "Immutable audit trail recording logins, node registrations, AI calls, and policy lifecycle changes.",
  reports: "Export normalized incidents, policy history, and model verification metadata for research and compliance.",
};

const FLOW_PRESETS = {
  port_scan: {
    label: "Port Scan Burst (Suspicious)",
    payload: { duration_sec: 0.01, src_packets: 2, dst_packets: 0, src_bytes: 120, dst_bytes: 0, protocol: "tcp", dst_port: 44444, conn_freq_window: 180, failed_conn_ratio: 0.95 },
  },
  brute_force: {
    label: "SSH Brute Force (Suspicious)",
    payload: { duration_sec: 0.8, src_packets: 22, dst_packets: 14, src_bytes: 2400, dst_bytes: 1100, protocol: "tcp", dst_port: 22, conn_freq_window: 70, failed_conn_ratio: 0.82 },
  },
  dns_tunnel: {
    label: "DNS Tunneling Simulation (Suspicious)",
    payload: { duration_sec: 8.5, src_packets: 42, dst_packets: 42, src_bytes: 8400, dst_bytes: 9800, protocol: "udp", dst_port: 53, conn_freq_window: 40, failed_conn_ratio: 0.15 },
  },
  normal_https: {
    label: "Normal HTTPS Session (Benign)",
    payload: { duration_sec: 0.4, src_packets: 8, dst_packets: 10, src_bytes: 900, dst_bytes: 3400, protocol: "tcp", dst_port: 443, conn_freq_window: 2, failed_conn_ratio: 0.0 },
  },
};

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("ngfw_token") || "");
  const [prefs, setPrefs] = useState(() => loadPreferences());
  const [prefsOpen, setPrefsOpen] = useState(false);
  const [pwOpen, setPwOpen] = useState(false);
  const [user, setUser] = useState(null);
  const [demoAccount, setDemoAccount] = useState("secops");
  const [email, setEmail] = useState("secops@ai-ngfw.lab");
  const [password, setPassword] = useState("AiNgfwLab2026!");
  const [tab, setTab] = useState("command");
  const [selectedNode, setSelectedNode] = useState("all");
  const [sensorFilter, setSensorFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [searchText, setSearchText] = useState("");
  const [flowPresetKey, setFlowPresetKey] = useState("port_scan");
  const [flowDraft, setFlowDraft] = useState(FLOW_PRESETS.port_scan.payload);
  const [selectedIncidentKey, setSelectedIncidentKey] = useState("");
  const [drawerItem, setDrawerItem] = useState(null);
  const [analystResult, setAnalystResult] = useState(null);
  const [newNodeName, setNewNodeName] = useState("");
  const [newNodeHostname, setNewNodeHostname] = useState("");
  const [newNodeRegion, setNewNodeRegion] = useState("local-lab");
  const [registeredTokenBanner, setRegisteredTokenBanner] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const overviewCountsRef = useRef(null);
  const pollingBusyRef = useRef(false);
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

  useEffect(() => {
    applyPreferencesToDom(prefs);
    savePreferences(prefs);
  }, [prefs]);

  function updatePrefs(patch) {
    setPrefs((prev) => ({ ...prev, ...patch }));
  }

  function restoreDefaults() {
    setPrefs({ ...PREFERENCE_DEFAULTS });
  }

  const canEnforce = user && (user.role === "admin" || user.role === "secops");

  async function loadAll(activeToken, silent = false) {
    try {
      if (!silent) setLoading(true);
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
      const incList = incidents.incidents || [];
      if (!selectedIncidentKey && incList.length > 0) {
        setSelectedIncidentKey(incList[0].incident_key);
      }
      overviewCountsRef.current = overview?.counts || null;
      setData({
        overview,
        nodes: nodes.nodes || [],
        networks: networks.networks || [],
        events: events.events || [],
        incidents: incList,
        predictions: predictions.predictions || [],
        intel: intel.indicators || [],
        policies: policies.policies || [],
        models: models.models || [],
        audit: audit.audit_logs || [],
      });
    } catch (err) {
      setError(err.message);
      if (String(err.message).includes("401") || String(err.message).toLowerCase().includes("token")) {
        localStorage.removeItem("ngfw_token");
        setToken("");
        setUser(null);
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }

  async function refreshTelemetry(activeToken, latestOverview) {
    try {
      const [events, incidents, predictions, policies, audit] = await Promise.all([
        apiRequest("/api/v1/events", { token: activeToken }),
        apiRequest("/api/v1/incidents", { token: activeToken }),
        apiRequest("/api/v1/predictions", { token: activeToken }),
        apiRequest("/api/v1/policies", { token: activeToken }),
        apiRequest("/api/v1/audit-logs", { token: activeToken }),
      ]);
      const incList = incidents.incidents || [];
      overviewCountsRef.current = latestOverview?.counts || null;
      setData((prev) => ({
        ...prev,
        overview: latestOverview,
        events: events.events || [],
        incidents: incList,
        predictions: predictions.predictions || [],
        policies: policies.policies || [],
        audit: audit.audit_logs || [],
      }));
    } catch {
      // Ignore transient telemetry refresh errors
    }
  }

  useEffect(() => {
    if (token) loadAll(token);
  }, [token]);

  useEffect(() => {
    if (!token) return undefined;
    const timer = window.setInterval(async () => {
      if (pollingBusyRef.current) return;
      pollingBusyRef.current = true;
      try {
        const latest = await apiRequest("/api/v1/overview", { token });
        const prev = overviewCountsRef.current;
        const next = latest?.counts;
        if (
          next &&
          (!prev ||
            prev.events_total !== next.events_total ||
            prev.alerts_total !== next.alerts_total ||
            prev.open_incidents !== next.open_incidents ||
            prev.policies_total !== next.policies_total)
        ) {
          await refreshTelemetry(token, latest);
        }
      } catch {
        // Ignore transient poll errors while background telemetry syncs
      } finally {
        pollingBusyRef.current = false;
      }
    }, 6000);
    return () => window.clearInterval(timer);
  }, [token]);

  function handleDemoRoleChange(role) {
    setDemoAccount(role);
    if (role === "secops") {
      setEmail("secops@ai-ngfw.lab");
      setPassword("AiNgfwLab2026!");
    } else {
      setEmail("viewer@ai-ngfw.lab");
      setPassword("ViewerLab2026!");
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    try {
      setError("");
      const res = await apiRequest("/api/v1/auth/login", { method: "POST", body: { email, password } });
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
      setError("");
      await apiRequest(`/api/v1/policies/${id}/${action}`, { method: "POST", token });
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleCreatePolicy(payload) {
    try {
      setError("");
      await apiRequest("/api/v1/policies", { method: "POST", token, body: payload });
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleRegisterNode(e) {
    e.preventDefault();
    if (!newNodeName.trim()) return;
    try {
      setError("");
      const res = await apiRequest("/api/v1/nodes/register", {
        method: "POST",
        token,
        body: {
          name: newNodeName.trim(),
          hostname: newNodeHostname.trim() || `${newNodeName.trim()}.local`,
          region: newNodeRegion,
        },
      });
      setRegisteredTokenBanner(`Registered ${res.node.name} (ID ${res.node.id}). One-time gateway token: ${res.gateway_token}`);
      setNewNodeName("");
      setNewNodeHostname("");
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleRunPredict(e) {
    e.preventDefault();
    try {
      setError("");
      await apiRequest("/api/v1/ai/predict", {
        method: "POST",
        token,
        body: { flow_id: `flow_${Date.now().toString().slice(-5)}`, ...flowDraft },
      });
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleRunAnalyze(incidentKey) {
    if (!incidentKey) return;
    try {
      setError("");
      const res = await apiRequest("/api/v1/ai/analyze", {
        method: "POST",
        token,
        body: { incident_id: incidentKey },
      });
      setAnalystResult(res);
      setDrawerItem(null);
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
      <div className="login-shell">
        <div className="login-card">
          <div className="row" style={{ marginBottom: 14 }}>
            <div className="brand-badge"><Shield size={17} /></div>
            <div>
              <h2 style={{ margin: 0, fontSize: 18 }}>AI-NGFW Control Plane</h2>
              <div className="muted">Hybrid Firewall & AIDRE Console</div>
            </div>
          </div>
          {error && <div className="error-banner"><AlertTriangle size={15} /><span>{error}</span></div>}
          <form onSubmit={handleLogin} style={{ display: "grid", gap: 12 }}>
            <div className="field">
              <label>Quick Demo Account</label>
              <select className="select" value={demoAccount} onChange={(e) => handleDemoRoleChange(e.target.value)}>
                <option value="secops">SecOps Lead (Full Policy & Node Control)</option>
                <option value="viewer">Lab Viewer (Read-Only RBAC Demo)</option>
              </select>
            </div>
            <div className="field">
              <label>Email</label>
              <input className="input" value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div className="field">
              <label>Password</label>
              <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <button className="btn" type="submit" style={{ justifyContent: "center", padding: "9px 14px" }}>
              Sign In
            </button>
          </form>
        </div>
      </div>
    );
  }

  const allNav = flatNavItems();
  const activeNav = allNav.find((i) => i.id === tab) || allNav[0];
  const counts = data.overview?.counts || {};
  const pendingPolicies = data.policies.filter((p) => ["draft", "pending_approval", "approved"].includes(p.status));

  const suriCount = data.events.filter((e) => e.source_sensor === "suricata").length;
  const zeekCount = data.events.filter((e) => e.source_sensor === "zeek").length;
  const gwCount = data.events.filter((e) => e.source_sensor === "gateway").length;
  const evTotal = Math.max(1, suriCount + zeekCount + gwCount);

  const filteredEvents = data.events.filter((ev) => {
    if (sensorFilter !== "all" && ev.source_sensor !== sensorFilter) return false;
    if (severityFilter !== "all" && String(ev.severity) !== severityFilter) return false;
    if (searchText.trim()) {
      const q = searchText.toLowerCase();
      const hay = `${ev.event_id} ${ev.signature || ""} ${ev.src_ip || ""} ${ev.dst_ip || ""} ${ev.event_type}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const activeReport =
    analystResult?.report ||
    data.incidents.find((i) => i.incident_key === selectedIncidentKey)?.llm_report ||
    data.incidents.find((i) => i.llm_report)?.llm_report ||
    null;

  return (
    <div
      className={`sidebar-wrapper ${prefs.sidebarOpen ? "" : "collapsed"}`}
      data-collapsible={prefs.sidebarCollapsible}
    >
      <Sidebar
        activeTab={tab}
        onSelectTab={setTab}
        counts={counts}
        nodes={data.nodes}
        selectedNode={selectedNode}
        onSelectNode={setSelectedNode}
        user={user}
        themeMode={prefs.themeMode}
        onChangeThemeMode={(themeMode) => updatePrefs({ themeMode })}
        onOpenPreferences={() => setPrefsOpen(true)}
        onOpenChangePassword={() => setPwOpen(true)}
        onLogout={handleLogout}
      />

      <div className="sidebar-inset">
        <Topbar
          prefs={prefs}
          onUpdatePrefs={updatePrefs}
          onRestoreDefaults={restoreDefaults}
          prefsOpen={prefsOpen}
          onPrefsOpenChange={setPrefsOpen}
          onToggleSidebar={() => updatePrefs({ sidebarOpen: !prefs.sidebarOpen })}
          onNavigate={setTab}
          onRefresh={() => loadAll(token)}
          loading={loading}
          incidents={data.incidents}
          policies={data.policies}
          nodes={data.nodes}
        />

        <main className="main-container">
          <div className="page-head">
            <div>
              <h1>{activeNav.label}</h1>
              <p>{PAGE_DESCRIPTIONS[tab]}</p>
            </div>
            <span className="badge">{activeNav.groupTitle}</span>
          </div>

          {error && <div className="error-banner"><AlertTriangle size={15} /><span>{error}</span></div>}

          {tab === "command" && (
            <>
              <div className="kpi-grid">
                <div className="card" style={{ marginBottom: 0, cursor: "pointer" }} onClick={() => setTab("nodes")}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <span className="muted">Gateways Online</span>
                    <Server size={15} color="var(--muted-foreground)" />
                  </div>
                  <div className="kpi-val">{counts.nodes_online ?? 0}</div>
                  <span className="badge good"><span className="dot" /> Synced</span>
                </div>
                <div className="card" style={{ marginBottom: 0, cursor: "pointer" }} onClick={() => setTab("events")}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <span className="muted">Telemetry Events</span>
                    <Activity size={15} color="var(--muted-foreground)" />
                  </div>
                  <div className="kpi-val">{counts.events_total ?? 0}</div>
                  <span className="badge">Suricata + Zeek</span>
                </div>
                <div className="card" style={{ marginBottom: 0, cursor: "pointer" }} onClick={() => setTab("incidents")}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <span className="muted">Open Incidents</span>
                    <ShieldAlert size={15} color="var(--muted-foreground)" />
                  </div>
                  <div className="kpi-val">{counts.open_incidents ?? 0}</div>
                  <span className="badge warn">Correlated Alerts</span>
                </div>
                <div className="card" style={{ marginBottom: 0, cursor: "pointer" }} onClick={() => setTab("policies")}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <span className="muted">Graduated Risk State</span>
                    <ShieldCheck size={15} color="var(--muted-foreground)" />
                  </div>
                  <div className="kpi-val">Level {data.overview?.graduated_response_level ?? 0}</div>
                  <span className="badge primary">AIDRE Guard</span>
                </div>
              </div>

              <div className="card">
                <div className="card-header">
                  <h3 className="card-title"><Activity size={15} /> Telemetry & Detection Distribution</h3>
                  <span className="muted">Normal vs Alerts / Suspicious across sensors and ML engine</span>
                </div>
                <TelemetryChart events={data.events} predictions={data.predictions} />
              </div>

              <div className="grid-3">
                {/* Sensor Breakdown Card */}
                <div className="card" style={{ marginBottom: 0 }}>
                  <div className="card-header">
                    <h3 className="card-title"><Network size={15} /> Sensor Breakdown</h3>
                    <span className="muted">{data.events.length} events</span>
                  </div>
                  <div className="seg-bar">
                    <div style={{ width: `${(suriCount / evTotal) * 100}%`, background: "#3b82f6" }} />
                    <div style={{ width: `${(zeekCount / evTotal) * 100}%`, background: "#8b5cf6" }} />
                    <div style={{ width: `${(gwCount / evTotal) * 100}%`, background: "#10b981" }} />
                  </div>
                  <div style={{ display: "grid", gap: 8, fontSize: 12.5 }}>
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <span className="row"><span className="dot" style={{ color: "#3b82f6" }} /> Suricata IDS/IPS</span>
                      <strong className="mono">{suriCount}</strong>
                    </div>
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <span className="row"><span className="dot" style={{ color: "#8b5cf6" }} /> Zeek Telemetry</span>
                      <strong className="mono">{zeekCount}</strong>
                    </div>
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <span className="row"><span className="dot" style={{ color: "#10b981" }} /> Gateway Agent</span>
                      <strong className="mono">{gwCount}</strong>
                    </div>
                  </div>
                </div>

                {/* Live Telemetry Feed Card */}
                <div className="card" style={{ marginBottom: 0 }}>
                  <div className="card-header">
                    <h3 className="card-title"><Activity size={15} /> Live Telemetry Feed</h3>
                    <button type="button" className="btn secondary" style={{ padding: "3px 8px", fontSize: 11 }} onClick={() => setTab("events")}>
                      View all
                    </button>
                  </div>
                  <div style={{ display: "grid", gap: 7 }}>
                    {data.events.slice(0, 5).map((ev) => (
                      <div key={ev.event_id} className="feed-row" onClick={() => setDrawerItem(ev)}>
                        <span className="badge primary" style={{ fontSize: 10, padding: "1px 6px" }}>{ev.source_sensor}</span>
                        <span className="mono muted" style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {ev.src_ip || "-"} {"->"} {ev.dst_ip || "-"}:{ev.dst_port ?? "-"}
                        </span>
                        <span className={`badge ${ev.severity >= 3 ? "bad" : "good"}`} style={{ fontSize: 10, padding: "1px 6px" }}>
                          S{ev.severity}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* System Status & Pending Approvals Card */}
                <div className="card" style={{ marginBottom: 0 }}>
                  <div className="card-header">
                    <h3 className="card-title"><ShieldCheck size={15} /> System Status</h3>
                  </div>
                  <div style={{ display: "grid", gap: 8 }}>
                    <div className="status-row">
                      <span className="muted">Active Policy</span>
                      <code className="mono" style={{ fontSize: 12 }}>
                        {data.overview?.active_policy
                          ? `${data.overview.active_policy.policy_id} v${data.overview.active_policy.version}`
                          : "baseline"}
                      </code>
                    </div>
                    <div className="status-row">
                      <span className="muted">ML Registry</span>
                      <span className="badge good">HMAC Verified</span>
                    </div>
                    <div className="status-row">
                      <span className="muted">LLM Analyst</span>
                      <span className="badge primary">Delimited + Redacted</span>
                    </div>
                    <div className="status-row">
                      <span className="muted">Protected Web App</span>
                      <a href="http://127.0.0.1:8090" target="_blank" rel="noreferrer" className="badge primary" style={{ textDecoration: "none" }}>
                        :8090 Demo Target
                      </a>
                    </div>
                  </div>

                  <div style={{ marginTop: 12 }}>
                    <div className="muted" style={{ fontSize: 11.5, fontWeight: 600, marginBottom: 6 }}>
                      Pending Policy Approvals ({pendingPolicies.length})
                    </div>
                    {pendingPolicies.length > 0 ? (
                      <div style={{ display: "grid", gap: 6 }}>
                        {pendingPolicies.slice(0, 3).map((p) => (
                          <div
                            key={p.id}
                            className="feed-row"
                            style={{ borderColor: "rgba(245, 158, 11, 0.35)" }}
                            onClick={() => setTab("policies")}
                          >
                            <span><strong>{p.policy_id}</strong> v{p.version}</span>
                            <span className="row" style={{ gap: 4 }}>
                              <span className="badge warn" style={{ fontSize: 10 }}>{p.status}</span>
                              <ArrowUpRight size={13} />
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="status-row" style={{ justifyContent: "center" }}>
                        <span className="muted">No pending policy approvals</span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {tab === "topology" && <TopologyGraph nodes={data.nodes} activePolicy={data.overview?.active_policy} />}

          {tab === "nodes" && (
            <>
              {registeredTokenBanner && (
                <div className="card" style={{ borderLeft: "3px solid var(--good)" }}>
                  <code className="mono">{registeredTokenBanner}</code>
                </div>
              )}
              {canEnforce && (
                <div className="card">
                  <div className="card-header"><h3 className="card-title">Register Remote Gateway Node</h3></div>
                  <form className="form-grid" onSubmit={handleRegisterNode}>
                    <div className="field">
                      <label>Gateway Name</label>
                      <input className="input" value={newNodeName} onChange={(e) => setNewNodeName(e.target.value)} placeholder="e.g. gw-cloud-01" required />
                    </div>
                    <div className="field">
                      <label>Hostname</label>
                      <input className="input" value={newNodeHostname} onChange={(e) => setNewNodeHostname(e.target.value)} placeholder="gw-cloud-01.internal" />
                    </div>
                    <div className="field">
                      <label>Deployment Region</label>
                      <select className="select" value={newNodeRegion} onChange={(e) => setNewNodeRegion(e.target.value)}>
                        <option value="local-lab">local-lab (Docker / WSL2)</option>
                        <option value="ap-southeast-1">AWS ap-southeast-1</option>
                        <option value="us-east-1">AWS us-east-1</option>
                      </select>
                    </div>
                    <button className="btn" type="submit">Register & Issue Token</button>
                  </form>
                </div>
              )}
              <div className="card">
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Name</th><th>Hostname</th><th>Region</th><th>Status</th><th>Enforced Policy</th><th>Last Heartbeat</th></tr></thead>
                    <tbody>
                      {data.nodes.map((n) => (
                        <tr key={n.id}>
                          <td><strong>{n.name}</strong></td>
                          <td className="mono">{n.hostname}</td>
                          <td>{n.region}</td>
                          <td><span className="badge good"><span className="dot" /> {n.status}</span></td>
                          <td className="mono">v{n.enforced_policy_version}</td>
                          <td className="muted">{n.last_heartbeat_at}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {tab === "networks" && (
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Segment Name</th><th>CIDR</th><th>Trust Zone</th></tr></thead>
                  <tbody>
                    {data.networks.map((net) => (
                      <tr key={net.id}>
                        <td><strong>{net.name}</strong></td>
                        <td><code className="mono">{net.cidr}</code></td>
                        <td><span className={`badge ${net.zone === "protected" ? "good" : "warn"}`}>{net.zone}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "events" && (
            <div className="card">
              <div className="row" style={{ marginBottom: 14 }}>
                <div className="field" style={{ minWidth: 170 }}>
                  <label>Filter by Sensor</label>
                  <select className="select" value={sensorFilter} onChange={(e) => setSensorFilter(e.target.value)}>
                    <option value="all">All Sensors</option>
                    <option value="suricata">Suricata IDS/IPS</option>
                    <option value="zeek">Zeek Telemetry</option>
                    <option value="gateway">Gateway Agent</option>
                  </select>
                </div>
                <div className="field" style={{ minWidth: 160 }}>
                  <label>Minimum Severity</label>
                  <select className="select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                    <option value="all">All Severities</option>
                    <option value="3">Severity 3 (High)</option>
                    <option value="2">Severity 2 (Medium)</option>
                    <option value="1">Severity 1 (Info)</option>
                  </select>
                </div>
                <div className="field" style={{ flex: 1, minWidth: 220 }}>
                  <label>Search IPs / Signature</label>
                  <div className="row">
                    <Search size={14} color="var(--muted-foreground)" />
                    <input className="input" style={{ flex: 1 }} value={searchText} onChange={(e) => setSearchText(e.target.value)} placeholder="Filter by IP, event_type, or signature..." />
                  </div>
                </div>
              </div>

              <div className="table-wrap">
                <table>
                  <thead><tr><th>Sensor</th><th>Type</th><th>Severity</th><th>Source</th><th>Destination</th><th>Signature</th></tr></thead>
                  <tbody>
                    {filteredEvents.map((ev) => (
                      <tr key={ev.event_id} className="clickable" onClick={() => setDrawerItem(ev)}>
                        <td><span className="badge primary">{ev.source_sensor}</span></td>
                        <td className="mono">{ev.event_type}</td>
                        <td><span className={`badge ${ev.severity >= 3 ? "bad" : ev.severity === 2 ? "warn" : "good"}`}>Sev {ev.severity}</span></td>
                        <td className="mono">{ev.src_ip}:{ev.src_port ?? "-"}</td>
                        <td className="mono">{ev.dst_ip}:{ev.dst_port ?? "-"}</td>
                        <td>{ev.signature || <span className="muted">Click to inspect</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "incidents" && (
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Incident Key</th><th>Title</th><th>Severity</th><th>Status</th><th>Action</th></tr></thead>
                  <tbody>
                    {data.incidents.map((inc) => (
                      <tr key={inc.id} className="clickable" onClick={() => setDrawerItem(inc)}>
                        <td><code className="mono">{inc.incident_key}</code></td>
                        <td><strong>{inc.title}</strong></td>
                        <td><span className={`badge ${inc.severity === "high" ? "bad" : "warn"}`}>{inc.severity}</span></td>
                        <td><span className="badge">{inc.status}</span></td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <button type="button" className="btn" onClick={() => handleRunAnalyze(inc.incident_key)}>
                            <Bot size={14} /> Analyze with LLM
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "intel" && (
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Indicator</th><th>Type</th><th>Source</th><th>Severity</th></tr></thead>
                  <tbody>
                    {data.intel.map((i) => (
                      <tr key={i.id}>
                        <td><code className="mono">{i.indicator}</code></td>
                        <td><span className="badge">{i.indicator_type}</span></td>
                        <td>{i.source}</td>
                        <td><span className="badge warn">{i.severity}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "predictions" && (
            <>
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title"><BrainCircuit size={16} /> Live Flow Anomaly Simulator</h3>
                  <span className="muted">Calls FastAPI /predict via Laravel</span>
                </div>
                <form onSubmit={handleRunPredict} className="form-grid">
                  <div className="field" style={{ gridColumn: "span 2" }}>
                    <label>Traffic Scenario Preset</label>
                    <select
                      className="select"
                      value={flowPresetKey}
                      onChange={(e) => {
                        const k = e.target.value;
                        setFlowPresetKey(k);
                        setFlowDraft(FLOW_PRESETS[k].payload);
                      }}
                    >
                      {Object.entries(FLOW_PRESETS).map(([k, v]) => (
                        <option key={k} value={k}>{v.label}</option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label>Protocol</label>
                    <select className="select" value={flowDraft.protocol} onChange={(e) => setFlowDraft({ ...flowDraft, protocol: e.target.value })}>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                      <option value="icmp">ICMP</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>Dest Port</label>
                    <input className="input" type="number" value={flowDraft.dst_port} onChange={(e) => setFlowDraft({ ...flowDraft, dst_port: Number(e.target.value) })} />
                  </div>
                  <div className="field">
                    <label>Conn Freq / Window</label>
                    <input className="input" type="number" value={flowDraft.conn_freq_window} onChange={(e) => setFlowDraft({ ...flowDraft, conn_freq_window: Number(e.target.value) })} />
                  </div>
                  <div className="field">
                    <label>Failed Conn Ratio (0–1)</label>
                    <input className="input" type="number" step="0.05" min="0" max="1" value={flowDraft.failed_conn_ratio} onChange={(e) => setFlowDraft({ ...flowDraft, failed_conn_ratio: Number(e.target.value) })} />
                  </div>
                  <button className="btn" type="submit">Score Flow</button>
                </form>
              </div>

              <div className="card">
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Flow ID</th><th>Model</th><th>Anomaly Score</th><th>Classification</th><th>Calibrated Confidence</th><th>Advisory Action</th></tr></thead>
                    <tbody>
                      {data.predictions.map((p) => (
                        <tr key={p.id}>
                          <td><code className="mono">{p.flow_id}</code></td>
                          <td>{p.model} <span className="muted">v{p.model_version}</span></td>
                          <td className="mono"><strong>{p.anomaly_score}</strong></td>
                          <td><span className={`badge ${p.classification === "suspicious" ? "bad" : "good"}`}>{p.classification}</span></td>
                          <td className="mono">{p.confidence ?? "null (uncalibrated)"}</td>
                          <td><span className="badge">{p.action}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {tab === "analyst" && (
            <>
              <div className="card">
                <div className="row">
                  <div className="field" style={{ flex: 1, minWidth: 220 }}>
                    <label>Select Incident to Analyze</label>
                    <select className="select" value={selectedIncidentKey} onChange={(e) => setSelectedIncidentKey(e.target.value)}>
                      {data.incidents.map((inc) => (
                        <option key={inc.id} value={inc.incident_key}>{inc.incident_key} — {inc.title}</option>
                      ))}
                    </select>
                  </div>
                  <button type="button" className="btn" style={{ alignSelf: "flex-end" }} onClick={() => handleRunAnalyze(selectedIncidentKey)}>
                    <Bot size={14} /> Run Evidence-Grounded Analysis
                  </button>
                </div>
              </div>

              {activeReport ? (
                <div className="card">
                  <div className="card-header">
                    <h3 className="card-title">Structured Incident Report ({activeReport.incident_id})</h3>
                    <div className="row">
                      <span className="badge warn">{activeReport.severity}</span>
                      <span className="badge">{activeReport.model_name}</span>
                      {activeReport.redaction_count !== undefined && (
                        <span className="badge good">Redacted Secrets: {activeReport.redaction_count}</span>
                      )}
                    </div>
                  </div>
                  <p style={{ lineHeight: 1.6, marginTop: 0 }}>{activeReport.summary}</p>
                  <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>Cited Evidence Event IDs</div>
                  <div className="row" style={{ marginBottom: 14 }}>
                    {(activeReport.correlated_event_ids || []).map((eid) => (
                      <code key={eid} className="badge primary mono">{eid}</code>
                    ))}
                  </div>
                  <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>Suggested Investigative Steps</div>
                  <ul style={{ marginTop: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.6 }}>
                    {(activeReport.investigative_steps || []).map((step, idx) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ul>
                  <div className="muted" style={{ fontSize: 12 }}>
                    <strong>Limitations:</strong> {activeReport.limitations}
                  </div>
                </div>
              ) : (
                <div className="card muted">Select an incident above and click "Run Evidence-Grounded Analysis".</div>
              )}
            </>
          )}

          {tab === "models" && (
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Model Name</th><th>Version</th><th>Integrity</th><th>Status</th><th>Held-Out Test Metrics</th></tr></thead>
                  <tbody>
                    {data.models.map((m) => (
                      <tr key={m.id}>
                        <td><strong>{m.name}</strong></td>
                        <td className="mono">{m.version}</td>
                        <td><span className="badge good">{m.signature_verified ? "HMAC-SHA256 Verified" : "Unverified"}</span></td>
                        <td><span className="badge primary">{m.status}</span></td>
                        <td><code className="mono">{JSON.stringify(m.metrics)}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "policies" && (
            <ApprovalFocusPanel
              policies={data.policies}
              canEnforce={canEnforce}
              onCreatePolicy={handleCreatePolicy}
              onPolicyAction={handlePolicyAction}
            />
          )}

          {tab === "audit" && (
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
                  <tbody>
                    {data.audit.map((a) => (
                      <tr key={a.id}>
                        <td className="muted">{a.created_at}</td>
                        <td><span className="badge">{a.actor_type}:{a.actor_id}</span></td>
                        <td><code className="mono">{a.action}</code></td>
                        <td className="mono">{a.target_type}:{a.target_id}</td>
                        <td><code className="mono">{JSON.stringify(a.details)}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "reports" && (
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Export Research & Compliance Bundle</h3>
              </div>
              <p className="muted">Downloads normalized incidents, firewall policy lifecycle records, and verified model registry metadata as JSON.</p>
              <button type="button" className="btn" onClick={handleExport}>
                <Download size={14} /> Download JSON Export
              </button>
            </div>
          )}
        </main>
      </div>

      <EventDrawer
        item={drawerItem}
        onClose={() => setDrawerItem(null)}
        onAnalyze={handleRunAnalyze}
      />
      <ChangePasswordDialog
        open={pwOpen}
        onClose={() => setPwOpen(false)}
        token={token}
      />
    </div>
  );
}
