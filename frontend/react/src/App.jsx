import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BrainCircuit,
  Download,
  Network,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { apiRequest } from "./api.js";
import ApprovalFocusPanel from "./components/ApprovalFocusPanel.jsx";
import ChangePasswordDialog from "./components/ChangePasswordDialog.jsx";
import EventDrawer from "./components/EventDrawer.jsx";
import PaginationBar from "./components/PaginationBar.jsx";
import Sidebar, { flatNavItems } from "./components/Sidebar.jsx";
import TelemetryChart from "./components/TelemetryChart.jsx";
import Topbar from "./components/Topbar.jsx";
import TopologyGraph from "./components/TopologyGraph.jsx";
import { applyPreferencesToDom, loadPreferences, PREFERENCE_DEFAULTS, savePreferences } from "./preferences.js";

const PAGE_DESCRIPTIONS = {
  command: "Overview of active gateways, telemetry ingestion, open incidents, and pending policy approvals.",
  topology: "The HTTP(S) protection path: client → AI-NGFW app WAF → protected app origin, with telemetry sent separately to the control plane and AI services.",
  nodes: "App WAF telemetry identities report web request events. Separate network gateway agents enforce signed network policies; a telemetry identity is not a host or an enforcement gateway.",
  networks: "Optional CIDR and trust-zone inventory for Layer-3 gateway deployments. The hosted reverse-proxy WAF protects an upstream app URL, not a subnet.",
  events: "Normalized App WAF events plus optional Suricata, Zeek, and gateway telemetry. Filter events and open a row to inspect its metadata.",
  incidents: "Correlated alerts grouped for investigation. Open an incident to review its evidence and run AI analysis.",
  intel: "Threat Intelligence: watchlisted IPs, domains, and User-Agents used to enrich network telemetry and prioritize alerts.",
  predictions: "Live ML anomaly scoring: in alerts mode, blocked or flagged App WAF requests and upstream errors are scored for review. Scores are advisory; allowed requests are scored only when telemetry mode is set to all.",
  models: "HMAC-signed ML model registry tracking SHA-256 verification status and held-out benchmark metrics.",
  policies: "Policies & Approvals: human-in-the-loop change gate. Draft firewall rules, approve & SHA-256 sign, deploy to gateways, or roll back to known-good.",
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

const LIST_RESOURCES = ["events", "incidents", "policies", "audit", "networks", "intel"];
const LIST_ENDPOINTS = {
  events: "/api/v1/events",
  incidents: "/api/v1/incidents",
  policies: "/api/v1/policies",
  audit: "/api/v1/audit-logs",
  networks: "/api/v1/networks",
  intel: "/api/v1/threat-intel",
};
const LIST_KEYS = {
  events: "events",
  incidents: "incidents",
  policies: "policies",
  audit: "audit_logs",
  networks: "networks",
  intel: "indicators",
};
const DEFAULT_LIST_PAGINATION = { page: 1, per_page: 25, total: 0, total_pages: 1 };
const EMPTY_EVENT_SUMMARY = {
  total: 0,
  by_sensor: {
    suricata: { total: 0, info: 0, alerts: 0 },
    zeek: { total: 0, info: 0, alerts: 0 },
    gateway: { total: 0, info: 0, alerts: 0 },
  },
};

function safeHttpUrl(value) {
  if (typeof value !== "string" || !value.trim()) return "";
  try {
    const url = new URL(value.trim());
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : "";
  } catch {
    return "";
  }
}

function nodeDisplayStatus(node) {
  if (!node.status || node.status === "registered") return "registered";
  if (node.status === "online" && node.created_at && node.last_heartbeat_at) {
    const registeredAt = Date.parse(node.created_at);
    const heartbeatAt = Date.parse(node.last_heartbeat_at);
    if (Number.isFinite(registeredAt) && Number.isFinite(heartbeatAt) && heartbeatAt <= registeredAt + 2000) {
      return "registered";
    }
  }
  return node.status;
}

const CONFIGURED_PROTECTED_APP = {
  name: import.meta.env.VITE_PROTECTED_APP_NAME?.trim() || "Protected application",
  url: safeHttpUrl(import.meta.env.VITE_PROTECTED_APP_URL),
  origin: safeHttpUrl(import.meta.env.VITE_PROTECTED_APP_ORIGIN),
};

function initialListPagination() {
  return Object.fromEntries(LIST_RESOURCES.map((r) => [r, { ...DEFAULT_LIST_PAGINATION }]));
}

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("ngfw_token") || "");
  const [prefs, setPrefs] = useState(() => loadPreferences());
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [prefsOpen, setPrefsOpen] = useState(false);
  const [pwOpen, setPwOpen] = useState(false);
  const [user, setUser] = useState(null);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [predictionPage, setPredictionPage] = useState(1);
  const [predictionPerPage, setPredictionPerPage] = useState(25);
  const [predictionPagination, setPredictionPagination] = useState({ page: 1, per_page: 25, total: 0, total_pages: 1 });
  const [predictionStats, setPredictionStats] = useState({
    live_total: 0,
    suspicious_live_total: 0,
    latest_live_score: null,
    benign_total: 0,
    suspicious_total: 0,
  });
  const [predictionLoading, setPredictionLoading] = useState(false);
  const [listPagination, setListPagination] = useState(initialListPagination);
  const [listBusy, setListBusy] = useState("");
  const [eventSummary, setEventSummary] = useState(EMPTY_EVENT_SUMMARY);
  const [policyStats, setPolicyStats] = useState({ total: 0, pending_total: 0 });
  const [tab, setTab] = useState("command");
  const [selectedNode, setSelectedNode] = useState("all");
  const [sensorFilter, setSensorFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [searchText, setSearchText] = useState("");
  const [flowPresetKey, setFlowPresetKey] = useState("port_scan");
  const [flowDraft, setFlowDraft] = useState(FLOW_PRESETS.port_scan.payload);
  const [drawerItem, setDrawerItem] = useState(null);
  const [analystLoading, setAnalystLoading] = useState(false);
  const [newNodeName, setNewNodeName] = useState("");
  const [newNodeHostname, setNewNodeHostname] = useState("");
  const [newNodeRegion, setNewNodeRegion] = useState("local-lab");
  const [registeredTokenBanner, setRegisteredTokenBanner] = useState("");
  const [nodeActionBanner, setNodeActionBanner] = useState("");
  const [deletingNodeId, setDeletingNodeId] = useState(null);
  const [newSubnetName, setNewSubnetName] = useState("");
  const [newSubnetCidr, setNewSubnetCidr] = useState("");
  const [newSubnetZone, setNewSubnetZone] = useState("protected");
  const [newSubnetNodeId, setNewSubnetNodeId] = useState("");
  const [subnetBanner, setSubnetBanner] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const overviewCountsRef = useRef(null);
  const pollingBusyRef = useRef(false);
  const predictionPageRef = useRef(1);
  const predictionPerPageRef = useRef(25);
  const listPaginationRef = useRef(initialListPagination());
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

  useEffect(() => {
    if (!mobileNavOpen) return undefined;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    function onKeyDown(event) {
      if (event.key === "Escape") setMobileNavOpen(false);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [mobileNavOpen]);

  useEffect(() => {
    const media = window.matchMedia("(max-width: 900px)");
    function onChange(event) {
      if (!event.matches) setMobileNavOpen(false);
    }
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  function updatePrefs(patch) {
    setPrefs((prev) => ({ ...prev, ...patch }));
  }

  function handleToggleSidebar() {
    if (window.matchMedia("(max-width: 900px)").matches) {
      setMobileNavOpen((open) => !open);
      return;
    }
    updatePrefs({ sidebarOpen: !prefs.sidebarOpen });
  }

  function restoreDefaults() {
    setPrefs({ ...PREFERENCE_DEFAULTS });
  }

  const canEnforce = user && (user.role === "admin" || user.role === "secops");

  function predictionsPath(page = predictionPageRef.current, perPage = predictionPerPageRef.current) {
    return `/api/v1/predictions?page=${page}&per_page=${perPage}`;
  }

  function applyPredictionsResponse(res) {
    const pagination = res.pagination || {
      page: 1,
      per_page: predictionPerPageRef.current,
      total: 0,
      total_pages: 1,
    };
    predictionPageRef.current = pagination.page;
    predictionPerPageRef.current = pagination.per_page;
    setPredictionPage(pagination.page);
    setPredictionPerPage(pagination.per_page);
    setPredictionPagination(pagination);
    setPredictionStats(res.stats || { live_total: 0, suspicious_live_total: 0, latest_live_score: null });
    return res.predictions || [];
  }

  async function loadPredictionPage(page, perPage) {
    setPredictionLoading(true);
    try {
      setError("");
      const res = await apiRequest(predictionsPath(page, perPage), { token });
      const rows = applyPredictionsResponse(res);
      setData((prev) => ({ ...prev, predictions: rows }));
    } catch (err) {
      setError(err.message);
    } finally {
      setPredictionLoading(false);
    }
  }

  async function handlePredictionPageChange(nextPage) {
    const totalPages = predictionPagination.total_pages || 1;
    const bounded = Math.max(1, Math.min(nextPage, totalPages));
    await loadPredictionPage(bounded, predictionPerPageRef.current);
  }

  async function handlePredictionPerPageChange(nextPerPage) {
    await loadPredictionPage(1, Number(nextPerPage));
  }

  function listQueryString(resource, page, perPage) {
    const params = new URLSearchParams();
    params.set("page", String(page));
    params.set("per_page", String(perPage));
    if (resource === "events") {
      if (sensorFilter !== "all") params.set("sensor", sensorFilter);
      if (severityFilter !== "all") params.set("severity_min", severityFilter);
      if (searchText.trim()) params.set("q", searchText.trim());
    }
    return params.toString();
  }

  function listUrl(resource, page, perPage) {
    const meta = listPaginationRef.current[resource] || DEFAULT_LIST_PAGINATION;
    const nextPage = page ?? meta.page;
    const nextPerPage = perPage ?? meta.per_page;
    return `${LIST_ENDPOINTS[resource]}?${listQueryString(resource, nextPage, nextPerPage)}`;
  }

  function applyListResponse(resource, res) {
    const pagination = res.pagination || {
      ...DEFAULT_LIST_PAGINATION,
      per_page: listPaginationRef.current[resource]?.per_page || 25,
    };
    listPaginationRef.current = { ...listPaginationRef.current, [resource]: pagination };
    setListPagination((prev) => ({ ...prev, [resource]: pagination }));
    if (resource === "events" && res.summary) {
      setEventSummary({
        total: res.summary.total ?? 0,
        by_sensor: { ...EMPTY_EVENT_SUMMARY.by_sensor, ...(res.summary.by_sensor || {}) },
      });
    }
    if (resource === "policies" && res.stats) {
      setPolicyStats({
        total: res.stats.total ?? 0,
        pending_total: res.stats.pending_total ?? 0,
      });
    }
    return res[LIST_KEYS[resource]] || [];
  }

  async function fetchList(resource, activeToken, page, perPage) {
    const res = await apiRequest(listUrl(resource, page, perPage), { token: activeToken });
    return { res, rows: applyListResponse(resource, res) };
  }

  async function handleListPageChange(resource, nextPage) {
    const meta = listPaginationRef.current[resource] || DEFAULT_LIST_PAGINATION;
    const bounded = Math.max(1, Math.min(nextPage, meta.total_pages || 1));
    setListBusy(resource);
    try {
      setError("");
      const { rows } = await fetchList(resource, token, bounded, meta.per_page);
      setData((prev) => ({ ...prev, [resource]: rows }));
    } catch (err) {
      setError(err.message);
    } finally {
      setListBusy("");
    }
  }

  async function handleListPerPageChange(resource, nextPerPage) {
    setListBusy(resource);
    try {
      setError("");
      const { rows } = await fetchList(resource, token, 1, Number(nextPerPage));
      setData((prev) => ({ ...prev, [resource]: rows }));
    } catch (err) {
      setError(err.message);
    } finally {
      setListBusy("");
    }
  }

  async function loadAll(activeToken, silent = false) {
    try {
      if (!silent) setLoading(true);
      setError("");
      const [me, overview, nodes, networks, events, incidents, predictions, intel, policies, models, audit] =
        await Promise.all([
          apiRequest("/api/v1/auth/me", { token: activeToken }),
          apiRequest("/api/v1/overview", { token: activeToken }),
          apiRequest("/api/v1/nodes", { token: activeToken }),
          apiRequest(listUrl("networks"), { token: activeToken }),
          apiRequest(listUrl("events"), { token: activeToken }),
          apiRequest(listUrl("incidents"), { token: activeToken }),
          apiRequest(predictionsPath(), { token: activeToken }),
          apiRequest(listUrl("intel"), { token: activeToken }),
          apiRequest(listUrl("policies"), { token: activeToken }),
          apiRequest("/api/v1/models", { token: activeToken }),
          apiRequest(listUrl("audit"), { token: activeToken }),
        ]);
      setUser(me);
      const networkRows = applyListResponse("networks", networks);
      const eventRows = applyListResponse("events", events);
      const incidentRows = applyListResponse("incidents", incidents);
      const predictionRows = applyPredictionsResponse(predictions);
      const intelRows = applyListResponse("intel", intel);
      const policyRows = applyListResponse("policies", policies);
      const auditRows = applyListResponse("audit", audit);
      overviewCountsRef.current = overview?.counts || null;
      setData({
        overview,
        nodes: nodes.nodes || [],
        networks: networkRows,
        events: eventRows,
        incidents: incidentRows,
        predictions: predictionRows,
        intel: intelRows,
        policies: policyRows,
        models: models.models || [],
        audit: auditRows,
      });
    } catch (err) {
      setError(err.message);
      handleAuthFailure(err);
    } finally {
      if (!silent) setLoading(false);
    }
  }

  function handleAuthFailure(err) {
    const message = String(err?.message || "");
    const lower = message.toLowerCase();
    if (
      message.includes("401") ||
      lower.includes("bearer token") ||
      lower.includes("revoked human token") ||
      lower.includes("token expired")
    ) {
      localStorage.removeItem("ngfw_token");
      setToken("");
      setUser(null);
    }
  }

  async function refreshTelemetry(activeToken, latestOverview) {
    try {
      const [events, incidents, predictions, policies, audit] = await Promise.all([
        apiRequest(listUrl("events"), { token: activeToken }),
        apiRequest(listUrl("incidents"), { token: activeToken }),
        apiRequest(predictionsPath(), { token: activeToken }),
        apiRequest(listUrl("policies"), { token: activeToken }),
        apiRequest(listUrl("audit"), { token: activeToken }),
      ]);
      const eventRows = applyListResponse("events", events);
      const incidentRows = applyListResponse("incidents", incidents);
      const predictionRows = applyPredictionsResponse(predictions);
      const policyRows = applyListResponse("policies", policies);
      const auditRows = applyListResponse("audit", audit);
      overviewCountsRef.current = latestOverview?.counts || null;
      setData((prev) => ({
        ...prev,
        overview: latestOverview,
        events: eventRows,
        incidents: incidentRows,
        predictions: predictionRows,
        policies: policyRows,
        audit: auditRows,
      }));
    } catch (err) {
      handleAuthFailure(err);
    }
  }

  useEffect(() => {
    if (token) loadAll(token);
  }, [token]);

  useEffect(() => {
    if (!token) return undefined;
    const timer = window.setTimeout(async () => {
      try {
        const { rows } = await fetchList("events", token, 1, listPaginationRef.current.events.per_page);
        setData((prev) => ({ ...prev, events: rows }));
      } catch {
        // Ignore filter refresh errors while typing
      }
    }, 250);
    return () => window.clearTimeout(timer);
  }, [token, sensorFilter, severityFilter, searchText]);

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
            prev.policies_total !== next.policies_total ||
            prev.predictions_total !== next.predictions_total)
        ) {
          await refreshTelemetry(token, latest);
        }
      } catch (err) {
        // Expired/revoked tokens must not keep polling: force a re-login.
        handleAuthFailure(err);
      } finally {
        pollingBusyRef.current = false;
      }
    }, 6000);
    return () => window.clearInterval(timer);
  }, [token]);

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
    predictionPageRef.current = 1;
    predictionPerPageRef.current = 25;
    setPredictionPage(1);
    setPredictionPerPage(25);
    setPredictionPagination({ page: 1, per_page: 25, total: 0, total_pages: 1 });
    setPredictionStats({
      live_total: 0,
      suspicious_live_total: 0,
      latest_live_score: null,
      benign_total: 0,
      suspicious_total: 0,
    });
    const resetLists = initialListPagination();
    listPaginationRef.current = resetLists;
    setListPagination(resetLists);
    setEventSummary(EMPTY_EVENT_SUMMARY);
    setPolicyStats({ total: 0, pending_total: 0 });
    setToken("");
    setUser(null);
    setMobileNavOpen(false);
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

  async function handleDeleteNode(node) {
    const isAppWafSensor = node.metadata && typeof node.metadata === "object" && ["app_waf", "live_waf_sensor"].includes(node.metadata.purpose);
    const warning = isAppWafSensor
      ? " This appears to be an app-WAF telemetry identity; its configured sender will stop reporting until you replace its gateway token."
      : "";
    const confirmed = window.confirm(
      `Delete gateway record \"${node.name}\"? This revokes its gateway token. Historical events and predictions remain; linked network segments become unassigned.${warning}`
    );
    if (!confirmed) return;

    try {
      setError("");
      setNodeActionBanner("");
      setDeletingNodeId(String(node.id));
      const result = await apiRequest(`/api/v1/nodes/${node.id}`, { method: "DELETE", token });
      if (String(selectedNode) === String(node.id)) setSelectedNode("all");
      await loadAll(token);
      const unassigned = Number(result.linked_network_segments_unassigned || 0);
      setNodeActionBanner(`Deleted ${node.name}.${unassigned ? ` ${unassigned} linked network segment${unassigned === 1 ? " was" : "s were"} unassigned.` : ""}`);
    } catch (err) {
      setError(err.message);
    } finally {
      setDeletingNodeId(null);
    }
  }

  async function handleRegisterSubnet(e) {
    e.preventDefault();
    if (!newSubnetName.trim() || !newSubnetCidr.trim()) return;
    try {
      setError("");
      listPaginationRef.current = {
        ...listPaginationRef.current,
        networks: {
          ...(listPaginationRef.current.networks || DEFAULT_LIST_PAGINATION),
          page: 1,
        },
      };
      const res = await apiRequest("/api/v1/networks", {
        method: "POST",
        token,
        body: {
          name: newSubnetName.trim(),
          cidr: newSubnetCidr.trim(),
          zone: newSubnetZone,
          firewall_node_id: newSubnetNodeId ? Number(newSubnetNodeId) : null,
        },
      });
      setSubnetBanner(`Registered subnet ${res.network.name} (${res.network.cidr}) in trust zone ${res.network.zone}`);
      setNewSubnetName("");
      setNewSubnetCidr("");
      setNewSubnetZone("protected");
      setNewSubnetNodeId("");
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
    if (analystLoading) return;
    if (!incidentKey) {
      setError("Open a security incident before starting analysis.");
      return;
    }
    try {
      setAnalystLoading(true);
      setError("");
      const res = await apiRequest("/api/v1/ai/analyze", {
        method: "POST",
        token,
        body: { incident_id: incidentKey },
      });
      const report = res.report || res;
      setDrawerItem((current) => current?.incident_key === incidentKey
        ? { ...current, llm_report: report }
        : current);
      await loadAll(token);
    } catch (err) {
      setError(err.message);
    } finally {
      setAnalystLoading(false);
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
              <label>Email</label>
              <input className="input" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div className="field">
              <label>Password</label>
              <input className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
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
  const pendingPolicyCount = policyStats.pending_total ?? pendingPolicies.length;
  const gatewayNameById = Object.fromEntries(data.nodes.map((n) => [String(n.id), n.name]));
  // App WAF gateways registered as protected apps.
  const appWafGateways = data.nodes.filter((n) => n.metadata && typeof n.metadata === "object" && n.metadata.purpose === "app_waf");
  // Hosted app-WAF sensors register separately from app-specific protected-app entries.
  const liveWafGateways = data.nodes.filter((n) =>
    n.metadata && typeof n.metadata === "object" && ["app_waf", "live_waf_sensor"].includes(n.metadata.purpose)
  );
  const networkGatewayNodes = data.nodes.filter((n) =>
    !n.metadata || typeof n.metadata !== "object" || !["app_waf", "live_waf_sensor"].includes(n.metadata.purpose)
  );
  const onlineNetworkGatewayCount = networkGatewayNodes.filter((n) => nodeDisplayStatus(n) === "online").length;
  const protectedApps = [
    ...appWafGateways.map((gw) => ({
      id: `gateway-${gw.id}`,
      name: gw.name,
      url: safeHttpUrl(gw.metadata?.public_url || gw.metadata?.waf_url),
      origin: safeHttpUrl(gw.metadata?.origin_url),
    })),
    ...(CONFIGURED_PROTECTED_APP.url ? [{ id: "configured-app-waf", ...CONFIGURED_PROTECTED_APP }] : []),
  ].filter((app, index, apps) => !app.url || apps.findIndex((candidate) => candidate.url === app.url) === index);

  const sensorSummary = eventSummary.by_sensor || EMPTY_EVENT_SUMMARY.by_sensor;
  const suriCount = sensorSummary.suricata?.total ?? 0;
  const zeekCount = sensorSummary.zeek?.total ?? 0;
  const gwCount = sensorSummary.gateway?.total ?? 0;
  const evTotal = Math.max(1, suriCount + zeekCount + gwCount);

  const liveScoredTotal = predictionStats.live_total ?? 0;
  const suspiciousLiveTotal = predictionStats.suspicious_live_total ?? 0;
  const latestLiveScore = predictionStats.latest_live_score;

  return (
    <div
      className={`sidebar-wrapper ${prefs.sidebarOpen ? "" : "collapsed"}`}
      data-collapsible={prefs.sidebarCollapsible}
      data-mobile-open={mobileNavOpen ? "true" : "false"}
    >
      {mobileNavOpen && (
        <div
          className="sidebar-mobile-backdrop"
          aria-hidden="true"
          onClick={() => setMobileNavOpen(false)}
        />
      )}
      <Sidebar
        activeTab={tab}
        onSelectTab={(nextTab) => {
          setTab(nextTab);
          setMobileNavOpen(false);
        }}
        counts={counts}
        nodes={data.nodes}
        selectedNode={selectedNode}
        onSelectNode={(nodeId) => {
          setSelectedNode(nodeId);
          setMobileNavOpen(false);
        }}
        user={user}
        themeMode={prefs.themeMode}
        onChangeThemeMode={(themeMode) => updatePrefs({ themeMode })}
        onOpenPreferences={() => {
          setMobileNavOpen(false);
          setPrefsOpen(true);
        }}
        onOpenChangePassword={() => {
          setMobileNavOpen(false);
          setPwOpen(true);
        }}
        onLogout={handleLogout}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="sidebar-inset">
        <Topbar
          prefs={prefs}
          onUpdatePrefs={updatePrefs}
          onRestoreDefaults={restoreDefaults}
          prefsOpen={prefsOpen}
          onPrefsOpenChange={setPrefsOpen}
          onToggleSidebar={handleToggleSidebar}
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
                    <span className="muted">Network Gateways Online</span>
                    <Server size={15} color="var(--muted-foreground)" />
                  </div>
                  <div className="kpi-val">{onlineNetworkGatewayCount}</div>
                  <span className="badge">{liveWafGateways.length} App WAF telemetry source{liveWafGateways.length !== 1 ? "s" : ""} listed separately</span>
                </div>
                <div className="card" style={{ marginBottom: 0, cursor: "pointer" }} onClick={() => setTab("events")}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <span className="muted">Telemetry Events</span>
                    <Activity size={15} color="var(--muted-foreground)" />
                  </div>
                  <div className="kpi-val">{counts.events_total ?? 0}</div>
                  <span className="badge">App WAF + optional sensors</span>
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
                <TelemetryChart eventSummary={eventSummary} predictionStats={predictionStats} />
              </div>

              <div className="grid-3">
                {/* Sensor Breakdown Card */}
                <div className="card" style={{ marginBottom: 0 }}>
                  <div className="card-header">
                    <h3 className="card-title"><Network size={15} /> Sensor Breakdown</h3>
                    <span className="muted">{eventSummary.total} events</span>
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
                      <span className="muted">Protected Apps</span>
                      {protectedApps.length > 0 ? (
                        <span style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {protectedApps.map((app) => (
                            app.url ? (
                              <a key={app.id} href={app.url} target="_blank" rel="noreferrer" title={app.origin ? `Proxies to ${app.origin}` : undefined} className="badge primary" style={{ textDecoration: "none" }}>
                                {app.name}
                              </a>
                            ) : (
                              <span key={app.id} className="badge primary">{app.name}</span>
                            )
                          ))}
                        </span>
                      ) : (
                        <span className="badge warn">None registered</span>
                      )}
                    </div>
                  </div>

                  <div style={{ marginTop: 12 }}>
                    <div className="muted" style={{ fontSize: 11.5, fontWeight: 600, marginBottom: 6 }}>
                      Pending Policy Approvals ({pendingPolicyCount})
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
                        <span className="muted">
                          {pendingPolicyCount > 0 ? "Pending entries are on another Policies page" : "No pending policy approvals"}
                        </span>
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
              <div className="status-row" style={{ background: "var(--card)" }}>
                <span className="muted">
                  The hosted app WAF appears here as a telemetry identity because it authenticates event and ML reports with a gateway token.
                  It is not a separate host or network firewall. Network gateway agents are listed separately by their enforcement role.
                </span>
              </div>
              {registeredTokenBanner && (
                <div className="card" style={{ borderLeft: "3px solid var(--good)" }}>
                  <code className="mono">{registeredTokenBanner}</code>
                </div>
              )}
              {nodeActionBanner && (
                <div className="card" style={{ borderLeft: "3px solid var(--good)" }}>
                  <span>{nodeActionBanner}</span>
                </div>
              )}
              {canEnforce && (
                <div className="card">
                  <div className="card-header"><h3 className="card-title">Register Remote Gateway Node</h3><span className="muted">New records stay registered until the agent sends its first heartbeat.</span></div>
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
                      <label>Deployment Location</label>
                      <select className="select" value={newNodeRegion} onChange={(e) => setNewNodeRegion(e.target.value)}>
                        <option value="local-lab">Local lab (VM / Docker)</option>
                        <option value="ap-southeast-1">AWS ap-southeast-1</option>
                        <option value="us-east-1">AWS us-east-1</option>
                        <option value="other-cloud">Other hosted environment</option>
                      </select>
                    </div>
                    <button className="btn" type="submit">Register & Issue Token</button>
                  </form>
                </div>
              )}
              <div className="card">
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Name / Type</th><th>Gateway Identity</th><th>Deployment</th><th>State</th><th>Policy Enforcement</th><th>Heartbeat / Activity</th>{canEnforce && <th>Actions</th>}</tr></thead>
                    <tbody>
                      {data.nodes.map((n) => {
                        const isAppWafSensor = n.metadata && typeof n.metadata === "object" && ["app_waf", "live_waf_sensor"].includes(n.metadata.purpose);
                        const displayStatus = nodeDisplayStatus(n);
                        const stateClass = displayStatus === "online" ? "good" : displayStatus === "degraded" ? "warn" : displayStatus === "isolated" ? "bad" : "primary";
                        return (
                        <tr key={n.id}>
                          <td>
                            <strong>{isAppWafSensor ? "App WAF telemetry identity" : n.name}</strong>
                            {isAppWafSensor && <div className="muted" style={{ fontSize: 11 }}>{n.name}</div>}
                          </td>
                          <td className="mono">{n.hostname}</td>
                          <td>{isAppWafSensor ? "Hosted app WAF" : n.region}</td>
                          <td><span className={`badge ${isAppWafSensor ? "primary" : stateClass}`}>
                            {!isAppWafSensor && displayStatus === "online" && <span className="dot" />}{isAppWafSensor ? "Telemetry source" : displayStatus}
                          </span></td>
                          <td>{isAppWafSensor ? "WAF reverse-proxy rules" : <span className="mono">v{n.enforced_policy_version}</span>}</td>
                          <td className="muted">{isAppWafSensor ? "Event-driven · see Live Events" : displayStatus === "registered" ? "Awaiting first heartbeat" : n.last_heartbeat_at}</td>
                          {canEnforce && (
                            <td>
                              <button
                                type="button"
                                className="btn danger"
                                style={{ padding: "5px 9px", fontSize: 11 }}
                                disabled={String(deletingNodeId) === String(n.id)}
                                onClick={() => handleDeleteNode(n)}
                              >
                                <Trash2 size={13} /> {String(deletingNodeId) === String(n.id) ? "Deleting…" : "Delete"}
                              </button>
                            </td>
                          )}
                        </tr>
                        );
                      })}
                      {data.nodes.length === 0 && <tr><td colSpan={canEnforce ? 7 : 6} className="muted">No WAF sources or network gateway agents registered.</td></tr>}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {tab === "networks" && (
            <>
              <div className="status-row" style={{ background: "var(--card)" }}>
                <span className="muted">
                  <strong>Optional Layer-3 inventory.</strong> These CIDR segments apply when you deploy an in-network gateway.
                  A hosted app WAF protects an HTTP(S) origin URL, so it does not need or create a protected subnet.
                </span>
              </div>
              {subnetBanner && (
                <div className="card" style={{ borderLeft: "3px solid var(--good)" }}>
                  <code className="mono">{subnetBanner}</code>
                </div>
              )}
              {canEnforce && (
                <div className="card">
                  <div className="card-header">
                    <h3 className="card-title">Register Network Segment</h3>
                    <span className="muted">Add a CIDR range for a network gateway deployment</span>
                  </div>
                  <form className="form-grid" onSubmit={handleRegisterSubnet}>
                    <div className="field">
                      <label>Segment Name</label>
                      <input
                        className="input"
                        value={newSubnetName}
                        onChange={(e) => setNewSubnetName(e.target.value)}
                        placeholder="e.g. Internal application network"
                        required
                      />
                    </div>
                    <div className="field">
                      <label>CIDR</label>
                      <input
                        className="input"
                        value={newSubnetCidr}
                        onChange={(e) => setNewSubnetCidr(e.target.value)}
                        placeholder="172.28.20.0/24"
                        required
                      />
                    </div>
                    <div className="field">
                      <label>Trust Zone</label>
                      <select className="select" value={newSubnetZone} onChange={(e) => setNewSubnetZone(e.target.value)}>
                        <option value="protected">protected</option>
                        <option value="untrusted">untrusted</option>
                        <option value="dmz">dmz</option>
                      </select>
                    </div>
                    <div className="field">
                      <label>Linked Network Gateway (optional)</label>
                      <select className="select" value={newSubnetNodeId} onChange={(e) => setNewSubnetNodeId(e.target.value)}>
                        <option value="">Unassigned</option>
                        {networkGatewayNodes.map((n) => (
                          <option key={n.id} value={n.id}>{n.name} ({n.hostname})</option>
                        ))}
                      </select>
                    </div>
                    <button className="btn" type="submit">Register Segment</button>
                  </form>
                </div>
              )}
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">Network Segments</h3>
                  <span className="muted">CIDR ranges and trust zones for network gateway deployments</span>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Segment Name</th><th>CIDR</th><th>Trust Zone</th><th>Linked Gateway</th></tr></thead>
                    <tbody>
                      {data.networks.length === 0 && (
                        <tr>
                          <td colSpan={4} className="muted">No network segments registered. This is normal for the current HTTP(S) reverse-proxy WAF setup.</td>
                        </tr>
                      )}
                      {data.networks.map((net) => (
                        <tr key={net.id}>
                          <td><strong>{net.name}</strong></td>
                          <td><code className="mono">{net.cidr}</code></td>
                          <td><span className={`badge ${net.zone === "protected" ? "good" : "warn"}`}>{net.zone}</span></td>
                          <td>
                            {net.firewall_node_id
                              ? (gatewayNameById[String(net.firewall_node_id)] || `Node #${net.firewall_node_id}`)
                              : <span className="muted">Unassigned</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <PaginationBar
                  pagination={listPagination.networks}
                  onPageChange={(p) => handleListPageChange("networks", p)}
                  onPerPageChange={(n) => handleListPerPageChange("networks", n)}
                  busy={listBusy === "networks"}
                  label="segments"
                />
              </div>
            </>
          )}

          {tab === "events" && (
            <div className="card">
              <div className="row events-filter-row" style={{ marginBottom: 14 }}>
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
                    {data.events.length === 0 && (
                      <tr>
                        <td colSpan={6} className="muted">No security events match the current filters.</td>
                      </tr>
                    )}
                    {data.events.map((ev) => (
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
              <PaginationBar
                pagination={listPagination.events}
                onPageChange={(p) => handleListPageChange("events", p)}
                onPerPageChange={(n) => handleListPerPageChange("events", n)}
                busy={listBusy === "events"}
                label="events"
              />
            </div>
          )}

          {tab === "incidents" && (
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Security Incidents</h3>
                <span className="muted">Correlated alerts grouped for investigation</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Incident Key</th><th>Title</th><th>Severity</th><th>Status</th><th>AI Analysis</th></tr></thead>
                  <tbody>
                    {data.incidents.length === 0 && (
                      <tr>
                        <td colSpan={5} className="muted">No incidents recorded yet.</td>
                      </tr>
                    )}
                    {data.incidents.map((inc) => (
                      <tr key={inc.id} className="clickable" onClick={() => setDrawerItem(inc)}>
                        <td><code className="mono">{inc.incident_key}</code></td>
                        <td><strong>{inc.title}</strong></td>
                        <td><span className={`badge ${inc.severity === "high" ? "bad" : "warn"}`}>{inc.severity}</span></td>
                        <td><span className="badge">{inc.status}</span></td>
                        <td><span className={`badge ${inc.llm_report ? "good" : ""}`}>{inc.llm_report ? "Analyzed" : "Not analyzed"}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                pagination={listPagination.incidents}
                onPageChange={(p) => handleListPageChange("incidents", p)}
                onPerPageChange={(n) => handleListPerPageChange("incidents", n)}
                busy={listBusy === "incidents"}
                label="incidents"
              />
            </div>
          )}

          {tab === "intel" && (
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Threat Intelligence</h3>
                <span className="muted">Watchlisted indicators used to enrich network telemetry</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Indicator</th><th>Type</th><th>Source</th><th>Severity</th></tr></thead>
                  <tbody>
                    {data.intel.length === 0 && (
                      <tr>
                        <td colSpan={4} className="muted">No threat indicators recorded yet.</td>
                      </tr>
                    )}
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
              <PaginationBar
                pagination={listPagination.intel}
                onPageChange={(p) => handleListPageChange("intel", p)}
                onPerPageChange={(n) => handleListPerPageChange("intel", n)}
                busy={listBusy === "intel"}
                label="indicators"
              />
            </div>
          )}

          {tab === "predictions" && (
            <>
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title"><BrainCircuit size={16} /> Live ML Anomaly Engine</h3>
                  <span className="badge good"><span className="dot" /> {liveWafGateways.length} live WAF sensor{liveWafGateways.length !== 1 ? "s" : ""} registered</span>
                </div>
                <p className="muted" style={{ margin: "8px 0 0" }}>
                  In <code>alerts</code> telemetry mode, blocked or flagged requests and upstream errors are scored through{" "}
                  <code>POST /api/v1/gateway/ai/predict</code>. Use <code>all</code> mode to score every request. Suspicious live
                  flows raise advisory alerts for review — the ML engine never blocks traffic by itself. The table refreshes automatically.
                </p>
                <div className="row" style={{ marginTop: 14, gap: 28 }}>
                  <div>
                    <div className="muted">Live flows scored (all time)</div>
                    <strong style={{ fontSize: 20 }}>{liveScoredTotal}</strong>
                  </div>
                  <div>
                    <div className="muted">Suspicious live flows</div>
                    <strong style={{ fontSize: 20, color: suspiciousLiveTotal ? "#ef4444" : undefined }}>{suspiciousLiveTotal}</strong>
                  </div>
                  <div>
                    <div className="muted">Latest live score</div>
                    <strong style={{ fontSize: 20 }}>{latestLiveScore ?? "—"}</strong>
                  </div>
                </div>
              </div>

              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">Live Flow Predictions</h3>
                  <span className="muted">Newest first · {predictionPagination.total} total</span>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Time</th><th>Source</th><th>Flow / Context</th><th>Model</th><th>Anomaly Score</th><th>Classification</th><th>Advisory Action</th></tr></thead>
                    <tbody>
                      {data.predictions.length === 0 && (
                        <tr>
                          <td colSpan={7} className="muted">No flows scored yet. Send traffic to a protected app ({liveWafGateways.map(g => g.name).join(", ") || "none registered"}) and live ML scores will appear here automatically.</td>
                        </tr>
                      )}
                      {data.predictions.map((p) => (
                        <tr key={p.id}>
                          <td className="muted" style={{ whiteSpace: "nowrap" }}>{String(p.created_at || "").replace("T", " ").slice(0, 19)}</td>
                          <td><span className={`badge ${p.source === "live_waf" ? "good" : ""}`}>{p.source === "live_waf" ? `Live :${p.dst_port ?? "?"}` : "Manual test"}</span></td>
                          <td>
                            <code className="mono">{p.flow_id}</code>
                            {p.source === "live_waf" && (
                              <div className="muted mono" style={{ fontSize: 11, marginTop: 2 }}>
                                {p.src_ip || "unknown"} → :{p.dst_port ?? "-"}
                                {p.flow_meta?.path ? ` · ${p.flow_meta.method || ""} ${p.flow_meta.path}` : ""}
                                {p.flow_meta ? ` · ${p.flow_meta.conn_freq_window ?? 0} req/min · fail ${Math.round((p.flow_meta.failed_conn_ratio ?? 0) * 100)}%` : ""}
                              </div>
                            )}
                          </td>
                          <td>{p.model} <span className="muted">v{p.model_version}</span></td>
                          <td className="mono"><strong>{p.anomaly_score}</strong></td>
                          <td><span className={`badge ${p.classification === "suspicious" ? "bad" : "good"}`}>{p.classification}</span></td>
                          <td><span className="badge">{p.action}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="pagination-bar">
                  <span className="muted">
                    Showing{" "}
                    {predictionPagination.total === 0
                      ? 0
                      : (predictionPagination.page - 1) * predictionPagination.per_page + 1}
                    –
                    {Math.min(predictionPagination.page * predictionPagination.per_page, predictionPagination.total)}{" "}
                    of {predictionPagination.total} flows
                  </span>
                  <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                    <span className="muted" style={{ fontSize: 12 }}>Rows per page</span>
                    <select
                      className="select pagination-size"
                      value={predictionPerPage}
                      onChange={(e) => handlePredictionPerPageChange(e.target.value)}
                      disabled={predictionLoading}
                    >
                      {[10, 25, 50, 100].map((n) => (
                        <option key={n} value={n}>{n}</option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="btn secondary"
                      disabled={predictionLoading || predictionPagination.page <= 1}
                      onClick={() => handlePredictionPageChange(1)}
                    >
                      « First
                    </button>
                    <button
                      type="button"
                      className="btn secondary"
                      disabled={predictionLoading || predictionPagination.page <= 1}
                      onClick={() => handlePredictionPageChange(predictionPagination.page - 1)}
                    >
                      Prev
                    </button>
                    <span className="muted" style={{ fontSize: 12 }}>
                      Page {predictionPagination.page} / {predictionPagination.total_pages}
                    </span>
                    <button
                      type="button"
                      className="btn secondary"
                      disabled={predictionLoading || predictionPagination.page >= predictionPagination.total_pages}
                      onClick={() => handlePredictionPageChange(predictionPagination.page + 1)}
                    >
                      Next
                    </button>
                    <button
                      type="button"
                      className="btn secondary"
                      disabled={predictionLoading || predictionPagination.page >= predictionPagination.total_pages}
                      onClick={() => handlePredictionPageChange(predictionPagination.total_pages)}
                    >
                      Last »
                    </button>
                  </div>
                </div>
              </div>

              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">Manual Flow Test <span className="muted" style={{ fontWeight: 400 }}>(optional)</span></h3>
                  <span className="muted">On-demand score through the same /predict path</span>
                </div>
                <form onSubmit={handleRunPredict} className="form-grid">
                  <div className="field" style={{ gridColumn: "1 / -1" }}>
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
              pagination={listPagination.policies}
              onPageChange={(p) => handleListPageChange("policies", p)}
              onPerPageChange={(n) => handleListPerPageChange("policies", n)}
              busy={listBusy === "policies"}
              canEnforce={canEnforce}
              onCreatePolicy={handleCreatePolicy}
              onPolicyAction={handlePolicyAction}
            />
          )}

          {tab === "audit" && (
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Audit Trail</h3>
                <span className="muted">Immutable record of logins, AI calls, and policy changes</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
                  <tbody>
                    {data.audit.length === 0 && (
                      <tr>
                        <td colSpan={5} className="muted">No audit entries recorded yet.</td>
                      </tr>
                    )}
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
              <PaginationBar
                pagination={listPagination.audit}
                onPageChange={(p) => handleListPageChange("audit", p)}
                onPerPageChange={(n) => handleListPerPageChange("audit", n)}
                busy={listBusy === "audit"}
                label="audit entries"
              />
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
        analyzing={analystLoading}
      />
      <ChangePasswordDialog
        open={pwOpen}
        onClose={() => setPwOpen(false)}
        token={token}
      />
    </div>
  );
}
