import { useEffect, useRef, useState } from "react";
import {
  Activity,
  BrainCircuit,
  Check,
  ChevronRight,
  ChevronsUpDown,
  Cpu,
  Download,
  FileCheck2,
  GitBranch,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Monitor,
  Moon,
  MoreVertical,
  Radar,
  ScrollText,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  X,
} from "lucide-react";

export const NAV_GROUPS = [
  {
    id: "overview",
    title: "Overview",
    items: [
      { id: "command", label: "Dashboard", icon: LayoutDashboard },
      { id: "topology", label: "Protection Flow", icon: GitBranch },
    ],
  },
  {
    id: "network",
    title: "Network & Gateways",
    items: [
      { id: "nodes", label: "Gateways & WAF Sensors", icon: Server },
      { id: "networks", label: "Network Segments", icon: Globe },
      { id: "intel", label: "Threat Intelligence", icon: Shield },
    ],
  },
  {
    id: "evidence",
    title: "Evidence & Telemetry",
    items: [
      { id: "events", label: "Live Events", icon: Radar },
      { id: "incidents", label: "Security Incidents", icon: ShieldAlert },
      { id: "audit", label: "Audit Trail", icon: ScrollText },
    ],
  },
  {
    id: "ai",
    title: "AI & Defense",
    items: [
      {
        id: "ai-suite",
        label: "Intelligence Plane",
        icon: BrainCircuit,
        subItems: [
          { id: "predictions", label: "ML Anomaly Engine", icon: BrainCircuit },
          { id: "models", label: "Model Registry", icon: Cpu },
        ],
      },
    ],
  },
  {
    id: "guardrails",
    title: "Guardrails",
    items: [
      { id: "policies", label: "Policies & Approvals", icon: FileCheck2 },
      { id: "reports", label: "Reports & Exports", icon: Download },
    ],
  },
];

export function flatNavItems() {
  return NAV_GROUPS.flatMap((g) =>
    g.items.flatMap((it) =>
      it.subItems ? it.subItems.map((s) => ({ ...s, groupTitle: g.title })) : [{ ...it, groupTitle: g.title }]
    )
  );
}

const THEME_MODES = [
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
  { value: "system", label: "System", icon: Monitor },
];

export default function Sidebar({
  activeTab,
  onSelectTab,
  counts = {},
  nodes = [],
  selectedNode,
  onSelectNode,
  user,
  themeMode,
  onChangeThemeMode,
  onOpenPreferences,
  onOpenChangePassword,
  onLogout,
  onCloseMobile,
}) {
  const [gwMenuOpen, setGwMenuOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [openSubs, setOpenSubs] = useState({ "ai-suite": true });
  const gwRef = useRef(null);
  const userRef = useRef(null);

  useEffect(() => {
    function onDocClick(e) {
      if (gwRef.current && !gwRef.current.contains(e.target)) setGwMenuOpen(false);
      if (userRef.current && !userRef.current.contains(e.target)) setUserMenuOpen(false);
    }
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const badgeByTab = {
    incidents: counts.open_incidents,
    nodes: nodes.length,
    events: counts.events_total,
    policies: counts.policies_total,
    predictions: counts.predictions_total,
  };

  const activeGw = nodes.find((n) => String(n.id) === String(selectedNode));
  const initials = (user?.name || "OP")
    .split(" ")
    .map((p) => p[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  return (
    <aside className="app-sidebar">
      <div className="sidebar-header">
        <button
          type="button"
          className="icon-btn sidebar-mobile-close"
          aria-label="Close navigation"
          title="Close navigation"
          onClick={() => onCloseMobile?.()}
        >
          <X size={16} />
        </button>
        <a
          href="#command"
          className="sidebar-brand"
          onClick={(e) => {
            e.preventDefault();
            onSelectTab("command");
          }}
        >
          <div className="brand-badge">
            <Activity size={17} />
          </div>
          <span className="sidebar-hide-on-collapse" style={{ fontWeight: 600, fontSize: 16 }}>
            AI-NGFW
          </span>
        </a>

        {/* Gateway Scope Switcher */}
        <div className="popover-wrap sidebar-hide-on-collapse" ref={gwRef} style={{ width: "100%" }}>
          <button
            type="button"
            className="dropdown-trigger"
            style={{ width: "100%" }}
            onClick={() => setGwMenuOpen((v) => !v)}
          >
            <span className="row" style={{ gap: 7, minWidth: 0 }}>
              <Server size={14} />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {activeGw
                  ? activeGw.metadata?.purpose === "live_waf_sensor"
                    ? `${activeGw.name} (App WAF telemetry)`
                    : `${activeGw.name} (v${activeGw.enforced_policy_version})`
                  : "All WAF / Gateway Sources"}
              </span>
            </span>
            <ChevronsUpDown size={13} style={{ opacity: 0.6 }} />
          </button>

          {gwMenuOpen && (
            <div className="dropdown-menu left" style={{ width: "100%" }}>
              <div className="dropdown-label">WAF / Gateway Source Scope</div>
              <button
                type="button"
                className={`dropdown-option ${selectedNode === "all" ? "selected" : ""}`}
                onClick={() => {
                  onSelectNode("all");
                  setGwMenuOpen(false);
                }}
              >
                <span>All WAF / Gateway Sources</span>
                {selectedNode === "all" && <Check size={13} />}
              </button>
              {nodes.map((n) => (
                <button
                  key={n.id}
                  type="button"
                  className={`dropdown-option ${String(selectedNode) === String(n.id) ? "selected" : ""}`}
                  onClick={() => {
                    onSelectNode(String(n.id));
                    setGwMenuOpen(false);
                  }}
                >
                  <span>
                    {n.name}{n.metadata?.purpose === "live_waf_sensor"
                      ? " (App WAF telemetry)"
                      : ` (v${n.enforced_policy_version})`}
                  </span>
                  {String(selectedNode) === String(n.id) && <Check size={13} />}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="sidebar-content">
        {NAV_GROUPS.map((group) => (
          <div key={group.id} className="nav-group">
            <div className="nav-group-label">{group.title}</div>
            <div className="nav-group-items">
              {group.items.map((item) => {
                const Icon = item.icon;
                if (item.subItems) {
                  const subOpen = Boolean(openSubs[item.id]);
                  const hasActiveChild = item.subItems.some((s) => s.id === activeTab);
                  return (
                    <div key={item.id}>
                      <button
                        type="button"
                        title={item.label}
                        className={`nav-item ${hasActiveChild ? "active" : ""}`}
                        onClick={() => setOpenSubs((p) => ({ ...p, [item.id]: !p[item.id] }))}
                      >
                        <span className="nav-item-left">
                          <Icon size={15} style={{ flexShrink: 0 }} />
                          <span className="sidebar-hide-on-collapse">{item.label}</span>
                        </span>
                        <ChevronRight
                          size={13}
                          className="sidebar-hide-on-collapse"
                          style={{ transform: subOpen ? "rotate(90deg)" : "none", transition: "transform 0.15s" }}
                        />
                      </button>
                      {subOpen && (
                        <div className="nav-sub-list sidebar-hide-on-collapse">
                          {item.subItems.map((sub) => {
                            const SubIcon = sub.icon;
                            const count = badgeByTab[sub.id];
                            return (
                              <button
                                key={sub.id}
                                type="button"
                                className={`nav-item nav-sub-item ${activeTab === sub.id ? "active" : ""}`}
                                onClick={() => onSelectTab(sub.id)}
                              >
                                <span className="nav-item-left">
                                  <SubIcon size={14} style={{ flexShrink: 0 }} />
                                  <span>{sub.label}</span>
                                </span>
                                {count !== undefined && <span className="nav-count">{count}</span>}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                }

                const count = badgeByTab[item.id];
                return (
                  <button
                    key={item.id}
                    type="button"
                    title={item.label}
                    className={`nav-item ${activeTab === item.id ? "active" : ""}`}
                    onClick={() => onSelectTab(item.id)}
                  >
                    <span className="nav-item-left">
                      <Icon size={15} style={{ flexShrink: 0 }} />
                      <span
                        className="sidebar-hide-on-collapse"
                        style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                      >
                        {item.label}
                      </span>
                    </span>
                    {count !== undefined && (
                      <span className="nav-count sidebar-hide-on-collapse">{count}</span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      {/* Operator Profile Footer */}
      <div className="sidebar-footer">
        <div className="popover-wrap" ref={userRef} style={{ width: "100%" }}>
          <button
            type="button"
            className="nav-item"
            style={{ width: "100%", padding: "6px 8px" }}
            onClick={() => setUserMenuOpen((v) => !v)}
          >
            <span className="nav-item-left">
              <span className="user-avatar">{initials}</span>
              <span className="sidebar-hide-on-collapse" style={{ textAlign: "left", lineHeight: 1.2 }}>
                <div style={{ fontSize: 12.5, fontWeight: 500, color: "var(--sidebar-foreground)" }}>
                  {user?.name || "Operator"}
                </div>
                <div className="muted" style={{ fontSize: 11 }}>{user?.email}</div>
              </span>
            </span>
            <MoreVertical size={15} className="sidebar-hide-on-collapse" style={{ opacity: 0.7 }} />
          </button>

          {userMenuOpen && (
            <div className="dropdown-menu up">
              <div className="row" style={{ padding: "6px 8px", gap: 8 }}>
                <span className="user-avatar">{initials}</span>
                <div style={{ lineHeight: 1.2, minWidth: 0 }}>
                  <div style={{ fontSize: 12.5, fontWeight: 600 }}>{user?.name}</div>
                  <div className="muted" style={{ fontSize: 11 }}>{user?.email}</div>
                </div>
              </div>
              <div className="dropdown-divider" />
              <button
                type="button"
                className="dropdown-option"
                onClick={() => {
                  setUserMenuOpen(false);
                  onOpenPreferences();
                }}
              >
                <span className="row" style={{ gap: 7 }}>
                  <Settings size={14} />
                  <span>Preferences</span>
                </span>
              </button>
              <div className="dropdown-divider" />
              <div className="dropdown-label">Theme Mode</div>
              {THEME_MODES.map(({ value, label, icon: Icon }) => (
                <button
                  key={value}
                  type="button"
                  className={`dropdown-option ${themeMode === value ? "selected" : ""}`}
                  onClick={() => onChangeThemeMode(value)}
                >
                  <span className="row" style={{ gap: 7 }}>
                    <Icon size={14} />
                    <span>{label}</span>
                  </span>
                  {themeMode === value && <Check size={13} />}
                </button>
              ))}
              <div className="dropdown-divider" />
              <button
                type="button"
                className="dropdown-option"
                onClick={() => {
                  setUserMenuOpen(false);
                  onOpenChangePassword();
                }}
              >
                <span className="row" style={{ gap: 7 }}>
                  <KeyRound size={14} />
                  <span>Change password</span>
                </span>
              </button>
              <div className="dropdown-divider" />
              <button
                type="button"
                className="dropdown-option"
                style={{ color: "var(--destructive)" }}
                onClick={() => {
                  setUserMenuOpen(false);
                  onLogout();
                }}
              >
                <span className="row" style={{ gap: 7 }}>
                  <LogOut size={14} />
                  <span>Sign out</span>
                </span>
              </button>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
