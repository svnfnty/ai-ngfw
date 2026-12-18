import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Search, X } from "lucide-react";
import { flatNavItems } from "./Sidebar.jsx";

export default function SearchDialog({ onNavigate, incidents = [], policies = [], nodes = [] }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");

  useEffect(() => {
    function onKeyDown(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      } else if (e.key === "Escape") {
        setOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const entries = [
    ...flatNavItems().map((item) => ({
      id: `nav-${item.id}`,
      group: item.groupTitle,
      label: item.label,
      tab: item.id,
      icon: item.icon,
    })),
    ...incidents.map((inc) => ({
      id: `inc-${inc.id}`,
      group: "Incidents",
      label: `${inc.incident_key}: ${inc.title}`,
      tab: "incidents",
    })),
    ...policies.map((pol) => ({
      id: `pol-${pol.id}`,
      group: "Policies",
      label: `${pol.policy_id} v${pol.version} (${pol.status})`,
      tab: "policies",
    })),
    ...nodes.map((n) => ({
      id: `node-${n.id}`,
      group: "Gateways",
      label: `${n.name} (${n.region})`,
      tab: "nodes",
    })),
  ];

  const q = query.trim().toLowerCase();
  const filtered = q
    ? entries.filter((e) => `${e.group} ${e.label}`.toLowerCase().includes(q))
    : entries.slice(0, 14);

  return (
    <>
      <button type="button" className="search-trigger" onClick={() => setOpen(true)}>
        <Search size={14} />
        <span className="search-trigger-label">Search views, policies, incidents...</span>
        <span className="kbd">Ctrl+K</span>
      </button>

      {open && createPortal(
        <div className="cmd-backdrop" onClick={() => setOpen(false)}>
          <div className="cmd-modal" role="dialog" aria-modal="true" aria-label="Search dashboard" onClick={(e) => e.stopPropagation()}>
            <div className="cmd-input-row">
              <Search size={16} color="var(--muted-foreground)" />
              <input
                autoFocus
                className="cmd-input"
                placeholder="Jump to module, policy, incident, or gateway..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <button type="button" className="icon-btn" aria-label="Close search" onClick={() => setOpen(false)}>
                <X size={15} />
              </button>
            </div>
            <div className="cmd-list">
              {filtered.length === 0 ? (
                <div className="muted" style={{ padding: 14, textAlign: "center" }}>No matching results.</div>
              ) : (
                filtered.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className="dropdown-option"
                      onClick={() => {
                        onNavigate(item.tab);
                        setOpen(false);
                        setQuery("");
                      }}
                    >
                      <span className="row" style={{ gap: 8 }}>
                        {Icon && <Icon size={14} />}
                        <span>{item.label}</span>
                      </span>
                      <span className="muted" style={{ fontSize: 11 }}>{item.group}</span>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>,
        document.body
      )}
    </>
  );
}

