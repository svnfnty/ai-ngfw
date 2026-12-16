import { useEffect, useId, useRef, useState } from "react";
import { Settings } from "lucide-react";
import { FONT_OPTIONS, PREFERENCE_DEFAULTS, THEME_PRESET_OPTIONS } from "../preferences.js";

function ToggleRow({ label, options, value, onChange }) {
  return (
    <div className="field" style={{ gap: 6 }}>
      <label style={{ fontSize: 12, color: "var(--foreground)" }}>{label}</label>
      <div className="toggle-group" role="group" aria-label={label}>
        {options.map((opt) => (
          <button
            key={opt.value}
            type="button"
            className={`toggle-item ${value === opt.value ? "active" : ""}`}
            onClick={() => onChange(opt.value)}
          >
            {opt.label}
          </button>
        ))}
      </div>
    </div>
  );
}

export default function LayoutControls({
  prefs,
  onUpdatePrefs,
  onRestoreDefaults,
  open: controlledOpen,
  onOpenChange,
}) {
  const [internalOpen, setInternalOpen] = useState(false);
  const open = controlledOpen !== undefined ? controlledOpen : internalOpen;
  const setOpen = (next) => {
    const val = typeof next === "function" ? next(open) : next;
    if (onOpenChange) onOpenChange(val);
    else setInternalOpen(val);
  };

  const wrapRef = useRef(null);
  const id = useId();

  useEffect(() => {
    function onDocClick(e) {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) {
        setOpen(false);
      }
    }
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  return (
    <div className="popover-wrap" ref={wrapRef}>
      <button
        type="button"
        className="icon-btn"
        title="Preferences"
        aria-label="Preferences"
        onClick={() => setOpen((v) => !v)}
      >
        <Settings size={16} />
      </button>

      {open && (
        <div className="popover-panel" role="dialog" aria-label="Preferences">
          <div style={{ marginBottom: 12 }}>
            <h4 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>Preferences</h4>
            <p className="muted" style={{ margin: "3px 0 0", fontSize: 12 }}>
              Customize your dashboard layout preferences.
            </p>
          </div>

          <div style={{ display: "grid", gap: 11 }}>
            <div className="field" style={{ gap: 5 }}>
              <label htmlFor={`${id}-preset`} style={{ fontSize: 12, color: "var(--foreground)" }}>
                Theme Preset
              </label>
              <select
                id={`${id}-preset`}
                className="select"
                value={prefs.themePreset}
                onChange={(e) => onUpdatePrefs({ themePreset: e.target.value })}
              >
                {THEME_PRESET_OPTIONS.map((p) => (
                  <option key={p.value} value={p.value}>{p.label}</option>
                ))}
              </select>
            </div>

            <div className="field" style={{ gap: 5 }}>
              <label htmlFor={`${id}-font`} style={{ fontSize: 12, color: "var(--foreground)" }}>
                Font
              </label>
              <select
                id={`${id}-font`}
                className="select"
                value={prefs.font}
                onChange={(e) => onUpdatePrefs({ font: e.target.value })}
              >
                {FONT_OPTIONS.map((f) => (
                  <option key={f.value} value={f.value}>{f.label}</option>
                ))}
              </select>
            </div>

            <ToggleRow
              label="Theme Mode"
              value={prefs.themeMode}
              onChange={(themeMode) => onUpdatePrefs({ themeMode })}
              options={[
                { value: "light", label: "Light" },
                { value: "dark", label: "Dark" },
                { value: "system", label: "System" },
              ]}
            />

            <ToggleRow
              label="Page Layout"
              value={prefs.contentLayout}
              onChange={(contentLayout) => onUpdatePrefs({ contentLayout })}
              options={[
                { value: "centered", label: "Centered" },
                { value: "full-width", label: "Full Width" },
              ]}
            />

            <ToggleRow
              label="Navbar Behavior"
              value={prefs.navbarStyle}
              onChange={(navbarStyle) => onUpdatePrefs({ navbarStyle })}
              options={[
                { value: "sticky", label: "Sticky" },
                { value: "scroll", label: "Scroll" },
              ]}
            />

            <ToggleRow
              label="Sidebar Style"
              value={prefs.sidebarVariant}
              onChange={(sidebarVariant) => onUpdatePrefs({ sidebarVariant })}
              options={[
                { value: "inset", label: "Inset" },
                { value: "sidebar", label: "Sidebar" },
                { value: "floating", label: "Floating" },
              ]}
            />

            <ToggleRow
              label="Sidebar Collapse Mode"
              value={prefs.sidebarCollapsible}
              onChange={(sidebarCollapsible) => onUpdatePrefs({ sidebarCollapsible })}
              options={[
                { value: "icon", label: "Icon" },
                { value: "offcanvas", label: "OffCanvas" },
              ]}
            />

            <button
              type="button"
              className="btn secondary"
              style={{ width: "100%", justifyContent: "center" }}
              onClick={() => onRestoreDefaults(PREFERENCE_DEFAULTS)}
            >
              Restore Defaults
            </button>
          </div>

          <div
            className="muted"
            style={{
              marginTop: 12,
              paddingTop: 10,
              borderTop: "1px solid var(--border)",
              textAlign: "center",
              fontSize: 11.5,
            }}
          >
            Version · v1.0.0
          </div>
        </div>
      )}
    </div>
  );
}
