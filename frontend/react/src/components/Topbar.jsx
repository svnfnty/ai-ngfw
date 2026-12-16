import { PanelLeft, RefreshCw } from "lucide-react";
import LayoutControls from "./LayoutControls.jsx";
import SearchDialog from "./SearchDialog.jsx";

export default function Topbar({
  prefs,
  onUpdatePrefs,
  onRestoreDefaults,
  prefsOpen,
  onPrefsOpenChange,
  onToggleSidebar,
  onNavigate,
  onRefresh,
  loading,
  incidents,
  policies,
  nodes,
}) {
  return (
    <header className="main-header">
      <div className="header-left">
        <button
          type="button"
          className="icon-btn"
          title="Toggle Sidebar"
          aria-label="Toggle Sidebar"
          onClick={onToggleSidebar}
        >
          <PanelLeft size={16} />
        </button>
        <div className="v-sep" />
        <SearchDialog
          onNavigate={onNavigate}
          incidents={incidents}
          policies={policies}
          nodes={nodes}
        />
      </div>

      <div className="header-right">
        <LayoutControls
          prefs={prefs}
          onUpdatePrefs={onUpdatePrefs}
          onRestoreDefaults={onRestoreDefaults}
          open={prefsOpen}
          onOpenChange={onPrefsOpenChange}
        />
        <button
          type="button"
          className="icon-btn"
          title="Refresh Telemetry"
          aria-label="Refresh Telemetry"
          onClick={onRefresh}
          disabled={loading}
        >
          <RefreshCw size={15} />
        </button>
      </div>
    </header>
  );
}
