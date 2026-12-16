export const PREFERENCE_DEFAULTS = {
  themePreset: "default",
  font: "inter",
  themeMode: "dark",
  contentLayout: "centered",
  navbarStyle: "sticky",
  sidebarVariant: "inset",
  sidebarCollapsible: "icon",
  sidebarOpen: true,
};

export const THEME_PRESET_OPTIONS = [
  { value: "default", label: "Default" },
  { value: "brutalist", label: "Brutalist" },
  { value: "neon", label: "Neon" },
  { value: "soft-pop", label: "Soft Pop" },
  { value: "tangerine", label: "Tangerine" },
];

export const FONT_OPTIONS = [
  { value: "inter", label: "Inter" },
  { value: "geist", label: "Geist" },
  { value: "dmSans", label: "DM Sans" },
  { value: "outfit", label: "Outfit" },
  { value: "publicSans", label: "Public Sans" },
  { value: "jetBrainsMono", label: "JetBrains Mono" },
  { value: "system", label: "System UI" },
];

const STORAGE_KEY = "ai_ngfw_preferences_v1";

export function loadPreferences() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...PREFERENCE_DEFAULTS };
    return { ...PREFERENCE_DEFAULTS, ...JSON.parse(raw) };
  } catch {
    return { ...PREFERENCE_DEFAULTS };
  }
}

export function savePreferences(prefs) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // ignore storage errors
  }
}

export function resolveDarkMode(themeMode) {
  if (themeMode === "dark") return true;
  if (themeMode === "light") return false;
  if (typeof window !== "undefined" && window.matchMedia) {
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  return true;
}

export function applyPreferencesToDom(prefs) {
  const root = document.documentElement;
  const isDark = resolveDarkMode(prefs.themeMode);
  root.classList.toggle("dark", isDark);
  root.setAttribute("data-theme-preset", prefs.themePreset);
  root.setAttribute("data-font", prefs.font);
  root.setAttribute("data-content-layout", prefs.contentLayout);
  root.setAttribute("data-navbar-style", prefs.navbarStyle);
  root.setAttribute("data-sidebar-variant", prefs.sidebarVariant);
  root.setAttribute("data-sidebar-collapsible", prefs.sidebarCollapsible);
}
