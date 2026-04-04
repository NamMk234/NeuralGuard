const DEFAULT_BASE_URL = "http://localhost:8000";

export function getApiBaseUrl() {
  // Prefer user-configured API URL from Settings, then env, then local default.
  if (typeof window !== "undefined") {
    const stored = window.localStorage.getItem("ng_api_url");
    if (stored && stored.trim()) return stored.trim().replace(/\/+$/, "");
  }
  const envUrl = import.meta.env.VITE_API_URL;
  if (envUrl && String(envUrl).trim()) return String(envUrl).trim().replace(/\/+$/, "");
  return DEFAULT_BASE_URL;
}

