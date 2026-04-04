const STORAGE_KEY = "ng_scan_history_v1";
const MAX_ITEMS = 300;

function safeParse(json, fallback) {
  try {
    return JSON.parse(json);
  } catch {
    return fallback;
  }
}

export function getScanHistory() {
  if (typeof window === "undefined") return [];
  const raw = window.localStorage.getItem(STORAGE_KEY);
  const data = safeParse(raw || "[]", []);
  return Array.isArray(data) ? data : [];
}

export function addScanHistory(entry) {
  if (typeof window === "undefined") return;
  const current = getScanHistory();
  const next = [entry, ...current].slice(0, MAX_ITEMS);
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
}

export function clearScanHistory() {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(STORAGE_KEY);
}

export function toHistoryRecord({ payload, result, source = "scan-page" }) {
  const score = Number(result?.confidence ?? result?.phishing_probability ?? 0);
  const verdict = (result?.prediction === "phishing" || result?.verdict === "PHISHING")
    ? "PHISHING"
    : "LEGITIMATE";

  let risk = "low";
  if (score >= 0.85) risk = "critical";
  else if (score >= 0.6) risk = "high";
  else if (score >= 0.3) risk = "medium";

  const now = new Date();
  const stamp = now.toISOString().replace("T", " ").slice(0, 19);
  const id = `sc_${now.getTime()}_${Math.random().toString(36).slice(2, 8)}`;

  return {
    id,
    source,
    time: stamp,
    verdict,
    risk,
    score,
    latency: Number(result?.latency_ms ?? result?.latency_total_ms ?? 0),
    sender: payload?.sender || "(missing)",
    subject: payload?.subject || "(no subject)",
    top_flags: Array.isArray(result?.reasons)
      ? result.reasons
      : Array.isArray(result?.top_flags)
        ? result.top_flags
        : [],
  };
}

