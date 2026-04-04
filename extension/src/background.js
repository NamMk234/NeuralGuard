// extension/src/background.js
/**
 * NeuralGuard Background Service Worker (Manifest V3)
 *
 * Responsibilities:
 *  - Manages auth token storage and refresh
 *  - Aggregates scan statistics for the popup
 *  - Handles alarm-based periodic tasks
 *  - Proxies API calls from content scripts (avoids CORS issues)
 *  - Listens for messages from content.js and popup.js
 */

const API_BASE = "https://api.neuralguard.io/v1";

// ── State ─────────────────────────────────────────────────────────────────────
let stats = { total: 0, phish: 0, safe: 0, latencies: [], avg_latency: 0 };
let recentScans = [];


// ── Startup ───────────────────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  console.log("[NeuralGuard] Extension installed / updated");
  chrome.storage.local.set({
    scanning_enabled: true,
    stats:            { total: 0, phish: 0, safe: 0, avg_latency: 0 },
    recent_scans:     [],
  });

  // Alarm: flush stats to storage every 60s
  chrome.alarms.create("flush_stats", { periodInMinutes: 1 });
  // Alarm: reset daily stats at midnight
  chrome.alarms.create("reset_daily", { periodInMinutes: 1440 });
});


// ── Alarm Handler ─────────────────────────────────────────────────────────────
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "flush_stats") {
    _flushStats();
  } else if (alarm.name === "reset_daily") {
    stats = { total: 0, phish: 0, safe: 0, latencies: [], avg_latency: 0 };
    recentScans = [];
    chrome.storage.local.set({ stats, recent_scans: [] });
  }
});


// ── Message Handler ───────────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

  switch (message.type) {

    case "SCAN_EMAIL":
      // Content script asks background to call the API (avoids CORS)
      _callScanAPI(message.data)
        .then(result => {
          _recordScan(result, message.data);
          sendResponse({ success: true, result });
        })
        .catch(err => sendResponse({ success: false, error: err.message }));
      return true;   // keep message channel open for async response

    case "GET_STATS":
      sendResponse({ stats, recentScans: recentScans.slice(0, 10) });
      break;

    case "SUBMIT_FEEDBACK":
      _callFeedbackAPI(message.data)
        .then(() => sendResponse({ success: true }))
        .catch(err => sendResponse({ success: false, error: err.message }));
      return true;

    case "TOGGLE_SCANNING":
      chrome.storage.local.set({ scanning_enabled: message.enabled });
      sendResponse({ success: true });
      break;
  }
});


// ── API Calls ─────────────────────────────────────────────────────────────────
async function _callScanAPI(emailData) {
  const token = await _getToken();
  const res = await fetch(`${API_BASE}/scan`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token && { "Authorization": `Bearer ${token}` }),
    },
    body: JSON.stringify(emailData),
  });

  if (!res.ok) throw new Error(`NeuralGuard API error: ${res.status}`);
  return res.json();
}


async function _callFeedbackAPI(feedbackData) {
  const token = await _getToken();
  await fetch(`${API_BASE}/feedback`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token && { "Authorization": `Bearer ${token}` }),
    },
    body: JSON.stringify(feedbackData),
  });
}


async function _getToken() {
  return new Promise(resolve => {
    chrome.storage.local.get("auth_token", d => resolve(d.auth_token || null));
  });
}


// ── Stats Tracking ────────────────────────────────────────────────────────────
function _recordScan(result, emailData) {
  stats.total += 1;

  if (result.verdict === "PHISHING") {
    stats.phish += 1;
    // Badge the toolbar icon red for phishing
    chrome.action.setBadgeText({ text: "!" });
    chrome.action.setBadgeBackgroundColor({ color: "#ff3d6b" });
  } else {
    stats.safe += 1;
    chrome.action.setBadgeText({ text: "" });
  }

  if (result.latency_ms) {
    stats.latencies.push(result.latency_ms);
    if (stats.latencies.length > 100) stats.latencies.shift();
    stats.avg_latency = Math.round(
      stats.latencies.reduce((a, b) => a + b, 0) / stats.latencies.length
    );
  }

  recentScans.unshift({
    time:    new Date().toLocaleTimeString(),
    verdict: result.verdict,
    score:   result.phishing_probability,
    risk:    result.risk_level,
    subject: emailData.subject || "(no subject)",
    sender:  emailData.sender  || "",
    flags:   result.top_flags  || [],
  });

  if (recentScans.length > 50) recentScans.pop();
}


function _flushStats() {
  chrome.storage.local.set({
    stats: {
      total:       stats.total,
      phish:       stats.phish,
      safe:        stats.safe,
      avg_latency: stats.avg_latency,
    },
    recent_scans: recentScans.slice(0, 20),
  });
}
