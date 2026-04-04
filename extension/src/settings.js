// extension/src/settings.js
// NeuralGuard Extension Settings Page

const DEFAULTS = {
  api_url:        "http://localhost:8000",
  vt_key:         "",
  scan_gmail:     true,
  scan_outlook:   true,
  show_safe:      false,
  threshold:      50,
  notif_critical: true,
};

// ── Load settings on page open ────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  chrome.storage.local.get(DEFAULTS, (settings) => {
    document.getElementById("api-url").value       = settings.api_url;
    document.getElementById("vt-key").value        = settings.vt_key;
    document.getElementById("scan-gmail").checked  = settings.scan_gmail;
    document.getElementById("scan-outlook").checked= settings.scan_outlook;
    document.getElementById("show-safe").checked   = settings.show_safe;
    document.getElementById("threshold").value     = settings.threshold;
    document.getElementById("notif-critical").checked = settings.notif_critical;
    updateThresholdDisplay(settings.threshold);
    checkConnection(settings.api_url);
  });

  // Version
  const manifest = chrome.runtime.getManifest();
  document.getElementById("ver").textContent = `v${manifest.version}`;
});

// ── Threshold slider ──────────────────────────────────────────────────────────
document.getElementById("threshold").addEventListener("input", (e) => {
  updateThresholdDisplay(e.target.value);
});

function updateThresholdDisplay(val) {
  document.getElementById("thresh-val").textContent    = val;
  document.getElementById("thresh-display").textContent = `${val}%`;
}

// ── Connection test ───────────────────────────────────────────────────────────
document.getElementById("btn-test").addEventListener("click", () => {
  const url = document.getElementById("api-url").value.trim();
  checkConnection(url);
});

async function checkConnection(apiUrl) {
  const dot  = document.getElementById("status-dot");
  const text = document.getElementById("status-text");

  dot.className  = "status-dot dot-chk";
  text.textContent = "Checking...";

  try {
    const res = await fetch(`${apiUrl}/v1/health`, { signal: AbortSignal.timeout(5000) });
    const data = await res.json();
    if (res.ok) {
      dot.className    = "status-dot dot-ok";
      text.textContent = `Connected — ${data.service} ${data.version}`;
    } else {
      throw new Error(`HTTP ${res.status}`);
    }
  } catch (err) {
    dot.className    = "status-dot dot-err";
    text.textContent = `Cannot connect: ${err.message}`;
  }
}

// ── Save settings ─────────────────────────────────────────────────────────────
document.getElementById("btn-save").addEventListener("click", () => {
  const settings = {
    api_url:        document.getElementById("api-url").value.trim(),
    vt_key:         document.getElementById("vt-key").value.trim(),
    scan_gmail:     document.getElementById("scan-gmail").checked,
    scan_outlook:   document.getElementById("scan-outlook").checked,
    show_safe:      document.getElementById("show-safe").checked,
    threshold:      parseInt(document.getElementById("threshold").value),
    notif_critical: document.getElementById("notif-critical").checked,
  };

  chrome.storage.local.set(settings, () => {
    const msg = document.getElementById("saved-msg");
    msg.classList.add("show");
    setTimeout(() => msg.classList.remove("show"), 2500);

    // Notify background script of settings change
    chrome.runtime.sendMessage({ type: "SETTINGS_UPDATED", settings });
  });
});
