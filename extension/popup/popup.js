// extension/popup/popup.js
// Loads scan stats from chrome.storage and renders them in the popup

document.addEventListener("DOMContentLoaded", () => {
  chrome.storage.local.get(["stats", "recent_scans", "scanning_enabled"], (data) => {
    const stats  = data.stats || { total: 0, phish: 0, safe: 0, avg_latency: 0 };
    const recent = data.recent_scans || [];

    document.getElementById("total").textContent   = stats.total;
    document.getElementById("phish").textContent   = stats.phish;
    document.getElementById("safe").textContent    = stats.safe;
    document.getElementById("latency").textContent = stats.avg_latency ? `${stats.avg_latency}ms` : "—";

    document.getElementById("toggle-scan").checked = data.scanning_enabled !== false;

    const list = document.getElementById("recent-list");
    if (recent.length > 0) {
      list.innerHTML = recent.slice(0, 5).map(r => `
        <div class="recent-item">
          <div class="ri-dot" style="background:${r.verdict==='PHISHING'?'#ff3d6b':'#00c896'}"></div>
          <span class="ri-subject">${r.subject || r.sender}</span>
          <span class="ri-score" style="color:${r.verdict==='PHISHING'?'#ff3d6b':'#00c896'}">
            ${Math.round(r.score * 100)}%
          </span>
        </div>
      `).join("");
    }
  });

  document.getElementById("toggle-scan").addEventListener("change", (e) => {
    chrome.storage.local.set({ scanning_enabled: e.target.checked });
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]) {
        chrome.tabs.sendMessage(tabs[0].id, {
          type: "TOGGLE_SCANNING",
          enabled: e.target.checked,
        });
      }
    });
  });

  document.getElementById("open-dashboard").addEventListener("click", () => {
    chrome.tabs.create({ url: "http://localhost:3000" });
  });
});
