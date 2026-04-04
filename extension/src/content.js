// extension/src/content.js
/**
 * NeuralGuard Chrome Extension — Gmail Content Script
 *
 * Injects into Gmail pages and:
 * 1. Detects email elements via MutationObserver
 * 2. Extracts email data (subject, sender, body, URLs)
 * 3. Sends to NeuralGuard API
 * 4. Renders risk overlay badge directly on email list & open email
 */

const API_BASE = "https://api.neuralguard.io/v1";
const SCAN_ENDPOINT = `${API_BASE}/scan`;

// Risk level → badge config
const RISK_CONFIG = {
  critical: { bg: "#ff3d6b", text: "#fff",      icon: "⛔", label: "Phishing" },
  high:     { bg: "#ff7a1a", text: "#fff",      icon: "⚠️",  label: "High Risk" },
  medium:   { bg: "#f59e0b", text: "#1a1a1a",  icon: "🔶", label: "Suspicious" },
  low:      { bg: "#00c896", text: "#fff",      icon: "✅",  label: "Safe" },
};

// Keep track of scanned message IDs to avoid double-scanning
const scannedIds = new Set();


// ── Main Observer ─────────────────────────────────────────────────────────────

class NeuralGuardExtension {
  constructor() {
    this.observer = new MutationObserver(this.#onMutation.bind(this));
    this.#startObserving();
    console.log("[NeuralGuard] Content script loaded 🛡️");
  }

  #startObserving() {
    // Observe the full Gmail app container for dynamic email loading
    const target = document.querySelector('[role="main"]') || document.body;
    this.observer.observe(target, { childList: true, subtree: true });
    // Initial scan on load
    this.#scanVisibleEmails();
  }

  #onMutation(mutations) {
    // Debounce — only scan when new email nodes appear
    const hasNewNodes = mutations.some(m => m.addedNodes.length > 0);
    if (hasNewNodes) {
      clearTimeout(this._debounce);
      this._debounce = setTimeout(() => this.#scanVisibleEmails(), 300);
    }
  }

  // ── Email detection (Gmail selectors) ────────────────────────────────────

  #scanVisibleEmails() {
    // Email list rows
    const rows = document.querySelectorAll("tr.zA");
    rows.forEach(row => this.#processEmailRow(row));

    // Open email view
    const openEmail = document.querySelector('[data-legacy-message-id]');
    if (openEmail) this.#processOpenEmail(openEmail);
  }

  async #processEmailRow(row) {
    const msgId = row.dataset.threadid || row.getAttribute("data-thread-perm-id");
    if (!msgId || scannedIds.has(msgId)) return;
    scannedIds.add(msgId);

    // Extract what we can from the list view
    const subject = row.querySelector(".bog, .y6")?.textContent?.trim() || "";
    const sender  = row.querySelector(".yX.xY, .zF")?.textContent?.trim() || "";
    const snippet = row.querySelector(".y2")?.textContent?.trim() || "";

    const result = await this.#callAPI({ subject, sender, body: snippet });
    if (result) this.#renderRowBadge(row, result);
  }

  async #processOpenEmail(emailEl) {
    const msgId = emailEl.dataset.legacyMessageId;
    if (!msgId || scannedIds.has(`open_${msgId}`)) return;
    scannedIds.add(`open_${msgId}`);

    const subject = document.querySelector("h2.hP")?.textContent?.trim() || "";
    const sender  = document.querySelector(".gD")?.getAttribute("email") || "";
    const body    = document.querySelector(".ii.gt")?.innerText?.trim() || "";
    const htmlBody = document.querySelector(".ii.gt")?.innerHTML || "";
    const urls    = [...document.querySelectorAll(".ii.gt a[href]")]
                      .map(a => a.href)
                      .filter(h => h.startsWith("http"));

    const result = await this.#callAPI({ subject, sender, body, html_body: htmlBody, urls });
    if (result) this.#renderEmailOverlay(emailEl, result);
  }

  // ── API call ──────────────────────────────────────────────────────────────

  async #callAPI(emailData) {
    try {
      const token = await this.#getAuthToken();
      const res = await fetch(SCAN_ENDPOINT, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${token}`,
        },
        body: JSON.stringify(emailData),
      });

      if (!res.ok) throw new Error(`API error: ${res.status}`);
      return await res.json();
    } catch (err) {
      console.warn("[NeuralGuard] API call failed:", err.message);
      return null;
    }
  }

  async #getAuthToken() {
    return new Promise(resolve => {
      chrome.storage.local.get("auth_token", data => resolve(data.auth_token || ""));
    });
  }

  // ── Render: email list row badge ──────────────────────────────────────────

  #renderRowBadge(row, result) {
    if (row.querySelector(".ng-badge")) return;   // already rendered

    const cfg   = RISK_CONFIG[result.risk_level] || RISK_CONFIG.low;
    const pct   = Math.round(result.phishing_probability * 100);
    const badge = document.createElement("div");

    badge.className = "ng-badge";
    Object.assign(badge.style, {
      display:        "inline-flex",
      alignItems:     "center",
      gap:            "4px",
      background:     cfg.bg,
      color:          cfg.text,
      borderRadius:   "4px",
      padding:        "2px 7px",
      fontSize:       "11px",
      fontWeight:     "600",
      fontFamily:     "monospace",
      cursor:         "pointer",
      marginRight:    "8px",
      flexShrink:     "0",
      zIndex:         "9999",
    });

    badge.innerHTML = `${cfg.icon} ${cfg.label} ${pct}%`;
    badge.title = result.top_flags?.join("\n") || "Click for details";
    badge.addEventListener("click", e => {
      e.stopPropagation();
      this.#showDetailPopup(result);
    });

    // Inject before subject column
    const subjectCell = row.querySelector(".bog, .a4W");
    if (subjectCell) subjectCell.prepend(badge);

    // Red border on critical/high
    if (["critical", "high"].includes(result.risk_level)) {
      row.style.borderLeft = `3px solid ${cfg.bg}`;
      row.style.backgroundColor = `${cfg.bg}11`;
    }
  }

  // ── Render: open email overlay ────────────────────────────────────────────

  #renderEmailOverlay(emailEl, result) {
    if (emailEl.querySelector(".ng-overlay")) return;

    const cfg  = RISK_CONFIG[result.risk_level] || RISK_CONFIG.low;
    const pct  = Math.round(result.phishing_probability * 100);
    const isPhish = ["critical", "high"].includes(result.risk_level);

    const overlay = document.createElement("div");
    overlay.className = "ng-overlay";
    Object.assign(overlay.style, {
      background:    isPhish ? `${cfg.bg}18` : "transparent",
      border:        isPhish ? `1px solid ${cfg.bg}66` : "none",
      borderRadius:  "8px",
      padding:       isPhish ? "12px 16px" : "0",
      marginBottom:  "12px",
      fontFamily:    "system-ui, sans-serif",
    });

    const flags = (result.top_flags || []).slice(0, 3)
      .map(f => `<li style="font-size:12px;margin-bottom:3px;color:#555">• ${f}</li>`)
      .join("");

    overlay.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
        <div style="display:flex;align-items:center;gap:8px">
          <span style="font-size:20px">${cfg.icon}</span>
          <div>
            <strong style="font-size:14px;color:${isPhish ? cfg.bg : '#2d7a4f'}">${cfg.label} — ${pct}% phishing probability</strong>
            <div style="font-size:11px;color:#888;margin-top:1px">Powered by NeuralGuard · RoBERTa + CLIP + URLTran</div>
          </div>
        </div>
        <button class="ng-why-btn" style="padding:5px 12px;border:1px solid ${cfg.bg};background:transparent;color:${cfg.bg};border-radius:6px;cursor:pointer;font-size:12px;font-weight:600">
          Why? ›
        </button>
      </div>
      ${flags ? `<ul style="margin:8px 0 0 0;padding:0;list-style:none">${flags}</ul>` : ""}
    `;

    overlay.querySelector(".ng-why-btn")?.addEventListener("click", () => {
      this.#showDetailPopup(result);
    });

    emailEl.prepend(overlay);
  }

  // ── Detail popup ──────────────────────────────────────────────────────────

  #showDetailPopup(result) {
    const existing = document.getElementById("ng-popup");
    if (existing) existing.remove();

    const cfg    = RISK_CONFIG[result.risk_level] || RISK_CONFIG.low;
    const pct    = Math.round(result.phishing_probability * 100);
    const popup  = document.createElement("div");
    popup.id     = "ng-popup";

    Object.assign(popup.style, {
      position:     "fixed",
      top:          "50%",
      left:         "50%",
      transform:    "translate(-50%, -50%)",
      width:        "400px",
      maxWidth:     "90vw",
      background:   "#0c0f1e",
      border:       `1px solid ${cfg.bg}55`,
      borderRadius: "12px",
      padding:      "20px 22px",
      zIndex:       "999999",
      color:        "#dce8ff",
      fontFamily:   "system-ui, sans-serif",
      boxShadow:    "0 20px 60px rgba(0,0,0,0.6)",
    });

    const modalities = result.modalities || {};
    const modalHtml = Object.entries(modalities).map(([name, data]) => `
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
        <span style="font-size:11px;font-family:monospace;color:#7a90b8;min-width:75px">${name.toUpperCase()}</span>
        <div style="flex:1;height:4px;background:rgba(255,255,255,0.08);border-radius:2px;overflow:hidden">
          <div style="height:100%;width:${Math.round(data.score*100)}%;background:${cfg.bg};border-radius:2px"></div>
        </div>
        <span style="font-family:monospace;font-size:11px;color:${cfg.bg};min-width:32px;text-align:right">${Math.round(data.score*100)}%</span>
      </div>
    `).join("");

    const flagsHtml = (result.top_flags || []).slice(0, 5).map(f => `
      <div style="font-size:12px;color:#8892b0;margin-bottom:5px;display:flex;gap:6px">
        <span style="color:${cfg.bg};flex-shrink:0">›</span>${f}
      </div>
    `).join("");

    popup.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:16px">
        <div>
          <div style="font-size:18px;font-weight:700;color:${cfg.bg}">${cfg.icon} ${pct}% Phishing Risk</div>
          <div style="font-size:11px;color:#445270;margin-top:2px">NeuralGuard v${result.model_version || "2.3.1"} · ${result.latency_ms || "—"}ms</div>
        </div>
        <button id="ng-close" style="background:transparent;border:none;color:#445270;font-size:18px;cursor:pointer;padding:0;line-height:1">✕</button>
      </div>

      <div style="margin-bottom:14px">
        <div style="font-size:11px;color:#445270;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Modality Scores</div>
        ${modalHtml}
      </div>

      ${flagsHtml ? `
        <div>
          <div style="font-size:11px;color:#445270;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Detection Flags</div>
          ${flagsHtml}
        </div>
      ` : ""}

      <div style="display:flex;gap:8px;margin-top:16px;flex-wrap:wrap">
        <button id="ng-report-fp" style="flex:1;padding:7px;border-radius:6px;border:1px solid rgba(255,255,255,0.1);background:transparent;color:#7a90b8;font-size:12px;cursor:pointer">Report as Safe</button>
        <button id="ng-report-fn" style="flex:1;padding:7px;border-radius:6px;border:1px solid rgba(255,255,255,0.1);background:transparent;color:#7a90b8;font-size:12px;cursor:pointer">Report as Phishing</button>
      </div>
    `;

    document.body.appendChild(popup);

    popup.querySelector("#ng-close")?.addEventListener("click", () => popup.remove());
    popup.querySelector("#ng-report-fp")?.addEventListener("click", () => {
      this.#submitFeedback(result, "false_positive");
      popup.remove();
    });
    popup.querySelector("#ng-report-fn")?.addEventListener("click", () => {
      this.#submitFeedback(result, "false_negative");
      popup.remove();
    });

    // Click outside to close
    setTimeout(() => {
      document.addEventListener("click", function close(e) {
        if (!popup.contains(e.target)) {
          popup.remove();
          document.removeEventListener("click", close);
        }
      });
    }, 100);
  }

  // ── Feedback ──────────────────────────────────────────────────────────────

  async #submitFeedback(result, feedback_type) {
    try {
      const token = await this.#getAuthToken();
      await fetch(`${API_BASE}/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
        body: JSON.stringify({
          scan_result:   result,
          feedback_type: feedback_type,
          timestamp:     new Date().toISOString(),
        }),
      });
      console.log(`[NeuralGuard] Feedback submitted: ${feedback_type}`);
    } catch (err) {
      console.warn("[NeuralGuard] Feedback failed:", err.message);
    }
  }
}

// ── Bootstrap ─────────────────────────────────────────────────────────────────
if (window.location.hostname === "mail.google.com") {
  window.neuralGuard = new NeuralGuardExtension();
}
