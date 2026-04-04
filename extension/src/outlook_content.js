// extension/src/outlook_content.js
/**
 * NeuralGuard — Outlook Web (outlook.live.com / outlook.office.com) Content Script
 *
 * Outlook has a different DOM structure than Gmail, so it needs its own selectors.
 * Key differences from Gmail:
 *  - Emails in the list: [data-convid] or [role="option"]
 *  - Open email: [role="main"] > [role="region"]
 *  - Subject:    [aria-label="Message subject"] or h1 in reading pane
 *  - Sender:     [aria-label^="From"]
 */

const API_BASE  = "https://api.neuralguard.io/v1";
const scannedIds = new Set();

class NeuralGuardOutlook {
  constructor() {
    this.observer = new MutationObserver(this.#onMutation.bind(this));
    this.#startObserving();
    console.log("[NeuralGuard] Outlook content script loaded 🛡️");
  }

  #startObserving() {
    const target = document.querySelector('[role="main"]') || document.body;
    this.observer.observe(target, { childList: true, subtree: true });
    this.#scanVisibleEmails();
  }

  #onMutation(mutations) {
    const hasNew = mutations.some(m => m.addedNodes.length > 0);
    if (hasNew) {
      clearTimeout(this._debounce);
      this._debounce = setTimeout(() => this.#scanVisibleEmails(), 400);
    }
  }

  // ── Outlook email list rows ───────────────────────────────────────────────

  #scanVisibleEmails() {
    // Outlook email list items
    const rows = document.querySelectorAll('[role="option"][data-convid], [role="listitem"][data-convid]');
    rows.forEach(row => this.#processRow(row));

    // Outlook reading pane
    const pane = document.querySelector('[role="region"][tabindex="-1"]');
    if (pane) this.#processReadingPane(pane);
  }

  async #processRow(row) {
    const convId = row.dataset.convid;
    if (!convId || scannedIds.has(convId)) return;
    scannedIds.add(convId);

    const subject = row.querySelector('[class*="subject"]')?.textContent?.trim()
                 || row.querySelector('[aria-label]')?.getAttribute("aria-label")?.trim()
                 || "";
    const sender  = row.querySelector('[class*="sender"]')?.textContent?.trim()
                 || row.querySelector('[class*="from"]')?.textContent?.trim()
                 || "";
    const snippet = row.querySelector('[class*="preview"]')?.textContent?.trim() || "";

    const result = await this.#callAPI({ subject, sender, body: snippet });
    if (result) this.#renderRowBadge(row, result);
  }

  async #processReadingPane(pane) {
    const paneId = pane.getAttribute("aria-label") || "reading-pane";
    if (scannedIds.has(`pane_${paneId}`)) return;
    scannedIds.add(`pane_${paneId}`);

    const subject = document.querySelector('h1[tabindex]')?.textContent?.trim()
                 || document.querySelector('[aria-label="Message subject"]')?.textContent?.trim()
                 || "";
    const senderEl = document.querySelector('[aria-label^="From"]')
                  || document.querySelector('[class*="senderCard"]');
    const sender   = senderEl?.textContent?.trim() || "";

    // Body text from reading pane
    const bodyEl  = pane.querySelector('[role="document"]') || pane;
    const body     = bodyEl.innerText?.slice(0, 5000) || "";
    const htmlBody = bodyEl.innerHTML?.slice(0, 50000) || "";

    // URLs from reading pane
    const urls = [...pane.querySelectorAll('a[href^="http"]')]
                   .map(a => a.href)
                   .filter(Boolean)
                   .slice(0, 20);

    const result = await this.#callAPI({ subject, sender, body, html_body: htmlBody, urls });
    if (result) this.#renderPaneBanner(pane, result);
  }

  // ── API ───────────────────────────────────────────────────────────────────

  async #callAPI(emailData) {
    try {
      const token = await this.#getToken();
      const res = await fetch(`${API_BASE}/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token && { Authorization: `Bearer ${token}` }),
        },
        body: JSON.stringify(emailData),
      });
      if (!res.ok) throw new Error(`API ${res.status}`);
      return res.json();
    } catch (err) {
      console.warn("[NeuralGuard Outlook]", err.message);
      return null;
    }
  }

  async #getToken() {
    return new Promise(r => chrome.storage.local.get("auth_token", d => r(d.auth_token || null)));
  }

  // ── Render ────────────────────────────────────────────────────────────────

  #renderRowBadge(row, result) {
    if (row.querySelector(".ng-badge")) return;

    const isPhish = ["critical","high"].includes(result.risk_level);
    const pct     = Math.round(result.phishing_probability * 100);
    const colors  = { critical:"#ff3d6b", high:"#ff7a1a", medium:"#f59e0b", low:"#00c896" };
    const color   = colors[result.risk_level] || "#00c896";

    const badge = document.createElement("div");
    badge.className = "ng-badge";
    Object.assign(badge.style, {
      display:       "inline-flex",
      alignItems:    "center",
      gap:           "4px",
      background:    `${color}22`,
      color:         color,
      border:        `1px solid ${color}55`,
      borderRadius:  "4px",
      padding:       "1px 6px",
      fontSize:      "11px",
      fontWeight:    "700",
      cursor:        "pointer",
      marginLeft:    "6px",
      flexShrink:    "0",
    });

    badge.textContent = `${isPhish ? "⛔" : "✅"} ${pct}%`;
    badge.title = (result.top_flags || []).join("\n") || "NeuralGuard scan";
    badge.addEventListener("click", e => { e.stopPropagation(); this.#showPopup(result); });

    // Insert after sender name in row
    const senderEl = row.querySelector('[class*="sender"]') || row.firstElementChild;
    if (senderEl) senderEl.appendChild(badge);

    if (isPhish) {
      row.style.borderLeft = `3px solid ${color}`;
    }
  }

  #renderPaneBanner(pane, result) {
    if (pane.querySelector(".ng-overlay")) return;

    const isPhish = ["critical","high"].includes(result.risk_level);
    if (!isPhish) return;   // Only show banner for high-risk emails in Outlook

    const pct    = Math.round(result.phishing_probability * 100);
    const colors = { critical:"#ff3d6b", high:"#ff7a1a" };
    const color  = colors[result.risk_level] || "#ff3d6b";

    const banner = document.createElement("div");
    banner.className = "ng-overlay";
    Object.assign(banner.style, {
      background:    `${color}10`,
      border:        `1px solid ${color}44`,
      borderRadius:  "8px",
      padding:       "12px 16px",
      margin:        "8px 16px",
      fontFamily:    "system-ui, sans-serif",
      fontSize:      "13px",
    });

    const flags = (result.top_flags || []).slice(0, 3)
      .map(f => `<li style="margin-bottom:3px;color:#444">• ${f}</li>`).join("");

    banner.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
        <div>
          <strong style="color:${color};font-size:14px">⛔ Phishing Detected — ${pct}% probability</strong>
          <div style="font-size:11px;color:#888;margin-top:2px">NeuralGuard AI · RoBERTa + CLIP + URLTran</div>
        </div>
        <button class="ng-why-btn" style="padding:5px 12px;border:1px solid ${color};background:transparent;color:${color};border-radius:6px;cursor:pointer;font-size:12px;font-weight:600;margin-left:auto">
          Why? ›
        </button>
      </div>
      ${flags ? `<ul style="margin:8px 0 0;padding:0;list-style:none">${flags}</ul>` : ""}
    `;

    banner.querySelector(".ng-why-btn")?.addEventListener("click", () => this.#showPopup(result));
    pane.prepend(banner);
  }

  #showPopup(result) {
    // Reuse same popup logic as Gmail content script
    const evt = new CustomEvent("ng:show-popup", { detail: result });
    document.dispatchEvent(evt);
  }
}

// ── Bootstrap ─────────────────────────────────────────────────────────────────
if (window.location.hostname.includes("outlook")) {
  window.neuralGuardOutlook = new NeuralGuardOutlook();
}
