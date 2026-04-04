// frontend/src/components/ThreatIntelPage.jsx
/**
 * Threat Intelligence Dashboard — Live phishing threat feed,
 * IOC (Indicators of Compromise) tracking, and campaign detection.
 */

import { useState, useEffect, useRef } from "react";

const RISK_COLORS = { critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#14b8a6" };

// Simulated live threat feed (in production: from WebSocket broadcast)
const SAMPLE_THREATS = [
  { id: "th001", time: "14:47:12", risk: "critical", type: "Brand Impersonation", target: "PayPal",     sender: "support@paypa1-verify.net",    subject: "URGENT: Account limited",         score: 0.97, flags: ["typosquat", "new domain 2d"] },
  { id: "th002", time: "14:38:55", risk: "critical", type: "Credential Harvest",  target: "Microsoft",  sender: "no-reply@micrоsoft-alert.com",  subject: "Account security alert",          score: 0.96, flags: ["homoglyph", "credential form"] },
  { id: "th003", time: "14:22:34", risk: "high",     type: "AI-Generated",        target: "Barclays",   sender: "security@barclays-review.net",  subject: "Routine security review",         score: 0.88, flags: ["social eng.", "pretexting"] },
  { id: "th004", time: "14:15:01", risk: "high",     type: "Document Lure",       target: "DocuSign",   sender: "noreply@docusign-secure.xyz",   subject: "Sign your document",              score: 0.85, flags: ["new domain", "url redirect"] },
  { id: "th005", time: "13:59:43", risk: "medium",   type: "Package Scam",        target: "DHL",        sender: "tracking@dhl-delivery-uk.com",  subject: "Your parcel requires action",     score: 0.74, flags: ["brand spoof", "urgency"] },
  { id: "th006", time: "13:44:17", risk: "medium",   type: "CEO Fraud",           target: "Enterprise", sender: "ceo.smith@company-secure.co",   subject: "Urgent wire transfer request",    score: 0.71, flags: ["authority", "financial"] },
  { id: "th007", time: "13:30:02", risk: "critical", type: "Tax Phishing",        target: "HMRC",       sender: "refund@hmrc-taxrefund.co.uk",   subject: "Your tax refund is ready",        score: 0.95, flags: ["gov. impersonation", "financial"] },
];

const CAMPAIGNS = [
  { name: "PayPal Q1 Campaign",      count: 47, risk: "critical", color: "#f43f5e", first: "2025-01-10", last: "2025-01-15", domains: ["paypa1-verify.net", "paypal-secure.xyz", "verify-paypal.com"] },
  { name: "Microsoft OAuth Sweep",   count: 31, risk: "high",     color: "#fb923c", first: "2025-01-12", last: "2025-01-15", domains: ["micrоsoft-alert.com", "ms-security-check.net"] },
  { name: "HMRC Tax Season",         count: 18, risk: "critical", color: "#f43f5e", first: "2025-01-08", last: "2025-01-15", domains: ["hmrc-taxrefund.co.uk", "gov-hmrc-refund.com"] },
  { name: "CEO Fraud Wave",          count: 12, risk: "medium",   color: "#f59e0b", first: "2025-01-13", last: "2025-01-15", domains: ["company-secure.co", "exec-wire.net"] },
];

const IOCS = [
  { type: "Domain", value: "paypa1-verify.net",      risk: "critical", seen: 23, added: "2025-01-13" },
  { type: "Domain", value: "micrоsoft-alert.com",    risk: "critical", seen: 18, added: "2025-01-12" },
  { type: "IP",     value: "185.220.101.47",         risk: "high",     seen: 14, added: "2025-01-11" },
  { type: "Domain", value: "hmrc-taxrefund.co.uk",   risk: "critical", seen: 11, added: "2025-01-10" },
  { type: "URL",    value: "paypal.secure-login.xyz/restore", risk: "critical", seen: 9, added: "2025-01-14" },
  { type: "Domain", value: "docusign-secure.xyz",    risk: "high",     seen: 7,  added: "2025-01-12" },
  { type: "IP",     value: "91.108.4.210",           risk: "high",     seen: 6,  added: "2025-01-13" },
  { type: "Hash",   value: "a1b2c3d4...f8e7",       risk: "medium",   seen: 4,  added: "2025-01-14" },
];

export default function ThreatIntelPage() {
  const [threats, setThreats]   = useState(SAMPLE_THREATS);
  const [tab,     setTab]       = useState("feed");
  const [live,    setLive]      = useState(true);
  const [filter,  setFilter]    = useState("all");
  const timerRef = useRef();

  // Simulate live threat updates
  useEffect(() => {
    if (!live) { clearInterval(timerRef.current); return; }

    timerRef.current = setInterval(() => {
      const types    = ["Brand Impersonation", "Credential Harvest", "AI-Generated", "Document Lure"];
      const brands   = ["PayPal", "Google", "Apple", "Amazon", "Barclays"];
      const risks    = ["critical", "high", "medium"];
      const risk     = risks[Math.floor(Math.random() * risks.length)];
      const brand    = brands[Math.floor(Math.random() * brands.length)];

      const now = new Date();
      const newThreat = {
        id:      `th_${Date.now()}`,
        time:    now.toLocaleTimeString(),
        risk,
        type:    types[Math.floor(Math.random() * types.length)],
        target:  brand,
        sender:  `no-reply@${brand.toLowerCase()}-verify.xyz`,
        subject: "Security alert — verify now",
        score:   Math.round((0.7 + Math.random() * 0.29) * 100) / 100,
        flags:   ["live detection"],
      };
      setThreats(t => [newThreat, ...t.slice(0, 19)]);
    }, 8000);

    return () => clearInterval(timerRef.current);
  }, [live]);

  const filtered = filter === "all" ? threats : threats.filter(t => t.risk === filter);

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24, flexWrap: "wrap", gap: 12 }}>
        <div>
          <h1 style={{ fontSize: 26, fontWeight: 800, letterSpacing: "-.02em", marginBottom: 4 }}>
            Threat Intelligence
          </h1>
          <p style={{ color: "var(--muted)", fontSize: 14 }}>
            Live phishing threat feed, IOC tracking, and campaign monitoring.
          </p>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13, color: "var(--muted)" }}>
            <span style={{ width: 8, height: 8, borderRadius: "50%", background: live ? "var(--accent)" : "var(--muted2)", boxShadow: live ? "0 0 10px rgba(6, 182, 212, 0.6)" : "none", animation: live ? "blink 1.5s infinite" : "none" }}/>
            {live ? "Live" : "Paused"}
          </div>
          <button onClick={() => setLive(l => !l)}
            style={{ padding: "7px 14px", border: "1px solid var(--border)", background: live ? "rgba(20, 184, 166, 0.12)" : "transparent", borderRadius: 8, color: live ? "var(--teal)" : "var(--muted)", fontSize: 12, fontWeight: 600, cursor: "pointer", fontFamily: "inherit" }}>
            {live ? "Pause Feed" : "Resume Feed"}
          </button>
        </div>
      </div>

      {/* Tab navigation */}
      <div style={{ display: "flex", gap: 6, marginBottom: 20 }}>
        {["feed", "campaigns", "iocs"].map(t => (
          <button key={t} onClick={() => setTab(t)}
            style={{ padding: "8px 18px", borderRadius: 8, border: "1px solid", fontFamily: "inherit",
              borderColor: tab === t ? "var(--accent)" : "var(--border)",
              background:  tab === t ? "rgba(6, 182, 212, 0.14)" : "transparent",
              color:       tab === t ? "#67e8f9" : "var(--muted)",
              fontSize: 13, fontWeight: 600, cursor: "pointer" }}>
            {t === "feed" ? "📡 Live Feed" : t === "campaigns" ? "🎯 Campaigns" : "🔍 IOCs"}
          </button>
        ))}
      </div>

      {/* ── Live Feed ── */}
      {tab === "feed" && (
        <div>
          <div style={{ display: "flex", gap: 8, marginBottom: 14, flexWrap: "wrap" }}>
            {["all", "critical", "high", "medium"].map(f => (
              <button key={f} onClick={() => setFilter(f)}
                style={{ padding: "5px 12px", borderRadius: 6, border: "1px solid",
                  borderColor: filter === f ? (RISK_COLORS[f] || "var(--accent)") : "var(--border)",
                  background:  filter === f ? `${RISK_COLORS[f] || "#06b6d4"}15` : "transparent",
                  color:       filter === f ? (RISK_COLORS[f] || "#67e8f9") : "var(--muted)",
                  fontSize: 12, fontWeight: 600, cursor: "pointer", fontFamily: "inherit" }}>
                {f.charAt(0).toUpperCase() + f.slice(1)}
              </button>
            ))}
            <span style={{ marginLeft: "auto", fontSize: 12, color: "var(--muted2)", alignSelf: "center" }}>
              {filtered.length} threats
            </span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {filtered.map((t, i) => (
              <div key={t.id} style={{
                background: "var(--s1)", border: `1px solid ${RISK_COLORS[t.risk]}33`,
                borderLeft: `3px solid ${RISK_COLORS[t.risk]}`, borderRadius: 10,
                padding: "12px 16px",
                animation: i === 0 && live ? "slidein .3s ease" : "none",
              }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4, flexWrap: "wrap" }}>
                      <span style={{ background: `${RISK_COLORS[t.risk]}18`, color: RISK_COLORS[t.risk], border: `1px solid ${RISK_COLORS[t.risk]}40`, borderRadius: 4, padding: "1px 7px", fontSize: 10, fontWeight: 700, textTransform: "capitalize" }}>
                        {t.risk}
                      </span>
                      <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text)" }}>{t.type}</span>
                      <span style={{ fontSize: 12, color: "var(--muted)" }}>→ {t.target}</span>
                    </div>
                    <div style={{ fontSize: 12, color: "var(--muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      From: <span style={{ color: RISK_COLORS[t.risk] }}>{t.sender}</span>
                    </div>
                    <div style={{ fontSize: 12, color: "var(--muted2)", marginTop: 2 }}>{t.subject}</div>
                    <div style={{ display: "flex", gap: 5, marginTop: 6, flexWrap: "wrap" }}>
                      {t.flags.map(f => (
                        <span key={f} style={{ background: "var(--s2)", border: "1px solid var(--border)", borderRadius: 4, padding: "1px 6px", fontSize: 10, color: "var(--muted)" }}>{f}</span>
                      ))}
                    </div>
                  </div>
                  <div style={{ textAlign: "right", flexShrink: 0 }}>
                    <div style={{ fontFamily: "monospace", fontSize: 16, fontWeight: 800, color: RISK_COLORS[t.risk] }}>
                      {Math.round(t.score * 100)}%
                    </div>
                    <div style={{ fontSize: 10, color: "var(--muted2)", fontFamily: "monospace" }}>{t.time}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── Campaigns ── */}
      {tab === "campaigns" && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px,1fr))", gap: 14 }}>
          {CAMPAIGNS.map(c => (
            <div key={c.name} style={{ background: "var(--s1)", border: `1px solid ${c.color}33`, borderRadius: 12, padding: "18px 20px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 12 }}>
                <div style={{ fontWeight: 700, fontSize: 14 }}>{c.name}</div>
                <span style={{ fontFamily: "monospace", fontWeight: 800, fontSize: 20, color: c.color }}>{c.count}</span>
              </div>
              <div style={{ display: "flex", gap: 12, fontSize: 12, color: "var(--muted)", marginBottom: 10 }}>
                <span>First seen: {c.first}</span>
                <span>Last: {c.last}</span>
              </div>
              <div style={{ fontSize: 11, color: "var(--muted2)", marginBottom: 6, textTransform: "uppercase", letterSpacing: ".07em" }}>Associated domains</div>
              {c.domains.map(d => (
                <div key={d} style={{ fontFamily: "monospace", fontSize: 11, color: c.color, marginBottom: 3 }}>→ {d}</div>
              ))}
            </div>
          ))}
        </div>
      )}

      {/* ── IOCs ── */}
      {tab === "iocs" && (
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 12, overflow: "hidden" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ background: "var(--s2)" }}>
                {["Type", "Indicator", "Risk", "Seen", "Added"].map(h => (
                  <th key={h} style={{ padding: "10px 14px", textAlign: "left", fontSize: 11, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".07em", fontWeight: 600, borderBottom: "1px solid var(--border)" }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {IOCS.map(ioc => (
                <tr key={ioc.value} style={{ borderBottom: "1px solid rgba(6, 182, 212, 0.06)" }}>
                  <td style={{ padding: "10px 14px" }}>
                    <span style={{ background: "var(--s2)", border: "1px solid var(--border)", borderRadius: 4, padding: "2px 7px", fontSize: 11, fontWeight: 600, color: "var(--muted)" }}>{ioc.type}</span>
                  </td>
                  <td style={{ padding: "10px 14px", fontFamily: "monospace", fontSize: 12, color: RISK_COLORS[ioc.risk], maxWidth: 250, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {ioc.value}
                  </td>
                  <td style={{ padding: "10px 14px" }}>
                    <span style={{ color: RISK_COLORS[ioc.risk], fontWeight: 600, fontSize: 12, textTransform: "capitalize" }}>{ioc.risk}</span>
                  </td>
                  <td style={{ padding: "10px 14px", fontFamily: "monospace", fontSize: 12, color: "var(--muted)" }}>{ioc.seen}×</td>
                  <td style={{ padding: "10px 14px", fontSize: 12, color: "var(--muted2)" }}>{ioc.added}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <style>{`
        @keyframes slidein { from{opacity:0;transform:translateY(-6px)} to{opacity:1;transform:translateY(0)} }
        @keyframes blink { 0%,100%{opacity:1}50%{opacity:.3} }
      `}</style>
    </div>
  );
}
