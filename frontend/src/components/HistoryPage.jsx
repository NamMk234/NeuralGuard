// frontend/src/components/HistoryPage.jsx
import { useEffect, useState } from "react";
import { feedbackApi } from "../api/client";
import { clearScanHistory, getScanHistory } from "../utils/scanHistory";

const SAMPLE_HISTORY = [
  { id:"sc_001", time:"2025-01-15 14:32", verdict:"PHISHING", risk:"critical", score:0.97, latency:43, sender:"paypa1@verify.net",        subject:"URGENT: Account suspended" },
  { id:"sc_002", time:"2025-01-15 14:28", verdict:"LEGITIMATE",risk:"low",    score:0.02, latency:38, sender:"notifications@github.com",  subject:"PR #42 opened by alex" },
  { id:"sc_003", time:"2025-01-15 14:21", verdict:"PHISHING", risk:"critical", score:0.94, latency:51, sender:"security@barclays-verify.ru",subject:"Account limited" },
  { id:"sc_004", time:"2025-01-15 14:18", verdict:"LEGITIMATE",risk:"low",    score:0.03, latency:35, sender:"noreply@medium.com",         subject:"Your weekly digest" },
  { id:"sc_005", time:"2025-01-15 14:05", verdict:"PHISHING", risk:"high",    score:0.88, latency:47, sender:"apple-id@secure-apple.xyz",  subject:"Verify your Apple ID" },
  { id:"sc_006", time:"2025-01-15 13:59", verdict:"LEGITIMATE",risk:"low",    score:0.01, latency:33, sender:"team@slack.com",             subject:"New message in #general" },
  { id:"sc_007", time:"2025-01-15 13:45", verdict:"PHISHING", risk:"medium",  score:0.72, latency:55, sender:"support@amaz0n-help.com",    subject:"Your order needs action" },
  { id:"sc_008", time:"2025-01-15 13:30", verdict:"LEGITIMATE",risk:"low",    score:0.04, latency:40, sender:"billing@digitalocean.com",   subject:"Your invoice is ready" },
];

const RISK_COLORS = {
  critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#14b8a6",
};

export default function HistoryPage() {
  const [filter, setFilter]   = useState("all");
  const [search, setSearch]   = useState("");
  const [selected, setSelected] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [lastFeedbackId, setLastFeedbackId] = useState(null);
  const [reportItem, setReportItem] = useState(null);
  const [historyRows, setHistoryRows] = useState([]);

  useEffect(() => {
    const localRows = getScanHistory();
    setHistoryRows(localRows.length ? localRows : SAMPLE_HISTORY);
  }, []);

  useEffect(() => {
    const handler = () => {
      // when dashboard footer emits ng:open:report-missed, auto open selected item (if any)
      if (selected) {
        document.getElementById(`hi-${selected.id}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    };
    window.addEventListener("ng:open:report-missed", handler);
    return () => window.removeEventListener("ng:open:report-missed", handler);
  }, [selected]);

  const filtered = historyRows.filter(h => {
    const matchFilter = filter === "all" || h.verdict.toLowerCase() === filter;
    const matchSearch = !search ||
      h.sender.toLowerCase().includes(search.toLowerCase()) ||
      h.subject.toLowerCase().includes(search.toLowerCase());
    return matchFilter && matchSearch;
  });

  const total = historyRows.length;
  const phishingCount = historyRows.filter((h) => h.verdict === "PHISHING").length;
  const legitCount = total - phishingCount;
  const avgLatency = total ? Math.round(historyRows.reduce((acc, h) => acc + (h.latency || 0), 0) / total) : 0;

  function downloadCsv(filename, rows) {
    const escape = (v) => `"${String(v ?? "").replaceAll('"', '""')}"`;
    const csv = rows.map((r) => r.map(escape).join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="history-page">
      <div className="history-report-top">
        <div className="history-report-card">
          <div className="history-report-label">Total scans</div>
          <div className="history-report-value">{total}</div>
        </div>
        <div className="history-report-card">
          <div className="history-report-label">Phishing detected</div>
          <div className="history-report-value" style={{ color: "#fda4af" }}>{phishingCount}</div>
        </div>
        <div className="history-report-card">
          <div className="history-report-label">Legitimate</div>
          <div className="history-report-value" style={{ color: "#5eead4" }}>{legitCount}</div>
        </div>
        <div className="history-report-card">
          <div className="history-report-label">Avg latency</div>
          <div className="history-report-value">{avgLatency}ms</div>
        </div>
      </div>

      <div className="history-header">
        <h1>Scan Reports</h1>
        <div className="history-controls">
          <input className="search-input" placeholder="Search sender or subject..."
            value={search} onChange={e => setSearch(e.target.value)} />
          <div className="filter-btns">
            {["all", "phishing", "legitimate"].map(f => (
              <button key={f} className={`filter-btn ${filter === f ? "active" : ""}`}
                onClick={() => setFilter(f)}>
                {f.charAt(0).toUpperCase() + f.slice(1)}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="history-count">
        Showing {filtered.length} of {historyRows.length} scans
      </div>

      <div style={{ marginBottom: 12 }}>
        <button
          className="hi-btn"
          onClick={() => {
            clearScanHistory();
            setSelected(null);
            setReportItem(null);
            setHistoryRows(SAMPLE_HISTORY);
          }}
        >
          Clear saved local history
        </button>
      </div>

      <div className="history-list">
        {filtered.map(h => (
          <div key={h.id}
            className={`history-item ${selected?.id === h.id ? "selected" : ""}`}
            onClick={() => setSelected(selected?.id === h.id ? null : h)}
            style={{ borderLeft: `3px solid ${RISK_COLORS[h.risk]}` }}>
            <div className="hi-main">
              <div className="hi-left">
                <span className="hi-verdict"
                  style={{ color: h.verdict === "PHISHING" ? "#f43f5e" : "#14b8a6" }}>
                  {h.verdict === "PHISHING" ? "⛔" : "✅"} {h.verdict}
                </span>
                <span className="hi-sender">{h.sender}</span>
                <span className="hi-subject">{h.subject}</span>
              </div>
              <div className="hi-right">
                <span className="hi-score" style={{ color: RISK_COLORS[h.risk] }}>
                  {Math.round(h.score * 100)}%
                </span>
                <span className="hi-time">{h.time.split(" ")[1]}</span>
                <span className="hi-lat">{h.latency}ms</span>
              </div>
            </div>

            {selected?.id === h.id && (
              <div className="hi-detail">
                <div className="hi-detail-row">
                  <span>Scan ID</span><span style={{fontFamily:"monospace",fontSize:12}}>{h.id}</span>
                </div>
                <div className="hi-detail-row">
                  <span>Risk Level</span>
                  <span style={{ color: RISK_COLORS[h.risk], fontWeight: 600, textTransform: "capitalize" }}>
                    {h.risk}
                  </span>
                </div>
                <div className="hi-detail-row">
                  <span>Latency</span><span>{h.latency}ms</span>
                </div>
                <div className="hi-detail-row">
                  <span>Timestamp</span><span>{h.time}</span>
                </div>
                <div className="hi-actions">
                  <button className="hi-btn">🔍 Re-scan</button>
                  <button className="hi-btn" onClick={() => setReportItem(h)}>📋 Full Report</button>
                  <button
                    className="hi-btn hi-btn-red"
                    disabled={submitting}
                    onClick={async () => {
                      setSubmitting(true);
                      try {
                        const res = await feedbackApi.submit(
                          h.verdict === "PHISHING" ? "false_positive" : "false_negative",
                          h.score,
                          `Dashboard history Quick feedback for ${h.id}`
                        );
                        setLastFeedbackId(res.feedback_id);
                      } finally {
                        setSubmitting(false);
                      }
                    }}
                  >
                    {submitting ? "Sending..." : "⚑ Report FP / FN"}
                  </button>
                </div>
                {lastFeedbackId && (
                  <div className="history-feedback-note">
                    Feedback recorded as <code>{lastFeedbackId}</code>. This would be used in retraining.
                  </div>
                )}
              </div>
            )}
          </div>
        ))}
      </div>

      {reportItem && (
        <div className="report-overlay" onClick={() => setReportItem(null)}>
          <div className="report-modal" onClick={(e) => e.stopPropagation()}>
            <div className="report-modal-head">
              <h2>Incident Report</h2>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  className="hi-btn"
                  onClick={() => {
                    const rows = [
                      ["scan_id", reportItem.id],
                      ["timestamp", reportItem.time],
                      ["verdict", reportItem.verdict],
                      ["risk_level", reportItem.risk],
                      ["confidence_pct", Math.round(reportItem.score * 100)],
                      ["sender", reportItem.sender],
                      ["subject", reportItem.subject],
                      ["latency_ms", reportItem.latency],
                    ];
                    downloadCsv(`neuralguard-report-${reportItem.id}.csv`, [
                      ["field", "value"],
                      ...rows,
                    ]);
                  }}
                >
                  Export CSV
                </button>
                <button className="hi-btn" onClick={() => setReportItem(null)}>Close</button>
              </div>
            </div>
            <div className="report-grid">
              <div><strong>Scan ID</strong><span>{reportItem.id}</span></div>
              <div><strong>Verdict</strong><span>{reportItem.verdict}</span></div>
              <div><strong>Risk</strong><span style={{ color: RISK_COLORS[reportItem.risk] }}>{reportItem.risk}</span></div>
              <div><strong>Confidence</strong><span>{Math.round(reportItem.score * 100)}%</span></div>
              <div><strong>Sender</strong><span>{reportItem.sender}</span></div>
              <div><strong>Subject</strong><span>{reportItem.subject}</span></div>
              <div><strong>Latency</strong><span>{reportItem.latency}ms</span></div>
              <div><strong>Timestamp</strong><span>{reportItem.time}</span></div>
            </div>
            <div className="report-notes">
              <h3>Analyst Notes</h3>
              <p>
                This report summarizes the model decision, risk profile, and sender metadata for triage.
                Use it as supporting evidence when escalating to SOC/IT or submitting a false-positive/false-negative correction.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
