// frontend/src/components/Dashboard.jsx
import { useState, useEffect } from "react";
import { getApiBaseUrl } from "../api/baseUrl";
import CountUp from "./CountUp";
import ModelNetworkDiagram from "./ModelNetworkDiagram";

const API = getApiBaseUrl();

const MOCK_STATS = {
  total_scanned: 14823,
  phishing_caught: 1247,
  legitimate: 13576,
  false_positives: 29,
  avg_latency_ms: 47,
  accuracy: 97.4,
  f1_score: 97.4,
  model_version: "2.3.1",
  recent: [
    { time: "14:32", verdict: "PHISHING", score: 0.97, sender: "paypa1@verify.net", subject: "URGENT: Account suspended" },
    { time: "14:28", verdict: "LEGITIMATE", score: 0.02, sender: "notifications@github.com", subject: "PR #42 opened by alex" },
    { time: "14:21", verdict: "PHISHING", score: 0.94, sender: "security@barclays-verify.ru", subject: "Your account is limited" },
    { time: "14:18", verdict: "LEGITIMATE", score: 0.03, sender: "noreply@medium.com", subject: "Your weekly digest" },
    { time: "14:05", verdict: "PHISHING", score: 0.91, sender: "apple-id@secure-apple.xyz", subject: "Verify your Apple ID" },
  ],
};

const RISK_DIST = [
  { label: "Critical", value: 38, fill: "linear-gradient(90deg, #dc2626, #f43f5e, #f472b6, #ec4899)" },
  { label: "High",     value: 22, fill: "linear-gradient(90deg, #ea580c, #fb923c, #fdba74)" },
  { label: "Medium",   value: 15, fill: "linear-gradient(90deg, #d97706, #fbbf24, #fde68a)" },
  { label: "Low",      value: 25, fill: "linear-gradient(90deg, #059669, #10b981, #14b8a6, #2dd4bf)" },
];

export default function Dashboard() {
  const [stats] = useState(MOCK_STATS);

  useEffect(() => {
    fetch(`${API}/v1/health/models`).catch(() => {});
  }, []);

  const catchPct = (stats.phishing_caught / stats.total_scanned) * 100;

  const statCards = [
    {
      key: "phishing",
      label: "Phishing Caught",
      hero: true,
      content: (
        <CountUp end={stats.phishing_caught} className="stat-val stat-val--gradient-rose" />
      ),
    },
    {
      key: "total",
      label: "Total Scanned",
      content: (
        <CountUp end={stats.total_scanned} className="stat-val" style={{ color: "var(--accent)" }} />
      ),
    },
    {
      key: "catch",
      label: "Catch Rate",
      content: (
        <CountUp
          end={catchPct}
          decimals={1}
          suffix="%"
          toLocale={false}
          className="stat-val"
          style={{ color: "var(--accent2)" }}
        />
      ),
    },
    {
      key: "fp",
      label: "False Positives",
      content: (
        <CountUp end={stats.false_positives} className="stat-val stat-val--gradient-success" />
      ),
    },
    {
      key: "lat",
      label: "Avg Latency",
      content: (
        <CountUp
          end={stats.avg_latency_ms}
          suffix="ms"
          toLocale={false}
          className="stat-val"
          style={{ color: "var(--purple)" }}
        />
      ),
    },
    {
      key: "f1",
      label: "F1-Score",
      emeraldGlow: true,
      content: (
        <CountUp
          end={stats.f1_score}
          decimals={1}
          suffix="%"
          toLocale={false}
          className="stat-val stat-val--gradient-success"
        />
      ),
    },
  ];

  const tickerItems = [...stats.recent, ...stats.recent];

  return (
    <div className="dashboard">
      <div className="dash-header">
        <h1>Threat Dashboard</h1>
        <span className="dash-live">
          <span className="live-dot" />
          Live
        </span>
      </div>

      <div className="stat-grid stat-grid--bento">
        {statCards.map((s) => (
          <div
            key={s.key}
            className={`stat-card${s.hero ? " stat-card--hero" : ""}${s.emeraldGlow ? " stat-card--emerald-glow" : ""}`}
          >
            {s.content}
            <div className="stat-lbl">{s.label}</div>
          </div>
        ))}
      </div>

      <div className="dash-row">
        <div className="dash-card">
          <div className="dash-card-title">Risk Distribution</div>
          {RISK_DIST.map((r) => (
            <div key={r.label} className="risk-dist-row">
              <span className="rd-label">{r.label}</span>
              <div className="rd-track">
                <div
                  className="rd-fill"
                  style={{
                    width: `${r.value}%`,
                    ["--rd-gradient"]: r.fill,
                  }}
                />
              </div>
              <span className="rd-val" style={{ color: "var(--muted)" }}>
                {r.value}%
              </span>
            </div>
          ))}
        </div>

        <div className="dash-card">
          <div className="dash-card-title">Multimodal AI stack</div>
          <ModelNetworkDiagram />
          <div className="model-version-row">
            <span>Version</span>
            <span style={{ color: "var(--teal)", fontFamily: "var(--font-mono)" }}>
              v{stats.model_version}
            </span>
          </div>
        </div>
      </div>

      <div className="recent-card">
        <div className="dash-card-title">Recent Scans</div>
        <table className="recent-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Verdict</th>
              <th>Score</th>
              <th>Sender</th>
              <th>Subject</th>
            </tr>
          </thead>
          <tbody>
            {stats.recent.map((r, i) => (
              <tr key={i}>
                <td className="td-mono">{r.time}</td>
                <td>
                  <span
                    className={`verdict-badge ${
                      r.verdict === "PHISHING" ? "verdict-badge--phish" : "verdict-badge--safe"
                    }`}
                  >
                    {r.verdict === "PHISHING" ? "⛔" : "✅"} {r.verdict}
                  </span>
                </td>
                <td
                  className="td-mono"
                  style={{ color: r.score > 0.5 ? "#fb7185" : "#5eead4" }}
                >
                  {Math.round(r.score * 100)}%
                </td>
                <td className="td-muted">{r.sender}</td>
                <td className="td-muted">{r.subject}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="threat-ticker" role="region" aria-label="Recent threat activity ticker">
        <div className="threat-ticker-label">Live threat feed</div>
        <div className="threat-ticker-viewport">
          <div className="threat-ticker-track">
            {tickerItems.map((r, i) => (
              <span
                key={`${r.time}-${i}-${r.sender}`}
                className={`threat-ticker-item${r.verdict === "PHISHING" ? " is-phish" : ""}`}
              >
                <strong>{r.time}</strong>
                {" · "}
                {r.verdict}
                {" · "}
                {Math.round(r.score * 100)}%
                {" · "}
                {r.sender}
                {" — "}
                {r.subject}
              </span>
            ))}
          </div>
        </div>
      </div>

      <footer className="dashboard-footer">
        <button
          type="button"
          className="hi-btn hi-btn-red"
          onClick={() => {
            const event = new CustomEvent("ng:open:report-missed");
            window.dispatchEvent(event);
            const url = new URL(window.location.href);
            url.hash = "#history";
            window.history.replaceState(null, "", url.toString());
          }}
        >
          ⛔ Report missed phishing / false positive
        </button>
        <span className="dashboard-footer-hint">
          Submissions are sent to the <code>/v1/feedback</code> endpoint and used for retraining.
        </span>
      </footer>
    </div>
  );
}
