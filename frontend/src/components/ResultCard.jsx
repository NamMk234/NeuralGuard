// frontend/src/components/ResultCard.jsx

const RISK_CONFIG = {
  critical: { color: "#f43f5e", bg: "rgba(244,63,94,0.08)", border: "rgba(244,63,94,0.32)", icon: "⛔", label: "PHISHING DETECTED" },
  high:     { color: "#fb923c", bg: "rgba(251,146,60,0.08)", border: "rgba(251,146,60,0.3)", icon: "⚠️",  label: "HIGH RISK" },
  medium:   { color: "#fbbf24", bg: "rgba(251,191,36,0.08)", border: "rgba(251,191,36,0.28)", icon: "🔶", label: "SUSPICIOUS" },
  low:      { color: "#14b8a6", bg: "rgba(20,184,166,0.08)",  border: "rgba(20,184,166,0.25)",  icon: "✅",  label: "LEGITIMATE" },
};

export default function ResultCard({ result }) {
  const normalized = normalizeResult(result);
  const cfg = RISK_CONFIG[normalized.risk_level] || RISK_CONFIG.low;
  const pct = Math.round(normalized.phishing_probability * 100);
  const actions = getRemediationActions(result);
  const headline = normalized.summary_label || cfg.label;

  return (
    <div className="result-card" style={{ background: cfg.bg, border: `1px solid ${cfg.border}` }}>
      {/* Header */}
      <div className="result-header">
        <div className="result-verdict" style={{ color: cfg.color }}>
          <span className="verdict-icon">{cfg.icon}</span>
          <span className="verdict-label">{headline}</span>
          <span className="verdict-pct">{pct}%</span>
        </div>
        <div className="result-meta">
          <span>{normalized.model_version ? `v${normalized.model_version}` : "AI phishing model"}</span>
          {normalized.latency_ms != null && <span>⚡ {normalized.latency_ms}ms</span>}
        </div>
      </div>

      {/* Risk gauge */}
      <div className="gauge-wrapper">
        <div className="gauge-label">Phishing probability</div>
        <div className="gauge-track">
          <div className="gauge-fill"
            style={{ width: `${pct}%`, background: cfg.color }} />
        </div>
        <div className="gauge-pct" style={{ color: cfg.color }}>{pct}%</div>
      </div>

      {/* Modality breakdown */}
      {normalized.modalities && (
        <div className="modalities">
          <div className="modalities-title">Modality Scores</div>
          {Object.entries(normalized.modalities).map(([name, data]) => (
            <div key={name} className="modality-row">
              <span className="mod-name">{name.toUpperCase()}</span>
              <div className="mod-track">
                <div className="mod-fill"
                  style={{
                    width: `${Math.round(data.score * 100)}%`,
                    background: data.score > 0.5 ? cfg.color : "#14b8a6",
                  }} />
              </div>
              <span className="mod-pct" style={{ color: data.score > 0.5 ? cfg.color : "#14b8a6" }}>
                {Math.round(data.score * 100)}%
              </span>
              <span className="mod-lat">{data.latency_ms}ms</span>
            </div>
          ))}
        </div>
      )}

      {/* Top flags */}
      {normalized.top_flags?.length > 0 && (
        <div className="flags-section">
          <div className="flags-title">Detection Reasons</div>
          {normalized.top_flags.map((flag, i) => (
            <div key={i} className="flag-item">
              <span className="flag-dot" style={{ background: cfg.color }}></span>
              {flag}
            </div>
          ))}
        </div>
      )}

      <div className="remediation-section">
        <div className="flags-title">Recommended Actions</div>
        {actions.map((action, i) => (
          <div key={i} className="flag-item">
            <span className="flag-dot" style={{ background: cfg.color }}></span>
            {action}
          </div>
        ))}
      </div>
    </div>
  );
}

function getRemediationActions(result) {
  const normalized = normalizeResult(result);
  const actions = [];
  const isPhish = normalized.verdict === "PHISHING";
  const level = normalized.risk_level;
  const flags = (normalized.top_flags || []).map((f) => f.toLowerCase());

  if (isPhish) {
    actions.push("Do not click links or open attachments from this email.");
    actions.push("Report to your SOC/IT team and quarantine this message.");
  } else {
    actions.push("Email appears safe, but still verify sensitive requests via another channel.");
  }

  if (flags.some((f) => f.includes("typosquat") || f.includes("domain"))) {
    actions.push("Check the sender domain and URL spelling carefully before responding.");
  }
  if (flags.some((f) => f.includes("urgency") || f.includes("credential"))) {
    actions.push("Treat urgent credential/payment requests as suspicious until verified.");
  }
  if (level === "critical" || level === "high") {
    actions.push("Block sender/domain at gateway level if this is a managed environment.");
  }

  return [...new Set(actions)].slice(0, 5);
}

function normalizeResult(result) {
  if (result?.prediction) {
    const isPhish = result.prediction === "phishing";
    const confidence = Number(result.confidence ?? 0);
    return {
      phishing_probability: confidence,
      risk_level: getRiskLevel(confidence),
      verdict: isPhish ? "PHISHING" : "LEGITIMATE",
      summary_label: result.summary_label || null,
      top_flags: Array.isArray(result.reasons) ? result.reasons : [],
      model_version: "simple-ai",
      latency_ms: null,
      modalities: null,
    };
  }
  return result || {};
}

function getRiskLevel(score) {
  if (score < 0.3) return "low";
  if (score < 0.6) return "medium";
  if (score < 0.85) return "high";
  return "critical";
}
