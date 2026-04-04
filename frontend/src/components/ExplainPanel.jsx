// frontend/src/components/ExplainPanel.jsx
import { useState, useEffect } from "react";
import { getApiBaseUrl } from "../api/baseUrl";

const API = getApiBaseUrl();

export default function ExplainPanel({ sender, subject, body, urls }) {
  const [data, setData]     = useState(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab]       = useState("lime");

  useEffect(() => {
    setLoading(true);
    fetch(`${API}/v1/explain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sender, subject, body,
        urls: urls.split("\n").filter(Boolean),
      }),
    })
      .then(r => r.json())
      .then(d => { setData(d); setLoading(false); })
      .catch(() => setLoading(false));
  }, []);

  if (loading) return <div className="explain-loading">⏳ Generating SHAP + LIME explanation...</div>;
  if (!data)   return <div className="explain-loading">Could not load explanation.</div>;

  return (
    <div className="explain-panel">
      <div className="explain-nl">{data.natural_language}</div>

      {/* XAI tabs */}
      <div className="xai-tabs">
        {["lime", "shap", "breakdown"].map(t => (
          <button key={t} className={`xai-tab ${tab === t ? "active" : ""}`}
            onClick={() => setTab(t)}>
            {t === "lime" ? "LIME Words" : t === "shap" ? "SHAP Features" : "Confidence"}
          </button>
        ))}
      </div>

      {/* LIME: word highlighting */}
      {tab === "lime" && data.lime_words?.length > 0 && (
        <div className="lime-section">
          <p className="xai-desc">Words highlighted in <span style={{ color: "#f43f5e" }}>red</span> indicate phishing signals. <span style={{ color: "#14b8a6" }}>Green</span> indicates legitimate signals.</p>
          <div className="lime-words">
            {data.lime_words.map((item, i) => {
              const intensity = Math.min(Math.abs(item.weight) * 4, 1);
              const color = item.weight > 0
                ? `rgba(255,61,107,${0.15 + intensity * 0.6})`
                : `rgba(0,200,150,${0.15 + intensity * 0.5})`;
              return (
                <span key={i} className="lime-word"
                  style={{ background: color }}
                  title={`Weight: ${item.weight.toFixed(3)}`}>
                  {item.word}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/* SHAP: feature importance bars */}
      {tab === "shap" && data.shap_features?.length > 0 && (
        <div className="shap-section">
          <p className="xai-desc">SHAP values show how much each feature contributed to the phishing score.</p>
          {data.shap_features.map((item, i) => {
            const pct = Math.min(Math.abs(item.shap_value) * 200, 100);
            return (
              <div key={i} className="shap-row">
                <span className="shap-feat">{item.feature.replace(/_/g, " ")}</span>
                <div className="shap-track">
                  <div className="shap-fill"
                    style={{ width: `${pct}%`, background: item.shap_value > 0 ? "#f43f5e" : "#14b8a6" }} />
                </div>
                <span className="shap-val" style={{ color: item.shap_value > 0 ? "#f43f5e" : "#14b8a6" }}>
                  {item.shap_value > 0 ? "+" : ""}{item.shap_value.toFixed(3)}
                </span>
              </div>
            );
          })}
        </div>
      )}

      {/* Confidence breakdown pie */}
      {tab === "breakdown" && data.confidence_breakdown && (
        <div className="breakdown-section">
          <p className="xai-desc">How much each AI modality contributed to the final score.</p>
          {Object.entries(data.confidence_breakdown).map(([key, val]) => {
            const label = key.replace("_contribution", "").replace("_", " ").toUpperCase();
            const colors = { text: "#06b6d4", visual: "#8b5cf6", url: "#f43f5e", dom: "#14b8a6" };
            const type   = Object.keys(colors).find(k => key.includes(k)) || "text";
            return (
              <div key={key} className="breakdown-row">
                <span className="bd-label">{label}</span>
                <div className="bd-track">
                  <div className="bd-fill" style={{ width: `${val * 100}%`, background: colors[type] }} />
                </div>
                <span className="bd-pct" style={{ color: colors[type] }}>{Math.round(val * 100)}%</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
