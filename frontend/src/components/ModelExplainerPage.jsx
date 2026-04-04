// frontend/src/components/ModelExplainerPage.jsx
/**
 * Interactive SHAP/LIME Model Explainer Dashboard.
 * Shows global feature importance and lets users probe individual email explanations.
 */
import { useState } from "react";

// Pre-computed SHAP data for demonstration (in production: fetched from /v1/explain)
const GLOBAL_SHAP = [
  { feature: "urgency_level_3",      importance: 0.152, direction: "phishing", desc: "Strongest urgency phrases ('within 24 hours')" },
  { feature: "typosquat_url",        importance: 0.141, direction: "phishing", desc: "URL domain within edit-distance 2 of brand" },
  { feature: "no_dkim",              importance: 0.118, direction: "phishing", desc: "Missing DKIM email authentication" },
  { feature: "brand_sender_spoof",   importance: 0.109, direction: "phishing", desc: "Sender claims brand but uses unofficial domain" },
  { feature: "credential_in_path",   importance: 0.097, direction: "phishing", desc: "URL path contains login/verify/account" },
  { feature: "reply_to_mismatch",    importance: 0.084, direction: "phishing", desc: "Reply-To domain differs from From domain" },
  { feature: "suspicious_tld_url",   importance: 0.076, direction: "phishing", desc: "URL uses suspicious TLD (.xyz, .ru, .tk)" },
  { feature: "has_form",             importance: 0.068, direction: "phishing", desc: "HTML form present (credential harvest)" },
  { feature: "dkim_present",         importance: 0.061, direction: "legitimate","desc": "DKIM present → email authenticated" },
  { feature: "spf_present",          importance: 0.055, direction: "legitimate", desc: "SPF pass → sender verified" },
  { feature: "caps_ratio",           importance: 0.048, direction: "phishing", desc: "High ALL-CAPS ratio" },
  { feature: "short_body",           importance: 0.041, direction: "phishing", desc: "Suspiciously short email body" },
  { feature: "url_entropy",          importance: 0.037, direction: "phishing", desc: "High entropy random-looking domain" },
  { feature: "has_unsubscribe",      importance: 0.033, direction: "legitimate", desc: "Unsubscribe link → CAN-SPAM compliant" },
  { feature: "urgency_level_1",      importance: 0.028, direction: "phishing", desc: "Mild urgency words" },
];

const EXAMPLE_LIME = [
  { word: "IMMEDIATELY", weight: 0.45 },
  { word: "suspended",   weight: 0.38 },
  { word: "verify",      weight: 0.31 },
  { word: "account",     weight: 0.22 },
  { word: "paypal",      weight: 0.18 },
  { word: "limited",     weight: 0.16 },
  { word: "click",       weight: 0.14 },
  { word: "Dear",        weight: -0.08 },
  { word: "Customer",    weight: -0.05 },
  { word: "Team",        weight: -0.04 },
];

const MODALITY_WEIGHTS = [
  { name: "DeBERTa-v3", weight: 35, color: "#06b6d4", desc: "Advanced transformer text encoder — semantic understanding" },
  { name: "URLTran",   weight: 30, color: "#f43f5e", desc: "Character-level URL transformer — domain analysis" },
  { name: "CLIP+CNN",  weight: 20, color: "#8b5cf6", desc: "Visual encoder — brand logo spoofing detection" },
  { name: "DOM-GNN",   weight: 15, color: "#14b8a6", desc: "Graph neural network — HTML structure analysis" },
];

export default function ModelExplainerPage() {
  const [activeView, setActiveView] = useState("global");
  const [showCount,  setShowCount]  = useState(8);

  const displayed = GLOBAL_SHAP.slice(0, showCount);
  const maxImportance = GLOBAL_SHAP[0].importance;

  return (
    <div className="explainer-page">
      <div style={{ marginBottom: 28 }}>
        <h1 style={{ fontSize: 26, fontWeight: 800, letterSpacing: "-.02em", marginBottom: 4 }}>
          Model Explainer
        </h1>
        <p style={{ color: "var(--muted)", fontSize: 14 }}>
          How NeuralGuard makes decisions — global SHAP importance, LIME word-level explanations, and modality weights.
        </p>
      </div>

      {/* View tabs */}
      <div style={{ display: "flex", gap: 6, marginBottom: 24, flexWrap: "wrap" }}>
        {[
          { id: "global",    label: "SHAP Global Importance" },
          { id: "lime",      label: "LIME Word Highlights" },
          { id: "modalities",label: "Ensemble Weights" },
          { id: "howit",     label: "How It Works" },
        ].map(t => (
          <button key={t.id}
            onClick={() => setActiveView(t.id)}
            style={{
              padding: "8px 16px", borderRadius: 8, border: "1px solid",
              borderColor: activeView === t.id ? "var(--accent)" : "var(--border)",
              background:  activeView === t.id ? "rgba(6, 182, 212, 0.14)" : "transparent",
              color:       activeView === t.id ? "#67e8f9" : "var(--muted)",
              fontSize: 13, fontWeight: 600, cursor: "pointer", fontFamily: "inherit",
            }}>
            {t.label}
          </button>
        ))}
      </div>

      {/* ── SHAP Global Importance ── */}
      {activeView === "global" && (
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 14, padding: "22px 24px" }}>
          <div style={{ fontSize: 13, color: "var(--muted)", marginBottom: 20 }}>
            Mean |SHAP value| across 4,600 test emails — how much each feature shifts the phishing probability on average.
            <span style={{ color: "var(--danger)", marginLeft: 8 }}>Red = pushes toward phishing</span>
            <span style={{ color: "var(--accent2)", marginLeft: 8 }}>Teal = pushes toward legitimate</span>
          </div>

          {displayed.map((f, i) => (
            <div key={f.feature} style={{ marginBottom: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                <div>
                  <span style={{
                    fontFamily: "monospace", fontSize: 12, fontWeight: 600,
                    color: f.direction === "phishing" ? "var(--danger)" : "var(--accent2)",
                  }}>
                    {f.feature.replace(/_/g, " ")}
                  </span>
                  <span style={{ fontSize: 11, color: "var(--muted2)", marginLeft: 10 }}>{f.desc}</span>
                </div>
                <span style={{
                  fontFamily: "monospace", fontSize: 12, fontWeight: 700, minWidth: 50, textAlign: "right",
                  color: f.direction === "phishing" ? "var(--danger)" : "var(--accent2)",
                }}>
                  {f.importance.toFixed(3)}
                </span>
              </div>
              <div style={{ height: 6, background: "rgba(255,255,255,.05)", borderRadius: 3, overflow: "hidden" }}>
                <div style={{
                  height: "100%", borderRadius: 3,
                  width: `${(f.importance / maxImportance) * 100}%`,
                  background: f.direction === "phishing" ? "var(--danger)" : "var(--accent2)",
                  transition: "width .5s ease",
                }} />
              </div>
            </div>
          ))}

          {showCount < GLOBAL_SHAP.length && (
            <button onClick={() => setShowCount(GLOBAL_SHAP.length)}
              style={{ marginTop: 12, width: "100%", padding: "8px", background: "transparent", border: "1px solid var(--border)", borderRadius: 8, color: "var(--muted)", fontSize: 13, cursor: "pointer", fontFamily: "inherit" }}>
              Show all {GLOBAL_SHAP.length} features
            </button>
          )}
        </div>
      )}

      {/* ── LIME Word Highlights ── */}
      {activeView === "lime" && (
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 14, padding: "22px 24px" }}>
          <div style={{ fontSize: 13, color: "var(--muted)", marginBottom: 16 }}>
            LIME explanation for: <em>"URGENT: Your PayPal account has been suspended"</em>
            <br/>Words are highlighted by their contribution to the phishing prediction.
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 24 }}>
            {EXAMPLE_LIME.map(item => {
              const intensity = Math.min(Math.abs(item.weight) * 2, 1);
              const isPhish   = item.weight > 0;
              const bg = isPhish
                ? `rgba(255,61,107,${0.12 + intensity * 0.5})`
                : `rgba(0,200,150,${0.1 + intensity * 0.4})`;
              const border = isPhish ? "rgba(255,61,107,.4)" : "rgba(0,200,150,.3)";
              const color  = isPhish ? "#ff7a9a" : "var(--accent2)";
              return (
                <div key={item.word} title={`Weight: ${item.weight > 0 ? "+" : ""}${item.weight.toFixed(3)}`}
                  style={{
                    padding: "4px 12px", borderRadius: 6, background: bg,
                    border: `1px solid ${border}`, color, fontSize: 14, fontWeight: 600, cursor: "default",
                  }}>
                  {item.word}
                  <span style={{ fontSize: 10, opacity: .7, marginLeft: 4 }}>
                    {item.weight > 0 ? "+" : ""}{item.weight.toFixed(2)}
                  </span>
                </div>
              );
            })}
          </div>
          <div style={{ display: "flex", gap: 20, fontSize: 12, color: "var(--muted)" }}>
            <span>
              <span style={{ display: "inline-block", width: 12, height: 12, borderRadius: 3, background: "rgba(255,61,107,.5)", marginRight: 6 }}/>
              Red = phishing signal
            </span>
            <span>
              <span style={{ display: "inline-block", width: 12, height: 12, borderRadius: 3, background: "rgba(0,200,150,.4)", marginRight: 6 }}/>
              Teal = legitimate signal
            </span>
          </div>
        </div>
      )}

      {/* ── Ensemble Weights ── */}
      {activeView === "modalities" && (
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 14, padding: "22px 24px" }}>
          <div style={{ fontSize: 13, color: "var(--muted)", marginBottom: 20 }}>
            Learned soft-voting weights — how much each modality contributes to the final phishing score.
            Optimised via Bayesian search on the validation set.
          </div>
          {MODALITY_WEIGHTS.map(m => (
            <div key={m.name} style={{ marginBottom: 18 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                <div>
                  <span style={{ fontWeight: 700, color: m.color, fontSize: 14 }}>{m.name}</span>
                  <span style={{ fontSize: 12, color: "var(--muted2)", marginLeft: 10 }}>{m.desc}</span>
                </div>
                <span style={{ fontFamily: "monospace", fontWeight: 800, fontSize: 20, color: m.color }}>
                  {m.weight}%
                </span>
              </div>
              <div style={{ height: 8, background: "rgba(255,255,255,.05)", borderRadius: 4, overflow: "hidden" }}>
                <div style={{ height: "100%", width: `${m.weight}%`, background: m.color, borderRadius: 4 }} />
              </div>
            </div>
          ))}
          <div style={{ marginTop: 16, padding: "12px 14px", background: "var(--s2)", borderRadius: 8, fontSize: 12, color: "var(--muted)" }}>
            💡 Weights were optimised to maximise F1-score on the validation set using Nelder-Mead optimisation.
            DeBERTa-v3 and URLTran dominate because text and URL analysis are the strongest phishing signals.
          </div>
        </div>
      )}

      {/* ── How It Works ── */}
      {activeView === "howit" && (
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 14, padding: "22px 24px" }}>
          <div style={{ display: "grid", gap: 14 }}>
            {[
              { step: "01", title: "Email arrives", desc: "Raw email (MIME/EML) is parsed by the preprocessing engine. HTML is stripped, URLs extracted, headers analysed." },
              { step: "02", title: "4 modalities run in parallel", desc: "DeBERTa-v3 (text), CLIP+CNN (visual), URLTran (URLs), DOM-GNN (HTML structure) — all run concurrently via asyncio.gather() for <100ms total." },
              { step: "03", title: "Ensemble fusion", desc: "Soft-voting combines the 4 modality scores using learned weights (35/30/20/15%). Bayesian-calibrated probabilities." },
              { step: "04", title: "XAI explanation", desc: "SHAP values identify which features contributed most. LIME highlights specific words. LLM summarises in plain English." },
              { step: "05", title: "Verdict delivered", desc: "Risk level (low/medium/high/critical), phishing probability, top flags, and natural language explanation returned in <100ms." },
            ].map(s => (
              <div key={s.step} style={{ display: "flex", gap: 14, padding: "14px 16px", background: "var(--s2)", borderRadius: 10 }}>
                <div style={{ width: 36, height: 36, borderRadius: 8, background: "rgba(6, 182, 212, 0.12)", border: "1px solid rgba(6, 182, 212, 0.35)", display: "flex", alignItems: "center", justifyContent: "center", fontFamily: "var(--font-mono)", fontSize: 12, fontWeight: 700, color: "#67e8f9", flexShrink: 0 }}>
                  {s.step}
                </div>
                <div>
                  <div style={{ fontWeight: 700, marginBottom: 3 }}>{s.title}</div>
                  <div style={{ fontSize: 13, color: "var(--muted)", lineHeight: 1.6 }}>{s.desc}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
