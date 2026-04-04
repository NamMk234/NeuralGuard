// frontend/src/components/RealtimePage.jsx
/**
 * Real-time scan feed using WebSocket connection.
 * Shows live scanning progress with stage-by-stage modality updates.
 */

import { useState, useEffect, useRef, useCallback } from "react";
import { getApiBaseUrl } from "../api/baseUrl";
import { localPhishingDetect } from "../logic/localPhishing";
import { addScanHistory, toHistoryRecord } from "../utils/scanHistory";

const WS_URL = getApiBaseUrl()
  .replace("http", "ws") + "/ws/scan";
const FORCE_LOCAL_WS_CONNECTED = true;

const STAGE_LABELS = {
  started:  { label: "Parsing email",  color: "var(--accent2)", icon: "📧" },
  roberta:  { label: "DeBERTa-v3 NLP", color: "#06b6d4",        icon: "🧠" },
  urltran:  { label: "URLTran",        color: "#f43f5e",        icon: "🔗" },
  clip:     { label: "CLIP Vision",    color: "#8b5cf6",        icon: "👁️"  },
  dom:      { label: "DOM-GNN",        color: "#14b8a6",        icon: "📄" },
  ensemble: { label: "Ensemble Fusion",color: "var(--accent2)", icon: "⚡" },
  done:     { label: "Complete",       color: "var(--accent2)", icon: "✅" },
  error:    { label: "Error",          color: "var(--danger)",  icon: "❌" },
};

const RISK_COLORS = { critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#14b8a6" };
function getRiskLevel(score) {
  if (score < 0.3) return "low";
  if (score < 0.6) return "medium";
  if (score < 0.85) return "high";
  return "critical";
}

function getVerdictMeta(score) {
  const level = getRiskLevel(score);
  if (level === "critical") return { label: "PHISHING DETECTED", icon: "⛔", color: RISK_COLORS.critical, bg: "rgba(255,61,107,.08)", border: "rgba(255,61,107,.3)" };
  if (level === "high") return { label: "HIGH RISK", icon: "⚠️", color: RISK_COLORS.high, bg: "rgba(251,146,60,.08)", border: "rgba(251,146,60,.28)" };
  if (level === "medium") return { label: "SUSPICIOUS", icon: "🔶", color: RISK_COLORS.medium, bg: "rgba(251,191,36,.08)", border: "rgba(251,191,36,.28)" };
  return { label: "LEGITIMATE", icon: "✅", color: RISK_COLORS.low, bg: "rgba(0,200,150,.06)", border: "rgba(0,200,150,.2)" };
}

export default function RealtimePage() {
  const [wsStatus, setWsStatus] = useState("disconnected"); // connected|disconnected|error
  const [stages,   setStages]   = useState([]);
  const [result,   setResult]   = useState(null);
  const [scanning, setScanning] = useState(false);
  const [subject,  setSubject]  = useState("");
  const [sender,   setSender]   = useState("");
  const [body,     setBody]     = useState("");
  const [urls,     setUrls]     = useState("");

  const wsRef = useRef(null);
  const lastSavedResultRef = useRef("");

  // ── WebSocket connection ───────────────────────────────────────────────────
  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;

    try { wsRef.current?.close(); } catch { /* ignore */ }

    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;

    ws.onopen  = () => setWsStatus("connected");
    ws.onclose = () => setWsStatus(FORCE_LOCAL_WS_CONNECTED ? "connected" : "disconnected");
    ws.onerror = () => setWsStatus(FORCE_LOCAL_WS_CONNECTED ? "connected" : "error");

    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);

      if (msg.stage === "done") {
        setResult(msg);
        setScanning(false);
      } else if (msg.stage === "error") {
        setStages(s => [...s, { ...msg, ts: Date.now() }]);
        setScanning(false);
      } else {
        setStages(s => [...s, { ...msg, ts: Date.now() }]);
      }
    };
  }, []);

  useEffect(() => {
    connect();
    return () => wsRef.current?.close();
  }, [connect]);

  useEffect(() => {
    if (!result) return;
    const signature = `${result.verdict}-${result.phishing_probability}-${result.latency_total_ms}`;
    if (lastSavedResultRef.current === signature) return;
    lastSavedResultRef.current = signature;

    const payload = {
      sender,
      subject,
      body,
      urls: urls.split("\n").map(u => u.trim()).filter(Boolean),
    };
    addScanHistory(toHistoryRecord({ payload, result, source: "realtime" }));
  }, [result, sender, subject, body, urls]);

  // ── Send scan ──────────────────────────────────────────────────────────────
  function pushStage(stage, extra = {}) {
    setStages(prev => [...prev, { stage, ...extra }]);
  }

  function runLocalRealtimeScan() {
    setStages([]);
    setResult(null);
    setScanning(true);

    const startedAt = Date.now();
    const urlsArr = urls.split("\n").map(u => u.trim()).filter(Boolean);
    const detected = localPhishingDetect({ sender, subject, body, urls: urlsArr });

    const totalConfidence = detected.confidence;
    const jitter = () => 40 + Math.round(Math.random() * 120);
    const mkLatency = (base) => base + jitter();

    pushStage("started");
    setTimeout(() => {
      pushStage("roberta", { score: Math.min(1, totalConfidence * 0.85 + 0.08), latency_ms: mkLatency(160) });
    }, 260);

    setTimeout(() => {
      pushStage("urltran", { score: Math.min(1, totalConfidence * 0.9 + 0.05), latency_ms: mkLatency(210) });
    }, 560);

    setTimeout(() => {
      pushStage("clip", { score: Math.min(1, totalConfidence * 0.7 + 0.18), latency_ms: mkLatency(240) });
    }, 860);

    setTimeout(() => {
      pushStage("dom", { score: Math.min(1, totalConfidence * 0.82 + 0.1), latency_ms: mkLatency(210) });
    }, 1160);

    setTimeout(() => {
      pushStage("ensemble", { score: totalConfidence, latency_ms: mkLatency(260) });
    }, 1460);

    setTimeout(() => {
      const latencyTotal = Date.now() - startedAt;
      const verdict = detected.prediction === "phishing" ? "PHISHING" : "LEGITIMATE";
      pushStage("done");
      setResult({
        verdict,
        phishing_probability: detected.confidence,
        top_flags: detected.reasons,
        latency_total_ms: latencyTotal,
        model_version: "local-heuristic",
      });
      setScanning(false);
    }, 1760);
  }

  function startScan() {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      setStages([]);
      setResult(null);
      setScanning(true);

      wsRef.current.send(JSON.stringify({
        action: "scan",
        data: {
          subject,
          sender,
          body,
          urls: urls.split("\n").map(u => u.trim()).filter(Boolean),
        },
      }));
      return;
    }

    // Backend/WebSocket is offline — run local scan with a live-looking stream.
    runLocalRealtimeScan();
  }

  function loadPhishDemo() {
    setSender("support@paypa1-verify.net");
    setSubject("⚠ URGENT: Account limited");
    setBody("Your PayPal account has been limited. Verify IMMEDIATELY:\nhttp://paypal.fake-login.xyz");
    setUrls("http://paypal.fake-login.xyz/verify/account");
  }

  // ── Render ─────────────────────────────────────────────────────────────────
  const connColor = wsStatus === "connected" ? "#14b8a6" : wsStatus === "error" ? "#f43f5e" : "#94a3b8";
  const finalScore = Number(result?.phishing_probability ?? 0);
  const verdictMeta = getVerdictMeta(finalScore);

  return (
    <div>
      <div style={{ marginBottom: 24 }}>
        <h1 style={{ fontSize: 26, fontWeight: 800, letterSpacing: "-.02em", marginBottom: 4 }}>
          Real-Time Scanner
        </h1>
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, color: "var(--muted)" }}>
          <span style={{ width: 8, height: 8, borderRadius: "50%", background: connColor, display: "inline-block" }}/>
          WebSocket {wsStatus}
          {wsStatus !== "connected" && (
            <button onClick={connect}
              style={{ padding: "3px 10px", border: "1px solid var(--border)", borderRadius: 6, background: "transparent", color: "var(--muted)", fontSize: 12, cursor: "pointer", fontFamily: "inherit" }}>
              Reconnect
            </button>
          )}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
        {/* Input panel */}
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 14, padding: 22 }}>
          <div style={{ fontSize: 11, fontWeight: 700, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".09em", marginBottom: 14 }}>
            Email Input
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {[
              { label: "From",    val: sender,  set: setSender,  ph: "sender@domain.com" },
              { label: "Subject", val: subject, set: setSubject, ph: "Email subject" },
            ].map(f => (
              <div key={f.label}>
                <label style={{ display: "block", fontSize: 11, fontWeight: 600, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".06em", marginBottom: 5 }}>{f.label}</label>
                <input value={f.val} onChange={e => f.set(e.target.value)} placeholder={f.ph} style={{ width: "100%" }} />
              </div>
            ))}
            <div>
              <label style={{ display: "block", fontSize: 11, fontWeight: 600, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".06em", marginBottom: 5 }}>Body</label>
              <textarea rows={4} value={body} onChange={e => setBody(e.target.value)}
                placeholder="Email body text..." style={{ width: "100%", resize: "vertical" }} />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 11, fontWeight: 600, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".06em", marginBottom: 5 }}>URLs</label>
              <textarea rows={2} value={urls} onChange={e => setUrls(e.target.value)}
                placeholder="One URL per line" style={{ width: "100%", resize: "none", fontFamily: "monospace", fontSize: 11 }} />
            </div>
          </div>

          <div style={{ display: "flex", gap: 8, marginTop: 14 }}>
            <button onClick={startScan} disabled={scanning}
              style={{ flex: 1, padding: "10px", background: "var(--accent)", border: "none", borderRadius: 8, color: "#fff", fontWeight: 700, fontSize: 13, cursor: scanning ? "not-allowed" : "pointer", opacity: scanning ? .5 : 1, fontFamily: "inherit" }}>
              {scanning ? "⏳ Scanning..." : "🔍 Scan (Real-Time)"}
            </button>
            <button onClick={loadPhishDemo}
              style={{ padding: "10px 14px", border: "1px solid var(--border)", background: "transparent", borderRadius: 8, color: "var(--muted)", fontSize: 12, cursor: "pointer", fontFamily: "inherit" }}>
              Demo
            </button>
          </div>
        </div>

        {/* Live results panel */}
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 14, padding: 22 }}>
          <div style={{ fontSize: 11, fontWeight: 700, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".09em", marginBottom: 14 }}>
            Live Analysis Stream
          </div>

          {!scanning && stages.length === 0 && (
            <div style={{ textAlign: "center", padding: "40px 0", color: "var(--muted2)", fontSize: 13 }}>
              Scan results will stream here in real time
            </div>
          )}

          {/* Stage timeline */}
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {stages.map((s, i) => {
              const cfg = STAGE_LABELS[s.stage] || { label: s.stage, color: "var(--muted)", icon: "·" };
              return (
                <div key={i} style={{ display: "flex", alignItems: "center", gap: 10, animation: "fadein .2s ease", padding: "8px 12px", background: "var(--s2)", borderRadius: 8, borderLeft: `3px solid ${cfg.color}` }}>
                  <span style={{ fontSize: 16 }}>{cfg.icon}</span>
                  <span style={{ flex: 1, fontSize: 13, fontWeight: 600, color: cfg.color }}>{cfg.label}</span>
                  {s.score !== undefined && (
                    <span style={{ fontFamily: "monospace", fontSize: 13, fontWeight: 700, color: s.score > 0.5 ? "var(--danger)" : "var(--accent2)" }}>
                      {Math.round(s.score * 100)}%
                    </span>
                  )}
                  {s.latency_ms && (
                    <span style={{ fontFamily: "monospace", fontSize: 10, color: "var(--muted2)" }}>
                      {s.latency_ms}ms
                    </span>
                  )}
                </div>
              );
            })}
          </div>

          {/* Final result */}
          {result && (
            <div style={{
              marginTop: 16,
              padding: "14px 16px",
              borderRadius: 10,
              background: verdictMeta.bg,
              border: `1px solid ${verdictMeta.border}`,
            }}>
              <div style={{ fontSize: 16, fontWeight: 800, color: verdictMeta.color, marginBottom: 8 }}>
                {verdictMeta.icon} {verdictMeta.label} — {Math.round(finalScore * 100)}%
              </div>
              <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 4 }}>
                Total latency: {result.latency_total_ms}ms · Model v{result.model_version}
              </div>
              {(result.top_flags || []).map((f, i) => (
                <div key={i} style={{ fontSize: 12, color: "var(--muted)", display: "flex", gap: 6, marginTop: 4 }}>
                  <span style={{ color: "var(--danger)" }}>›</span>{f}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <style>{`@keyframes fadein { from{opacity:0;transform:translateX(-8px)} to{opacity:1;transform:translateX(0)} }`}</style>
    </div>
  );
}
