// frontend/src/components/SettingsPage.jsx
import { useState, useEffect } from "react";
import { auth, healthApi } from "../api/client";
import { getApiBaseUrl } from "../api/baseUrl";

export default function SettingsPage() {
  const [apiUrl, setApiUrl]         = useState(getApiBaseUrl());
  const [vtKey, setVtKey]           = useState("");
  const [threshold, setThreshold]   = useState(50);
  const [logLevel, setLogLevel]     = useState("info");
  const [modelInfo, setModelInfo]   = useState(null);
  const [saved, setSaved]           = useState(false);
  const [testing, setTesting]       = useState(false);
  const [connStatus, setConnStatus] = useState(null);

  useEffect(() => {
    healthApi.models()
      .then(setModelInfo)
      .catch(() => setModelInfo(null));
  }, []);

  function handleSave() {
    localStorage.setItem("ng_api_url",          apiUrl);
    localStorage.setItem("ng_scan_threshold",   threshold);
    localStorage.setItem("ng_log_level",        logLevel);
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  async function testConnection() {
    setTesting(true);
    setConnStatus(null);
    try {
      const res = await healthApi.check();
      setConnStatus({ ok: true, msg: `Connected — ${res.service} v${res.version}` });
    } catch (err) {
      setConnStatus({ ok: false, msg: err.message });
    } finally {
      setTesting(false);
    }
  }

  return (
    <div className="settings-page">
      <h1 style={{ fontSize: 26, fontWeight: 800, letterSpacing: "-.02em", marginBottom: 4 }}>
        Settings
      </h1>
      <p style={{ color: "var(--muted)", fontSize: 14, marginBottom: 32 }}>
        Configure NeuralGuard API connection and detection preferences.
      </p>

      {/* API Connection */}
      <div className="settings-section">
        <div className="settings-section-title">API Connection</div>

        <div className="settings-field">
          <label>Backend URL</label>
          <div className="settings-input-row">
            <input value={apiUrl} onChange={e => setApiUrl(e.target.value)}
              placeholder="http://localhost:8000" style={{ flex: 1 }} />
            <button className="test-btn" onClick={testConnection} disabled={testing}>
              {testing ? "Testing…" : "Test"}
            </button>
          </div>
          {connStatus && (
            <div className={`conn-status ${connStatus.ok ? "conn-ok" : "conn-err"}`}>
              {connStatus.ok ? "✅" : "❌"} {connStatus.msg}
            </div>
          )}
        </div>

        <div className="settings-field">
          <label>VirusTotal API Key</label>
          <input type="password" value={vtKey} onChange={e => setVtKey(e.target.value)}
            placeholder="Enter your VirusTotal API key for URL reputation checks" />
          <span className="field-hint">
            Free key at <a href="https://www.virustotal.com" target="_blank" rel="noreferrer"
              style={{ color: "var(--accent)" }}>virustotal.com</a> — 4 lookups/min on free tier
          </span>
        </div>
      </div>

      {/* Detection Preferences */}
      <div className="settings-section">
        <div className="settings-section-title">Detection Preferences</div>

        <div className="settings-field">
          <label>Phishing Threshold: <strong style={{ color: "var(--accent)" }}>{threshold}%</strong></label>
          <input type="range" min={20} max={90} value={threshold}
            onChange={e => setThreshold(Number(e.target.value))} />
          <div className="threshold-labels">
            <span style={{ color: "var(--accent2)" }}>More sensitive (more alerts)</span>
            <span style={{ color: "var(--muted2)" }}>More specific (fewer alerts)</span>
          </div>
          <span className="field-hint">
            Emails scoring ≥ {threshold}% will be flagged as phishing.
            Default: 50%. Lower = catch more phishing but more false positives.
          </span>
        </div>

        <div className="settings-field">
          <label>Log Level</label>
          <select value={logLevel} onChange={e => setLogLevel(e.target.value)}
            style={{ background: "var(--s2)", border: "1px solid var(--border)", borderRadius: 8, padding: "10px 14px", color: "var(--text)", fontSize: 13 }}>
            <option value="debug">Debug (verbose)</option>
            <option value="info">Info (recommended)</option>
            <option value="warning">Warning only</option>
            <option value="error">Errors only</option>
          </select>
        </div>
      </div>

      {/* Active Model Info */}
      {modelInfo && (
        <div className="settings-section">
          <div className="settings-section-title">Active Model Status</div>
          <div className="model-status-grid">
            {Object.entries(modelInfo).map(([name, info]) => (
              <div key={name} className="model-status-item">
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{
                    width: 8, height: 8, borderRadius: "50%",
                    background: info.status === "loaded" ? "var(--accent2)" : "var(--danger)",
                    flexShrink: 0,
                  }}></span>
                  <span style={{ fontFamily: "monospace", fontSize: 12, fontWeight: 600 }}>
                    {name.toUpperCase()}
                  </span>
                </div>
                <div style={{ fontSize: 11, color: "var(--muted2)", marginTop: 3 }}>
                  {info.status} {info.device ? `· ${info.device}` : ""}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Save */}
      <button className="save-btn" onClick={handleSave}>
        {saved ? "✅ Saved!" : "💾 Save Settings"}
      </button>

      <style>{`
        .settings-page { max-width: 680px; }
        .settings-section {
          background: var(--s1); border: 1px solid var(--border);
          border-radius: 14px; padding: 22px 24px; margin-bottom: 18px;
        }
        .settings-section-title {
          font-size: 11px; font-weight: 700; color: var(--muted);
          text-transform: uppercase; letter-spacing: .1em; margin-bottom: 18px;
        }
        .settings-field { margin-bottom: 20px; }
        .settings-field:last-child { margin-bottom: 0; }
        .settings-field label {
          display: block; font-size: 13px; font-weight: 600;
          color: var(--text); margin-bottom: 8px;
        }
        .settings-input-row { display: flex; gap: 10px; }
        .field-hint { font-size: 11px; color: var(--muted2); margin-top: 6px; display: block; }
        .conn-status { font-size: 12px; margin-top: 8px; padding: 6px 10px; border-radius: 6px; }
        .conn-ok { background: rgba(0,200,150,.08); color: var(--accent2); border: 1px solid rgba(0,200,150,.2); }
        .conn-err{ background: rgba(255,61,107,.08); color: #ff7a9a; border: 1px solid rgba(255,61,107,.2); }
        .test-btn {
          padding: 8px 16px; border-radius: 8px; border: 1px solid var(--border2);
          background: transparent; color: var(--text); font-size: 13px; cursor: pointer;
          white-space: nowrap;
        }
        .test-btn:hover { background: var(--s2); }
        .threshold-labels { display: flex; justify-content: space-between; font-size: 10px; margin-top: 4px; }
        .model-status-grid {
          display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px;
        }
        .model-status-item {
          background: var(--s2); border: 1px solid var(--border);
          border-radius: 8px; padding: 12px 14px;
        }
        .save-btn {
          width: 100%; padding: 13px; background: var(--accent); border: none;
          border-radius: 10px; color: #fff; font-size: 15px; font-weight: 700;
          cursor: pointer; transition: background .15s;
        }
        .save-btn:hover { background: #0891b2; filter: brightness(1.06); }
      `}</style>
    </div>
  );
}
