// frontend/src/components/BatchScanPage.jsx
import { useState, useRef } from "react";
import { scanApi } from "../api/client";
import { addScanHistory, toHistoryRecord } from "../utils/scanHistory";

const RISK_COLORS = { critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#14b8a6" };

export default function BatchScanPage() {
  const [results,  setResults]  = useState([]);
  const [loading,  setLoading]  = useState(false);
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [error,    setError]    = useState(null);
  const [filter,   setFilter]   = useState("all");
  const fileRef = useRef();

  async function handleBatchText(text) {
    // Parse newline-separated email snippets
    const lines = text.split("\n---\n").map(s => s.trim()).filter(Boolean);
    if (!lines.length) return;

    setLoading(true);
    setError(null);
    setResults([]);
    setProgress({ done: 0, total: lines.length });

    const emails = lines.map(line => {
      const match = line.match(/^FROM:\s*(.+?)\nSUBJ:\s*(.+?)\n([\s\S]*)$/im);
      if (match) return { sender: match[1], subject: match[2], body: match[3] };
      return { body: line };
    });

    // Process in chunks of 10
    const allResults = [];
    for (let i = 0; i < emails.length; i += 10) {
      const chunk = emails.slice(i, i + 10);
      try {
        const res = await scanApi.batch(chunk);
        allResults.push(...res.results);
        res.results.forEach((r, idx) => {
          const payload = chunk[idx] || {};
          addScanHistory(toHistoryRecord({ payload, result: r, source: "batch" }));
        });
        setProgress({ done: allResults.length, total: emails.length });
        setResults([...allResults]);
      } catch (err) {
        setError(err.message);
        break;
      }
    }
    setLoading(false);
  }

  async function handleFileUpload(e) {
    const file = e.target.files[0];
    if (!file) return;
    const text = await file.text();
    handleBatchText(text);
  }

  const filtered = results.filter(r => {
    if (filter === "all") return true;
    if (filter === "phishing")   return r.verdict === "PHISHING";
    if (filter === "legitimate") return r.verdict === "LEGITIMATE";
    return true;
  });

  const phishCount = results.filter(r => r.verdict === "PHISHING").length;
  const legitCount = results.filter(r => r.verdict === "LEGITIMATE").length;

  return (
    <div className="batch-page">
      <div style={{ marginBottom: 28 }}>
        <h1 style={{ fontSize: 26, fontWeight: 800, letterSpacing: "-.02em", marginBottom: 4 }}>
          Batch Scanner
        </h1>
        <p style={{ color: "var(--muted)", fontSize: 14 }}>
          Scan up to 50 emails at once — upload a CSV or paste email text.
        </p>
      </div>

      {/* Upload / paste area */}
      {!loading && results.length === 0 && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 24 }}>
          {/* File upload */}
          <div className="file-upload" onClick={() => fileRef.current.click()}
            style={{ cursor: "pointer", background: "var(--s1)", border: "1px dashed var(--border2)", borderRadius: 12, padding: 28, textAlign: "center" }}>
            <input ref={fileRef} type="file" accept=".txt,.csv,.eml"
              style={{ display: "none" }} onChange={handleFileUpload} />
            <div style={{ fontSize: 32, marginBottom: 8 }}>📂</div>
            <div style={{ fontWeight: 600, marginBottom: 4 }}>Upload file</div>
            <div style={{ fontSize: 12, color: "var(--muted2)" }}>.txt or .csv, one email per line</div>
          </div>

          {/* Paste area */}
          <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 12, padding: 16 }}>
            <label style={{ fontSize: 12, fontWeight: 600, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".06em", display: "block", marginBottom: 8 }}>
              Paste emails (separated by "---")
            </label>
            <textarea rows={5} placeholder={"FROM: fake@phish.xyz\nSUBJ: URGENT\nClick here now\n---\nFROM: real@github.com\nSUBJ: PR merged\nYour PR was merged."}
              style={{ width: "100%", fontSize: 11, fontFamily: "monospace", resize: "vertical" }}
              onKeyDown={e => {
                if (e.key === "Enter" && e.ctrlKey) handleBatchText(e.target.value);
              }}
              id="paste-area"
            />
            <button style={{ width: "100%", marginTop: 8, padding: "8px", background: "var(--accent)", border: "none", borderRadius: 8, color: "#fff", fontWeight: 700, cursor: "pointer", fontSize: 13, fontFamily: "inherit" }}
              onClick={() => handleBatchText(document.getElementById("paste-area").value)}>
              Scan All (Ctrl+Enter)
            </button>
          </div>
        </div>
      )}

      {/* Progress */}
      {loading && (
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 12, padding: 24, marginBottom: 20, textAlign: "center" }}>
          <div style={{ fontSize: 14, marginBottom: 12 }}>
            ⏳ Scanning {progress.done} / {progress.total} emails…
          </div>
          <div style={{ height: 4, background: "rgba(255,255,255,.06)", borderRadius: 2, overflow: "hidden" }}>
            <div style={{ height: "100%", width: `${progress.total > 0 ? (progress.done/progress.total)*100 : 0}%`, background: "var(--accent)", borderRadius: 2, transition: "width .3s" }} />
          </div>
        </div>
      )}

      {/* Summary */}
      {results.length > 0 && (
        <div style={{ display: "flex", gap: 12, marginBottom: 20, flexWrap: "wrap", alignItems: "center" }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10, flex: 1 }}>
            {[
              { label: "Total Scanned", val: results.length, color: "var(--accent)" },
              { label: "Phishing",      val: phishCount,     color: "var(--danger)" },
              { label: "Legitimate",    val: legitCount,     color: "var(--accent2)" },
            ].map(s => (
              <div key={s.label} style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 10, padding: "14px 16px" }}>
                <div style={{ fontSize: 24, fontWeight: 800, color: s.color }}>{s.val}</div>
                <div style={{ fontSize: 11, color: "var(--muted2)", textTransform: "uppercase", letterSpacing: ".07em" }}>{s.label}</div>
              </div>
            ))}
          </div>

          <div style={{ display: "flex", gap: 6 }}>
            {["all","phishing","legitimate"].map(f => (
              <button key={f}
                onClick={() => setFilter(f)}
                style={{ padding: "7px 14px", border: "1px solid", borderRadius: 6, background: "transparent", cursor: "pointer", fontSize: 12, fontWeight: 600, fontFamily: "inherit",
                  borderColor: filter === f ? "var(--accent)" : "var(--border)",
                  color:       filter === f ? "#67e8f9" : "var(--muted)" }}>
                {f.charAt(0).toUpperCase() + f.slice(1)}
              </button>
            ))}
          </div>

          <button onClick={() => { setResults([]); setProgress({done:0,total:0}); }}
            style={{ padding: "7px 14px", border: "1px solid var(--border)", borderRadius: 6, background: "transparent", color: "var(--muted)", cursor: "pointer", fontSize: 12, fontFamily: "inherit" }}>
            Clear
          </button>
        </div>
      )}

      {/* Results table */}
      {filtered.length > 0 && (
        <div style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 12, overflow: "hidden" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ background: "var(--s2)", borderBottom: "1px solid var(--border)" }}>
                {["#", "Verdict", "Score", "Risk", "Top Flag", "Latency"].map(h => (
                  <th key={h} style={{ padding: "10px 14px", textAlign: "left", fontSize: 11, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".07em", fontWeight: 600 }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map((r, i) => {
                const color = RISK_COLORS[r.risk_level] || "var(--muted)";
                return (
                  <tr key={i} style={{ borderBottom: "1px solid rgba(6, 182, 212, 0.06)" }}>
                    <td style={{ padding: "10px 14px", color: "var(--muted2)", fontFamily: "monospace", fontSize: 11 }}>{i + 1}</td>
                    <td style={{ padding: "10px 14px" }}>
                      <span style={{ color, fontWeight: 700, fontSize: 12 }}>
                        {r.verdict === "PHISHING" ? "⛔" : "✅"} {r.verdict}
                      </span>
                    </td>
                    <td style={{ padding: "10px 14px", fontFamily: "monospace", fontWeight: 700, color }}>
                      {Math.round(r.phishing_probability * 100)}%
                    </td>
                    <td style={{ padding: "10px 14px" }}>
                      <span style={{ background: `${color}15`, color, border: `1px solid ${color}44`, borderRadius: 4, padding: "2px 7px", fontSize: 11, fontWeight: 600, textTransform: "capitalize" }}>
                        {r.risk_level}
                      </span>
                    </td>
                    <td style={{ padding: "10px 14px", color: "var(--muted)", fontSize: 12, maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {r.top_flags?.[0] || "—"}
                    </td>
                    <td style={{ padding: "10px 14px", fontFamily: "monospace", fontSize: 11, color: "var(--muted2)" }}>
                      {r.latency_ms}ms
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {error && (
        <div style={{ background: "rgba(255,61,107,.08)", border: "1px solid rgba(255,61,107,.3)", borderRadius: 8, padding: "12px 16px", color: "#ff7a9a", fontSize: 13 }}>
          {error}
        </div>
      )}
    </div>
  );
}
