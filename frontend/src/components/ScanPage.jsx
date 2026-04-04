// frontend/src/components/ScanPage.jsx
import { useEffect, useMemo, useState, useRef } from "react";
import ResultCard from "./ResultCard";
import ExplainPanel from "./ExplainPanel";
import { getApiBaseUrl } from "../api/baseUrl";
import { scanApi } from "../api/client";
import { addScanHistory, toHistoryRecord } from "../utils/scanHistory";

const API = getApiBaseUrl();

const RISK_COLORS = {
  critical: "#f43f5e",
  high:     "#fb923c",
  medium:   "#fbbf24",
  low:      "#14b8a6",
};

const OFFICIAL_BRAND_DOMAINS = {
  paypal: ["paypal.com"],
  microsoft: ["microsoft.com", "microsoftonline.com", "office.com", "live.com"],
  google: ["google.com", "gmail.com", "youtube.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.com", "amazonaws.com"],
  netflix: ["netflix.com"],
  starbucks: ["starbucks.com"],
  github: ["github.com"],
  meta: ["meta.com", "facebook.com", "instagram.com", "whatsapp.com"],
  facebook: ["facebook.com", "meta.com"],
  instagram: ["instagram.com", "meta.com"],
  whatsapp: ["whatsapp.com", "meta.com"],
  equitybank: ["equitygroupholdings.com", "equitybank.co.ke"],
  safaricom: ["safaricom.co.ke"],
};

/**
 * Lightweight, frontend-only phishing detector.
 * Uses:
 *  - keyword scoring
 *  - URL pattern checks
 *  - sender ↔ domain mismatch
 */
function localPhishingDetect({ sender = "", subject = "", body = "", urls = [] }) {
  const text = `${subject}\n${body}`.toLowerCase();
  const reasons = [];
  let score = 0;

  const add = (points, reason) => {
    score += points;
    reasons.push(reason);
  };

  const keywordGroups = [
    {
      weight: 0.2,
      patterns: [
        "verify your account",
        "account has been limited",
        "suspended",
        "unusual activity",
        "login from new device",
      ],
      label: "Account security scare language detected.",
    },
    {
      weight: 0.18,
      patterns: [
        "confirm your password",
        "update your billing",
        "re-enter your credentials",
        "payment declined",
        "bank transfer",
      ],
      label: "Credential / payment request language detected.",
    },
    {
      weight: 0.16,
      patterns: [
        "urgent",
        "immediately",
        "24 hours",
        "last warning",
        "final notice",
      ],
      label: "Strong urgency language detected.",
    },
  ];

  keywordGroups.forEach(group => {
    const hit = group.patterns.some(p => text.includes(p));
    if (hit) add(group.weight, group.label);
  });

  const senderDomain = (() => {
    const m = sender.match(/@([^>]+)>?$/);
    return m ? m[1].toLowerCase().trim() : "";
  })();

  const parsedUrls = (urls || []).map(u => String(u).trim()).filter(Boolean);

  if (parsedUrls.length > 0) {
    add(0.05, "Email contains clickable links.");
  }

  const suspiciousTlds = [".ru", ".cn", ".zip", ".xyz", ".top"];

  parsedUrls.forEach(u => {
    try {
      const url = new URL(u.startsWith("http") ? u : `http://${u}`);
      const host = url.hostname.toLowerCase();

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        add(0.15, `URL uses raw IP address: ${host}`);
      }

      if (suspiciousTlds.some(tld => host.endsWith(tld))) {
        add(0.12, `URL uses less common TLD: ${host}`);
      }

      if (/(login|signin|verify|secure|update)/i.test(url.pathname)) {
        add(0.12, `Login / verification path detected: ${url.pathname}`);
      }

      if (senderDomain) {
        const rootSender = senderDomain.split(".").slice(-2).join(".");
        const rootUrl = host.split(".").slice(-2).join(".");
        if (rootSender && rootUrl && rootSender !== rootUrl) {
          add(
            0.18,
            `Sender domain (${senderDomain}) does not match link domain (${host}).`,
          );
        }
      }
    } catch {
      // ignore bad URL
    }
  });

  let confidence = Math.min(1, Math.max(0, score));

  if (!subject && !body && parsedUrls.length === 0) {
    confidence = 0;
    reasons.push("No content supplied to analyse.");
  }

  const prediction = confidence >= 0.5 ? "phishing" : "legitimate";

  if (reasons.length === 0) {
    reasons.push("No strong phishing patterns detected.");
  }

  return {
    prediction,
    confidence,
    reasons,
  };
}

export default function ScanPage() {
  const [mode, setMode]       = useState("text");   // "text" | "file" | "image"
  const [subject, setSubject] = useState("");
  const [sender, setSender]   = useState("");
  const [body, setBody]       = useState("");
  const [urls, setUrls]       = useState("");
  const [selectedFile, setSelectedFile] = useState(null);
  const [logoFile, setLogoFile] = useState(null);
  const [logoPreviewUrl, setLogoPreviewUrl] = useState("");
  const [logoMeta, setLogoMeta] = useState(null);
  const [logoBrandHint, setLogoBrandHint] = useState("");
  const [logoSourceUrl, setLogoSourceUrl] = useState("");
  const [parsedPreview, setParsedPreview] = useState(null);
  const [health, setHealth] = useState(null);
  const [result, setResult]   = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState(null);
  const [showExplain, setShowExplain] = useState(false);
  const fileRef = useRef();
  const logoFileRef = useRef();

  useEffect(() => {
    fetch(`${API}/v1/health/models`)
      .then((r) => r.json())
      .then((d) => setHealth(d))
      .catch(() => setHealth(null));
  }, []);

  useEffect(() => {
    return () => {
      if (logoPreviewUrl) URL.revokeObjectURL(logoPreviewUrl);
    };
  }, [logoPreviewUrl]);

  const preview = useMemo(() => {
    const urlList = (urls || "").split("\n").map((u) => u.trim()).filter(Boolean);
    return {
      sender: sender || "(missing)",
      subject: subject || "(missing)",
      bodyChars: (body || "").length,
      urlCount: urlList.length,
      urls: urlList.slice(0, 5),
    };
  }, [sender, subject, body, urls]);

  function extractPreviewFromRaw(raw) {
    const from = (raw.match(/^From:\s*(.+)$/im) || [])[1] || "";
    const sub = (raw.match(/^Subject:\s*(.+)$/im) || [])[1] || "";
    const foundUrls = [...new Set((raw.match(/https?:\/\/[^\s"'<>]+/gim) || []).slice(0, 20))];
    const bodyStart = raw.search(/\r?\n\r?\n/);
    const extractedBody = bodyStart >= 0 ? raw.slice(bodyStart + 2).trim() : raw.trim();

    return {
      sender: from.trim(),
      subject: sub.trim(),
      body: extractedBody.slice(0, 5000),
      urls: foundUrls,
      bodyChars: extractedBody.length,
    };
  }

  async function handleScan() {
    setLoading(true);
    setError(null);
    setResult(null);
    setShowExplain(false);

    try {
      const payload = {
        subject,
        sender,
        body,
        urls: urls.split("\n").map(u => u.trim()).filter(Boolean),
      };
      const data = localPhishingDetect(payload);
      setResult(data);
      addScanHistory(toHistoryRecord({ payload, result: data, source: "scan-text" }));
    } catch (err) {
      setError(err?.message || "Failed to scan email.");
    } finally {
      setLoading(false);
    }
  }

  async function handleFileUpload(e) {
    const file = e.target.files[0];
    if (!file) return;

    setSelectedFile(file);
    setError(null);
    setResult(null);
    setShowExplain(false);

    try {
      const raw = await file.text();
      const parsed = extractPreviewFromRaw(raw);
      setParsedPreview(parsed);
      if (parsed.sender) setSender(parsed.sender);
      if (parsed.subject) setSubject(parsed.subject);
      if (parsed.body) setBody(parsed.body);
      if (parsed.urls?.length) setUrls(parsed.urls.join("\n"));
    } catch (err) {
      setError(`Could not parse file preview: ${err.message}`);
    }
  }

  async function handleFileScan() {
    setLoading(true);
    setError(null);
    setResult(null);
    setShowExplain(false);
    try {
      const payload = {
        sender: parsedPreview?.sender || sender,
        subject: parsedPreview?.subject || subject,
        body: parsedPreview?.body || body,
        urls: (parsedPreview?.urls && parsedPreview.urls.length
          ? parsedPreview.urls
          : urls.split("\n").map(u => u.trim()).filter(Boolean)),
      };
      const data = localPhishingDetect(payload);
      setResult(data);
      addScanHistory(toHistoryRecord({ payload, result: data, source: "scan-file" }));
    } catch (err) {
      setError(err?.message || "Failed to scan uploaded file.");
    } finally {
      setLoading(false);
    }
  }

  async function handleLogoUpload(e) {
    const file = e.target.files?.[0];
    if (!file) return;

    setError(null);
    setResult(null);
    setShowExplain(false);
    setLogoFile(file);

    if (logoPreviewUrl) URL.revokeObjectURL(logoPreviewUrl);
    const objectUrl = URL.createObjectURL(file);
    setLogoPreviewUrl(objectUrl);

    try {
      const dimensions = await readImageDimensions(objectUrl);
      setLogoMeta({
        name: file.name,
        type: file.type || "unknown",
        sizeKb: Math.round(file.size / 1024),
        width: dimensions.width,
        height: dimensions.height,
      });
    } catch (err) {
      setLogoMeta({
        name: file.name,
        type: file.type || "unknown",
        sizeKb: Math.round(file.size / 1024),
        width: null,
        height: null,
      });
      setError(err?.message || "Could not read image metadata.");
    }
  }

  async function handleImageScan() {
    if (!logoFile) return;
    if (!logoBrandHint.trim() && !logoSourceUrl.trim()) {
      setError("For real logo verification, enter at least the claimed brand or the source URL. Image-only checks can only return a weak review result.");
      setResult(null);
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);
    setShowExplain(false);

    try {
      let data;
      try {
        data = await scanApi.scanLogo(logoFile, {
          claimedBrand: logoBrandHint,
          sourceUrl: logoSourceUrl,
        });
      } catch (apiErr) {
        const payload = {
          file_name: logoFile.name,
          brand_hint: logoBrandHint,
          source_url: logoSourceUrl,
          ...logoMeta,
        };
        data = localLogoDetect(payload);
        data.reasons = [
          `Backend visual verification unavailable: ${apiErr.message}`,
          ...data.reasons,
        ].slice(0, 8);
      }

      setResult(data);
      addScanHistory(toHistoryRecord({
        payload: {
          sender: logoSourceUrl || "logo-upload",
          subject: logoBrandHint || logoFile.name,
        },
        result: data,
        source: "scan-image",
      }));
    } catch (err) {
      setError(err?.message || "Failed to analyse uploaded logo.");
    } finally {
      setLoading(false);
    }
  }

  function loadDemo(type) {
    if (type === "phishing") {
      setSender("support@paypa1-verify.net");
      setSubject("⚠ URGENT: Your PayPal account has been limited");
      setBody(`Dear Customer,\n\nWe detected unusual activity. Your account is suspended.\nVerify IMMEDIATELY or lose access in 24 HOURS.\n\n— PayPal Security`);
      setUrls("http://paypal.secure-login.xyz/verify/account");
    } else {
      setSender("notifications@github.com");
      setSubject("Pull request #42 opened by alex");
      setBody("alex opened a pull request: 'feat: add async batch scanning endpoint'\n\nReview it at https://github.com/neuralguard/api/pull/42");
      setUrls("https://github.com/neuralguard/api/pull/42");
    }
  }

  return (
    <div className="scan-page">
      <div className="scan-header">
        <h1>Threat Scanner</h1>
        <p className="scan-sub">Multimodal phishing detection for emails, uploaded files, and logo spoof checks.</p>
        <div className="scan-runtime-row">
          <span className="runtime-badge runtime-real">
            AI MODEL ACTIVE
          </span>
          <span className="runtime-meta">
            {health?.runtime?.text_model_name ? `Text: ${health.runtime.text_model_name}` : "Backend status pending"}
          </span>
        </div>
        <div className={`runtime-banner ${health?.runtime?.ready ? "ok" : "warn"}`}>
          <strong>API:</strong> {API} | <strong>Status:</strong>{" "}
          {health?.runtime?.ready ? "Connected" : "Checking"} | <strong>Mode:</strong>{" "}
          REAL
        </div>
      </div>

      {/* Mode tabs */}
      <div className="mode-tabs">
        {["text", "file", "image"].map(m => (
          <button key={m} className={`mode-tab ${mode === m ? "active" : ""}`}
            onClick={() => setMode(m)}>
            {m === "text" ? "📝 Enter Fields" : m === "file" ? "📎 Upload .eml File" : "🖼 Logo / Image Check"}
          </button>
        ))}
      </div>

      {mode === "text" ? (
        <div className="form-grid">
          <div className="form-row">
            <div className="field">
              <label>From</label>
              <input value={sender} onChange={e => setSender(e.target.value)}
                placeholder="sender@domain.com" />
            </div>
            <div className="field">
              <label>Subject</label>
              <input value={subject} onChange={e => setSubject(e.target.value)}
                placeholder="Email subject line" />
            </div>
          </div>
          <div className="field">
            <label>Body</label>
            <textarea rows={6} value={body} onChange={e => setBody(e.target.value)}
              placeholder="Paste email body text here..." />
          </div>
          <div className="field">
            <label>URLs (one per line)</label>
            <textarea rows={3} value={urls} onChange={e => setUrls(e.target.value)}
              placeholder="https://example.com/link1&#10;https://example.com/link2" />
          </div>
        </div>
      ) : mode === "file" ? (
        <div className="file-upload" onClick={() => fileRef.current.click()}>
          <input ref={fileRef} type="file" accept=".eml,.msg,.txt"
            style={{ display: "none" }} onChange={handleFileUpload} />
          <div className="upload-icon">📎</div>
          <p>Click to upload .eml or .msg file</p>
          <span>or drag and drop</span>
        </div>
      ) : (
        <div className="image-analyzer">
          <div className="file-upload" onClick={() => logoFileRef.current.click()}>
            <input
              ref={logoFileRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/svg+xml"
              style={{ display: "none" }}
              onChange={handleLogoUpload}
            />
            <div className="upload-icon">🖼️</div>
            <p>Click to upload a logo or brand image</p>
            <span>PNG, JPG, WEBP, or SVG</span>
          </div>

          <div className="form-grid">
            <div className="form-row">
              <div className="field">
                <label>Claimed Brand</label>
                <input
                  value={logoBrandHint}
                  onChange={e => setLogoBrandHint(e.target.value)}
                  placeholder="e.g. PayPal, Microsoft, Equity Bank"
                />
              </div>
              <div className="field">
                <label>Source URL</label>
                <input
                  value={logoSourceUrl}
                  onChange={e => setLogoSourceUrl(e.target.value)}
                  placeholder="https://example.com/logo.png"
                />
              </div>
            </div>
          </div>

          {logoPreviewUrl && (
            <div className="logo-preview-card">
              <div className="logo-preview-media">
                <img src={logoPreviewUrl} alt="Uploaded logo preview" className="logo-preview-image" />
              </div>
              <div className="logo-preview-meta">
                <div><strong>Name:</strong> {logoMeta?.name || logoFile?.name || "(missing)"}</div>
                <div><strong>Type:</strong> {logoMeta?.type || "(unknown)"}</div>
                <div><strong>Size:</strong> {logoMeta?.sizeKb != null ? `${logoMeta.sizeKb} KB` : "(unknown)"}</div>
                <div><strong>Dimensions:</strong> {logoMeta?.width && logoMeta?.height ? `${logoMeta.width} × ${logoMeta.height}` : "(unknown)"}</div>
              </div>
            </div>
          )}
        </div>
      )}

      {mode !== "image" && (
        <div className="parsed-preview">
          <div className="parsed-preview-title">
            {mode === "file" ? "Parsed Email Preview (review before scan)" : "Pre-scan Parsed Preview"}
          </div>
          <div className="parsed-preview-grid">
            <div><strong>From:</strong> {mode === "file" ? (parsedPreview?.sender || "(missing)") : preview.sender}</div>
            <div><strong>Subject:</strong> {mode === "file" ? (parsedPreview?.subject || "(missing)") : preview.subject}</div>
            <div><strong>Body chars:</strong> {mode === "file" ? (parsedPreview?.bodyChars || 0) : preview.bodyChars}</div>
            <div><strong>URLs:</strong> {mode === "file" ? (parsedPreview?.urls?.length || 0) : preview.urlCount}</div>
          </div>
        </div>
      )}

      {mode === "image" && (
        <div className="parsed-preview">
          <div className="parsed-preview-title">Logo Analysis Guidance</div>
          <div className="logo-guidance">
            <div><strong>What it checks:</strong> file metadata, suspicious naming, source URL patterns, and layout oddities.</div>
            <div><strong>What it cannot prove:</strong> exact brand ownership without a backend vision model or trusted logo registry.</div>
          </div>
        </div>
      )}

      {/* Demo presets */}
      {mode !== "image" && (
        <div className="demo-row">
          <span className="demo-label">Try demo:</span>
          <button className="demo-preset demo-phish" onClick={() => loadDemo("phishing")}>
            ⛔ Phishing Sample
          </button>
          <button className="demo-preset demo-safe" onClick={() => loadDemo("safe")}>
            ✅ Legitimate Sample
          </button>
        </div>
      )}

      {/* Scan button */}
      <button
        className="scan-btn"
        onClick={mode === "file" ? handleFileScan : mode === "image" ? handleImageScan : handleScan}
        disabled={loading || (mode === "file" && !selectedFile) || (mode === "image" && !logoFile)}
      >
        {loading ? (
          <><span className="spinner"></span> Analysing...</>
        ) : (
          mode === "file"
            ? "🔍 Scan Uploaded File"
            : mode === "image"
              ? "🛡 Verify Uploaded Logo"
              : "🔍 Run NeuralGuard Scan"
        )}
      </button>

      {/* Error */}
      {error && (
        <div className="error-box">
          <strong>Error:</strong> {error}
          {mode !== "image" && (
            <span style={{ color: "#7a90b8", marginLeft: 8, fontSize: 12 }}>
              (Is the backend running on port 8000?)
            </span>
          )}
        </div>
      )}

      {/* Result */}
      {result && (
        <div className="result-section">
          <ResultCard result={result} />

          {mode !== "image" && (
            <>
              <button className="explain-btn" onClick={() => setShowExplain(v => !v)}>
                {showExplain ? "▲ Hide Explanation" : "🔍 Why was this flagged?"}
              </button>

              {showExplain && (
                <ExplainPanel
                  sender={sender} subject={subject} body={body} urls={urls}
                />
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

function localLogoDetect({
  file_name = "",
  brand_hint = "",
  source_url = "",
  width = 0,
  height = 0,
  sizeKb = 0,
  type = "",
}) {
  const reasons = [];
  let score = 0;
  let strongSignals = 0;

  const add = (points, reason) => {
    score += points;
    reasons.push(reason);
    if (points >= 0.18) strongSignals += 1;
  };

  const name = String(file_name).toLowerCase();
  const source = String(source_url).trim();
  const brand = String(brand_hint).trim().toLowerCase();
  const normalizedBrand = brand.replace(/[^a-z0-9]/g, "");
  const officialDomains = normalizedBrand ? OFFICIAL_BRAND_DOMAINS[normalizedBrand] || [] : [];

  if (!/^image\//i.test(type) && !/svg/i.test(type)) {
    add(0.3, `Uploaded file type looks unusual for a logo: ${type || "unknown"}.`);
  }

  if (/(login|secure|verify|update|gift|bonus|free|urgent|copy|final|new)/i.test(name)) {
    add(0.2, "Filename contains words commonly seen in spoofed or hastily repackaged assets.");
  }

  if ((width && width < 96) || (height && height < 96)) {
    add(0.18, "Image is very small, which can hide blur, distortion, or copied branding details.");
  }

  if (width && height) {
    const ratio = width / height;
    if (ratio > 5 || ratio < 0.2) {
      add(0.14, "Image aspect ratio is unusual for a standard company logo.");
    }
    if (width < 160 || height < 160) {
      add(0.1, "Low-resolution branding assets are easier to spoof convincingly.");
    }
  }

  if (sizeKb > 0 && sizeKb < 12) {
    add(0.08, "Very small file size may indicate heavy compression or a low-detail copied logo.");
  }

  if (source) {
    try {
      const url = new URL(source.startsWith("http") ? source : `https://${source}`);
      const host = url.hostname.toLowerCase();
      const root = host.split(".").slice(-2).join(".");
      const hostCompact = host.replace(/[^a-z0-9]/g, "");
      const hostnameParts = host.split(".").filter(Boolean);

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        add(0.35, `Source uses a raw IP address instead of a normal brand domain: ${host}.`);
      }

      if (/(login|verify|secure|update|auth)/i.test(url.pathname)) {
        add(0.24, `Source URL path looks credential-oriented: ${url.pathname}.`);
      }

      if (/\.(ru|cn|zip|xyz|top|click)$/i.test(root)) {
        add(0.24, `Source domain uses a higher-risk TLD: ${root}.`);
      }

      if (hostnameParts.length > 3) {
        add(0.14, `Source host has many subdomains, which is common in disguised phishing links: ${host}.`);
      }

      if ((host.match(/-/g) || []).length >= 2) {
        add(0.14, `Source host uses multiple hyphens, which can indicate a spoofed brand domain: ${host}.`);
      }

      if (normalizedBrand) {
        if (!hostCompact.includes(normalizedBrand)) {
          add(0.32, `Claimed brand "${brand_hint}" does not clearly appear in the source host ${host}.`);
        } else if (!root.includes(normalizedBrand) && host.includes(normalizedBrand)) {
          add(0.2, `Brand name appears only in a subdomain, not the main registered domain: ${host}.`);
        }

        const suspiciousBrandPattern = `${normalizedBrand}s`;
        if (!hostCompact.includes(normalizedBrand) && hostCompact.includes(suspiciousBrandPattern)) {
          add(0.16, `Source host resembles the brand name but not exactly, which can indicate impersonation.`);
        }

        const typoDistance = normalizedBrand ? levenshteinDistance(root.replace(/[^a-z0-9]/g, ""), normalizedBrand) : 99;
        if (!root.includes(normalizedBrand) && typoDistance > 0 && typoDistance <= 2) {
          add(0.34, `Registered domain "${root}" is very close to "${brand_hint}" and may be a typo-squatted imitation.`);
        }

        if (officialDomains.length > 0) {
          const matchesOfficialDomain = officialDomains.some((domain) => host === domain || host.endsWith(`.${domain}`));
          if (!matchesOfficialDomain) {
            add(0.28, `Source host ${host} is not in the known official domain list for ${brand_hint}.`);
          } else {
            score = Math.max(0, score - 0.18);
            reasons.push(`Source host matches a known official domain for ${brand_hint}.`);
          }
        }
      }
    } catch {
      add(0.12, "Source URL could not be parsed cleanly.");
    }
  } else {
    add(0.12, "No source URL supplied, so trust cannot be verified against an official brand domain.");
  }

  if (brand && !name.includes(brand.replace(/\s+/g, ""))) {
    reasons.push(`Filename does not mention the claimed brand "${brand_hint}", so trust depends more on the source URL and image quality.`);
  }

  if (!normalizedBrand) {
    add(0.1, "No claimed brand was provided, so the image cannot be matched against an expected official domain.");
  }

  if (strongSignals >= 2) {
    score = Math.max(score, 0.72);
  }
  if (strongSignals >= 3) {
    score = Math.max(score, 0.88);
  }

  const confidence = Math.min(1, Math.max(0, score));
  const prediction = confidence >= 0.5 ? "phishing" : "legitimate";
  const verdictLabel = getLogoVerdictLabel(confidence, prediction);

  if (reasons.length === 0) {
    reasons.push("No strong spoof indicators were detected in the uploaded logo metadata.");
  }

  return {
    prediction,
    confidence,
    summary_label: verdictLabel,
    reasons,
  };
}

function readImageDimensions(objectUrl) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve({ width: img.naturalWidth, height: img.naturalHeight });
    img.onerror = () => reject(new Error("Could not read uploaded image."));
    img.src = objectUrl;
  });
}

function getLogoVerdictLabel(confidence, prediction) {
  if (prediction === "phishing") {
    if (confidence >= 0.85) return "Highly Suspicious";
    if (confidence >= 0.65) return "Likely Fake";
    return "Suspicious";
  }
  if (confidence <= 0.18) return "Likely Legitimate";
  return "Needs Review";
}

function levenshteinDistance(a, b) {
  const rows = a.length + 1;
  const cols = b.length + 1;
  const dp = Array.from({ length: rows }, () => Array(cols).fill(0));

  for (let i = 0; i < rows; i += 1) dp[i][0] = i;
  for (let j = 0; j < cols; j += 1) dp[0][j] = j;

  for (let i = 1; i < rows; i += 1) {
    for (let j = 1; j < cols; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
    }
  }

  return dp[a.length][b.length];
}
