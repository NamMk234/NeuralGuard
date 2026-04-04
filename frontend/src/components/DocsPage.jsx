import { Link } from "react-router-dom";

export default function DocsPage() {
  return (
    <div className="docs-page">
      <h1>NeuralGuard API & Integration</h1>
      <p className="docs-intro">
        Integrate NeuralGuard into your email pipeline using a simple HTTPS API.
        All requests are JSON over TLS, with JWT-based authentication.
      </p>

      <div className="docs-grid">
        <section className="docs-card">
          <h2>Authentication</h2>
          <p>
            Obtain an access token via <code>POST /v1/auth/login</code> and send it as{" "}
            <code>Authorization: Bearer &lt;token&gt;</code> on every request.
          </p>
          <pre className="docs-code">
{`POST /v1/auth/login
Content-Type: application/x-www-form-urlencoded

username=you@example.com&password=••••••••`}
          </pre>
        </section>

        <section className="docs-card">
          <h2>Scan an email</h2>
          <p>
            Send structured email content to <code>POST /v1/scan</code>. NeuralGuard combines text,
            URL behavior, and visual spoofing cues into a single verdict.
          </p>
          <pre className="docs-code">
{`POST /v1/scan
Authorization: Bearer <token>
Content-Type: application/json

{
  "subject": "Your account is locked",
  "sender": "security@paypa1.com",
  "body": "We noticed unusual activity...",
  "urls": ["https://paypa1.com/verify"]
}`}
          </pre>
        </section>

        <section className="docs-card">
          <h2>Response shape</h2>
          <p>
            Responses include a stable <code>scan_id</code>, overall verdict and per-modality
            confidence, ready to log into your SIEM or ticketing system.
          </p>
          <pre className="docs-code">
{`{
  "scan_id": "scan_20260329_184501_1234",
  "verdict": "PHISHING",
  "risk_level": "high",
  "phishing_probability": 0.974,
  "modalities": {
    "text": { "score": 0.96, "confidence": 0.98, "latency_ms": 21.3 },
    "url":  { "score": 0.99, "confidence": 0.99, "latency_ms": 5.1 },
    "dom":  { "score": 0.88, "confidence": 0.91, "latency_ms": 14.7 }
  },
  "top_flags": [
    "Sender domain lookalike: paypa1.com",
    "Urgency language in subject",
    "Login link served over HTTP redirect"
  ]
}`}
          </pre>
        </section>

        <section className="docs-card">
          <h2>Browser extension</h2>
          <p>
            NeuralGuard also ships as a Chrome/Firefox extension that talks to the same backend API.
            Use it to protect webmail users without changing your mail server.
          </p>
        </section>
      </div>

      <p className="docs-footer">
        Looking for pricing or SLAs?{" "}
        <Link to="/pricing">See pricing</Link> or{" "}
        <Link to="/contact">contact support</Link>.
      </p>
    </div>
  );
}

