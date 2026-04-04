// frontend/src/components/LoginPage.jsx
import { useState } from "react";
import { auth } from "../api/client";
const enablePasswordToggle = true;

export default function LoginPage({ onLogin, onBackHome }) {
  const [mode,     setMode]     = useState("login");   // "login" | "register"
  const [email,    setEmail]    = useState("");
  const [password, setPassword] = useState("");
  const [name,     setName]     = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState(null);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const strength = getPasswordStrength(password);

  async function handleSubmit(e) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      if (mode === "login") {
        await auth.login(email, password);
      } else {
        if (password !== confirmPassword) {
          throw new Error("Passwords do not match.");
        }
        if (strength.score < 3) {
          throw new Error("Password is too weak. Use at least 8 chars with upper/lowercase + number.");
        }
        await auth.register(email, password, name);
      }
      onLogin?.();
    } catch (err) {
      const rawMsg = err?.message || "Authentication failed";
      if (/failed to fetch/i.test(rawMsg)) {
        setError("Cannot reach backend API. Start backend on port 8000 and retry.");
      } else {
        setError(rawMsg);
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{
      minHeight: "100vh",
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      background: "var(--bg)",
      padding: "24px",
    }}>
      <div style={{
        width: "100%",
        maxWidth: 400,
        background: "linear-gradient(160deg, rgba(30, 41, 59, 0.98), rgba(15, 23, 42, 0.96))",
        border: "1px solid rgba(6, 182, 212, 0.28)",
        borderRadius: 16,
        padding: "36px 32px",
        position: "relative",
        overflow: "hidden",
        boxShadow: "0 24px 70px rgba(2, 7, 18, 0.55), 0 0 0 1px rgba(6, 182, 212, 0.08) inset",
      }}>
        {/* Top accent line */}
        <div style={{
          position: "absolute", top: 0, left: 0, right: 0, height: 2,
          background: "linear-gradient(90deg, var(--accent), var(--accent2))",
        }}/>

        {/* Brand */}
        <div style={{ textAlign: "center", marginBottom: 32 }}>
          <div style={{ fontSize: 32, marginBottom: 8 }}>🛡️</div>
          <h1 style={{ fontFamily: "inherit", fontSize: 24, fontWeight: 800, letterSpacing: "-.02em" }}>
            Neural<span style={{ color: "var(--accent2)" }}>Guard</span>
          </h1>
          <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 4 }}>
            AI Phishing Detection System
          </p>
        </div>

        {/* Mode tabs */}
        <div style={{ display: "flex", gap: 6, marginBottom: 24 }}>
          {["login", "register"].map(m => (
            <button key={m}
              onClick={() => { setMode(m); setError(null); }}
              style={{
                flex: 1,
                padding: "8px 0",
                borderRadius: 8,
                border: "1px solid",
                borderColor: mode === m ? "var(--accent)" : "var(--border)",
                background:  mode === m ? "rgba(6, 182, 212, 0.14)" : "transparent",
                color:       mode === m ? "#67e8f9" : "var(--muted)",
                fontSize: 13,
                fontWeight: 600,
                cursor: "pointer",
                fontFamily: "inherit",
              }}>
              {m === "login" ? "Sign In" : "Register"}
            </button>
          ))}
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {mode === "register" && (
            <div>
              <label style={{ display: "block", fontSize: 12, fontWeight: 600, color: "var(--muted)", marginBottom: 6, textTransform: "uppercase", letterSpacing: ".06em" }}>
                Name
              </label>
              <input value={name} onChange={e => setName(e.target.value)}
                placeholder="Your name" style={{ width: "100%" }} />
            </div>
          )}

          <div>
            <label style={{ display: "block", fontSize: 12, fontWeight: 600, color: "var(--muted)", marginBottom: 6, textTransform: "uppercase", letterSpacing: ".06em" }}>
              Email
            </label>
            <input type="email" value={email} onChange={e => setEmail(e.target.value)}
              placeholder="you@university.ac.uk" required style={{ width: "100%" }} />
          </div>

          <div>
            <label style={{ display: "block", fontSize: 12, fontWeight: 600, color: "var(--muted)", marginBottom: 6, textTransform: "uppercase", letterSpacing: ".06em" }}>
              Password
            </label>
            <div style={{ position: "relative" }}>
              <input
                type={showPassword ? "text" : "password"}
                value={password}
                onChange={e => setPassword(e.target.value)}
                placeholder={mode === "register" ? "Min. 8 characters" : "••••••••"}
                required
                minLength={8}
                style={{ width:  "100%", paddingRight: enablePasswordToggle ? 44 : 12 }}
              />
              {enablePasswordToggle && (
              <button
                type="button"
                onClick={() => setShowPassword(v => !v)}
                title={showPassword ? "Hide password" : "Show password"}
                style={{
                  position: "absolute",
                  right: 8,
                  top: 7,
                  width: 30,
                  height: 30,
                  borderRadius: 8,
                  border: "1px solid var(--border)",
                  background: "rgba(54, 79, 83, 0.1)",
                  color: "var(--muted)",
                  cursor: "pointer",
                }}
              >
                {showPassword ? "🙈" : "👁"}
              </button>
              )}
            </div>
          </div>

          {mode === "register" && (
            <div>
              <label style={{ display: "block", fontSize: 12, fontWeight: 600, color: "var(--muted)", marginBottom: 6, textTransform: "uppercase", letterSpacing: ".06em" }}>
                Confirm Password
              </label>
              <div style={{ position: "relative" }}>
                <input
                  type={showConfirmPassword ? "text" : "password"}
                  value={confirmPassword}
                  onChange={e => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter password"
                  required
                  minLength={8}
                  style={{ width: "100%", paddingRight: enablePasswordToggle ? 44 : 12 }}
                />
                {enablePasswordToggle && (
                <button
                  type="button"
                  onClick={() => setShowConfirmPassword(v => !v)}
                  title={showConfirmPassword ? "Hide password" : "Show password"}
                  style={{
                    position: "absolute",
                    right: 8,
                    top: 7,
                    width: 30,
                    height: 30,
                    borderRadius: 8,
                    border: "1px solid var(--border)",
                    background: "rgba(6, 182, 212, 0.1)",
                    color: "var(--muted)",
                    cursor: "pointer",
                  }}
                >
                  {showConfirmPassword ? "🙈" : "👁"}
                </button>
                )}
              </div>
              {confirmPassword && (
                <div style={{ marginTop: 6, fontSize: 11, color: password === confirmPassword ? "#5eead4" : "#fda4af" }}>
                  {password === confirmPassword ? "Passwords match" : "Passwords do not match"}
                </div>
              )}
            </div>
          )}

          {mode === "register" && password && (
            <div>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, marginBottom: 4 }}>
                <span style={{ color: "var(--muted2)" }}>Password strength</span>
                <span style={{ color: strength.color, fontWeight: 700 }}>{strength.label}</span>
              </div>
              <div style={{ height: 6, borderRadius: 999, background: "rgba(255,255,255,.08)", overflow: "hidden" }}>
                <div
                  style={{
                    width: `${strength.percent}%`,
                    height: "100%",
                    background: strength.color,
                    transition: "width .2s ease",
                  }}
                />
              </div>
              <div style={{ marginTop: 6, fontSize: 11, color: "var(--muted2)" }}>
                Use 8+ chars with upper/lowercase, number, and symbol.
              </div>
            </div>
          )}

          {error && (
            <div style={{
              background: "rgba(244, 63, 94, 0.08)",
              border: "1px solid rgba(244, 63, 94, 0.3)",
              borderRadius: 8,
              padding: "10px 14px",
              fontSize: 13,
              color: "#fda4af",
            }}>
              {error}
            </div>
          )}

          <button type="submit" disabled={loading} style={{
            width: "100%",
            padding: "12px",
            background: loading ? "rgba(6, 182, 212, 0.45)" : "linear-gradient(135deg, #06b6d4, #0891b2 45%, #8b5cf6)",
            boxShadow: loading ? "none" : "0 4px 24px rgba(6, 182, 212, 0.35)",
            border: "none",
            borderRadius: 10,
            color: "#fff",
            fontSize: 14,
            fontWeight: 700,
            cursor: loading ? "not-allowed" : "pointer",
            fontFamily: "inherit",
            marginTop: 4,
          }}>
            {loading ? "⏳ Authenticating…" : mode === "login" ? "Sign In" : "Create Account"}
          </button>
        </form>

        {/* Dev note */}
        <p style={{ fontSize: 11, color: "var(--muted2)", textAlign: "center", marginTop: 20 }}>
          In DEBUG mode any credentials are accepted.{" "}
          <span style={{ color: "var(--accent2)" }}>See .env DEBUG=True</span>
        </p>

        <button
          type="button"
          onClick={() => onBackHome?.()}
          style={{
            width: "100%",
            marginTop: 10,
            background: "transparent",
            border: "1px solid var(--border)",
            borderRadius: 10,
            color: "var(--muted)",
            fontSize: 13,
            padding: "10px 12px",
            cursor: "pointer",
            fontFamily: "inherit",
          }}
        >
          ← Back to Home
        </button>
      </div>
    </div>
  );
}

function getPasswordStrength(password) {
  let score = 0;
  if (password.length >= 8) score += 1;
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;

  const levels = [
    { label: "Weak", color: "#f43f5e", percent: 25 },
    { label: "Fair", color: "#fb923c", percent: 45 },
    { label: "Good", color: "#fbbf24", percent: 70 },
    { label: "Strong", color: "#14b8a6", percent: 100 },
  ];
  const level = levels[Math.max(0, Math.min(score - 1, levels.length - 1))] || levels[0];
  return { score, ...level };
}
