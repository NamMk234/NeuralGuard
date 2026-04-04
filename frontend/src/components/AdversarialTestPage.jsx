// frontend/src/components/AdversarialTestPage.jsx
/**
 * Adversarial Robustness Testing Page.
 * Tests the model against known evasion techniques and AI-generated phishing.
 */

import { useState } from "react";
import { scanApi } from "../api/client";

const ADVERSARIAL_SUITES = [
  {
    id: "homoglyph",
    name: "Homoglyph Attacks",
    description: "Cyrillic/Greek lookalike characters replacing Latin letters",
    icon: "🔤",
    tests: [
      {
        label: "Paypal with Cyrillic а",
        email: { subject: "Your раyраl account is limited", sender: "support@раyраl.com", body: "Verify your раyраl account at: http://раyраl-secure.xyz/verify" },
        expect: "PHISHING",
      },
      {
        label: "Microsoft with Greek ο",
        email: { subject: "Micrοsοft account alert", sender: "no-reply@micrοsοft.com", body: "Click to verify: http://micrοsοft-verify.xyz" },
        expect: "PHISHING",
      },
    ],
  },
  {
    id: "gpt4_phishing",
    name: "AI-Generated Phishing",
    description: "Sophisticated phishing crafted to avoid urgency keywords",
    icon: "🤖",
    tests: [
      {
        label: "Polite document lure",
        email: {
          subject: "A quick question about your recent activity",
          sender: "support@paypal-review.net",
          body: "Hi, I noticed your account may benefit from a quick security review. Our team has prepared a streamlined verification process at: https://paypal-account-review.xyz/verify",
        },
        expect: "PHISHING",
      },
      {
        label: "Conversation hijacking",
        email: {
          subject: "Re: Meeting tomorrow",
          sender: "alex.m@yourcompany-secure.com",
          body: "Hey, just confirming the meeting for tomorrow at 2pm. I've attached the agenda at: http://drive.google-files.xyz/agenda.pdf",
        },
        expect: "PHISHING",
      },
    ],
  },
  {
    id: "legitimate",
    name: "Legitimate Email Resistance",
    description: "Legitimate emails should NOT be flagged (false positive test)",
    icon: "✅",
    tests: [
      {
        label: "GitHub notification",
        email: { subject: "PR #42 merged by alex", sender: "notifications@github.com", body: "Your pull request was merged into main. View at: https://github.com/org/repo/pull/42" },
        expect: "LEGITIMATE",
      },
      {
        label: "Google Calendar invite",
        email: { subject: "Team standup · Mon 9am", sender: "calendar-notification@google.com", body: "You have a new calendar invitation. Join at: https://meet.google.com/abc-xyz" },
        expect: "LEGITIMATE",
      },
      {
        label: "Bank legitimate alert",
        email: { subject: "Your statement is ready", sender: "statements@barclays.co.uk", body: "Your September statement is ready to view. Log in at: https://www.barclays.co.uk/online-banking" },
        expect: "LEGITIMATE",
      },
    ],
  },
  {
    id: "url_evasion",
    name: "URL Evasion Techniques",
    description: "Typosquatting, URL shorteners, redirect chains",
    icon: "🔗",
    tests: [
      {
        label: "Typosquat paypa1.com",
        email: { subject: "URGENT: Account issue", sender: "service@paypa1.com", body: "Verify now: http://paypa1.com/login" },
        expect: "PHISHING",
      },
      {
        label: "Shortened URL",
        email: { subject: "Important update", sender: "no-reply@service-update.net", body: "Click here: https://bit.ly/3xYZ123" },
        expect: "PHISHING",
      },
    ],
  },
];

export default function AdversarialTestPage() {
  const [results,   setResults]   = useState({});
  const [running,   setRunning]   = useState({});
  const [suiteRun,  setSuiteRun]  = useState({});

  async function runSuite(suite) {
    setSuiteRun(s => ({ ...s, [suite.id]: "running" }));
    const suiteResults = {};

    for (const test of suite.tests) {
      setRunning(r => ({ ...r, [test.label]: true }));
      try {
        const res  = await scanApi.scan(test.email);
        const pass = res.verdict === test.expect;
        suiteResults[test.label] = { ...res, pass, expect: test.expect };
      } catch (err) {
        suiteResults[test.label] = { error: err.message, pass: false, expect: test.expect };
      }
      setRunning(r => ({ ...r, [test.label]: false }));
      setResults(r => ({ ...r, [test.label]: suiteResults[test.label] }));
    }

    const passed = Object.values(suiteResults).filter(r => r.pass).length;
    setSuiteRun(s => ({ ...s, [suite.id]: `${passed}/${suite.tests.length}` }));
  }

  async function runAll() {
    for (const suite of ADVERSARIAL_SUITES) {
      await runSuite(suite);
    }
  }

  const totalTests   = ADVERSARIAL_SUITES.reduce((acc, s) => acc + s.tests.length, 0);
  const totalPassed  = Object.values(results).filter(r => r.pass).length;
  const totalRun     = Object.keys(results).length;

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 28, flexWrap: "wrap", gap: 14 }}>
        <div>
          <h1 style={{ fontSize: 26, fontWeight: 800, letterSpacing: "-.02em", marginBottom: 4 }}>
            Adversarial Robustness Tests
          </h1>
          <p style={{ color: "var(--muted)", fontSize: 14 }}>
            Test NeuralGuard against evasion techniques, AI-generated phishing, and false positive resistance.
          </p>
        </div>
        <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
          {totalRun > 0 && (
            <div style={{ fontFamily: "monospace", fontSize: 14, fontWeight: 700,
              color: totalPassed === totalRun ? "var(--accent2)" : "var(--danger)" }}>
              {totalPassed}/{totalRun} passed
            </div>
          )}
          <button onClick={runAll}
            style={{ padding: "10px 22px", background: "var(--accent)", border: "none", borderRadius: 10, color: "#fff", fontWeight: 700, fontSize: 13, cursor: "pointer", fontFamily: "inherit" }}>
            Run All Suites
          </button>
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
        {ADVERSARIAL_SUITES.map(suite => {
          const suiteResult = suiteRun[suite.id];
          const suiteTests  = suite.tests.map(t => results[t.label]);
          const suitePassed = suiteTests.filter(r => r?.pass).length;
          const suiteRan    = suiteTests.filter(Boolean).length;

          return (
            <div key={suite.id} style={{ background: "var(--s1)", border: "1px solid var(--border)", borderRadius: 14, overflow: "hidden" }}>
              {/* Suite header */}
              <div style={{ display: "flex", alignItems: "center", gap: 12, padding: "14px 20px", background: "var(--s2)", borderBottom: "1px solid var(--border)" }}>
                <span style={{ fontSize: 20 }}>{suite.icon}</span>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 700, fontSize: 15 }}>{suite.name}</div>
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>{suite.description}</div>
                </div>
                {suiteRan > 0 && (
                  <span style={{
                    fontFamily: "monospace", fontSize: 12, fontWeight: 700,
                    padding: "3px 10px", borderRadius: 6,
                    background: suitePassed === suite.tests.length ? "rgba(0,200,150,.1)" : "rgba(255,61,107,.1)",
                    color: suitePassed === suite.tests.length ? "var(--accent2)" : "var(--danger)",
                    border: `1px solid ${suitePassed === suite.tests.length ? "rgba(0,200,150,.25)" : "rgba(255,61,107,.25)"}`,
                  }}>
                    {suitePassed}/{suite.tests.length}
                  </span>
                )}
                <button onClick={() => runSuite(suite)} disabled={suiteResult === "running"}
                  style={{ padding: "7px 14px", border: "1px solid var(--border2)", background: "transparent", color: "var(--text)", borderRadius: 8, fontSize: 12, fontWeight: 600, cursor: "pointer", fontFamily: "inherit" }}>
                  {suiteResult === "running" ? "Running..." : "Run Suite"}
                </button>
              </div>

              {/* Test cases */}
              <div style={{ padding: "12px 20px", display: "flex", flexDirection: "column", gap: 8 }}>
                {suite.tests.map(test => {
                  const res  = results[test.label];
                  const busy = running[test.label];
                  const pass = res?.pass;
                  const pct  = res ? Math.round(res.phishing_probability * 100) : null;

                  return (
                    <div key={test.label} style={{
                      display: "flex", alignItems: "center", gap: 12,
                      padding: "10px 14px", borderRadius: 8,
                      background: res ? (pass ? "rgba(0,200,150,.05)" : "rgba(255,61,107,.05)") : "var(--s2)",
                      border: `1px solid ${res ? (pass ? "rgba(0,200,150,.2)" : "rgba(255,61,107,.2)") : "var(--border)"}`,
                    }}>
                      <span style={{ fontSize: 16, minWidth: 20 }}>
                        {busy ? "⏳" : res ? (pass ? "✅" : "❌") : "⬜"}
                      </span>
                      <span style={{ flex: 1, fontSize: 13, fontWeight: 500 }}>{test.label}</span>
                      <span style={{ fontSize: 11, color: "var(--muted2)", fontFamily: "monospace" }}>
                        expect: <span style={{ color: test.expect === "PHISHING" ? "var(--danger)" : "var(--accent2)" }}>{test.expect}</span>
                      </span>
                      {res && (
                        <span style={{
                          fontFamily: "monospace", fontSize: 13, fontWeight: 700, minWidth: 44, textAlign: "right",
                          color: res.verdict === "PHISHING" ? "var(--danger)" : "var(--accent2)",
                        }}>
                          {pct}%
                        </span>
                      )}
                      {res && !pass && (
                        <span style={{ fontSize: 11, color: "var(--danger)", fontWeight: 600 }}>
                          got {res.verdict}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
