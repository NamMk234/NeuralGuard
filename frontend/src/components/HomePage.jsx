import { useEffect, useState } from "react";
import { healthApi } from "../api/client";

export default function HomePage({ onGetStarted }) {
  const [apiStatus, setApiStatus] = useState("checking");

  useEffect(() => {
    healthApi
      .check()
      .then(() => setApiStatus("online"))
      .catch(() => setApiStatus("offline"));
  }, []);

  return (
    <div className="home-page">
      <div className="home-hero">
        <div className="home-badge">NeuralGuard v2.3.1</div>
        <h1>AI-Based Email Phishing Detection</h1>
        <p>
          Protect inboxes using DeBERTa-v3 text intelligence, URL behavior analysis,
          visual spoof detection, and explainable AI.
        </p>

        <div className="home-cta-row">
          <button className="home-primary-btn" onClick={() => onGetStarted?.()}>
            Get Started
          </button>
        </div>

        <div className="home-status-row">
          <span className={`home-status-dot home-status-${apiStatus}`}></span>
          Backend API: {apiStatus}
        </div>
      </div>

      <div className="home-features">
        {[
          {
            title: "Multimodal Detection",
            desc: "Combines text, URL, visual, and DOM signals for stronger phishing detection.",
          },
          {
            title: "Explainable Decisions",
            desc: "Shows top risk flags and human-readable reasoning for each verdict.",
          },
          {
            title: "Realtime + Batch Scanning",
            desc: "Supports interactive scans, file uploads, and batch workflows for teams.",
          },
        ].map((f) => (
          <div key={f.title} className="home-feature-card">
            <h3>{f.title}</h3>
            <p>{f.desc}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

