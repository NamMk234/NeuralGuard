// frontend/src/App.jsx
import { useState, useEffect } from "react";
import { Routes, Route, Navigate, Link, useLocation, Outlet } from "react-router-dom";
import Dashboard           from "./components/Dashboard";
import ScanPage            from "./components/ScanPage";
import BatchScanPage       from "./components/BatchScanPage";
import HistoryPage         from "./components/HistoryPage";
import MetricsPage         from "./components/MetricsPage";
import ModelExplainerPage  from "./components/ModelExplainerPage";
import AdversarialTestPage from "./components/AdversarialTestPage";
import RealtimePage        from "./components/RealtimePage";
import ThreatIntelPage     from "./components/ThreatIntelPage";
import SettingsPage        from "./components/SettingsPage";
import LoginPage           from "./components/LoginPage";
import HomePage            from "./components/HomePage";
import DocsPage            from "./components/DocsPage";
import PricingPage         from "./components/PricingPage";
import ContactPage         from "./components/ContactPage";
import FaqPage             from "./components/FaqPage";
import { auth, healthApi } from "./api/client";
import "./App.css";

const APP_TABS = [
  { id: "scan",        label: "🔍 Scan",        component: ScanPage           },
  { id: "realtime",    label: "⚡ Live",        component: RealtimePage       },
  { id: "batch",       label: "📦 Batch",       component: BatchScanPage      },
  { id: "dashboard",   label: "📊 Dashboard",   component: Dashboard          },
  { id: "history",     label: "📋 History",     component: HistoryPage        },
  { id: "threat",      label: "🛡️ Threats",     component: ThreatIntelPage    },
  { id: "metrics",     label: "📈 Metrics",     component: MetricsPage        },
  { id: "explainer",   label: "🧠 Explainer",   component: ModelExplainerPage },
  { id: "adversarial", label: "⚔️ Adversarial", component: AdversarialTestPage},
  { id: "settings",    label: "⚙ Settings",    component: SettingsPage       },
];

function AppShell({ loggedIn, apiStatus, onSignOut }) {
  const location = useLocation();
  const isDashboardRoute = location.pathname.startsWith("/dashboard");

  return (
    <div className="app">
      <header className="app-header">
        <div className="brand">
          <span className="brand-icon">🛡️</span>
          <span className="brand-name">
            Neural<span className="brand-accent">Guard</span>
          </span>
          <span className="brand-version">v2.3.1</span>
        </div>

        {isDashboardRoute ? (
          <nav className="app-nav">
            {APP_TABS.map((tab) => {
              const isActive = location.hash.replace("#", "") === tab.id || (!location.hash && tab.id === "scan");
              return (
                <button
                  key={tab.id}
                  className={`nav-btn ${isActive ? "active" : ""}`}
                  onClick={() => {
                    const url = new URL(window.location.href);
                    url.hash = `#${tab.id}`;
                    window.history.replaceState(null, "", url.toString());
                    window.dispatchEvent(new HashChangeEvent("hashchange"));
                  }}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>
        ) : (
          <nav className="app-nav">
            <Link to="/" className="nav-link">Overview</Link>
            <Link to="/docs" className="nav-link">Docs</Link>
            <Link to="/pricing" className="nav-link">Pricing</Link>
            <Link to="/faq" className="nav-link">FAQ</Link>
            <Link to="/contact" className="nav-link">Contact</Link>
          </nav>
        )}

        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div className={`api-status api-status--${apiStatus}`}>
            <span className="status-dot"></span>API {apiStatus}
          </div>
          {loggedIn ? (
            <button
              onClick={onSignOut}
              style={{
                background: "transparent",
                border: "1px solid var(--border)",
                color: "var(--muted)",
                fontSize: 12,
                borderRadius: 6,
                padding: "4px 10px",
                cursor: "pointer",
              }}
            >
              Sign out
            </button>
          ) : (
            <Link
              to="/login"
              style={{
                background: "transparent",
                border: "1px solid var(--border)",
                color: "var(--muted)",
                fontSize: 12,
                borderRadius: 6,
                padding: "4px 10px",
                textDecoration: "none",
              }}
            >
              Log in
            </Link>
          )}
        </div>
      </header>
      <main className="app-main">
        <Outlet />
      </main>
    </div>
  );
}

export default function App() {
  const [apiStatus, setApiStatus] = useState("checking");
  const [loggedIn,  setLoggedIn]  = useState(auth.isAuthenticated());

  useEffect(() => {
    const check = () =>
      healthApi.check().then(() => setApiStatus("online")).catch(() => setApiStatus("offline"));
    check();
    const id = setInterval(check, 30_000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    const onExpired = () => { auth.logout(); setLoggedIn(false); };
    window.addEventListener("ng:auth:expired", onExpired);
    return () => window.removeEventListener("ng:auth:expired", onExpired);
  }, []);

  return (
    <Routes>
      <Route
        element={
          <AppShell
            loggedIn={loggedIn}
            apiStatus={apiStatus}
            onSignOut={async () => {
              await auth.logout();
              setLoggedIn(false);
            }}
          />
        }
      >
        {/* Public marketing / docs surface */}
        <Route
          index
          element={
            <HomePage
              onGetStarted={() => {
                window.location.href = loggedIn ? "/dashboard" : "/login";
              }}
            />
          }
        />
        <Route path="docs" element={<DocsPage />} />
        <Route path="pricing" element={<PricingPage />} />
        <Route path="faq" element={<FaqPage />} />
        <Route path="contact" element={<ContactPage />} />

        {/* Auth */}
        <Route
          path="login"
          element={
            loggedIn ? (
              <Navigate to="/dashboard" replace />
            ) : (
              <LoginPage onLogin={() => setLoggedIn(true)} onBackHome={() => { window.location.href = "/"; }} />
            )
          }
        />

        {/* Protected dashboard shell */}
        <Route
          path="dashboard"
          element={
            loggedIn ? (
              <DashboardTabs />
            ) : (
              <Navigate to="/login" replace />
            )
          }
        />
      </Route>

      {/* Fallback */}
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function DashboardTabs() {
  const [activeTab, setActiveTab] = useState(() => {
    const initial = window.location.hash.replace("#", "") || "scan";
    return APP_TABS.some((t) => t.id === initial) ? initial : "scan";
  });

  useEffect(() => {
    const handler = () => {
      const id = window.location.hash.replace("#", "") || "scan";
      if (APP_TABS.some((t) => t.id === id)) setActiveTab(id);
    };
    window.addEventListener("hashchange", handler);
    return () => window.removeEventListener("hashchange", handler);
  }, []);

  const ActiveComponent = APP_TABS.find((t) => t.id === activeTab)?.component ?? ScanPage;
  return <ActiveComponent />;
}
