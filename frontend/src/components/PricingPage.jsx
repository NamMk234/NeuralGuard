import { useEffect, useState } from "react";
import { paymentsApi } from "../api/client";

const PLAN_PRICES = {
  starter: 0,
  pro: 6900,
  enterprise: 15000,
};

export default function PricingPage() {
  const [plan, setPlan] = useState("pro");
  const [phone, setPhone] = useState("");
  const [accountRef, setAccountRef] = useState("NG-PRO-TEAM01");
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState(null);
  const [transactions, setTransactions] = useState([]);
  const [loadingTx, setLoadingTx] = useState(false);
  const [polling, setPolling] = useState(false);

  async function handleMpesaPay() {
    setLoading(true);
    setStatus(null);
    try {
      const amount = PLAN_PRICES[plan] ?? PLAN_PRICES.pro;
      const res = await paymentsApi.mpesaStkPush({
        phone_number: phone,
        amount,
        account_reference: accountRef,
        description: `NeuralGuard ${plan} plan`,
      });
      setStatus({ ok: true, text: res.customer_message || "STK push sent. Check your phone." });
      await loadTransactions();
      setPolling(true);
    } catch (err) {
      setStatus({ ok: false, text: err?.message || "Unable to start M-Pesa payment." });
    } finally {
      setLoading(false);
    }
  }

  async function loadTransactions() {
    setLoadingTx(true);
    try {
      const rows = await paymentsApi.mpesaTransactions(12);
      setTransactions(Array.isArray(rows) ? rows : []);
    } catch (err) {
      setStatus({ ok: false, text: err?.message || "Could not load transactions." });
    } finally {
      setLoadingTx(false);
    }
  }

  useEffect(() => {
    if (!polling) return;
    const id = setInterval(async () => {
      const rows = await paymentsApi.mpesaTransactions(12).catch(() => null);
      if (!rows) return;
      setTransactions(Array.isArray(rows) ? rows : []);
      const hasPending = Array.isArray(rows) && rows.some((t) => t.status === "initiated");
      if (!hasPending) setPolling(false);
    }, 5000);
    const stop = setTimeout(() => setPolling(false), 60_000);
    return () => {
      clearInterval(id);
      clearTimeout(stop);
    };
  }, [polling]);

  return (
    <div className="pricing-page">
      <h1>Simple pricing for teams and enterprises</h1>
      <p className="pricing-intro">
        Start free, upgrade when you need larger scan volume, stronger SLAs and dedicated threat response.
      </p>

      <div className="pricing-grid">
        <section className="pricing-card">
          <div className="pricing-tier-label">Starter</div>
          <h2>Free</h2>
          <p className="pricing-price">KES 0 / month</p>
          <ul>
            <li>Up to 5,000 scans / month</li>
            <li>Single project</li>
            <li>Community support</li>
            <li>Chrome / Firefox extension</li>
          </ul>
          <button className="pricing-cta pricing-cta--ghost" type="button">Start free</button>
        </section>

        <section className="pricing-card pricing-card--highlight">
          <div className="pricing-tier-label">Most popular</div>
          <h2>Pro</h2>
          <p className="pricing-price">KES 6,900 / month</p>
          <ul>
            <li>Up to 250,000 scans / month</li>
            <li>API + extension + batch endpoints</li>
            <li>Email support with 24h response</li>
            <li>XAI explanations (SHAP + LIME)</li>
          </ul>
          <button className="pricing-cta" type="button">Upgrade to Pro</button>
        </section>

        <section className="pricing-card">
          <div className="pricing-tier-label">Custom</div>
          <h2>Enterprise</h2>
          <p className="pricing-price">Talk to us</p>
          <ul>
            <li>Unlimited scans</li>
            <li>Custom deployment (cloud or on-prem)</li>
            <li>Dedicated Slack / Teams channel</li>
            <li>24/7 on-call for critical incidents</li>
          </ul>
          <button className="pricing-cta pricing-cta--ghost" type="button">Contact sales</button>
        </section>
      </div>

      <section className="mpesa-card">
        <h2>M-Pesa billing integration (Kenya)</h2>
        <p>
          NeuralGuard supports M-Pesa checkout for local teams through Safaricom Daraja STK Push.
        </p>
        <div className="mpesa-form">
          <div>
            <label>Plan</label>
            <select value={plan} onChange={(e) => setPlan(e.target.value)}>
              <option value="starter">Starter (KES 0)</option>
              <option value="pro">Pro (KES 6,900)</option>
              <option value="enterprise">Enterprise (KES 15,000)</option>
            </select>
          </div>
          <div>
            <label>Phone number</label>
            <input
              value={phone}
              onChange={(e) => setPhone(e.target.value)}
              placeholder="07XXXXXXXX or 2547XXXXXXXX"
            />
          </div>
          <div>
            <label>Account reference</label>
            <input
              value={accountRef}
              onChange={(e) => setAccountRef(e.target.value)}
              placeholder="NG-PRO-TEAM01"
            />
          </div>
        </div>
        <div className="mpesa-grid">
          <div><strong>Business short code</strong><span>From backend env</span></div>
          <div><strong>Paybill account</strong><span>{accountRef || "NG-PRO-TEAM01"}</span></div>
          <div><strong>Billing currency</strong><span>KES</span></div>
          <div><strong>Confirmation callback</strong><span>/v1/payments/mpesa/callback</span></div>
        </div>
        <button className="pricing-cta" type="button" onClick={handleMpesaPay} disabled={loading}>
          {loading ? "Sending STK Push..." : "Pay with M-Pesa (STK Push)"}
        </button>
        <button
          className="pricing-cta pricing-cta--ghost"
          type="button"
          onClick={loadTransactions}
          disabled={loadingTx}
          style={{ marginTop: 8 }}
        >
          {loadingTx ? "Loading transactions..." : (polling ? "Auto-refreshing..." : "Refresh payment history")}
        </button>
        {status && (
          <p className={`pricing-status ${status.ok ? "ok" : "error"}`}>{status.text}</p>
        )}
        {transactions.length > 0 && (
          <div className="pricing-transactions">
            <h3>Recent M-Pesa transactions</h3>
            <table className="pricing-tx-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Phone</th>
                  <th>Amount</th>
                  <th>Status</th>
                  <th>Receipt</th>
                </tr>
              </thead>
              <tbody>
                {transactions.map((t) => (
                  <tr key={t.id}>
                    <td>{new Date(t.created_at).toLocaleString()}</td>
                    <td>{t.phone_number}</td>
                    <td>KES {t.amount}</td>
                    <td style={{ textTransform: "capitalize" }}>{t.status}</td>
                    <td>{t.mpesa_receipt_number || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <p className="pricing-note">
        Add Daraja credentials in backend environment variables to enable live STK push.
      </p>
    </div>
  );
}

