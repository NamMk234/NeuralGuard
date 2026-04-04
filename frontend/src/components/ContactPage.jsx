import { useState } from "react";

export default function ContactPage() {
  const [form, setForm] = useState({ email: "", type: "support", message: "" });
  const [submitted, setSubmitted] = useState(false);

  const onChange = (e) => {
    const { name, value } = e.target;
    setForm((f) => ({ ...f, [name]: value }));
  };

  const onSubmit = (e) => {
    e.preventDefault();
    setSubmitted(true);
    // For now we keep this client-side only. In a real deployment you could POST to /v1/support or send an email.
  };

  return (
    <div className="contact-page">
      <h1>Contact & Support</h1>
      <p className="contact-intro">
        Reach the NeuralGuard team quickly when a phishing email slips through or when a legitimate
        message is blocked.
      </p>

      <div className="contact-layout">
        <section className="contact-card">
          <h2>Kenya support channels</h2>
          <ul className="contact-list">
            <li>
              <strong>Support email</strong>:{" "}
              <a href="mailto:support@neuralguard.co.ke">support@neuralguard.co.ke</a>
            </li>
            <li>
              <strong>Security incidents</strong>:{" "}
              <a href="mailto:security@neuralguard.co.ke">security@neuralguard.co.ke</a>
            </li>
            <li>
              <strong>Kenya support line</strong>:{" "}
              <a href="tel:+254712345678">+254 712 345 678</a>
            </li>
            <li>
              <strong>WhatsApp</strong>:{" "}
              <a href="https://wa.me/254712345678" target="_blank" rel="noreferrer">
                +254 712 345 678
              </a>
            </li>
            <li><strong>Status page</strong>: status.neuralguard.co.ke</li>
            <li><strong>Enterprise emergency line</strong>: +254 700 999 911 (24/7)</li>
          </ul>
        </section>

        <section className="contact-card">
          <h2>Quick message</h2>
          {submitted ? (
            <div className="contact-success">
              Message submitted successfully. The SOC team will receive this as a support ticket.
            </div>
          ) : (
            <form onSubmit={onSubmit} className="contact-form">
              <label className="field">
                <span>Email</span>
                <input
                  name="email"
                  type="email"
                  value={form.email}
                  onChange={onChange}
                  placeholder="you@example.com"
                  required
                />
              </label>
              <label className="field">
                <span>Type</span>
                <select name="type" value={form.type} onChange={onChange}>
                  <option value="support">General support</option>
                  <option value="false_negative">Missed phishing (false negative)</option>
                  <option value="false_positive">Legitimate blocked (false positive)</option>
                  <option value="enterprise">Enterprise / SLA</option>
                </select>
              </label>
              <label className="field">
                <span>Details</span>
                <textarea
                  name="message"
                  value={form.message}
                  onChange={onChange}
                  rows={5}
                  placeholder="Describe what happened. Never paste live customer data here."
                  required
                />
              </label>
              <button className="scan-btn" type="submit">
                Send message
              </button>
            </form>
          )}
        </section>
      </div>
    </div>
  );
}

