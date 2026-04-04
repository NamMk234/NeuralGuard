export default function FaqPage() {
  const faqs = [
    {
      q: "How does NeuralGuard detect phishing?",
      a: "NeuralGuard combines four AI models — a DeBERTa-v3 text transformer, URLTran URL intelligence, a CLIP-based visual spoof detector, and a DOM/structure model — into a single ensemble. Each modality votes on risk and the ensemble outputs a final verdict with explanations.",
    },
    {
      q: "What data do you store?",
      a: "For this project, the system is designed to store only hashed identifiers (e.g. email hash) and model metadata for evaluation. In a production deployment, you would never store full email content by default, and all logs would be anonymised and encrypted at rest.",
    },
    {
      q: "What is the false positive rate?",
      a: "On the evaluated dataset, NeuralGuard achieved a false positive rate of approximately 0.2%, corresponding to 29 false positives out of the full test corpus. The confusion matrix and metrics page in the dashboard visualise this clearly.",
    },
    {
      q: "What integration options are available?",
      a: "NeuralGuard exposes an HTTP API suitable for MTA / mail-gateway integration, a batch API for offline scanning, and a browser extension for protecting webmail users. All three talk to the same FastAPI backend.",
    },
    {
      q: "Can I understand why an email was flagged?",
      a: "Yes. The Explainability tab uses SHAP and LIME to highlight risky tokens, URLs and DOM regions, and produces a natural-language explanation summarising why an email was classified as phishing or legitimate.",
    },
  ];

  return (
    <div className="faq-page">
      <h1>Security-focused FAQ</h1>
      <p className="faq-intro">
        Precise answers for security engineers and reviewers. No marketing fluff — just how the system behaves.
      </p>
      <div className="faq-list">
        {faqs.map((item) => (
          <details key={item.q} className="faq-item">
            <summary>{item.q}</summary>
            <p>{item.a}</p>
          </details>
        ))}
      </div>
    </div>
  );
}

