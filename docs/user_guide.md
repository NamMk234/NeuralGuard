# docs/user_guide.md
# NeuralGuard — User Guide

Complete guide to using the NeuralGuard phishing detection system.

---

## Quick Reference

| Task | Where | How |
|------|-------|-----|
| Scan a single email | Dashboard → Scan | Paste or type email fields |
| Upload an .eml file | Dashboard → Scan → Upload File | Drag & drop |
| Scan multiple emails | Dashboard → Batch | Paste with `---` separators |
| See real-time scan | Dashboard → Live | WebSocket streaming |
| Understand why flagged | Dashboard → Scan → "Why?" | SHAP/LIME explainer |
| Test model robustness | Dashboard → Adversarial | Run test suites |
| Monitor live threats | Dashboard → Threats | Live feed & IOCs |

---

## Browser Extension (Chrome/Firefox)

### Installation
1. Download the extension from `extension/` folder
2. Open `chrome://extensions/`
3. Enable **Developer mode** (top right toggle)
4. Click **Load unpacked** → select the `extension/` folder
5. The 🛡️ NeuralGuard shield appears in your toolbar

### Gmail Integration
Once installed, NeuralGuard automatically scans emails in Gmail:

- **List view**: Each email row gets a small risk badge (⛔/✅/⚠️)
- **Open email**: A banner appears at the top showing the verdict
- **Why?** button: Click for SHAP/LIME word-level explanation
- **Feedback**: Report incorrect classifications in one click

**Risk badge colours:**
| Colour | Risk Level | Meaning |
|--------|-----------|---------|
| 🔴 Red  | Critical (85–100%) | Very likely phishing — do not interact |
| 🟠 Orange | High (60–85%) | Strong phishing signals — verify carefully |
| 🟡 Yellow | Medium (30–60%) | Some suspicious signals — be cautious |
| 🟢 Green | Low (0–30%) | Likely legitimate |

### Extension Settings
Click the shield icon → Settings:

| Setting | Default | Description |
|---------|---------|-------------|
| Backend URL | localhost:8000 | Where the API is running |
| VirusTotal API Key | — | Optional: URL reputation checks |
| Detection threshold | 50% | Emails above this % are flagged |
| Gmail scanning | On | Enable/disable Gmail integration |
| Outlook scanning | On | Enable/disable Outlook integration |
| Show safe badges | Off | Show ✅ on legitimate emails too |
| Desktop alerts | On | Browser notifications for critical phishing |

---

## Dashboard

### Scan Page
The main scanning interface. Enter:
- **From**: Sender email address
- **Subject**: Email subject line
- **Body**: Email body text
- **URLs**: Any URLs from the email (one per line)

Click **Run NeuralGuard Scan** to analyse. Results show:
- **Verdict**: PHISHING or LEGITIMATE with confidence %
- **Modality Scores**: What each AI model detected
- **Detection Flags**: Specific reasons for the alert
- **Why?**: Opens detailed SHAP/LIME explanation

### Real-Time (Live) Page
Connect via WebSocket and see each modality's result stream in as it completes. Useful for:
- Demonstrating the system (live demo)
- Debugging specific emails step by step
- Understanding which modality triggers the alert

### Batch Scan
Upload a `.txt` or `.csv` file, or paste multiple emails separated by `---`. Processes up to 50 emails at once with a live progress bar.

### Threat Intelligence
- **Live Feed**: Real-time stream of detected phishing emails
- **Campaigns**: Grouped phishing campaigns by sender pattern
- **IOCs**: Indicators of compromise (domains, IPs, URLs)

### Model Explainer
Interactive SHAP visualisations:
- **Global Importance**: Which features matter most overall
- **LIME Word Highlights**: Which words triggered THIS alert
- **Ensemble Weights**: How each AI model contributes

### Adversarial Tests
Run structured test suites against evasion techniques:
- Homoglyph attacks (Cyrillic lookalike characters)
- AI-generated phishing (polished, no urgency words)
- Legitimate email resistance (false positive testing)
- URL evasion (typosquatting, shorteners, redirects)

---

## Understanding Explanations

### SHAP Explanation
SHAP (SHapley Additive exPlanations) shows how each feature contributed to the phishing score.

- **Positive SHAP** (red bars) = feature pushed score toward phishing
- **Negative SHAP** (teal bars) = feature pushed score toward legitimate
- **Size of bar** = magnitude of contribution

Example: A large red bar on `urgency_level_3` means phrases like "within 24 hours" or "account will be closed" were the main trigger.

### LIME Explanation
LIME (Local Interpretable Model-agnostic Explanations) highlights individual words:
- **Red highlighting** = word contributed to phishing classification
- **Teal highlighting** = word contributed to legitimate classification
- **Intensity** = strength of contribution

### Natural Language Summary
A plain English summary generated from the technical explanations:

```
[HIGH RISK — 94% phishing probability]
• Uses high-pressure urgency language: IMMEDIATELY, 24 HOURS
• Domain typosquatting: paypa1.com mimics paypal.com (1 character difference)
• Suspicious URL: secure-login.xyz (new domain, 3 days old)
• No DKIM/SPF authentication — email cannot be verified as genuine PayPal
```

---

## Feedback & Model Improvement

### Reporting False Positives
If a legitimate email is flagged as phishing:
1. Open the email in Gmail
2. Click the NeuralGuard badge
3. Click **"Report as Safe"** in the popup
4. This feedback is sent to the API and queued for the next retraining cycle

### Reporting False Negatives
If a phishing email is NOT detected:
1. Paste the email into the dashboard Scan page
2. After scanning, click **"Mark as Phishing"**
3. The correction improves the model within 1 week

### Feedback Cycle
User feedback → PostgreSQL feedback table → Weekly Prefect pipeline → Model retraining → Quality gate → Production promotion

---

## API Usage

### Quick scan (Python)
```python
import requests

result = requests.post("http://localhost:8000/v1/scan", json={
    "subject": "URGENT: Account suspended",
    "sender":  "fake@paypa1.net",
    "body":    "Click now: http://paypa1.xyz/verify",
    "urls":    ["http://paypa1.xyz/verify"],
}).json()

print(result["verdict"])              # PHISHING
print(result["phishing_probability"]) # 0.97
print(result["top_flags"])            # ["Typosquatting...", ...]
```

### WebSocket (JavaScript)
```js
const ws = new WebSocket("ws://localhost:8000/ws/scan");

ws.onmessage = ({ data }) => {
  const msg = JSON.parse(data);
  console.log(msg.stage, msg.score); // "roberta" 0.95, "urltran" 0.93, ...
};

ws.send(JSON.stringify({
  action: "scan",
  data: { subject: "Test", body: "URGENT verify now http://evil.xyz" }
}));
```

---

## Frequently Asked Questions

**Q: Will NeuralGuard block emails?**
A: No. NeuralGuard adds warning badges and notifications — it never blocks or deletes emails. You always have full access.

**Q: Does NeuralGuard send my emails to a server?**
A: The extension sends email subject, sender, and body text to the NeuralGuard API (running locally by default). Raw emails are not stored — only scan results are persisted.

**Q: Why did a legitimate email get flagged?**
A: The most common causes: (1) urgency-sounding but legitimate language, (2) marketing emails with many URLs, (3) emails about security topics. Click "Why?" to see the specific trigger, and report it as safe to improve the model.

**Q: What's the false positive rate?**
A: Approximately 0.2% on the test set — about 2 in every 1,000 legitimate emails. In practice, threshold can be raised in Settings to reduce false positives if needed.

**Q: Can it detect AI-generated phishing?**
A: The adversarial detector specifically targets AI-generated patterns: social engineering language, authority impersonation, and document lures. Catch rate is approximately 78% on the test set.

**Q: Does it work for non-English emails?**
A: URL and header analysis are language-agnostic. Text analysis (RoBERTa) was trained on English only and may miss non-English phishing. See `notebooks/07_multilingual_testing.py` for detailed analysis.
