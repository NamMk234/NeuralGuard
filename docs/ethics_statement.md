# docs/ethics_statement.md
# NeuralGuard — Ethics Statement

*This document is intended for inclusion in the dissertation and/or academic submission.*

---

## 1. Research Ethics Overview

NeuralGuard was developed in accordance with the university's research ethics guidelines.
This statement addresses the key ethical considerations identified during the project.

**Ethics approval reference:** [Insert your institution's ethics approval ID]  
**Data Protection Officer notified:** Yes  
**IRB/Ethics Board review:** Completed for user study (Section 4)

---

## 2. Data Collection and Privacy

### 2.1 Training Data

All training datasets are publicly available research corpora:

| Dataset         | Source                     | Consent mechanism              |
|-----------------|---------------------------|-------------------------------|
| Nazario Corpus  | monkey.org/~jose/phishing/ | Public research corpus        |
| Enron Emails    | CMU                        | Court-disclosed, public record|
| PhishTank URLs  | phishtank.com              | Community-submitted, public   |
| SpamAssassin    | Apache Foundation          | Public corpus                 |

No personal data was collected from real users for training. No email contents from live Gmail or Outlook accounts were used.

### 2.2 Browser Extension Data Handling

The browser extension processes emails in the user's browser. Specifically:

- **What is sent to the API:** Email subject, sender (email address), plain text body (first 5,000 chars), extracted URLs. HTML body is processed locally where possible.
- **What is NOT sent:** Full email thread history, attachments, calendar events, contacts.
- **Storage:** Scan results are stored in PostgreSQL associated with a pseudonymous user ID (not email address). Raw email content is never persisted.
- **Retention:** Scan results are retained for 90 days for drift monitoring, then automatically deleted.
- **Right to erasure:** Users can delete their scan history via the dashboard (`DELETE /v1/scan/{id}`).

### 2.3 User Study

A user study (n=30) was conducted to evaluate XAI explanation quality.

- Participants were computer science students and staff, recruited via department mailing list
- Informed consent obtained before participation
- Participants were shown mock (synthetic) phishing emails — no real email data
- No personally identifiable information was collected beyond age group and computing experience
- Participation was voluntary with no academic consequences for non-participation
- Data was anonymised before analysis; individual responses cannot be linked to participants

---

## 3. False Positive Impact

A key ethical concern in phishing detection is the **false positive problem**: legitimate emails incorrectly flagged as phishing.

### 3.1 Risk Assessment

False positives can cause:
- Missed important communications (medical, financial, professional)
- Loss of trust in the system
- Alert fatigue if frequency is high
- Potential discrimination if certain email styles are systematically misjudged

### 3.2 Mitigation

The following design decisions minimise false positive risk:

1. **Conservative threshold:** Default detection threshold is 50% phishing probability. Users can increase this in Settings.
2. **Low FPR target:** Model training optimises for FPR ≤ 0.2%, meaning only 2 in 1,000 legitimate emails are incorrectly flagged.
3. **Warning, not blocking:** NeuralGuard adds a risk badge and warning — it does NOT delete, quarantine, or block emails. Users always retain full access.
4. **User feedback loop:** False positives can be reported in one click. Reports feed the retraining pipeline within a week.
5. **Explanation transparency:** Every flag includes an explanation so users can judge for themselves.

---

## 4. Algorithmic Bias and Fairness

### 4.1 Language Bias

The model was trained primarily on English-language emails. Performance on non-English phishing emails may be lower. Users writing legitimate emails in non-English languages may experience higher false positive rates.

**Mitigation:** Language detection is included in the preprocessing pipeline. Non-English emails receive a confidence caveat in the explanation. Multilingual training is identified as a future work priority.

### 4.2 Writing Style Bias

The Enron corpus (training data for legitimate class) represents corporate English email style. Legitimate emails with informal writing, heavy punctuation, or emotional tone may be misclassified.

**Mitigation:** SHAP explanations show exactly which features triggered the alert. Users can identify if the flag was triggered by writing style rather than genuine phishing signals.

### 4.3 Brand Representation

The visual model was trained primarily on logos from large US/UK technology and financial brands. It may perform less well detecting impersonation of regional or non-English brands.

---

## 5. Dual-Use Risk

Email phishing detection systems could theoretically be reverse-engineered to understand what evasion techniques work, enabling more sophisticated phishing.

### Mitigation

- The model weights and training code are shared for academic purposes but are not published as a production service.
- SHAP explanations are shown to end users, not model internals that could guide evasion.
- The explainability layer focuses on email-level features, not the neural model's decision boundary.

---

## 6. Environmental Impact

Transformer model training has a carbon footprint. The RoBERTa fine-tuning run used:
- ~8 hours on a single NVIDIA A100 GPU
- Estimated CO₂ equivalent: ~0.5 kg (based on UK grid intensity ~150g CO₂/kWh)

This is comparable to a short car journey. Inference is efficient: ~40ms per email, ~15W GPU power draw.

---

## 7. Responsible Disclosure

During the development of NeuralGuard, several phishing URLs were encountered while testing. URLs identified as active phishing (confirmed by VirusTotal) were reported to PhishTank and the relevant brand's security team where contact information was available.

---

## 8. Declaration

I declare that:
- All datasets used have been obtained legally and ethically
- The user study was conducted with institutional ethics approval
- The system is designed to warn users, not restrict their communication
- I have considered and documented the potential harms and limitations above

*Signature:* ______________________  
*Date:* [Insert date]  
*Student ID:* [Insert student ID]
