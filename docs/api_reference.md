# docs/api_reference.md
# NeuralGuard REST API Reference

**Base URL:** `http://localhost:8000` (development) | `https://api.neuralguard.io` (production)  
**Authentication:** JWT Bearer token (obtain via `/v1/auth/login`)  
**Content-Type:** `application/json`

---

## Authentication

### POST /v1/auth/login
Authenticate and obtain JWT tokens.

**Request body:**
```json
{ "username": "user@example.com", "password": "yourpassword" }
```
Note: Content-Type must be `application/x-www-form-urlencoded` for OAuth2 form.

**Response:**
```json
{
  "access_token":  "eyJhbGciOiJIUzI1NiJ9...",
  "refresh_token": "eyJhbGciOiJIUzI1NiJ9...",
  "token_type":    "bearer",
  "expires_in":    1800
}
```

---

### POST /v1/auth/register
Register a new user account.

**Request body:**
```json
{ "email": "user@example.com", "password": "securepassword", "name": "Alice" }
```

---

### POST /v1/auth/refresh
Exchange a refresh token for a new access token.

```json
{ "refresh_token": "eyJhbGciOiJIUzI1NiJ9..." }
```

---

## Scanning

### POST /v1/scan
Scan a single email across all four modalities.

**Request body:**
```json
{
  "subject":   "URGENT: Account suspended",
  "sender":    "support@paypa1-verify.net",
  "body":      "Click immediately: http://fake.xyz",
  "html_body": "<html>...</html>",
  "urls":      ["http://fake.xyz/login"]
}
```
All fields are optional — provide as many as available for best accuracy.

**Response:**
```json
{
  "scan_id":              "sc_20250115_143200_abc123",
  "phishing_probability": 0.9734,
  "risk_level":           "critical",
  "verdict":              "PHISHING",
  "modalities": {
    "roberta": { "score": 0.95, "confidence": 0.97, "latency_ms": 38.2 },
    "clip":    { "score": 0.90, "confidence": 0.91, "latency_ms": 12.1 },
    "urltran": { "score": 0.93, "confidence": 0.95, "latency_ms": 8.4  },
    "dom_gnn": { "score": 0.85, "confidence": 0.78, "latency_ms": 3.1  }
  },
  "top_flags": [
    "Typosquatting: paypa1.com mimics paypal (edit_dist=1)",
    "Urgency language: IMMEDIATELY, 24 HOURS",
    "Domain age: 3 days old"
  ],
  "model_version": "v2.3.1",
  "latency_ms":    47.3,
  "timestamp":     "2025-01-15T14:32:00Z"
}
```

**Risk levels:** `low` (0–30%) · `medium` (30–60%) · `high` (60–85%) · `critical` (85–100%)

---

### POST /v1/scan/file
Upload a `.eml` or `.msg` file for scanning.

**Request:** `multipart/form-data` with `file` field.

```bash
curl -X POST http://localhost:8000/v1/scan/file \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@suspicious_email.eml"
```

---

### POST /v1/scan/batch
Scan up to **50 emails** in a single request.

**Request body:**
```json
{
  "emails": [
    { "subject": "Email 1", "sender": "a@b.com", "body": "..." },
    { "subject": "Email 2", "sender": "x@y.com", "body": "..." }
  ]
}
```

**Response:**
```json
{
  "results": [ ... ],
  "total":            50,
  "phishing_count":   12,
  "legitimate_count": 38,
  "avg_latency_ms":   43.7
}
```

---

## Explainability

### POST /v1/explain
Get SHAP + LIME explanation for an email. Slower than `/scan` (~200–500ms).

**Request:** Same fields as `/scan`.

**Response:**
```json
{
  "natural_language": "[HIGH RISK — 97%]\n• Uses urgency language: IMMEDIATELY, HOURS\n• Suspicious domain: paypa1.com",
  "top_flags": ["Urgency: IMMEDIATELY", "Typosquat: paypa1.com"],
  "lime_words": [
    { "word": "IMMEDIATELY", "weight": 0.45 },
    { "word": "suspended",   "weight": 0.38 },
    { "word": "legitimate",  "weight": -0.20 }
  ],
  "shap_features": [
    { "feature": "urgency_level_3", "shap_value": 0.15, "direction": "phishing" },
    { "feature": "no_dkim",         "shap_value": 0.09, "direction": "phishing" }
  ],
  "confidence_breakdown": {
    "text_contribution":   0.35,
    "visual_contribution": 0.20,
    "url_contribution":    0.30,
    "dom_contribution":    0.15
  }
}
```

---

## Feedback

### POST /v1/feedback
Submit a correction to improve the model.

```json
{
  "feedback_type":  "false_positive",
  "original_score": 0.87,
  "user_note":      "This is our company newsletter",
  "scan_id":        "sc_20250115_143200_abc123"
}
```

`feedback_type` values: `false_positive` · `false_negative` · `correct`

---

## Health

### GET /v1/health
```json
{ "status": "ok", "service": "NeuralGuard API", "version": "2.3.1", "timestamp": "..." }
```

### GET /v1/health/models
```json
{
  "roberta":   { "status": "loaded", "device": "cuda" },
  "clip":      { "status": "loaded", "device": "cuda" },
  "urltran":   { "status": "loaded", "device": "cuda" },
  "dom_gnn":   { "status": "loaded", "device": "cpu"  },
  "ensemble":  { "status": "loaded" },
  "explainer": { "status": "loaded" }
}
```

---

## Admin (requires admin tier)

| Method | Endpoint               | Description                        |
|--------|------------------------|------------------------------------|
| GET    | /v1/admin/stats        | System metrics and daily statistics|
| GET    | /v1/admin/models       | Detailed model status              |
| POST   | /v1/admin/retrain      | Trigger retraining pipeline        |
| POST   | /v1/admin/flush-cache  | Clear Redis feature cache          |
| GET    | /v1/admin/drift        | Recent drift detection events      |
| POST   | /v1/admin/promote/{v}  | Promote model version              |

---

## Error Responses

All errors follow this schema:
```json
{ "detail": "Error description" }
```

| Status | Meaning                                      |
|--------|----------------------------------------------|
| 400    | Bad request (validation error, invalid input)|
| 401    | Unauthorized (missing or expired JWT)        |
| 429    | Rate limit exceeded                          |
| 500    | Internal server error                        |

---

## Rate Limits

| Endpoint          | Limit          |
|-------------------|----------------|
| POST /v1/scan     | 60 req / min   |
| POST /v1/scan/batch | 10 req / min |
| POST /v1/explain  | 20 req / min   |
| All others        | 200 req / min  |

Exceeded limits return HTTP 429 with `Retry-After` header.

---

## SDK / Client Examples

**Python:**
```python
import requests
headers = {"Authorization": "Bearer YOUR_TOKEN"}
res = requests.post(
    "http://localhost:8000/v1/scan",
    headers=headers,
    json={"subject": "URGENT", "sender": "fake@evil.xyz", "body": "Click now"},
)
print(res.json()["verdict"])  # "PHISHING"
```

**JavaScript:**
```js
const res = await fetch("/v1/scan", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
  body: JSON.stringify({ subject, sender, body }),
});
const { verdict, phishing_probability } = await res.json();
```

**cURL:**
```bash
curl -X POST http://localhost:8000/v1/scan \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -d '{"subject":"Test","sender":"test@example.com","body":"Hello"}'
```
