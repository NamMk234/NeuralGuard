// frontend/src/api/client.js
/**
 * NeuralGuard API Client
 * Centralised fetch wrapper with:
 *  - Automatic JWT injection
 *  - Token refresh on 401
 *  - Typed request/response helpers
 *  - Error normalisation
 */

import { getApiBaseUrl } from "./baseUrl";

// Local fallback mode keeps the app usable without backend services.
const LOCAL_DEMO_MODE = true;
const MOCK_ACCESS_TOKEN = "ng_local_access_token";
const MOCK_REFRESH_TOKEN = "ng_local_refresh_token";

// ── Token Storage ─────────────────────────────────────────────────────────────

export const tokenStore = {
  getAccess:  ()  => localStorage.getItem("ng_access_token"),
  getRefresh: ()  => localStorage.getItem("ng_refresh_token"),
  setTokens:  (access, refresh) => {
    localStorage.setItem("ng_access_token",  access);
    localStorage.setItem("ng_refresh_token", refresh);
  },
  clear: () => {
    localStorage.removeItem("ng_access_token");
    localStorage.removeItem("ng_refresh_token");
  },
};

// ── Core Fetch ────────────────────────────────────────────────────────────────

async function apiFetch(path, options = {}, retry = true) {
  const baseUrl = getApiBaseUrl();
  const token = tokenStore.getAccess();
  const headers = {
    "Content-Type": "application/json",
    ...(token && { Authorization: `Bearer ${token}` }),
    ...options.headers,
  };

  let res;
  try {
    res = await fetch(`${baseUrl}${path}`, { ...options, headers });
  } catch (err) {
    const msg = err?.message || "Network request failed";
    throw new ApiError(0, `${msg} (API: ${baseUrl})`);
  }

  // Token expired — try refresh once
  if (res.status === 401 && retry) {
    const refreshed = await _refreshToken();
    if (refreshed) {
      return apiFetch(path, options, false);
    }
    tokenStore.clear();
    window.dispatchEvent(new CustomEvent("ng:auth:expired"));
    throw new ApiError(401, "Session expired. Please log in again.");
  }

  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new ApiError(res.status, body.detail || `HTTP ${res.status}`);
  }

  // 204 No Content
  if (res.status === 204) return null;
  return res.json();
}

async function _refreshToken() {
  const refresh = tokenStore.getRefresh();
  if (!refresh) return false;
  try {
    const data = await apiFetch("/v1/auth/refresh", {
      method: "POST",
      body: JSON.stringify({ refresh_token: refresh }),
    }, false);
    tokenStore.setTokens(data.access_token, data.refresh_token);
    return true;
  } catch {
    return false;
  }
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status  = status;
    this.name    = "ApiError";
  }
}

// ── Auth ──────────────────────────────────────────────────────────────────────

export const auth = {
  async login(email, password) {
    const form = new URLSearchParams({ username: email, password });
    try {
      const data = await apiFetch("/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      tokenStore.setTokens(data.access_token, data.refresh_token);
      return data;
    } catch (err) {
      if (!LOCAL_DEMO_MODE || err?.status !== 0) throw err;
      const data = {
        access_token: MOCK_ACCESS_TOKEN,
        refresh_token: MOCK_REFRESH_TOKEN,
        token_type: "bearer",
        expires_in: 1800,
        mode: "local-demo",
      };
      tokenStore.setTokens(data.access_token, data.refresh_token);
      return data;
    }
  },

  async register(email, password, name) {
    try {
      const data = await apiFetch("/v1/auth/register", {
        method: "POST",
        body: JSON.stringify({ email, password, name }),
      });
      tokenStore.setTokens(data.access_token, data.refresh_token);
      return data;
    } catch (err) {
      if (!LOCAL_DEMO_MODE || err?.status !== 0) throw err;
      const data = {
        access_token: MOCK_ACCESS_TOKEN,
        refresh_token: MOCK_REFRESH_TOKEN,
        token_type: "bearer",
        expires_in: 1800,
        mode: "local-demo",
      };
      tokenStore.setTokens(data.access_token, data.refresh_token);
      return data;
    }
  },

  async me() {
    return apiFetch("/v1/auth/me");
  },

  async logout() {
    try { await apiFetch("/v1/auth/logout", { method: "POST" }); }
    catch { /* ignore */ }
    finally { tokenStore.clear(); }
  },

  isAuthenticated: () => Boolean(tokenStore.getAccess()),
};

// ── Scan ──────────────────────────────────────────────────────────────────────

export const scanApi = {
  /**
   * Scan a single email.
   * @param {{ subject?, sender?, body?, html_body?, urls? }} emailData
   * @returns {Promise<ScanResponse>}
   */
  async scan(emailData) {
    return apiFetch("/v1/scan", {
      method: "POST",
      body: JSON.stringify(emailData),
    });
  },

  /**
   * Simple scanner endpoint for Email Scanner UI.
   * @param {{ sender?: string, subject?: string, body?: string, urls?: string[] }} emailData
   * @returns {Promise<{ prediction: "phishing"|"legitimate", confidence: number, reasons: string[] }>}
   */
  async scanSimple(emailData) {
    return apiFetch("/v1/scan/simple", {
      method: "POST",
      body: JSON.stringify(emailData),
    });
  },

  /**
   * Scan a .eml / .msg file.
   * @param {File} file
   * @returns {Promise<ScanResponse>}
   */
  async scanFile(file) {
    const form = new FormData();
    form.append("file", file);
    const token = tokenStore.getAccess();
    const baseUrl = getApiBaseUrl();
    const res = await fetch(`${baseUrl}/v1/scan/file`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: form,
    });
    if (!res.ok) throw new ApiError(res.status, `Upload failed: ${res.status}`);
    return res.json();
  },

  /**
   * Scan a logo/image with the backend visual model.
   * @param {File} file
   * @param {{ claimedBrand?: string, sourceUrl?: string }} options
   * @returns {Promise<{ prediction: "phishing"|"legitimate", confidence: number, reasons: string[], summary_label?: string }>}
   */
  async scanLogo(file, options = {}) {
    const form = new FormData();
    form.append("file", file);
    form.append("claimed_brand", options.claimedBrand || "");
    form.append("source_url", options.sourceUrl || "");

    const token = tokenStore.getAccess();
    const baseUrl = getApiBaseUrl();
    const res = await fetch(`${baseUrl}/v1/scan/logo`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: form,
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new ApiError(res.status, body.detail || `Logo scan failed: ${res.status}`);
    }
    return res.json();
  },

  /**
   * Batch scan up to 50 emails.
   * @param {Array} emails
   * @returns {Promise<{ results: ScanResponse[], total: number }>}
   */
  async batch(emails) {
    return apiFetch("/v1/scan/batch", {
      method: "POST",
      body: JSON.stringify(emails),
    });
  },
};

// ── Explain ───────────────────────────────────────────────────────────────────

export const explainApi = {
  /**
   * Get SHAP + LIME explanation for an email.
   * @param {{ subject?, sender?, body?, urls? }} emailData
   * @returns {Promise<ExplainResponse>}
   */
  async explain(emailData) {
    return apiFetch("/v1/explain", {
      method: "POST",
      body: JSON.stringify(emailData),
    });
  },
};

// ── Feedback ──────────────────────────────────────────────────────────────────

export const feedbackApi = {
  /**
   * Submit a user correction.
   * @param {"false_positive"|"false_negative"|"correct"} type
   * @param {number} originalScore
   * @param {string?} note
   */
  async submit(type, originalScore, note = "") {
    return apiFetch("/v1/feedback", {
      method: "POST",
      body: JSON.stringify({
        feedback_type:  type,
        original_score: originalScore,
        user_note:      note,
      }),
    });
  },
};

// ── Health ────────────────────────────────────────────────────────────────────

export const healthApi = {
  async check() {
    try {
      return await apiFetch("/v1/health");
    } catch (err) {
      if (!LOCAL_DEMO_MODE || err?.status !== 0) throw err;
      return {
        status: "ok",
        service: "NeuralGuard Local Demo",
        version: "2.3.1",
        mode: "local-demo",
      };
    }
  },
  async models() {
    try {
      return await apiFetch("/v1/health/models");
    } catch (err) {
      if (!LOCAL_DEMO_MODE || err?.status !== 0) throw err;
      return {
        runtime: {
          ready: true,
          text_model_name: "local-heuristic",
          mode: "local-demo",
        },
      };
    }
  },
};

// ── Payments ──────────────────────────────────────────────────────────────────

export const paymentsApi = {
  /**
   * Trigger M-Pesa STK push.
   * @param {{ phone_number: string, amount: number, account_reference: string, description?: string }} payload
   */
  async mpesaStkPush(payload) {
    return apiFetch("/v1/payments/mpesa/stk-push", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  async mpesaTransactions(limit = 20) {
    return apiFetch(`/v1/payments/mpesa/transactions?limit=${limit}`);
  },
};

// ── JSDoc types ───────────────────────────────────────────────────────────────
/**
 * @typedef {{ score: number, confidence: number, latency_ms: number }} Modality
 * @typedef {{
 *   phishing_probability: number,
 *   risk_level: "low"|"medium"|"high"|"critical",
 *   verdict: "PHISHING"|"LEGITIMATE",
 *   modalities: Record<string, Modality>,
 *   top_flags: string[],
 *   model_version: string,
 *   latency_ms: number
 * }} ScanResponse
 */
