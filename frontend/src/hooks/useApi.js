// frontend/src/hooks/useApi.js
/**
 * Custom React hooks for NeuralGuard API calls.
 * Provides loading, error, and data states with automatic cleanup.
 */

import { useState, useEffect, useCallback, useRef } from "react";
import { scanApi, explainApi, feedbackApi, healthApi, ApiError } from "../api/client";

// ── Generic async hook ────────────────────────────────────────────────────────

export function useAsync(asyncFn, deps = []) {
  const [state, setState] = useState({ data: null, loading: false, error: null });
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  const execute = useCallback(async (...args) => {
    setState(s => ({ ...s, loading: true, error: null }));
    try {
      const data = await asyncFn(...args);
      if (mountedRef.current) setState({ data, loading: false, error: null });
      return data;
    } catch (err) {
      if (mountedRef.current) setState({ data: null, loading: false, error: err.message || "Unknown error" });
      throw err;
    }
  }, deps);   // eslint-disable-line react-hooks/exhaustive-deps

  return { ...state, execute };
}


// ── Scan hook ─────────────────────────────────────────────────────────────────

/**
 * Hook for scanning a single email.
 *
 * @example
 * const { scan, result, loading, error } = useScan();
 * await scan({ subject, sender, body, urls });
 */
export function useScan() {
  const { data, loading, error, execute } = useAsync(scanApi.scan.bind(scanApi));
  return { scan: execute, result: data, loading, error };
}


// ── Explain hook ──────────────────────────────────────────────────────────────

/**
 * Hook for fetching SHAP/LIME explanations.
 * Auto-fetches when emailData changes (if enabled).
 *
 * @example
 * const { explanation, loading } = useExplain(emailData, { auto: true });
 */
export function useExplain(emailData = null, options = {}) {
  const { auto = false } = options;
  const [explanation, setExplanation] = useState(null);
  const [loading,     setLoading]     = useState(false);
  const [error,       setError]       = useState(null);

  const explain = useCallback(async (data = emailData) => {
    if (!data) return;
    setLoading(true);
    setError(null);
    try {
      const result = await explainApi.explain(data);
      setExplanation(result);
      return result;
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [emailData]);

  useEffect(() => {
    if (auto && emailData) explain(emailData);
  }, [auto, JSON.stringify(emailData)]);  // eslint-disable-line react-hooks/exhaustive-deps

  return { explanation, loading, error, explain };
}


// ── Feedback hook ─────────────────────────────────────────────────────────────

/**
 * Hook for submitting user feedback.
 *
 * @example
 * const { submit, submitted, loading } = useFeedback();
 * await submit("false_positive", 0.87, "This is our company newsletter");
 */
export function useFeedback() {
  const [submitted, setSubmitted] = useState(false);
  const [loading,   setLoading]   = useState(false);
  const [error,     setError]     = useState(null);

  const submit = useCallback(async (type, originalScore, note = "") => {
    setLoading(true);
    setError(null);
    try {
      await feedbackApi.submit(type, originalScore, note);
      setSubmitted(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  const reset = useCallback(() => {
    setSubmitted(false);
    setError(null);
  }, []);

  return { submit, submitted, loading, error, reset };
}


// ── Health hook ───────────────────────────────────────────────────────────────

/**
 * Hook that polls the API health endpoint every N seconds.
 *
 * @example
 * const { status, online } = useHealth({ pollInterval: 30000 });
 */
export function useHealth({ pollInterval = 30_000 } = {}) {
  const [status,  setStatus]  = useState(null);
  const [online,  setOnline]  = useState(null);
  const [loading, setLoading] = useState(true);

  const check = useCallback(async () => {
    try {
      const res = await healthApi.check();
      setStatus(res);
      setOnline(true);
    } catch {
      setOnline(false);
      setStatus(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    check();
    const interval = setInterval(check, pollInterval);
    return () => clearInterval(interval);
  }, [check, pollInterval]);

  return { status, online, loading, refresh: check };
}


// ── Batch scan hook ───────────────────────────────────────────────────────────

/**
 * Hook for batch scanning with progress tracking.
 *
 * @example
 * const { scanBatch, results, progress, loading } = useBatchScan();
 */
export function useBatchScan() {
  const [results,  setResults]  = useState([]);
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState(null);
  const abortRef = useRef(false);

  const scanBatch = useCallback(async (emails = []) => {
    if (!emails.length) return;

    abortRef.current = false;
    setLoading(true);
    setError(null);
    setResults([]);
    setProgress({ done: 0, total: emails.length });

    const allResults = [];
    const CHUNK_SIZE = 10;

    for (let i = 0; i < emails.length; i += CHUNK_SIZE) {
      if (abortRef.current) break;

      const chunk = emails.slice(i, i + CHUNK_SIZE);
      try {
        const res = await scanApi.batch(chunk);
        allResults.push(...(res.results || []));
        setProgress({ done: allResults.length, total: emails.length });
        setResults([...allResults]);
      } catch (err) {
        setError(err.message);
        break;
      }
    }

    setLoading(false);
    return allResults;
  }, []);

  const abort = useCallback(() => {
    abortRef.current = true;
    setLoading(false);
  }, []);

  const clear = useCallback(() => {
    setResults([]);
    setProgress({ done: 0, total: 0 });
    setError(null);
  }, []);

  return { scanBatch, results, progress, loading, error, abort, clear };
}


// ── useLocalStorage hook ──────────────────────────────────────────────────────

/**
 * Sync state with localStorage.
 *
 * @example
 * const [threshold, setThreshold] = useLocalStorage("ng_threshold", 50);
 */
export function useLocalStorage(key, defaultValue) {
  const [value, setValue] = useState(() => {
    try {
      const stored = localStorage.getItem(key);
      return stored !== null ? JSON.parse(stored) : defaultValue;
    } catch {
      return defaultValue;
    }
  });

  const setStoredValue = useCallback((newValue) => {
    try {
      const val = newValue instanceof Function ? newValue(value) : newValue;
      setValue(val);
      localStorage.setItem(key, JSON.stringify(val));
    } catch {
      // localStorage unavailable (private browsing, quota exceeded)
    }
  }, [key, value]);

  return [value, setStoredValue];
}
