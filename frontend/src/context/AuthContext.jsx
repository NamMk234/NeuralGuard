// frontend/src/context/AuthContext.jsx
/**
 * Global authentication state for NeuralGuard React app.
 * Wraps the app to provide auth state via useAuth() hook.
 *
 * Usage:
 *   // In App.jsx:
 *   <AuthProvider><App/></AuthProvider>
 *
 *   // In any component:
 *   const { user, isAuthenticated, login, logout } = useAuth();
 */

import { createContext, useContext, useState, useEffect, useCallback } from "react";
import { auth, tokenStore } from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user,    setUser]    = useState(null);
  const [loading, setLoading] = useState(true);

  // On mount: try to restore session from stored token
  useEffect(() => {
    async function restore() {
      if (!tokenStore.getAccess()) {
        setLoading(false);
        return;
      }
      try {
        const me = await auth.me();
        setUser(me);
      } catch {
        tokenStore.clear();
      } finally {
        setLoading(false);
      }
    }
    restore();

    // Listen for token expiry events from API client
    const handler = () => {
      setUser(null);
      tokenStore.clear();
    };
    window.addEventListener("ng:auth:expired", handler);
    return () => window.removeEventListener("ng:auth:expired", handler);
  }, []);

  const login = useCallback(async (email, password) => {
    await auth.login(email, password);
    const me = await auth.me();
    setUser(me);
    return me;
  }, []);

  const register = useCallback(async (email, password, name) => {
    await auth.register(email, password, name);
    const me = await auth.me();
    setUser(me);
    return me;
  }, []);

  const logout = useCallback(async () => {
    await auth.logout();
    setUser(null);
  }, []);

  const value = {
    user,
    loading,
    isAuthenticated: Boolean(user),
    isAdmin:         user?.tier === "admin",
    login,
    register,
    logout,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}

export default AuthContext;
