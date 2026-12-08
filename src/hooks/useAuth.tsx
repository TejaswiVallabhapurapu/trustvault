import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  apiGetMe,
  apiLogin,
  apiLogout,
  apiRegister,
  registerSessionExpiredHandler,
  setCsrfToken,
} from '../services/api';
import type { User } from '../types';

export interface AuthStateSetters {
  setUser: (user: User | null) => void;
  setSessionExpiresAt: (expiresAt: string | null) => void;
  clearCsrfToken: () => void;
}

/**
 * Executes a credential authentication action (login/register) and verifies that the
 * browser actually holds and sends a valid session cookie via `getMe()` BEFORE
 * transitioning React authentication state to authenticated. If verification fails,
 * all auth/CSRF state is cleared and the error is rethrown so the user stays on the
 * login/register screen.
 */
export async function authenticateAndVerifySession(
  authenticate: () => Promise<unknown>,
  verifySession: () => Promise<{ user: User; sessionExpiresAt: string }>,
  setters: AuthStateSetters
): Promise<void> {
  try {
    await authenticate();
    const me = await verifySession();
    setters.setUser(me.user);
    setters.setSessionExpiresAt(me.sessionExpiresAt);
  } catch (err) {
    setters.setUser(null);
    setters.setSessionExpiresAt(null);
    setters.clearCsrfToken();
    throw err;
  }
}

interface AuthContextValue {
  user: User | null;
  sessionExpiresAt: string | null;
  loading: boolean;
  didExplicitLogout: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  clearExplicitLogout: () => void;
  refreshUser: () => Promise<void>;
  setUser: React.Dispatch<React.SetStateAction<User | null>>;
  setSessionExpiresAt: React.Dispatch<React.SetStateAction<string | null>>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [sessionExpiresAt, setSessionExpiresAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [didExplicitLogout, setDidExplicitLogout] = useState(false);

  const clearAuthState = useCallback(() => {
    setUser(null);
    setSessionExpiresAt(null);
    setCsrfToken(null);
  }, []);

  const clearExplicitLogout = useCallback(() => {
    setDidExplicitLogout(false);
  }, []);

  useEffect(() => {
    return registerSessionExpiredHandler(() => {
      setDidExplicitLogout(false);
      clearAuthState();
    });
  }, [clearAuthState]);

  const refreshUser = useCallback(async () => {
    try {
      const data = await apiGetMe();
      setDidExplicitLogout(false);
      setUser(data.user);
      setSessionExpiresAt(data.sessionExpiresAt);
    } catch {
      clearAuthState();
    } finally {
      setLoading(false);
    }
  }, [clearAuthState]);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  const login = useCallback(
    async (email: string, password: string) => {
      await authenticateAndVerifySession(
        () => apiLogin({ email, password }),
        () => apiGetMe(),
        {
          setUser,
          setSessionExpiresAt,
          clearCsrfToken: () => setCsrfToken(null),
        }
      );
      setDidExplicitLogout(false);
    },
    []
  );

  const register = useCallback(
    async (name: string, email: string, password: string) => {
      await authenticateAndVerifySession(
        () => apiRegister({ name, email, password }),
        () => apiGetMe(),
        {
          setUser,
          setSessionExpiresAt,
          clearCsrfToken: () => setCsrfToken(null),
        }
      );
      setDidExplicitLogout(false);
    },
    []
  );

  const logout = useCallback(async () => {
    setDidExplicitLogout(true);
    try {
      await apiLogout();
    } finally {
      clearAuthState();
    }
  }, [clearAuthState]);

  return (
    <AuthContext.Provider
      value={{
        user,
        sessionExpiresAt,
        loading,
        didExplicitLogout,
        login,
        register,
        logout,
        clearExplicitLogout,
        refreshUser,
        setUser,
        setSessionExpiresAt,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
