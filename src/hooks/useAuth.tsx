import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  apiGetMe,
  apiLogin,
  apiLogout,
  apiRegister,
  setCsrfToken,
} from '../services/api';
import type { User } from '../types';

interface AuthContextValue {
  user: User | null;
  sessionExpiresAt: string | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
  setUser: React.Dispatch<React.SetStateAction<User | null>>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [sessionExpiresAt, setSessionExpiresAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    try {
      const data = await apiGetMe();
      setUser(data.user);
      setSessionExpiresAt(data.sessionExpiresAt);
    } catch {
      setUser(null);
      setSessionExpiresAt(null);
      setCsrfToken(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  const login = useCallback(async (email: string, password: string) => {
    const data = await apiLogin({ email, password });
    setUser(data.user);
    // Refresh to fetch exact sessionExpiresAt
    const me = await apiGetMe();
    setSessionExpiresAt(me.sessionExpiresAt);
  }, []);

  const register = useCallback(async (name: string, email: string, password: string) => {
    const data = await apiRegister({ name, email, password });
    setUser(data.user);
    const me = await apiGetMe();
    setSessionExpiresAt(me.sessionExpiresAt);
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiLogout();
    } finally {
      setUser(null);
      setSessionExpiresAt(null);
      setCsrfToken(null);
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        sessionExpiresAt,
        loading,
        login,
        register,
        logout,
        refreshUser,
        setUser,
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
