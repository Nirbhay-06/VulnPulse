import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import type { AuthStatus, TokenResponse, User } from '../types/api';

interface AuthContextValue {
  loading: boolean;
  needsSetup: boolean;
  user: User | null;
  refreshAuth: () => Promise<void>;
  setupAdmin: (payload: { email: string; full_name: string; password: string }) => Promise<void>;
  login: (payload: { email: string; password: string }) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [user, setUser] = useState<User | null>(null);

  const refreshAuth = useCallback(async () => {
    try {
      const status = await apiRequest<AuthStatus>('/auth/status');
      setNeedsSetup(status.needs_setup);
      setUser(status.authenticated ? status.user : null);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  const setupAdmin = useCallback(
    async (payload: { email: string; full_name: string; password: string }) => {
      const data = await apiRequest<TokenResponse>('/setup', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setNeedsSetup(false);
      setUser(data.user);
    },
    [],
  );

  const login = useCallback(async (payload: { email: string; password: string }) => {
    const data = await apiRequest<TokenResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setNeedsSetup(false);
    setUser(data.user);
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiRequest('/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{ loading, needsSetup, user, refreshAuth, setupAdmin, login, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
