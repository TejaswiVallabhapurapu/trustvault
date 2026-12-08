import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';

export interface ProtectedRedirectState {
  from?: string;
  loggedOut?: boolean;
}

export function buildProtectedRedirectState(
  pathname: string,
  didExplicitLogout: boolean
): ProtectedRedirectState {
  if (didExplicitLogout) {
    return { loggedOut: true };
  }
  return { from: pathname };
}

export function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading, didExplicitLogout } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-tv-bg">
        <p className="text-sm text-tv-muted">Verifying authenticated session…</p>
      </div>
    );
  }

  if (!user) {
    return (
      <Navigate
        to="/login"
        state={buildProtectedRedirectState(location.pathname, didExplicitLogout)}
        replace
      />
    );
  }

  return <>{children}</>;
}
