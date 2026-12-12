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
      <div className="tv-app-shell flex min-h-screen items-center justify-center px-4">
        <div className="tv-card flex items-center gap-3 px-5 py-3.5">
          <span
            className="h-4 w-4 animate-spin rounded-full border-2 border-[#34D399]/25 border-t-[#34D399]"
            aria-hidden="true"
          />
          <p className="text-sm text-tv-text-secondary">Verifying authenticated session…</p>
        </div>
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
