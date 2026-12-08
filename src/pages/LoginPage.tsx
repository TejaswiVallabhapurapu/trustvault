import React, { useEffect, useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, FolderLock, Lock, Mail, Shield } from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { AnimatedAuthButton } from '../components/AnimatedAuthButton';
import { SocialAuthSection } from '../components/SocialAuthSection';
import { useAuth } from '../hooks/useAuth';
import { extractApiError } from '../services/api';
import './AuthPages.css';

export interface LoginLocationState {
  from?: string;
  loggedOut?: boolean;
}

const SAFE_INTERNAL_PATH_RE = /^\/(?!\/)/;

/**
 * Resolves the post-login destination path.
 * - Explicit logout (`loggedOut: true`) ALWAYS takes precedence over any stale `from` value
 *   and directs the next sign-in cleanly to `/dashboard`.
 * - Legitimate unauthenticated navigation to a protected route preserves `from` when it is
 *   a safe internal path (excluding `/login` and `/register`).
 */
export function resolvePostLoginRedirect(state: unknown): string {
  if (!state || typeof state !== 'object') {
    return '/dashboard';
  }

  const { from, loggedOut } = state as LoginLocationState;
  if (loggedOut) {
    return '/dashboard';
  }

  if (typeof from !== 'string') {
    return '/dashboard';
  }

  const trimmed = from.trim();
  if (
    !trimmed ||
    !SAFE_INTERNAL_PATH_RE.test(trimmed) ||
    trimmed === '/login' ||
    trimmed === '/register'
  ) {
    return '/dashboard';
  }

  return trimmed;
}

export function LoginPage() {
  const { user, login, clearExplicitLogout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTarget = resolvePostLoginRedirect(location.state);

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showForgotNote, setShowForgotNote] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    clearExplicitLogout();
  }, [clearExplicitLogout]);

  if (user) {
    return <Navigate to={redirectTarget} replace />;
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);

    if (!email.trim() || !password) {
      setError('Enter both your email address and password.');
      return;
    }

    setSubmitting(true);
    try {
      await login(email.trim(), password);
      navigate(redirectTarget, { replace: true });
    } catch (err) {
      setError(extractApiError(err, 'Sign in failed.'));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="tv-dossier-page">
      <header className="tv-dossier-topbar">
        <Link to="/" className="tv-dossier-back-link">
          <span className="tv-dossier-back-mark">
            <Shield className="h-4 w-4" aria-hidden="true" />
          </span>
          <span>TrustVault</span>
        </Link>

        <Link to="/register" className="tv-dossier-switch-link">
          Create account →
        </Link>
      </header>

      <main className="tv-dossier-stage">
        <div className="tv-dossier-card">
          <div className="tv-dossier-header">
            <div className="tv-dossier-emblem" aria-hidden="true">
              <FolderLock className="h-5 w-5" />
            </div>
            <p className="tv-dossier-eyebrow">TrustVault Dossier</p>
            <h1 className="tv-dossier-title">Sign in to your vault</h1>
            <p className="tv-dossier-subtitle">
              Authenticated sessions are protected with HTTP-only cookies and server-side verification.
            </p>
          </div>

          {error && (
            <div className="relative z-10 mt-4">
              <AlertBanner
                variant="error"
                message={error}
                onDismiss={() => setError(null)}
              />
            </div>
          )}

          <form onSubmit={handleSubmit} className="tv-dossier-form" noValidate>
            <div className="tv-dossier-field">
              <label htmlFor="login-email" className="tv-dossier-label">
                Email address
              </label>
              <div className="tv-dossier-input-wrap">
                <Mail
                  className="tv-dossier-input-icon h-4 w-4"
                  aria-hidden="true"
                />
                <input
                  id="login-email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="tv-dossier-input"
                />
              </div>
            </div>

            <div className="tv-dossier-field">
              <div className="tv-dossier-label-row">
                <label htmlFor="login-password" className="tv-dossier-label">
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => setShowForgotNote((prev) => !prev)}
                  className="tv-dossier-forgot"
                >
                  Forgot password?
                </button>
              </div>
              <div className="tv-dossier-input-wrap">
                <Lock
                  className="tv-dossier-input-icon h-4 w-4"
                  aria-hidden="true"
                />
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="tv-dossier-input tv-dossier-input--with-toggle"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="tv-dossier-pw-toggle"
                >
                  {showPassword ? (
                    <EyeOff className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            {showForgotNote && (
              <div className="tv-dossier-info-note" role="status">
                <span>
                  TrustVault runs locally without external email services. Contact your local vault administrator to reset credentials, or update your password from Settings once signed in.
                </span>
                <button
                  type="button"
                  onClick={() => setShowForgotNote(false)}
                  className="tv-dossier-info-close"
                  aria-label="Dismiss password recovery notice"
                >
                  Dismiss
                </button>
              </div>
            )}

            <div className="tv-dossier-submit-wrap">
              <AnimatedAuthButton
                label="SIGN IN"
                loadingLabel="SIGNING IN…"
                type="submit"
                size="sm"
                loading={submitting}
                disabled={submitting}
              />
            </div>
          </form>

          <SocialAuthSection />

          <p className="tv-dossier-footer">
            Need an account?{' '}
            <Link to="/register" className="tv-dossier-footer-link">
              Sign up
            </Link>
          </p>
        </div>
      </main>
    </div>
  );
}
