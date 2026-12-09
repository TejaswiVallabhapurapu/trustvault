import React, { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import {
  Eye,
  EyeOff,
  FolderLock,
  Lock,
  Mail,
  Shield,
  ShieldCheck,
  User,
} from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { AnimatedAuthButton } from '../components/AnimatedAuthButton';
import { SocialAuthSection } from '../components/SocialAuthSection';
import { useAuth } from '../hooks/useAuth';
import { extractApiError } from '../services/api';
import './AuthPages.css';

export function RegisterPage() {
  const { user, register } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to="/dashboard" replace />;
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);

    if (name.trim().length < 2) {
      setError('Full name must be at least 2 characters.');
      return;
    }
    if (password.length < 8 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
      setError('Password must be at least 8 characters and include both letters and numbers.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      await register(name.trim(), email.trim(), password);
      navigate('/dashboard', { replace: true });
    } catch (err) {
      setError(extractApiError(err, 'Registration failed.'));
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

        <Link to="/login" className="tv-dossier-switch-link">
          Sign in →
        </Link>
      </header>

      <main className="tv-dossier-stage">
        <div className="tv-dossier-card tv-dossier-card--register">
          <div className="tv-dossier-header">
            <div className="tv-dossier-emblem" aria-hidden="true">
              <FolderLock className="h-5 w-5" />
            </div>
            <p className="tv-dossier-eyebrow">TrustVault Dossier</p>
            <h1 className="tv-dossier-title">Create your account</h1>
            <p className="tv-dossier-subtitle">
              Credentials are salted and hashed with bcrypt directly on your server.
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

          <form
            onSubmit={handleSubmit}
            className="tv-dossier-form tv-dossier-form--compact"
            noValidate
          >
            <div className="tv-dossier-field">
              <label htmlFor="reg-name" className="tv-dossier-label">
                Full name
              </label>
              <div className="tv-dossier-input-wrap">
                <User
                  className="tv-dossier-input-icon h-4 w-4"
                  aria-hidden="true"
                />
                <input
                  id="reg-name"
                  type="text"
                  autoComplete="name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Priya Nair"
                  className="tv-dossier-input"
                />
              </div>
            </div>

            <div className="tv-dossier-field">
              <label htmlFor="reg-email" className="tv-dossier-label">
                Email address
              </label>
              <div className="tv-dossier-input-wrap">
                <Mail
                  className="tv-dossier-input-icon h-4 w-4"
                  aria-hidden="true"
                />
                <input
                  id="reg-email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="priya@company.com"
                  className="tv-dossier-input"
                />
              </div>
            </div>

            <div className="tv-dossier-field">
              <label htmlFor="reg-password" className="tv-dossier-label">
                Password
              </label>
              <div className="tv-dossier-input-wrap">
                <Lock
                  className="tv-dossier-input-icon h-4 w-4"
                  aria-hidden="true"
                />
                <input
                  id="reg-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="At least 8 characters, letters & numbers"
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

            <div className="tv-dossier-field">
              <label htmlFor="reg-confirm" className="tv-dossier-label">
                Confirm password
              </label>
              <div className="tv-dossier-input-wrap">
                <ShieldCheck
                  className="tv-dossier-input-icon h-4 w-4"
                  aria-hidden="true"
                />
                <input
                  id="reg-confirm"
                  type={showConfirmPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter password"
                  className="tv-dossier-input tv-dossier-input--with-toggle"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirmPassword((prev) => !prev)}
                  aria-label={
                    showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                  }
                  className="tv-dossier-pw-toggle"
                >
                  {showConfirmPassword ? (
                    <EyeOff className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            <div className="tv-dossier-submit-wrap">
              <AnimatedAuthButton
                label="SIGN UP"
                loadingLabel="CREATING…"
                type="submit"
                size="sm"
                loading={submitting}
                disabled={submitting}
              />
            </div>
          </form>

          <SocialAuthSection />

          <p className="tv-dossier-footer">
            Already registered?{' '}
            <Link to="/login" className="tv-dossier-footer-link">
              Sign in
            </Link>
          </p>
        </div>
      </main>
    </div>
  );
}
