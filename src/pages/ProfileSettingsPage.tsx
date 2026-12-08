import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertBanner } from '../components/AlertBanner';
import { useAuth } from '../hooks/useAuth';
import { AppLayout } from '../layouts/AppLayout';
import {
  apiChangePassword,
  apiUpdateProfile,
  extractApiError,
} from '../services/api';
import { formatDateTime } from '../utils/format';

export function ProfileSettingsPage() {
  const { user, sessionExpiresAt, setUser, setSessionExpiresAt, logout } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState(user?.name || '');
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileMessage, setProfileMessage] = useState<string | null>(null);
  const [profileError, setProfileError] = useState<string | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [savingPassword, setSavingPassword] = useState(false);
  const [passwordMessage, setPasswordMessage] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);

  async function handleProfileSubmit(e: React.FormEvent) {
    e.preventDefault();
    setProfileError(null);
    setProfileMessage(null);

    if (name.trim().length < 2) {
      setProfileError('Full name must be at least 2 characters.');
      return;
    }

    setSavingProfile(true);
    try {
      const { user: updated } = await apiUpdateProfile(name.trim());
      setUser(updated);
      setProfileMessage('Account profile updated.');
    } catch (err) {
      setProfileError(extractApiError(err, 'Unable to update profile.'));
    } finally {
      setSavingProfile(false);
    }
  }

  async function handlePasswordSubmit(e: React.FormEvent) {
    e.preventDefault();
    setPasswordError(null);
    setPasswordMessage(null);

    if (
      newPassword.length < 8 ||
      !/[A-Za-z]/.test(newPassword) ||
      !/[0-9]/.test(newPassword)
    ) {
      setPasswordError(
        'New password must be at least 8 characters and include both letters and numbers.'
      );
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError('New passwords do not match.');
      return;
    }

    setSavingPassword(true);
    try {
      const result = await apiChangePassword({ currentPassword, newPassword });
      if (result.sessionExpiresAt) {
        setSessionExpiresAt(result.sessionExpiresAt);
      }
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPasswordMessage(
        'Password updated, your current session was rotated, and all other active sessions were revoked.'
      );
    } catch (err) {
      setPasswordError(extractApiError(err, 'Unable to change password.'));
    } finally {
      setSavingPassword(false);
    }
  }

  async function handleSignOut() {
    await logout();
    navigate('/login', { replace: true });
  }

  return (
    <AppLayout breadcrumb="Account Settings">
      <div className="mx-auto max-w-3xl space-y-8">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
            Account & Session Settings
          </h1>
          <p className="mt-1 text-sm text-tv-muted">
            Manage your TrustVault identity, rotate your password, and inspect active HTTP-only session state.
          </p>
        </div>

        {/* Account Summary */}
        <section className="tv-card p-6">
          <h2 className="font-display text-base font-semibold text-tv-text">
            Account Information
          </h2>
          <dl className="mt-4 grid grid-cols-1 gap-4 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-xs text-tv-muted">Email Address</dt>
              <dd className="mt-1 font-medium text-tv-text">{user?.email}</dd>
            </div>
            <div>
              <dt className="text-xs text-tv-muted">Account Created</dt>
              <dd className="mt-1 font-mono text-xs text-[#CBD5E1] tabular-nums">
                {user ? formatDateTime(user.createdAt) : '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-tv-muted">Current Session Expires</dt>
              <dd className="mt-1 font-mono text-xs text-[#CBD5E1] tabular-nums">
                {sessionExpiresAt ? formatDateTime(sessionExpiresAt) : '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-tv-muted">Session Storage</dt>
              <dd className="mt-1 font-mono text-xs text-[#A78BFA]">
                HttpOnly Cookie + Server-side SHA-256 Hash
              </dd>
            </div>
          </dl>
        </section>

        {/* Profile Form */}
        <section className="tv-card p-6">
          <h2 className="font-display text-base font-semibold text-tv-text">
            Update Display Name
          </h2>

          {profileError && (
            <div className="mt-4">
              <AlertBanner
                variant="error"
                message={profileError}
                onDismiss={() => setProfileError(null)}
              />
            </div>
          )}
          {profileMessage && (
            <div className="mt-4">
              <AlertBanner
                variant="success"
                message={profileMessage}
                onDismiss={() => setProfileMessage(null)}
              />
            </div>
          )}

          <form onSubmit={handleProfileSubmit} className="mt-4 space-y-4">
            <div>
              <label htmlFor="profile-name" className="block text-sm font-medium text-[#CBD5E1]">
                Full name
              </label>
              <input
                id="profile-name"
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="tv-input mt-1.5 max-w-md"
              />
            </div>
            <button type="submit" disabled={savingProfile} className="tv-btn-primary">
              {savingProfile ? 'Saving…' : 'Save Name'}
            </button>
          </form>
        </section>

        {/* Password Rotation */}
        <section className="tv-card p-6">
          <h2 className="font-display text-base font-semibold text-tv-text">
            Change Password
          </h2>
          <p className="mt-1 text-xs text-tv-muted">
            Changing your password immediately invalidates all other active sessions for this account.
          </p>

          {passwordError && (
            <div className="mt-4">
              <AlertBanner
                variant="error"
                message={passwordError}
                onDismiss={() => setPasswordError(null)}
              />
            </div>
          )}
          {passwordMessage && (
            <div className="mt-4">
              <AlertBanner
                variant="success"
                message={passwordMessage}
                onDismiss={() => setPasswordMessage(null)}
              />
            </div>
          )}

          <form onSubmit={handlePasswordSubmit} className="mt-4 max-w-md space-y-4">
            <div>
              <label htmlFor="curr-pw" className="block text-sm font-medium text-[#CBD5E1]">
                Current password
              </label>
              <input
                id="curr-pw"
                type="password"
                autoComplete="current-password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="tv-input mt-1.5"
              />
            </div>

            <div>
              <label htmlFor="new-pw" className="block text-sm font-medium text-[#CBD5E1]">
                New password
              </label>
              <input
                id="new-pw"
                type="password"
                autoComplete="new-password"
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="tv-input mt-1.5"
              />
            </div>

            <div>
              <label htmlFor="confirm-pw" className="block text-sm font-medium text-[#CBD5E1]">
                Confirm new password
              </label>
              <input
                id="confirm-pw"
                type="password"
                autoComplete="new-password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="tv-input mt-1.5"
              />
            </div>

            <button type="submit" disabled={savingPassword} className="tv-btn-primary">
              {savingPassword ? 'Updating Password…' : 'Update Password'}
            </button>
          </form>
        </section>

        {/* Sign Out */}
        <section className="tv-card flex flex-col items-start justify-between gap-4 p-6 sm:flex-row sm:items-center">
          <div>
            <h2 className="font-display text-base font-semibold text-tv-text">
              End Current Session
            </h2>
            <p className="mt-0.5 text-xs text-tv-muted">
              Revokes your active session token in SQLite and clears the HTTP-only cookie.
            </p>
          </div>
          <button type="button" onClick={handleSignOut} className="tv-btn-danger">
            Sign Out
          </button>
        </section>
      </div>
    </AppLayout>
  );
}
