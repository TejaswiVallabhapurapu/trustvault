import React from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { AnimatedAuthButton } from '../components/AnimatedAuthButton';
import { useAuth } from '../hooks/useAuth';

export function PublicLayout({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  const navigate = useNavigate();

  return (
    <div className="relative z-[2] min-h-screen bg-transparent text-tv-text flex flex-col">
      <header className="sticky top-0 z-30 border-b border-tv-border/80 bg-[#05070C]/74 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:gap-8">
          <Link
            to="/"
            className="flex items-center gap-2.5 font-display text-lg font-bold tracking-tight text-tv-text whitespace-nowrap shrink-0"
          >
            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-[#8B5CF6] to-[#3B82F6] text-white shadow-[0_2px_12px_rgba(139,92,246,0.35)]">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span>TrustVault</span>
          </Link>

          <nav className="hidden lg:flex items-center gap-8 text-sm font-medium text-tv-muted">
            <a
              href="/#security-flow"
              className="transition-colors duration-150 hover:text-tv-text whitespace-nowrap shrink-0"
            >
              Security Flow
            </a>
            <a
              href="/#guarantees"
              className="transition-colors duration-150 hover:text-tv-text whitespace-nowrap shrink-0"
            >
              Guarantees
            </a>
            <a
              href="/#architecture"
              className="transition-colors duration-150 hover:text-tv-text whitespace-nowrap shrink-0"
            >
              Architecture
            </a>
            <a
              href="/#audit-chain"
              className="transition-colors duration-150 hover:text-tv-text whitespace-nowrap shrink-0"
            >
              Boundaries
            </a>
          </nav>

          <div className="flex items-center gap-2.5 sm:gap-3 shrink-0">
            {user ? (
              <AnimatedAuthButton
                label="OPEN VAULT"
                size="compact"
                emphasis="primary"
                onClick={() => navigate('/dashboard')}
              />
            ) : (
              <>
                <AnimatedAuthButton
                  label="SIGN IN"
                  size="compact"
                  emphasis="secondary"
                  onClick={() => navigate('/login')}
                />
                <AnimatedAuthButton
                  label="SIGN UP"
                  size="compact"
                  emphasis="primary"
                  onClick={() => navigate('/register')}
                />
              </>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1">{children}</main>

      <footer className="border-t border-tv-border bg-[#05070C]/82 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-4 px-6 py-7 text-xs text-tv-muted sm:flex-row sm:items-center">
          <div className="flex items-center gap-2.5">
            <span className="font-display font-semibold text-tv-text">TrustVault</span>
            <span className="text-[#475569]" aria-hidden="true">·</span>
            <span>Local-First Secure Document Sharing System</span>
          </div>
          <div className="flex items-center gap-6">
            <a href="/#guarantees" className="transition-colors hover:text-tv-text">
              Guarantees
            </a>
            <a href="/#architecture" className="transition-colors hover:text-tv-text">
              Architecture
            </a>
            <Link to="/login" className="transition-colors hover:text-tv-text">
              Sign In
            </Link>
            <Link to="/register" className="transition-colors hover:text-tv-text">
              Sign Up
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
