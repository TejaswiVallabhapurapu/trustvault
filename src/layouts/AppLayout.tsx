import React, { useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import {
  FileText,
  Inbox,
  LayoutDashboard,
  LogOut,
  Menu,
  Send,
  Settings,
  Shield,
  ShieldCheck,
  Upload,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

interface AppLayoutProps {
  breadcrumb: string;
  action?: React.ReactNode;
  children: React.ReactNode;
}

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/documents', label: 'My Documents', icon: FileText },
  { to: '/upload', label: 'Upload Document', icon: Upload },
  { to: '/shared-with-me', label: 'Shared With Me', icon: Inbox },
  { to: '/shared-by-me', label: 'Shared By Me', icon: Send },
  { to: '/permissions', label: 'Manage Permissions', icon: Users },
  { to: '/audit-logs', label: 'Audit Logs', icon: ShieldCheck },
  { to: '/settings', label: 'Account Settings', icon: Settings },
];

export function AppLayout({ breadcrumb, action, children }: AppLayoutProps) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  async function handleLogout() {
    setSigningOut(true);
    try {
      await logout();
      navigate('/login', { replace: true, state: { loggedOut: true } });
    } finally {
      setSigningOut(false);
    }
  }

  return (
    <div className="min-h-screen bg-tv-bg text-tv-text flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:shrink-0 lg:flex-col border-r border-tv-border bg-tv-sidebar">
        <div className="flex h-16 items-center gap-2.5 border-b border-tv-border px-6">
          <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-[#8B5CF6] to-[#3B82F6] text-white shadow-[0_2px_10px_rgba(139,92,246,0.35)]">
            <Shield className="h-4 w-4" aria-hidden="true" />
          </div>
          <Link
            to="/dashboard"
            className="font-display text-lg font-bold tracking-tight text-tv-text whitespace-nowrap"
          >
            TrustVault
          </Link>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all duration-150 whitespace-nowrap ${
                    isActive
                      ? 'bg-gradient-to-r from-[#8B5CF6]/25 to-[#3B82F6]/15 text-white ring-1 ring-inset ring-[#8B5CF6]/45'
                      : 'text-[#CBD5E1] hover:bg-tv-elevated/80 hover:text-white'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <Icon
                      className={`h-4 w-4 shrink-0 ${
                        isActive ? 'text-[#A78BFA]' : 'text-[#94A3B8]'
                      }`}
                      aria-hidden="true"
                    />
                    <span>{item.label}</span>
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-tv-border bg-tv-bg-secondary/50 p-4">
          <div className="truncate text-sm font-medium text-tv-text">{user?.name}</div>
          <div className="truncate text-xs text-tv-muted">{user?.email}</div>
          <button
            type="button"
            disabled={signingOut}
            onClick={handleLogout}
            className="mt-3 flex w-full items-center justify-center gap-2 rounded-lg border border-tv-border bg-tv-elevated px-3 py-2 text-xs font-medium text-tv-text transition-colors duration-150 hover:border-[#3B4C6B] hover:bg-[#253349] disabled:opacity-50"
          >
            <LogOut className="h-3.5 w-3.5 text-tv-muted" aria-hidden="true" />
            <span>{signingOut ? 'Signing out…' : 'Sign Out'}</span>
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-[#040712]/75 backdrop-blur-xs"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-10 flex w-64 max-w-[80vw] flex-col border-r border-tv-border bg-tv-sidebar shadow-2xl">
            <div className="flex h-16 items-center justify-between border-b border-tv-border px-5">
              <div className="flex items-center gap-2.5">
                <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-[#8B5CF6] to-[#3B82F6] text-white">
                  <Shield className="h-4 w-4" aria-hidden="true" />
                </div>
                <span className="font-display text-lg font-bold tracking-tight text-tv-text">
                  TrustVault
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation menu"
                className="rounded-md p-1.5 text-tv-muted hover:bg-tv-elevated hover:text-tv-text"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 px-3 py-4">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileNavOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all duration-150 ${
                        isActive
                          ? 'bg-gradient-to-r from-[#8B5CF6]/25 to-[#3B82F6]/15 text-white ring-1 ring-inset ring-[#8B5CF6]/45'
                          : 'text-[#CBD5E1] hover:bg-tv-elevated/80 hover:text-white'
                      }`
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </nav>
            <div className="border-t border-tv-border bg-tv-bg-secondary/50 p-4">
              <div className="truncate text-sm font-medium text-tv-text">{user?.name}</div>
              <div className="truncate text-xs text-tv-muted">{user?.email}</div>
              <button
                type="button"
                disabled={signingOut}
                onClick={handleLogout}
                className="mt-3 flex w-full items-center justify-center gap-2 rounded-lg border border-tv-border bg-tv-elevated px-3 py-2 text-xs font-medium text-tv-text hover:bg-[#253349]"
              >
                <LogOut className="h-3.5 w-3.5 text-tv-muted" aria-hidden="true" />
                <span>Sign Out</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-tv-border bg-[#0F172A]/85 px-4 backdrop-blur-md sm:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-lg border border-tv-border bg-tv-elevated p-2 text-tv-muted hover:text-tv-text lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <p className="truncate text-sm font-medium text-tv-muted">
              <span>Vault</span>
              <span className="mx-2 text-[#475569]" aria-hidden="true">/</span>
              <span className="text-tv-text">{breadcrumb}</span>
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">{action}</div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-7 sm:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
