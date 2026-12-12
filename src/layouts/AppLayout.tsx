import React, { useEffect, useState } from 'react';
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

function getInitials(name?: string | null): string {
  if (!name) return 'TV';
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'TV';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function AppLayout({ breadcrumb, action, children }: AppLayoutProps) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileNavOpen]);

  async function handleLogout() {
    setSigningOut(true);
    try {
      await logout();
      navigate('/login', { replace: true, state: { loggedOut: true } });
    } finally {
      setSigningOut(false);
    }
  }

  const initials = getInitials(user?.name);

  return (
    <div className="tv-app-shell min-h-screen text-tv-text flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:shrink-0 lg:flex-col border-r border-tv-border/90 bg-[#05070C]/82 backdrop-blur-md">
        <div className="flex h-16 items-center gap-2.5 border-b border-tv-border px-5">
          <Link
            to="/dashboard"
            className="flex items-center gap-2.5 rounded-lg py-1 pr-2 font-display text-lg font-bold tracking-tight text-tv-text transition-colors duration-150 hover:text-[#34D399] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399] whitespace-nowrap"
          >
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#34D399]/35 bg-[#101319] text-[#34D399] shadow-[inset_0_1px_0_rgba(167,243,208,0.16)]">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span>TrustVault</span>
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
                  `flex items-center gap-3 rounded-lg border px-3 py-2.5 text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399] whitespace-nowrap ${
                    isActive
                      ? 'border-[#34D399]/35 bg-[#10B981]/12 text-[#ECFDF5] shadow-[inset_0_1px_0_rgba(167,243,208,0.1)]'
                      : 'border-transparent text-[#94A3B8] hover:border-tv-border hover:bg-[#0E131D] hover:text-tv-text'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <Icon
                      className={`h-4 w-4 shrink-0 transition-colors duration-150 ${
                        isActive ? 'text-[#34D399]' : 'text-[#64748B]'
                      }`}
                      aria-hidden="true"
                    />
                    <span className="truncate">{item.label}</span>
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-tv-border/90 bg-[#04060A]/78 p-4">
          <div className="flex items-center gap-3">
            <div
              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#34D399]/30 bg-[#10B981]/10 font-mono text-xs font-semibold text-[#6EE7B7]"
              aria-hidden="true"
            >
              {initials}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium text-tv-text">{user?.name}</div>
              <div className="truncate text-xs text-tv-muted">{user?.email}</div>
            </div>
          </div>

          <button
            type="button"
            disabled={signingOut}
            onClick={handleLogout}
            className="mt-3.5 flex w-full items-center justify-center gap-2 rounded-lg border border-tv-border-input bg-tv-bg-secondary px-3 py-2 text-xs font-medium text-[#E2E8F0] transition-colors duration-150 hover:border-[#34D399]/40 hover:bg-[#131B2A] hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <LogOut className="h-3.5 w-3.5 text-tv-muted" aria-hidden="true" />
            <span>{signingOut ? 'Signing out…' : 'Sign Out'}</span>
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-[#020306]/80 backdrop-blur-xs"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-10 flex w-72 max-w-[82vw] flex-col border-r border-tv-border/90 bg-[#06080E]/94 backdrop-blur-xl shadow-[0_24px_64px_rgba(0,0,0,0.85)]">
            <div className="flex h-16 items-center justify-between border-b border-tv-border px-5">
              <Link
                to="/dashboard"
                onClick={() => setMobileNavOpen(false)}
                className="flex items-center gap-2.5 font-display text-lg font-bold tracking-tight text-tv-text"
              >
                <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#34D399]/35 bg-[#101319] text-[#34D399]">
                  <Shield className="h-4 w-4" aria-hidden="true" />
                </span>
                <span>TrustVault</span>
              </Link>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation menu"
                className="rounded-lg border border-transparent p-1.5 text-tv-muted transition-colors duration-150 hover:border-tv-border hover:bg-tv-elevated hover:text-tv-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399]"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Mobile primary navigation">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileNavOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 rounded-lg border px-3 py-2.5 text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399] ${
                        isActive
                          ? 'border-[#34D399]/35 bg-[#10B981]/12 text-[#ECFDF5]'
                          : 'border-transparent text-[#94A3B8] hover:border-tv-border hover:bg-[#0E131D] hover:text-tv-text'
                      }`
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <Icon
                          className={`h-4 w-4 shrink-0 ${
                            isActive ? 'text-[#34D399]' : 'text-[#64748B]'
                          }`}
                          aria-hidden="true"
                        />
                        <span className="truncate">{item.label}</span>
                      </>
                    )}
                  </NavLink>
                );
              })}
            </nav>

            <div className="border-t border-tv-border/90 bg-[#04060A]/85 p-4">
              <div className="flex items-center gap-3">
                <div
                  className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#34D399]/30 bg-[#10B981]/10 font-mono text-xs font-semibold text-[#6EE7B7]"
                  aria-hidden="true"
                >
                  {initials}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-medium text-tv-text">{user?.name}</div>
                  <div className="truncate text-xs text-tv-muted">{user?.email}</div>
                </div>
              </div>

              <button
                type="button"
                disabled={signingOut}
                onClick={handleLogout}
                className="mt-3.5 flex w-full items-center justify-center gap-2 rounded-lg border border-tv-border-input bg-tv-bg-secondary px-3 py-2 text-xs font-medium text-[#E2E8F0] transition-colors duration-150 hover:border-[#34D399]/40 hover:bg-[#131B2A] hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
              >
                <LogOut className="h-3.5 w-3.5 text-tv-muted" aria-hidden="true" />
                <span>{signingOut ? 'Signing out…' : 'Sign Out'}</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-tv-border/90 bg-[#05070C]/74 px-4 backdrop-blur-md sm:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-lg border border-tv-border-input bg-tv-bg-secondary p-2 text-tv-muted transition-colors duration-150 hover:border-[#34D399]/40 hover:text-tv-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399] lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <p className="truncate text-sm font-medium text-tv-muted">
              <span className="text-[#64748B]">Vault</span>
              <span className="mx-2 text-[#334155]" aria-hidden="true">/</span>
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
