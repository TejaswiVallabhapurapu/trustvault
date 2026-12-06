import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  FileText,
  Inbox,
  KeyRound,
  Send,
  Upload,
} from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { EmptyState } from '../components/EmptyState';
import { useAuth } from '../hooks/useAuth';
import { AppLayout } from '../layouts/AppLayout';
import { apiGetDashboard, extractApiError } from '../services/api';
import type { AuditLogItem, DashboardStats } from '../types';
import { formatDateTime, formatEventLabel, truncateHash } from '../utils/format';

export function DashboardPage() {
  const { user } = useAuth();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [activity, setActivity] = useState<AuditLogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const data = await apiGetDashboard();
        if (!active) return;
        setStats(data.stats);
        setActivity(data.recentActivity);
      } catch (err) {
        if (!active) return;
        setError(extractApiError(err, 'Failed to load dashboard overview.'));
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, []);

  return (
    <AppLayout
      breadcrumb="Dashboard"
      action={
        <Link to="/upload" className="tv-btn-primary">
          <Upload className="h-4 w-4" aria-hidden="true" />
          <span>Upload Document</span>
        </Link>
      }
    >
      <div className="space-y-8">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
            Welcome back, {user?.name}
          </h1>
          <p className="mt-1 text-sm text-tv-muted">
            Overview of your private vault, active sharing grants, and tamper-evident activity log.
          </p>
        </div>

        {error && <AlertBanner variant="error" message={error} onDismiss={() => setError(null)} />}

        {/* KPI Statistics Cards */}
        <section aria-label="Vault statistics">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Link
              to="/documents"
              className="tv-card group relative overflow-hidden p-5 transition-all duration-150 hover:border-[#8B5CF6]/55 hover:bg-[#1B263B]"
            >
              <div className="flex items-center justify-between">
                <p className="text-xs font-medium text-tv-muted">Uploaded Documents</p>
                <FileText className="h-4 w-4 text-[#8B5CF6]" aria-hidden="true" />
              </div>
              <p className="mt-3 font-mono text-3xl font-semibold text-tv-text tabular-nums">
                {loading ? '—' : stats?.totalUploaded ?? 0}
              </p>
              <p className="mt-2 text-xs text-tv-muted">Private files owned by you</p>
            </Link>

            <Link
              to="/shared-by-me"
              className="tv-card group relative overflow-hidden p-5 transition-all duration-150 hover:border-[#3B82F6]/55 hover:bg-[#1B263B]"
            >
              <div className="flex items-center justify-between">
                <p className="text-xs font-medium text-tv-muted">Shared By Me</p>
                <Send className="h-4 w-4 text-[#3B82F6]" aria-hidden="true" />
              </div>
              <p className="mt-3 font-mono text-3xl font-semibold text-tv-text tabular-nums">
                {loading ? '—' : stats?.sharedByMe ?? 0}
              </p>
              <p className="mt-2 text-xs text-tv-muted">Active grants to recipients</p>
            </Link>

            <Link
              to="/shared-with-me"
              className="tv-card group relative overflow-hidden p-5 transition-all duration-150 hover:border-[#8B5CF6]/55 hover:bg-[#1B263B]"
            >
              <div className="flex items-center justify-between">
                <p className="text-xs font-medium text-tv-muted">Shared With Me</p>
                <Inbox className="h-4 w-4 text-[#A78BFA]" aria-hidden="true" />
              </div>
              <p className="mt-3 font-mono text-3xl font-semibold text-tv-text tabular-nums">
                {loading ? '—' : stats?.sharedWithMe ?? 0}
              </p>
              <p className="mt-2 text-xs text-tv-muted">Documents granted to you</p>
            </Link>

            <Link
              to="/settings"
              className="tv-card group relative overflow-hidden p-5 transition-all duration-150 hover:border-[#3B82F6]/55 hover:bg-[#1B263B]"
            >
              <div className="flex items-center justify-between">
                <p className="text-xs font-medium text-tv-muted">Active Sessions</p>
                <KeyRound className="h-4 w-4 text-[#60A5FA]" aria-hidden="true" />
              </div>
              <p className="mt-3 font-mono text-3xl font-semibold text-tv-text tabular-nums">
                {loading ? '—' : stats?.activeSessions ?? 0}
              </p>
              <p className="mt-2 text-xs text-tv-muted">Authenticated HTTP-only sessions</p>
            </Link>
          </div>
        </section>

        {/* Recent Activity */}
        <section>
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-lg font-semibold text-tv-text">
                Recent Document & Security Activity
              </h2>
              <p className="mt-0.5 text-xs text-tv-muted">
                Latest append-only events linked to your account or owned documents.
              </p>
            </div>
            <Link
              to="/audit-logs"
              className="inline-flex items-center gap-1 text-sm font-medium text-[#A78BFA] transition-colors hover:text-[#C4B5FD] whitespace-nowrap"
            >
              <span>Full Audit Log</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>

          <div className="mt-4">
            {loading ? (
              <div className="tv-card divide-y divide-tv-border">
                {[1, 2, 3, 4].map((row) => (
                  <div key={row} className="flex items-center justify-between px-5 py-4">
                    <div className="h-4 w-56 animate-pulse rounded bg-tv-elevated" />
                    <div className="h-4 w-32 animate-pulse rounded bg-tv-elevated" />
                  </div>
                ))}
              </div>
            ) : activity.length === 0 ? (
              <EmptyState
                title="No activity recorded yet"
                description="Upload your first document or share an existing file to begin recording audit events."
                action={
                  <Link to="/upload" className="tv-btn-primary">
                    Upload First Document
                  </Link>
                }
              />
            ) : (
              <div className="tv-card overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-tv-border bg-tv-bg-secondary/70 text-xs font-medium text-tv-muted">
                    <tr>
                      <th className="px-5 py-3">Seq</th>
                      <th className="px-5 py-3">Event</th>
                      <th className="px-5 py-3">Document / Target</th>
                      <th className="px-5 py-3">Hash</th>
                      <th className="px-5 py-3 text-right">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-tv-border/70">
                    {activity.map((item) => (
                      <tr key={item.id} className="transition-colors hover:bg-tv-elevated/50">
                        <td className="px-5 py-3.5 font-mono text-xs text-tv-muted tabular-nums">
                          #{item.sequence}
                        </td>
                        <td className="px-5 py-3.5 font-medium">
                          <span
                            className={
                              item.eventType === 'UNAUTHORIZED_ACCESS' ||
                              item.eventType === 'LOGIN_FAILURE'
                                ? 'text-[#F87171]'
                                : item.eventType === 'ACCESS_REVOKE' ||
                                    item.eventType === 'DOCUMENT_DELETE'
                                  ? 'text-[#FBBF24]'
                                  : 'text-tv-text'
                            }
                          >
                            {formatEventLabel(item.eventType)}
                          </span>
                        </td>
                        <td className="px-5 py-3.5 text-[#CBD5E1]">
                          {item.documentName ? (
                            <span>{item.documentName}</span>
                          ) : item.recipient ? (
                            <span>{item.recipient.email}</span>
                          ) : (
                            <span className="text-tv-muted">Account event</span>
                          )}
                        </td>
                        <td className="px-5 py-3.5 font-mono text-xs text-[#60A5FA]">
                          {truncateHash(item.currentHash, 10, 6)}
                        </td>
                        <td className="px-5 py-3.5 text-right font-mono text-xs text-tv-muted tabular-nums whitespace-nowrap">
                          {formatDateTime(item.createdAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      </div>
    </AppLayout>
  );
}
