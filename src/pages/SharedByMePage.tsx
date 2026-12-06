import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertBanner } from '../components/AlertBanner';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { AppLayout } from '../layouts/AppLayout';
import {
  apiListSharedByMe,
  apiRevokePermission,
  apiUpdatePermission,
  extractApiError,
} from '../services/api';
import type { DocumentPermissionItem, PermissionLevel } from '../types';
import { formatDateTime } from '../utils/format';

type StatusFilter = 'ALL' | 'ACTIVE' | 'REVOKED';

export function SharedByMePage() {
  const [shares, setShares] = useState<DocumentPermissionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<StatusFilter>('ACTIVE');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<DocumentPermissionItem | null>(null);
  const [revoking, setRevoking] = useState(false);

  const loadShares = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiListSharedByMe();
      setShares(data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load outgoing document shares.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadShares();
  }, [loadShares]);

  const filteredShares = useMemo(() => {
    if (filter === 'ALL') return shares;
    return shares.filter((item) => item.status === filter);
  }, [shares, filter]);

  async function handlePermissionChange(item: DocumentPermissionItem, nextLevel: PermissionLevel) {
    if (item.permission === nextLevel) return;
    setUpdatingId(item.id);
    setError(null);
    setSuccess(null);
    try {
      const { permission } = await apiUpdatePermission(item.id, nextLevel);
      setShares((prev) => prev.map((row) => (row.id === item.id ? permission : row)));
      setSuccess(
        `Updated ${item.recipient.email}'s access on "${item.document.originalName}" to ${nextLevel}.`
      );
    } catch (err) {
      setError(extractApiError(err, 'Failed to update permission.'));
    } finally {
      setUpdatingId(null);
    }
  }

  async function handleConfirmRevoke() {
    if (!revokeTarget) return;
    setRevoking(true);
    setError(null);
    setSuccess(null);
    try {
      const { permission } = await apiRevokePermission(revokeTarget.id);
      setShares((prev) => prev.map((row) => (row.id === revokeTarget.id ? permission : row)));
      setSuccess(
        `Access revoked immediately for ${revokeTarget.recipient.email} on "${revokeTarget.document.originalName}".`
      );
      setRevokeTarget(null);
    } catch (err) {
      setError(extractApiError(err, 'Failed to revoke access.'));
    } finally {
      setRevoking(false);
    }
  }

  return (
    <AppLayout
      breadcrumb="Shared By Me"
      action={
        <Link to="/permissions" className="tv-btn-primary">
          Grant Access
        </Link>
      }
    >
      <div className="space-y-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
              Shared By Me
            </h1>
            <p className="mt-1 text-sm text-tv-muted">
              Change recipient permission levels or revoke access immediately across all subsequent requests.
            </p>
          </div>

          <div
            className="inline-flex items-center gap-1 rounded-lg border border-tv-border bg-tv-bg-secondary p-1"
            role="group"
            aria-label="Filter share status"
          >
            {(['ACTIVE', 'REVOKED', 'ALL'] as StatusFilter[]).map((status) => (
              <button
                key={status}
                type="button"
                onClick={() => setFilter(status)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  filter === status
                    ? 'bg-[#8B5CF6] text-white shadow-xs'
                    : 'text-tv-muted hover:text-tv-text'
                }`}
              >
                {status === 'ACTIVE' ? 'Active' : status === 'REVOKED' ? 'Revoked' : 'All'}
              </button>
            ))}
          </div>
        </div>

        {error && <AlertBanner variant="error" message={error} onDismiss={() => setError(null)} />}
        {success && (
          <AlertBanner variant="success" message={success} onDismiss={() => setSuccess(null)} />
        )}

        {loading ? (
          <div className="tv-card divide-y divide-tv-border">
            {[1, 2, 3].map((row) => (
              <div key={row} className="flex items-center justify-between px-5 py-4">
                <div className="h-4 w-60 animate-pulse rounded bg-tv-elevated" />
                <div className="h-4 w-40 animate-pulse rounded bg-tv-elevated" />
              </div>
            ))}
          </div>
        ) : filteredShares.length === 0 ? (
          <EmptyState
            title={
              filter === 'ACTIVE'
                ? 'No active outgoing shares'
                : filter === 'REVOKED'
                  ? 'No revoked grants yet'
                  : 'You have not shared any documents yet'
            }
            description="Select any of your uploaded documents to grant VIEW or DOWNLOAD access to another registered user."
            action={
              <Link to="/permissions" className="tv-btn-primary">
                Manage Permissions
              </Link>
            }
          />
        ) : (
          <div className="tv-card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-tv-border bg-tv-bg-secondary/70 text-xs font-medium text-tv-muted">
                <tr>
                  <th className="px-5 py-3">Document</th>
                  <th className="px-5 py-3">Recipient</th>
                  <th className="px-5 py-3">Status</th>
                  <th className="px-5 py-3">Permission</th>
                  <th className="px-5 py-3">Updated</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-tv-border/70">
                {filteredShares.map((item) => (
                  <tr key={item.id} className="transition-colors hover:bg-tv-elevated/50">
                    <td className="px-5 py-3.5">
                      <Link
                        to={`/documents/${item.document.id}`}
                        className="font-medium text-tv-text transition-colors hover:text-[#A78BFA]"
                      >
                        {item.document.originalName}
                      </Link>
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="text-tv-text">{item.recipient.name}</div>
                      <div className="text-xs text-tv-muted">{item.recipient.email}</div>
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs whitespace-nowrap">
                      {item.status === 'ACTIVE' ? (
                        <span className="font-medium text-[#22C55E]">ACTIVE</span>
                      ) : (
                        <span className="font-medium text-[#EF4444]">REVOKED</span>
                      )}
                    </td>
                    <td className="px-5 py-3.5">
                      {item.status === 'ACTIVE' ? (
                        <select
                          aria-label={`Permission for ${item.recipient.email}`}
                          disabled={updatingId === item.id}
                          value={item.permission}
                          onChange={(e) =>
                            handlePermissionChange(item, e.target.value as PermissionLevel)
                          }
                          className="rounded-md border border-tv-border bg-tv-bg-secondary px-2.5 py-1.5 font-mono text-xs text-tv-text transition-colors focus:border-[#8B5CF6] focus:ring-2 focus:ring-[#8B5CF6]/30 focus:outline-none disabled:opacity-50"
                        >
                          <option value="VIEW">VIEW</option>
                          <option value="DOWNLOAD">DOWNLOAD</option>
                        </select>
                      ) : (
                        <span className="font-mono text-xs text-tv-muted">
                          {item.permission} (inactive)
                        </span>
                      )}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-tv-muted tabular-nums whitespace-nowrap">
                      {formatDateTime(item.revokedAt || item.updatedAt)}
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      {item.status === 'ACTIVE' ? (
                        <button
                          type="button"
                          onClick={() => setRevokeTarget(item)}
                          className="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-1.5 text-xs font-medium text-[#FCA5A5] transition-colors hover:border-[#EF4444]/75 hover:bg-[#EF4444]/20 hover:text-white whitespace-nowrap"
                        >
                          Revoke Access
                        </button>
                      ) : (
                        <Link
                          to={`/documents/${item.document.id}/permissions`}
                          className="text-xs font-medium text-[#A78BFA] underline underline-offset-4 transition-colors hover:text-[#C4B5FD] whitespace-nowrap"
                        >
                          Re-share
                        </Link>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title="Revoke document access immediately?"
        description={
          revokeTarget
            ? `${revokeTarget.recipient.email} will be blocked from viewing or downloading "${revokeTarget.document.originalName}" on all subsequent server requests. Note: copies already downloaded to their device cannot be remotely deleted.`
            : ''
        }
        confirmLabel="Revoke Access"
        destructive
        busy={revoking}
        onConfirm={handleConfirmRevoke}
        onCancel={() => setRevokeTarget(null)}
      />
    </AppLayout>
  );
}
