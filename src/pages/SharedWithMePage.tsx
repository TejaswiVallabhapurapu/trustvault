import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Eye } from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { EmptyState } from '../components/EmptyState';
import { AppLayout } from '../layouts/AppLayout';
import {
  apiDownloadDocument,
  apiListSharedWithMe,
  extractApiError,
} from '../services/api';
import type { DocumentPermissionItem } from '../types';
import { formatBytes, formatShortDate } from '../utils/format';

export function SharedWithMePage() {
  const [shares, setShares] = useState<DocumentPermissionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const loadShares = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiListSharedWithMe();
      setShares(data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load shared documents.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadShares();
  }, [loadShares]);

  async function handleDownload(share: DocumentPermissionItem) {
    setError(null);
    setDownloadingId(share.document.id);
    try {
      await apiDownloadDocument(share.document.id, share.document.originalName);
    } catch (err) {
      setError(extractApiError(err, 'Download blocked or access revoked.'));
      void loadShares();
    } finally {
      setDownloadingId(null);
    }
  }

  return (
    <AppLayout breadcrumb="Shared With Me">
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
            Shared With Me
          </h1>
          <p className="mt-1 text-sm text-tv-muted">
            Documents actively shared with your account. Every view or download request checks live permissions on the server.
          </p>
        </div>

        {error && <AlertBanner variant="error" message={error} onDismiss={() => setError(null)} />}

        {loading ? (
          <div className="tv-card divide-y divide-tv-border">
            {[1, 2, 3].map((row) => (
              <div key={row} className="flex items-center justify-between px-5 py-4">
                <div className="h-4 w-56 animate-pulse rounded bg-tv-elevated" />
                <div className="h-4 w-36 animate-pulse rounded bg-tv-elevated" />
              </div>
            ))}
          </div>
        ) : shares.length === 0 ? (
          <EmptyState
            title="No documents shared with you"
            description="When another registered TrustVault user shares a document with your email address, it will appear here immediately."
          />
        ) : (
          <div className="tv-card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-tv-border bg-tv-bg-secondary/70 text-xs font-medium text-tv-muted">
                <tr>
                  <th className="px-5 py-3">Document</th>
                  <th className="px-5 py-3">Owner</th>
                  <th className="px-5 py-3 text-right">Size</th>
                  <th className="px-5 py-3">Permission</th>
                  <th className="px-5 py-3">Granted</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-tv-border/70">
                {shares.map((share) => (
                  <tr key={share.id} className="transition-colors hover:bg-tv-elevated/50">
                    <td className="px-5 py-3.5">
                      <Link
                        to={`/documents/${share.document.id}`}
                        className="font-medium text-tv-text transition-colors hover:text-[#A78BFA]"
                      >
                        {share.document.originalName}
                      </Link>
                      <p className="mt-0.5 font-mono text-xs text-[#60A5FA]">
                        {share.document.extension.replace('.', '').toUpperCase()}
                      </p>
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="text-tv-text">{share.owner.name}</div>
                      <div className="text-xs text-tv-muted">{share.owner.email}</div>
                    </td>
                    <td className="px-5 py-3.5 text-right font-mono text-xs text-[#CBD5E1] tabular-nums whitespace-nowrap">
                      {formatBytes(share.document.sizeBytes)}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs whitespace-nowrap">
                      {share.permission === 'DOWNLOAD' ? (
                        <span className="font-medium text-[#22C55E]">VIEW + DOWNLOAD</span>
                      ) : (
                        <span className="font-medium text-[#F59E0B]">VIEW ONLY</span>
                      )}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-tv-muted tabular-nums whitespace-nowrap">
                      {formatShortDate(share.grantedAt)}
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center justify-end gap-2">
                        <Link
                          to={`/documents/${share.document.id}`}
                          className="inline-flex items-center gap-1 rounded-md border border-tv-border bg-tv-elevated px-2.5 py-1.5 text-xs font-medium text-tv-text transition-colors hover:border-[#3B4C6B] hover:bg-[#253349] whitespace-nowrap"
                        >
                          <Eye className="h-3.5 w-3.5 text-tv-muted" aria-hidden="true" />
                          <span>View</span>
                        </Link>
                        {share.permission === 'DOWNLOAD' && (
                          <button
                            type="button"
                            disabled={downloadingId === share.document.id}
                            onClick={() => handleDownload(share)}
                            className="inline-flex items-center gap-1 rounded-md border border-[#3B82F6]/40 bg-[#3B82F6]/12 px-2.5 py-1.5 text-xs font-medium text-[#93C5FD] transition-colors hover:border-[#3B82F6]/70 hover:bg-[#3B82F6]/20 hover:text-white disabled:opacity-50 whitespace-nowrap"
                          >
                            <Download className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>
                              {downloadingId === share.document.id ? 'Saving…' : 'Download'}
                            </span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppLayout>
  );
}
