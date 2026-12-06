import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Eye, Search, Share2, Trash2, Upload } from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { AppLayout } from '../layouts/AppLayout';
import {
  apiDeleteDocument,
  apiDownloadDocument,
  apiListMyDocuments,
  extractApiError,
} from '../services/api';
import type { DocumentItem } from '../types';
import { formatBytes, formatShortDate } from '../utils/format';

export function MyDocumentsPage() {
  const [documents, setDocuments] = useState<DocumentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DocumentItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadDocuments = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await apiListMyDocuments();
      setDocuments(list);
    } catch (err) {
      setError(extractApiError(err, 'Could not load your documents.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDocuments();
  }, [loadDocuments]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return documents;
    return documents.filter(
      (doc) =>
        doc.originalName.toLowerCase().includes(q) ||
        doc.extension.toLowerCase().includes(q) ||
        doc.mimeType.toLowerCase().includes(q)
    );
  }, [documents, search]);

  async function handleDownload(doc: DocumentItem) {
    setError(null);
    setDownloadingId(doc.id);
    try {
      await apiDownloadDocument(doc.id, doc.originalName);
    } catch (err) {
      setError(extractApiError(err, 'Download failed.'));
    } finally {
      setDownloadingId(null);
    }
  }

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    setError(null);
    try {
      await apiDeleteDocument(deleteTarget.id);
      setDocuments((prev) => prev.filter((d) => d.id !== deleteTarget.id));
      setSuccess(`"${deleteTarget.originalName}" was permanently deleted.`);
      setDeleteTarget(null);
    } catch (err) {
      setError(extractApiError(err, 'Failed to delete document.'));
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppLayout
      breadcrumb="My Documents"
      action={
        <Link to="/upload" className="tv-btn-primary">
          <Upload className="h-4 w-4" aria-hidden="true" />
          <span>Upload Document</span>
        </Link>
      }
    >
      <div className="space-y-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
              My Documents
            </h1>
            <p className="mt-1 text-sm text-tv-muted">
              Private files stored outside the web root. All access requires authenticated backend checks.
            </p>
          </div>

          <div className="relative w-full sm:w-72">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-tv-muted"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by filename or type…"
              aria-label="Filter documents"
              className="tv-input py-2 pl-9 pr-3"
            />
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
                <div className="h-4 w-64 animate-pulse rounded bg-tv-elevated" />
                <div className="h-4 w-40 animate-pulse rounded bg-tv-elevated" />
              </div>
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            title={search ? 'No matching documents' : 'Your vault has no documents yet'}
            description={
              search
                ? 'Try clearing your search filter to see all uploaded documents.'
                : 'Upload a PDF, image, CSV, Markdown, JSON, or Office document to store it securely and share it with granular permissions.'
            }
            action={
              !search ? (
                <Link to="/upload" className="tv-btn-primary">
                  Upload Document
                </Link>
              ) : undefined
            }
          />
        ) : (
          <div className="tv-card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-tv-border bg-tv-bg-secondary/70 text-xs font-medium text-tv-muted">
                <tr>
                  <th className="px-5 py-3">Document Name</th>
                  <th className="px-5 py-3">Type</th>
                  <th className="px-5 py-3 text-right">Size</th>
                  <th className="px-5 py-3">Uploaded</th>
                  <th className="px-5 py-3">Sharing Status</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-tv-border/70">
                {filtered.map((doc) => (
                  <tr key={doc.id} className="transition-colors hover:bg-tv-elevated/50">
                    <td className="px-5 py-3.5">
                      <Link
                        to={`/documents/${doc.id}`}
                        className="font-medium text-tv-text transition-colors hover:text-[#A78BFA]"
                      >
                        {doc.originalName}
                      </Link>
                      {doc.description && (
                        <p className="mt-0.5 max-w-xs truncate text-xs text-tv-muted">
                          {doc.description}
                        </p>
                      )}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-[#60A5FA]">
                      {doc.extension.replace('.', '').toUpperCase()}
                    </td>
                    <td className="px-5 py-3.5 text-right font-mono text-xs text-[#CBD5E1] tabular-nums whitespace-nowrap">
                      {formatBytes(doc.sizeBytes)}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-tv-muted tabular-nums whitespace-nowrap">
                      {formatShortDate(doc.createdAt)}
                    </td>
                    <td className="px-5 py-3.5 text-xs whitespace-nowrap">
                      {(doc.activeShareCount ?? 0) > 0 ? (
                        <span className="font-medium text-[#22C55E]">
                          Shared ({doc.activeShareCount}{' '}
                          {doc.activeShareCount === 1 ? 'recipient' : 'recipients'})
                        </span>
                      ) : (
                        <span className="text-tv-muted">Private (Owner only)</span>
                      )}
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center justify-end gap-2">
                        <Link
                          to={`/documents/${doc.id}`}
                          className="inline-flex items-center gap-1 rounded-md border border-tv-border bg-tv-elevated px-2.5 py-1.5 text-xs font-medium text-tv-text transition-colors hover:border-[#3B4C6B] hover:bg-[#253349] whitespace-nowrap"
                        >
                          <Eye className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
                          <span>View</span>
                        </Link>
                        <button
                          type="button"
                          disabled={downloadingId === doc.id}
                          onClick={() => handleDownload(doc)}
                          className="inline-flex items-center gap-1 rounded-md border border-tv-border bg-tv-elevated px-2.5 py-1.5 text-xs font-medium text-tv-text transition-colors hover:border-[#3B4C6B] hover:bg-[#253349] disabled:opacity-50 whitespace-nowrap"
                        >
                          <Download className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
                          <span>{downloadingId === doc.id ? 'Saving…' : 'Download'}</span>
                        </button>
                        <Link
                          to={`/documents/${doc.id}/permissions`}
                          className="inline-flex items-center gap-1 rounded-md border border-[#8B5CF6]/40 bg-[#8B5CF6]/12 px-2.5 py-1.5 text-xs font-medium text-[#C4B5FD] transition-colors hover:border-[#8B5CF6]/70 hover:bg-[#8B5CF6]/20 hover:text-white whitespace-nowrap"
                        >
                          <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Share</span>
                        </Link>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(doc)}
                          className="inline-flex items-center gap-1 rounded-md border border-[#EF4444]/35 bg-[#EF4444]/10 px-2.5 py-1.5 text-xs font-medium text-[#FCA5A5] transition-colors hover:border-[#EF4444]/70 hover:bg-[#EF4444]/20 hover:text-white whitespace-nowrap"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Delete</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete document permanently?"
        description={
          deleteTarget
            ? `Deleting "${deleteTarget.originalName}" permanently removes the file from private storage and revokes all active recipient permissions. Audit logs remain intact.`
            : ''
        }
        confirmLabel="Delete Document"
        destructive
        busy={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </AppLayout>
  );
}
