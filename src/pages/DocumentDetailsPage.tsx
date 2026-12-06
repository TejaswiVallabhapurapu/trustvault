import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { Download, Share2, Trash2 } from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { DocumentViewer } from '../components/DocumentViewer';
import { AppLayout } from '../layouts/AppLayout';
import {
  apiDeleteDocument,
  apiDownloadDocument,
  apiGetDocumentDetails,
  extractApiError,
} from '../services/api';
import type { DocumentDetailPermission, DocumentItem } from '../types';
import { formatBytes, formatDateTime, truncateHash } from '../utils/format';

export function DocumentDetailsPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [doc, setDoc] = useState<DocumentItem | null>(null);
  const [permissions, setPermissions] = useState<DocumentDetailPermission[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const loadDetails = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const data = await apiGetDocumentDetails(id);
      setDoc(data.document);
      setPermissions(data.permissions ?? []);
    } catch (err) {
      setError(extractApiError(err, 'Document could not be accessed.'));
      setDoc(null);
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void loadDetails();
  }, [loadDetails]);

  async function handleDownload() {
    if (!doc) return;
    setDownloading(true);
    setError(null);
    try {
      await apiDownloadDocument(doc.id, doc.originalName);
    } catch (err) {
      setError(extractApiError(err, 'Download denied.'));
    } finally {
      setDownloading(false);
    }
  }

  async function handleDelete() {
    if (!doc) return;
    setDeleting(true);
    setError(null);
    try {
      await apiDeleteDocument(doc.id);
      navigate('/documents', { replace: true });
    } catch (err) {
      setError(extractApiError(err, 'Unable to delete document.'));
      setDeleting(false);
    }
  }

  const canDownload = doc?.accessRole === 'OWNER' || doc?.accessRole === 'DOWNLOAD';
  const isOwner = doc?.accessRole === 'OWNER';

  return (
    <AppLayout
      breadcrumb={doc ? doc.originalName : 'Document Details'}
      action={
        doc && (
          <div className="flex items-center gap-2">
            {canDownload && (
              <button
                type="button"
                disabled={downloading}
                onClick={handleDownload}
                className="tv-btn-primary px-3.5 py-2 text-xs"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{downloading ? 'Downloading…' : 'Download'}</span>
              </button>
            )}
            {isOwner && (
              <Link
                to={`/documents/${doc.id}/permissions`}
                className="tv-btn-secondary px-3.5 py-2 text-xs"
              >
                <Share2 className="h-3.5 w-3.5 text-[#A78BFA]" aria-hidden="true" />
                <span>Manage Permissions</span>
              </Link>
            )}
          </div>
        )
      }
    >
      <div className="space-y-6">
        {loading && (
          <div className="tv-card p-8 text-sm text-tv-muted">
            Loading document metadata and verifying live permissions…
          </div>
        )}

        {error && <AlertBanner variant="error" message={error} onDismiss={() => setError(null)} />}

        {!loading && !doc && !error && (
          <AlertBanner variant="error" message="Document not found or access denied." />
        )}

        {!loading && doc && (
          <>
            {/* Metadata Summary */}
            <section className="tv-card p-6">
              <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
                <div>
                  <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
                    {doc.originalName}
                  </h1>
                  <p className="mt-1.5 text-xs text-tv-muted">
                    <span className="font-mono text-[#60A5FA]">{doc.mimeType}</span>
                    <span className="mx-2 text-[#475569]" aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums text-[#CBD5E1]">
                      {formatBytes(doc.sizeBytes)}
                    </span>
                    <span className="mx-2 text-[#475569]" aria-hidden="true">·</span>
                    <span>Uploaded {formatDateTime(doc.createdAt)}</span>
                  </p>
                  {doc.description && (
                    <p className="mt-3 max-w-2xl text-sm leading-relaxed text-[#CBD5E1]">
                      {doc.description}
                    </p>
                  )}
                </div>

                {isOwner && (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteOpen(true)}
                    className="tv-btn-danger py-2 text-xs"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Delete Document</span>
                  </button>
                )}
              </div>

              <dl className="mt-6 grid grid-cols-1 gap-4 border-t border-tv-border pt-5 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <dt className="text-tv-muted">Owner</dt>
                  <dd className="mt-1 font-medium text-tv-text">
                    {doc.owner.name} ({doc.owner.email})
                  </dd>
                </div>
                <div>
                  <dt className="text-tv-muted">Your Access Role</dt>
                  <dd className="mt-1 font-mono font-medium text-[#A78BFA]">{doc.accessRole}</dd>
                </div>
                <div>
                  <dt className="text-tv-muted">SHA-256 Checksum</dt>
                  <dd
                    className="mt-1 font-mono text-[#60A5FA]"
                    title={doc.sha256Checksum}
                  >
                    {truncateHash(doc.sha256Checksum, 14, 10)}
                  </dd>
                </div>
                <div>
                  <dt className="text-tv-muted">Document ID</dt>
                  <dd className="mt-1 font-mono text-[#CBD5E1]">{truncateHash(doc.id, 12, 8)}</dd>
                </div>
              </dl>
            </section>

            {/* Inline Authenticated Viewer */}
            <DocumentViewer
              documentId={doc.id}
              originalName={doc.originalName}
              mimeType={doc.mimeType}
              accessRole={doc.accessRole}
            />

            {/* Owner Active Share List */}
            {isOwner && (
              <section className="tv-card p-6">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <h2 className="font-display text-base font-semibold text-tv-text">
                      Active Recipients ({permissions.length})
                    </h2>
                    <p className="mt-0.5 text-xs text-tv-muted">
                      Only you can grant, modify, or revoke permissions on this document.
                    </p>
                  </div>
                  <Link
                    to={`/documents/${doc.id}/permissions`}
                    className="text-xs font-medium text-[#A78BFA] underline underline-offset-4 transition-colors hover:text-[#C4B5FD] whitespace-nowrap"
                  >
                    Share or Manage
                  </Link>
                </div>

                {permissions.length === 0 ? (
                  <p className="mt-4 text-sm text-tv-muted">
                    This document is currently private and has not been shared with anyone.
                  </p>
                ) : (
                  <div className="mt-4 divide-y divide-tv-border border-t border-tv-border">
                    {permissions.map((perm) => (
                      <div
                        key={perm.id}
                        className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm"
                      >
                        <div>
                          <span className="font-medium text-tv-text">{perm.recipient.name}</span>
                          <span className="ml-2 text-xs text-tv-muted">{perm.recipient.email}</span>
                        </div>
                        <div className="flex items-center gap-4 text-xs">
                          <span
                            className={`font-mono font-medium ${
                              perm.permission === 'DOWNLOAD'
                                ? 'text-[#22C55E]'
                                : 'text-[#F59E0B]'
                            }`}
                          >
                            {perm.permission}
                          </span>
                          <span className="font-mono text-tv-muted tabular-nums">
                            Granted {formatDateTime(perm.grantedAt)}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}
          </>
        )}
      </div>

      <ConfirmDialog
        open={confirmDeleteOpen}
        title="Delete document permanently?"
        description={
          doc
            ? `Permanently delete "${doc.originalName}" from private storage? All active recipient permissions will end immediately.`
            : ''
        }
        confirmLabel="Delete Document"
        destructive
        busy={deleting}
        onConfirm={handleDelete}
        onCancel={() => setConfirmDeleteOpen(false)}
      />
    </AppLayout>
  );
}
