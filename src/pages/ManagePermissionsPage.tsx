import React, { useCallback, useEffect, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { AlertBanner } from '../components/AlertBanner';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { AppLayout } from '../layouts/AppLayout';
import {
  apiListDocumentPermissions,
  apiListMyDocuments,
  apiRevokePermission,
  apiShareDocument,
  apiUpdatePermission,
  extractApiError,
} from '../services/api';
import type { DocumentItem, DocumentPermissionItem, PermissionLevel } from '../types';
import { formatDateTime } from '../utils/format';

export interface PermissionTargetResolution {
  selectedDocId: string;
  shouldFetchPermissions: boolean;
  nonOwnerRouteNotice: string | null;
  shouldRedirectToOverview: boolean;
}

export const NON_OWNER_PERMISSION_NOTICE =
  'Only document owners can view or manage the permission ledger for that document.';

/**
 * Resolves which document (if any) the permission ledger should load after fetching
 * the authenticated user's owned documents. Never permits fetching permissions for
 * a `routeDocId` that is not in `ownedDocs`.
 */
export function resolveManagedDocumentTarget(
  ownedDocs: ReadonlyArray<Pick<DocumentItem, 'id'>>,
  routeDocId?: string
): PermissionTargetResolution {
  if (routeDocId) {
    const isOwned = ownedDocs.some((doc) => doc.id === routeDocId);
    if (isOwned) {
      return {
        selectedDocId: routeDocId,
        shouldFetchPermissions: true,
        nonOwnerRouteNotice: null,
        shouldRedirectToOverview: false,
      };
    }

    const fallbackDocId = ownedDocs.length > 0 ? ownedDocs[0].id : '';
    return {
      selectedDocId: fallbackDocId,
      shouldFetchPermissions: Boolean(fallbackDocId),
      nonOwnerRouteNotice: NON_OWNER_PERMISSION_NOTICE,
      shouldRedirectToOverview: true,
    };
  }

  if (ownedDocs.length > 0) {
    return {
      selectedDocId: ownedDocs[0].id,
      shouldFetchPermissions: true,
      nonOwnerRouteNotice: null,
      shouldRedirectToOverview: false,
    };
  }

  return {
    selectedDocId: '',
    shouldFetchPermissions: false,
    nonOwnerRouteNotice: null,
    shouldRedirectToOverview: false,
  };
}

export function ManagePermissionsPage() {
  const { id: routeDocId } = useParams<{ id?: string }>();
  const navigate = useNavigate();
  const location = useLocation();
  const initialNotice =
    (location.state as { ownershipNotice?: string } | null)?.ownershipNotice ?? null;

  const [myDocs, setMyDocs] = useState<DocumentItem[]>([]);
  const [selectedDocId, setSelectedDocId] = useState<string>('');
  const [permissions, setPermissions] = useState<DocumentPermissionItem[]>([]);
  const [loadingDocs, setLoadingDocs] = useState(true);
  const [loadingPerms, setLoadingPerms] = useState(false);

  const [recipientEmail, setRecipientEmail] = useState('');
  const [permissionLevel, setPermissionLevel] = useState<PermissionLevel>('VIEW');
  const [submitting, setSubmitting] = useState(false);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<DocumentPermissionItem | null>(null);
  const [revoking, setRevoking] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [ownershipNotice, setOwnershipNotice] = useState<string | null>(initialNotice);

  useEffect(() => {
    const stateNotice =
      (location.state as { ownershipNotice?: string } | null)?.ownershipNotice ?? null;
    if (stateNotice) {
      setOwnershipNotice(stateNotice);
    }
  }, [location.state]);

  useEffect(() => {
    let active = true;
    async function loadOwned() {
      setLoadingDocs(true);
      setError(null);
      try {
        const docs = await apiListMyDocuments();
        if (!active) return;
        setMyDocs(docs);

        const resolution = resolveManagedDocumentTarget(docs, routeDocId);
        if (resolution.shouldRedirectToOverview) {
          setSelectedDocId('');
          setPermissions([]);
          setOwnershipNotice(resolution.nonOwnerRouteNotice);
          navigate('/permissions', {
            replace: true,
            state: { ownershipNotice: resolution.nonOwnerRouteNotice },
          });
          return;
        }

        setSelectedDocId(resolution.selectedDocId);
        if (!resolution.shouldFetchPermissions) {
          setPermissions([]);
        }
      } catch (err) {
        if (!active) return;
        setMyDocs([]);
        setSelectedDocId('');
        setPermissions([]);
        setError(extractApiError(err, 'Unable to load your documents.'));
      } finally {
        if (active) setLoadingDocs(false);
      }
    }
    void loadOwned();
    return () => {
      active = false;
    };
  }, [routeDocId, navigate]);

  const loadPermissions = useCallback(async (docId: string) => {
    if (!docId) {
      setPermissions([]);
      return;
    }
    setLoadingPerms(true);
    setError(null);
    try {
      const list = await apiListDocumentPermissions(docId);
      setPermissions(list);
    } catch (err) {
      setError(extractApiError(err, 'Could not load document permissions.'));
      setPermissions([]);
    } finally {
      setLoadingPerms(false);
    }
  }, []);

  useEffect(() => {
    if (loadingDocs || !selectedDocId) {
      return;
    }
    if (!myDocs.some((doc) => doc.id === selectedDocId)) {
      setPermissions([]);
      return;
    }
    void loadPermissions(selectedDocId);
  }, [loadingDocs, selectedDocId, myDocs, loadPermissions]);

  const activeDoc = myDocs.find((d) => d.id === selectedDocId) || null;

  async function handleShareSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedDocId) return;
    setError(null);
    setSuccess(null);

    if (!recipientEmail.trim()) {
      setError('Enter the recipient email address.');
      return;
    }

    setSubmitting(true);
    try {
      await apiShareDocument(selectedDocId, {
        recipientEmail: recipientEmail.trim(),
        permission: permissionLevel,
      });
      setSuccess(`Granted ${permissionLevel} permission to ${recipientEmail.trim()}.`);
      setRecipientEmail('');
      await loadPermissions(selectedDocId);
    } catch (err) {
      setError(extractApiError(err, 'Failed to share document.'));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleUpdatePermission(item: DocumentPermissionItem, next: PermissionLevel) {
    if (item.permission === next) return;
    setUpdatingId(item.id);
    setError(null);
    setSuccess(null);
    try {
      const { permission } = await apiUpdatePermission(item.id, next);
      setPermissions((prev) => prev.map((row) => (row.id === item.id ? permission : row)));
      setSuccess(`Updated ${item.recipient.email} to ${next} permission.`);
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
      setPermissions((prev) =>
        prev.map((row) => (row.id === revokeTarget.id ? permission : row))
      );
      setSuccess(`Immediately revoked access for ${revokeTarget.recipient.email}.`);
      setRevokeTarget(null);
    } catch (err) {
      setError(extractApiError(err, 'Failed to revoke access.'));
    } finally {
      setRevoking(false);
    }
  }

  return (
    <AppLayout
      breadcrumb="Manage Permissions"
      action={
        activeDoc && (
          <Link to={`/documents/${activeDoc.id}`} className="tv-btn-secondary">
            View Document
          </Link>
        )
      }
    >
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
            Manage Document Permissions
          </h1>
          <p className="mt-1 text-sm text-tv-muted">
            Owner-only controls to grant VIEW or DOWNLOAD access to registered TrustVault users and revoke permissions immediately.
          </p>
        </div>

        {ownershipNotice && (
          <AlertBanner
            variant="info"
            message={ownershipNotice}
            onDismiss={() => setOwnershipNotice(null)}
          />
        )}
        {error && <AlertBanner variant="error" message={error} onDismiss={() => setError(null)} />}
        {success && (
          <AlertBanner variant="success" message={success} onDismiss={() => setSuccess(null)} />
        )}

        {loadingDocs ? (
          <div className="tv-card p-8 text-sm text-tv-muted">Loading owned documents…</div>
        ) : myDocs.length === 0 ? (
          <EmptyState
            title="No documents to manage"
            description="Upload a document first to configure recipient access and permissions."
            action={
              <Link to="/upload" className="tv-btn-primary">
                Upload Document
              </Link>
            }
          />
        ) : (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Share Grant Form */}
            <section className="tv-card p-6 lg:col-span-5">
              <h2 className="font-display text-base font-semibold text-tv-text">Grant Access</h2>
              <p className="mt-1 text-xs text-tv-muted">
                Recipients must already be registered in TrustVault.
              </p>

              <form onSubmit={handleShareSubmit} className="mt-5 space-y-4">
                <div>
                  <label htmlFor="perm-doc" className="block text-sm font-medium text-[#CBD5E1]">
                    Document
                  </label>
                  <select
                    id="perm-doc"
                    value={selectedDocId}
                    onChange={(e) => {
                      const nextId = e.target.value;
                      setSelectedDocId(nextId);
                      navigate(`/documents/${nextId}/permissions`, { replace: true });
                    }}
                    className="tv-input mt-1.5"
                  >
                    {myDocs.map((doc) => (
                      <option key={doc.id} value={doc.id}>
                        {doc.originalName}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label htmlFor="perm-email" className="block text-sm font-medium text-[#CBD5E1]">
                    Recipient email
                  </label>
                  <input
                    id="perm-email"
                    type="email"
                    required
                    value={recipientEmail}
                    onChange={(e) => setRecipientEmail(e.target.value)}
                    placeholder="colleague@company.com"
                    className="tv-input mt-1.5"
                  />
                </div>

                <div>
                  <span className="block text-sm font-medium text-[#CBD5E1]">Permission level</span>
                  <div className="mt-2 grid grid-cols-2 gap-2.5">
                    <button
                      type="button"
                      onClick={() => setPermissionLevel('VIEW')}
                      className={`rounded-lg border px-3 py-2.5 text-left transition-all duration-150 ${
                        permissionLevel === 'VIEW'
                          ? 'border-[#8B5CF6] bg-[#8B5CF6]/18 text-white ring-1 ring-inset ring-[#8B5CF6]/40'
                          : 'border-tv-border bg-tv-bg-secondary text-[#CBD5E1] hover:border-[#3B4C6B] hover:bg-tv-elevated'
                      }`}
                    >
                      <div className="font-mono text-xs font-semibold">VIEW</div>
                      <div
                        className={`mt-0.5 text-xs ${
                          permissionLevel === 'VIEW' ? 'text-[#C4B5FD]' : 'text-tv-muted'
                        }`}
                      >
                        Inline view only
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => setPermissionLevel('DOWNLOAD')}
                      className={`rounded-lg border px-3 py-2.5 text-left transition-all duration-150 ${
                        permissionLevel === 'DOWNLOAD'
                          ? 'border-[#3B82F6] bg-[#3B82F6]/18 text-white ring-1 ring-inset ring-[#3B82F6]/40'
                          : 'border-tv-border bg-tv-bg-secondary text-[#CBD5E1] hover:border-[#3B4C6B] hover:bg-tv-elevated'
                      }`}
                    >
                      <div className="font-mono text-xs font-semibold">DOWNLOAD</div>
                      <div
                        className={`mt-0.5 text-xs ${
                          permissionLevel === 'DOWNLOAD' ? 'text-[#93C5FD]' : 'text-tv-muted'
                        }`}
                      >
                        View and download
                      </div>
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={submitting || !selectedDocId}
                  className="tv-btn-primary w-full py-2.5"
                >
                  {submitting ? 'Granting access…' : 'Grant Permission'}
                </button>
              </form>
            </section>

            {/* Current Permissions Table */}
            <section className="tv-card overflow-hidden lg:col-span-7">
              <div className="border-b border-tv-border bg-tv-bg-secondary/60 px-6 py-4">
                <h2 className="font-display text-base font-semibold text-tv-text">
                  Permission Ledger{activeDoc ? ` — ${activeDoc.originalName}` : ''}
                </h2>
                <p className="mt-0.5 text-xs text-tv-muted">
                  Revocations invalidate future server requests immediately.
                </p>
              </div>

              {loadingPerms ? (
                <div className="p-6 text-sm text-tv-muted">Loading permission records…</div>
              ) : permissions.length === 0 ? (
                <div className="p-8 text-center text-sm text-tv-muted">
                  No users have been granted access to this document yet.
                </div>
              ) : (
                <div className="divide-y divide-tv-border/70">
                  {permissions.map((perm) => (
                    <div
                      key={perm.id}
                      className="flex flex-col justify-between gap-3 px-6 py-4 transition-colors hover:bg-tv-elevated/40 sm:flex-row sm:items-center"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-sm font-medium text-tv-text">
                          {perm.recipient.name}
                        </div>
                        <div className="truncate text-xs text-tv-muted">
                          {perm.recipient.email}
                        </div>
                        <div className="mt-1 font-mono text-xs text-[#64748B] tabular-nums">
                          {perm.status === 'ACTIVE'
                            ? `Active since ${formatDateTime(perm.grantedAt)}`
                            : `Revoked ${formatDateTime(perm.revokedAt || perm.updatedAt)}`}
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        {perm.status === 'ACTIVE' ? (
                          <>
                            <select
                              aria-label={`Change permission for ${perm.recipient.email}`}
                              disabled={updatingId === perm.id}
                              value={perm.permission}
                              onChange={(e) =>
                                handleUpdatePermission(perm, e.target.value as PermissionLevel)
                              }
                              className="rounded-md border border-tv-border bg-tv-bg-secondary px-2.5 py-1.5 font-mono text-xs text-tv-text transition-colors focus:border-[#8B5CF6] focus:ring-2 focus:ring-[#8B5CF6]/30 focus:outline-none disabled:opacity-50"
                            >
                              <option value="VIEW">VIEW</option>
                              <option value="DOWNLOAD">DOWNLOAD</option>
                            </select>
                            <button
                              type="button"
                              onClick={() => setRevokeTarget(perm)}
                              className="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-1.5 text-xs font-medium text-[#FCA5A5] transition-colors hover:border-[#EF4444]/75 hover:bg-[#EF4444]/20 hover:text-white whitespace-nowrap"
                            >
                              Revoke
                            </button>
                          </>
                        ) : (
                          <span className="font-mono text-xs font-medium text-[#EF4444]">
                            REVOKED
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title="Revoke access immediately?"
        description={
          revokeTarget
            ? `Revoking ${revokeTarget.recipient.email} blocks all subsequent view and download requests on "${revokeTarget.document.originalName}". Copies previously downloaded to local storage cannot be remotely erased.`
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
