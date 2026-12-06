import { useCallback, useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, ShieldAlert, ShieldCheck } from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { EmptyState } from '../components/EmptyState';
import { AppLayout } from '../layouts/AppLayout';
import {
  apiListAuditLogs,
  apiVerifyAuditChain,
  extractApiError,
} from '../services/api';
import type { AuditChainVerification, AuditLogItem } from '../types';
import { formatDateTime, formatEventLabel, truncateHash } from '../utils/format';

const EVENT_FILTERS = [
  { value: '', label: 'All Events' },
  { value: 'DOCUMENT_UPLOAD', label: 'Uploads' },
  { value: 'DOCUMENT_VIEW', label: 'Views' },
  { value: 'DOCUMENT_DOWNLOAD', label: 'Downloads' },
  { value: 'DOCUMENT_SHARE', label: 'Shares' },
  { value: 'PERMISSION_UPDATE', label: 'Permission Changes' },
  { value: 'ACCESS_REVOKE', label: 'Revocations' },
  { value: 'DOCUMENT_DELETE', label: 'Deletions' },
  { value: 'UNAUTHORIZED_ACCESS', label: 'Blocked Attempts' },
];

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [eventFilter, setEventFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<AuditChainVerification | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiListAuditLogs({
        eventType: eventFilter || undefined,
        limit: 150,
      });
      setLogs(data);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load audit logs.'));
    } finally {
      setLoading(false);
    }
  }, [eventFilter]);

  const runVerification = useCallback(async () => {
    setVerifying(true);
    setError(null);
    try {
      const result = await apiVerifyAuditChain();
      setVerification(result);
    } catch (err) {
      setError(extractApiError(err, 'Failed to verify hash chain.'));
    } finally {
      setVerifying(false);
    }
  }, []);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    void runVerification();
  }, [runVerification]);

  return (
    <AppLayout
      breadcrumb="Audit Logs"
      action={
        <button
          type="button"
          disabled={verifying}
          onClick={runVerification}
          className="tv-btn-primary"
        >
          <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          <span>{verifying ? 'Verifying Chain…' : 'Verify Hash Chain'}</span>
        </button>
      }
    >
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
            Tamper-Evident Audit Ledger
          </h1>
          <p className="mt-1 text-sm text-tv-muted">
            Append-only SHA-256 hash-chained log of authentication, sharing, access, revocation, and blocked requests.
          </p>
        </div>

        {error && <AlertBanner variant="error" message={error} onDismiss={() => setError(null)} />}

        {/* Cryptographic Verification Result */}
        {verification && (
          <section
            aria-label="Hash chain verification result"
            className={`rounded-xl border p-5 ${
              verification.valid
                ? 'border-[#22C55E]/35 bg-[#22C55E]/10'
                : 'border-[#EF4444]/40 bg-[#EF4444]/12'
            }`}
          >
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div className="flex items-start gap-3">
                {verification.valid ? (
                  <ShieldCheck
                    className="mt-0.5 h-5 w-5 shrink-0 text-[#22C55E]"
                    aria-hidden="true"
                  />
                ) : (
                  <ShieldAlert
                    className="mt-0.5 h-5 w-5 shrink-0 text-[#EF4444]"
                    aria-hidden="true"
                  />
                )}
                <div>
                  <h2
                    className={`text-sm font-semibold ${
                      verification.valid ? 'text-[#DCFCE7]' : 'text-[#FECACA]'
                    }`}
                  >
                    {verification.valid
                      ? 'Audit Hash Chain Verified — Zero Tampering Detected'
                      : 'Integrity Failure — Audit Chain Tampering Detected'}
                  </h2>
                  <p
                    className={`mt-0.5 text-xs ${
                      verification.valid ? 'text-[#86EFAC]' : 'text-[#FCA5A5]'
                    }`}
                  >
                    {verification.valid
                      ? `Recomputed SHA-256 hashes across ${verification.totalEvents} sequential events from GENESIS.`
                      : verification.reason || 'Hash mismatch detected.'}
                  </p>
                </div>
              </div>

              <div className="text-left font-mono text-xs text-[#CBD5E1] sm:text-right tabular-nums">
                <div>Latest hash: {truncateHash(verification.latestHash, 12, 8)}</div>
                <div className="mt-0.5 text-tv-muted">
                  Checked {formatDateTime(verification.checkedAt)}
                </div>
              </div>
            </div>
          </section>
        )}

        {/* Filter Controls */}
        <div className="flex flex-wrap items-center gap-2">
          {EVENT_FILTERS.map((opt) => (
            <button
              key={opt.value || 'all'}
              type="button"
              onClick={() => setEventFilter(opt.value)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                eventFilter === opt.value
                  ? 'border-[#8B5CF6] bg-[#8B5CF6]/20 text-white'
                  : 'border-tv-border bg-tv-card text-tv-muted hover:border-[#3B4C6B] hover:bg-tv-elevated hover:text-tv-text'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        {/* Ledger Table */}
        {loading ? (
          <div className="tv-card p-8 text-sm text-tv-muted">Loading audit events…</div>
        ) : logs.length === 0 ? (
          <EmptyState
            title="No audit events match this filter"
            description="Security-sensitive actions linked to your account or documents appear here automatically."
          />
        ) : (
          <div className="tv-card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-tv-border bg-tv-bg-secondary/70 text-xs font-medium text-tv-muted">
                <tr>
                  <th className="w-10 px-4 py-3" />
                  <th className="px-4 py-3">Seq</th>
                  <th className="px-4 py-3">Event</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Document / Recipient</th>
                  <th className="px-4 py-3">Current Hash</th>
                  <th className="px-4 py-3 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-tv-border/70">
                {logs.map((entry) => {
                  const isExpanded = expandedId === entry.id;
                  return (
                    <tr
                      key={entry.id}
                      className="align-top transition-colors hover:bg-tv-elevated/45"
                    >
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                          aria-label={isExpanded ? 'Collapse hash details' : 'Expand hash details'}
                          className="rounded p-1 text-tv-muted transition-colors hover:bg-tv-elevated hover:text-tv-text"
                        >
                          {isExpanded ? (
                            <ChevronDown className="h-4 w-4" />
                          ) : (
                            <ChevronRight className="h-4 w-4" />
                          )}
                        </button>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-tv-muted tabular-nums">
                        #{entry.sequence}
                      </td>
                      <td className="px-4 py-3">
                        <div
                          className={`font-medium ${
                            entry.eventType === 'UNAUTHORIZED_ACCESS' ||
                            entry.eventType === 'LOGIN_FAILURE'
                              ? 'text-[#F87171]'
                              : entry.eventType === 'ACCESS_REVOKE' ||
                                  entry.eventType === 'DOCUMENT_DELETE'
                                ? 'text-[#FBBF24]'
                                : 'text-tv-text'
                          }`}
                        >
                          {formatEventLabel(entry.eventType)}
                        </div>
                        {isExpanded && (
                          <div className="mt-3 space-y-1.5 rounded-lg border border-tv-border bg-[#0B1020] p-3 font-mono text-[11px] text-[#CBD5E1]">
                            <div>
                              <span className="text-tv-muted">Event ID:</span> {entry.id}
                            </div>
                            <div className="break-all">
                              <span className="text-tv-muted">Prev Hash:</span>{' '}
                              <span className="text-[#A78BFA]">{entry.previousHash}</span>
                            </div>
                            <div className="break-all">
                              <span className="text-tv-muted">Curr Hash:</span>{' '}
                              <span className="text-[#60A5FA]">{entry.currentHash}</span>
                            </div>
                            <div className="break-all">
                              <span className="text-tv-muted">Metadata:</span>{' '}
                              {JSON.stringify(entry.metadata)}
                            </div>
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs text-[#CBD5E1]">
                        {entry.actor ? entry.actor.email : 'Unauthenticated'}
                      </td>
                      <td className="px-4 py-3 text-xs text-[#CBD5E1]">
                        {entry.documentName && <div>{entry.documentName}</div>}
                        {entry.recipient && (
                          <div className="text-tv-muted">Recipient: {entry.recipient.email}</div>
                        )}
                        {!entry.documentName && !entry.recipient && (
                          <span className="text-[#64748B]">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-[#60A5FA]">
                        {truncateHash(entry.currentHash, 10, 6)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-tv-muted tabular-nums whitespace-nowrap">
                        {formatDateTime(entry.createdAt)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppLayout>
  );
}
