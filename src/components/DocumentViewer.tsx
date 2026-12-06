import { useEffect, useState } from 'react';
import { Eye, FileText, RefreshCw } from 'lucide-react';
import { apiFetchDocumentViewBlob, extractApiError } from '../services/api';
import { AlertBanner } from './AlertBanner';

interface DocumentViewerProps {
  documentId: string;
  originalName: string;
  mimeType: string;
  accessRole: 'OWNER' | 'VIEW' | 'DOWNLOAD';
}

export function DocumentViewer({
  documentId,
  originalName,
  mimeType,
  accessRole,
}: DocumentViewerProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [textContent, setTextContent] = useState<string | null>(null);
  const [resolvedMime, setResolvedMime] = useState<string>(mimeType);
  const [reloadCounter, setReloadCounter] = useState(0);

  useEffect(() => {
    let active = true;
    let createdUrl: string | null = null;

    async function loadPreview() {
      setLoading(true);
      setError(null);
      setTextContent(null);
      setBlobUrl(null);

      try {
        const { blob, contentType } = await apiFetchDocumentViewBlob(documentId);
        if (!active) return;

        const cleanMime = contentType.split(';')[0].trim().toLowerCase();
        setResolvedMime(cleanMime);

        if (cleanMime.startsWith('text/') || cleanMime === 'application/json') {
          const text = await blob.text();
          if (!active) return;
          setTextContent(text);
        } else if (cleanMime.startsWith('image/') || cleanMime === 'application/pdf') {
          createdUrl = URL.createObjectURL(blob);
          setBlobUrl(createdUrl);
        }
      } catch (err) {
        if (!active) return;
        setError(extractApiError(err, 'Unable to load document preview.'));
      } finally {
        if (active) setLoading(false);
      }
    }

    void loadPreview();

    return () => {
      active = false;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [documentId, reloadCounter]);

  return (
    <section className="tv-card overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-tv-border bg-tv-bg-secondary/50 px-5 py-3.5">
        <div className="flex items-center gap-2 text-sm font-medium text-tv-text">
          <Eye className="h-4 w-4 text-[#8B5CF6]" aria-hidden="true" />
          <span>Authenticated Inline Viewer</span>
          <span className="text-[#475569]" aria-hidden="true">·</span>
          <span className="text-xs font-normal text-tv-muted">
            {accessRole === 'VIEW'
              ? 'View-only access (server blocks downloads)'
              : 'Live database permission checked on every load'}
          </span>
        </div>
        <button
          type="button"
          onClick={() => setReloadCounter((n) => n + 1)}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-md border border-tv-border bg-tv-elevated px-3 py-1.5 text-xs font-medium text-tv-text transition-colors hover:border-[#3B4C6B] hover:bg-[#253349] disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Reload from server
        </button>
      </div>

      <div className="p-5">
        {loading && (
          <div className="flex h-72 items-center justify-center rounded-lg border border-tv-border bg-tv-bg-secondary text-sm text-tv-muted">
            Validating permission and streaming document…
          </div>
        )}

        {!loading && error && <AlertBanner variant="error" message={error} />}

        {!loading && !error && textContent !== null && (
          <pre className="max-h-[540px] overflow-auto rounded-lg border border-tv-border bg-[#0B1020] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0] whitespace-pre-wrap break-words">
            {textContent}
          </pre>
        )}

        {!loading && !error && blobUrl && resolvedMime.startsWith('image/') && (
          <div className="flex justify-center rounded-lg border border-tv-border bg-[#0B1020] p-4">
            <img
              src={blobUrl}
              alt={`Preview of ${originalName}`}
              className="max-h-[540px] max-w-full rounded object-contain"
              onContextMenu={accessRole === 'VIEW' ? (e) => e.preventDefault() : undefined}
            />
          </div>
        )}

        {!loading && !error && blobUrl && resolvedMime === 'application/pdf' && (
          <iframe
            title={`PDF preview of ${originalName}`}
            src={`${blobUrl}#toolbar=${accessRole === 'VIEW' ? '0' : '1'}`}
            className="h-[560px] w-full rounded-lg border border-tv-border bg-[#0B1020]"
          />
        )}

        {!loading && !error && textContent === null && !blobUrl && (
          <div className="flex flex-col items-center justify-center rounded-lg border border-tv-border bg-tv-bg-secondary px-6 py-12 text-center">
            <FileText className="h-7 w-7 text-[#8B5CF6]" aria-hidden="true" />
            <p className="mt-3 text-sm font-medium text-tv-text">
              Inline browser preview is not available for {resolvedMime}
            </p>
            <p className="mt-1 max-w-md text-xs text-tv-muted">
              The document was verified and streamed from the server. Use Download if your access level includes DOWNLOAD permission.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}
