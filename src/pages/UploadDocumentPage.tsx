import React, { useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { FileUp } from 'lucide-react';
import { AlertBanner } from '../components/AlertBanner';
import { AppLayout } from '../layouts/AppLayout';
import { apiUploadDocument, extractApiError } from '../services/api';
import { formatBytes, generateIdempotencyKey } from '../utils/format';

const ALLOWED_ACCEPT = '.pdf,.txt,.md,.csv,.json,.png,.jpg,.jpeg,.webp,.docx,.xlsx';
const MAX_SIZE_BYTES = 10 * 1024 * 1024;

export function UploadDocumentPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [description, setDescription] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [progress, setProgress] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [idempotencyKey, setIdempotencyKey] = useState<string>(generateIdempotencyKey);

  function pickFile(file: File | null) {
    setError(null);
    if (!file) return;
    if (file.size === 0) {
      setError('Selected file is empty.');
      return;
    }
    if (file.size > MAX_SIZE_BYTES) {
      setError('File exceeds the 10 MB maximum upload limit.');
      return;
    }
    setSelectedFile(file);
    setIdempotencyKey(generateIdempotencyKey());
  }

  function handleDrop(e: React.DragEvent) {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0] ?? null;
    pickFile(file);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (!selectedFile) {
      setError('Please select a file before uploading.');
      return;
    }

    setSubmitting(true);
    setProgress(0);
    try {
      const { document } = await apiUploadDocument(
        selectedFile,
        description,
        setProgress,
        idempotencyKey
      );
      navigate(`/documents/${document.id}`, { replace: true });
    } catch (err) {
      setError(extractApiError(err, 'Document upload failed.'));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AppLayout
      breadcrumb="Upload Document"
      action={
        <Link to="/documents" className="tv-btn-secondary">
          Back to Documents
        </Link>
      }
    >
      <div className="mx-auto max-w-2xl space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-tv-text">
            Upload Private Document
          </h1>
          <p className="mt-1 text-sm text-tv-muted">
            Files are validated by extension, MIME type, and binary signature, assigned a random UUID filename, and stored outside the public directory.
          </p>
        </div>

        {error && <AlertBanner variant="error" message={error} onDismiss={() => setError(null)} />}

        <form onSubmit={handleSubmit} className="tv-card space-y-6 p-6">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-12 text-center transition-all duration-150 ${
              dragActive
                ? 'border-[#8B5CF6] bg-[#8B5CF6]/10'
                : 'border-tv-border bg-tv-bg-secondary/70 hover:border-[#8B5CF6]/60 hover:bg-tv-bg-secondary'
            }`}
          >
            <FileUp className="h-8 w-8 text-[#8B5CF6]" aria-hidden="true" />
            {selectedFile ? (
              <div className="mt-3">
                <p className="text-sm font-semibold text-tv-text">{selectedFile.name}</p>
                <p className="mt-1 font-mono text-xs text-[#60A5FA] tabular-nums">
                  {formatBytes(selectedFile.size)} · {selectedFile.type || 'Detected on server'}
                </p>
                <p className="mt-2 text-xs text-tv-muted underline underline-offset-4">
                  Click or drop another file to replace
                </p>
              </div>
            ) : (
              <div className="mt-3">
                <p className="text-sm font-medium text-tv-text">
                  Drop a file here, or click to browse
                </p>
                <p className="mt-1.5 text-xs text-tv-muted">
                  Supported: PDF, TXT, MD, CSV, JSON, PNG, JPG, WEBP, DOCX, XLSX · Max 10 MB
                </p>
              </div>
            )}

            <input
              ref={fileInputRef}
              type="file"
              accept={ALLOWED_ACCEPT}
              onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
              className="hidden"
            />
          </div>

          <div>
            <label htmlFor="doc-desc" className="block text-sm font-medium text-[#CBD5E1]">
              Description (optional)
            </label>
            <textarea
              id="doc-desc"
              rows={3}
              maxLength={500}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Add context for yourself or authorized recipients (e.g., Q4 compliance checklist)"
              className="tv-input mt-1.5"
            />
            <p className="mt-1 text-right font-mono text-xs text-tv-muted tabular-nums">
              {description.length}/500
            </p>
          </div>

          {submitting && (
            <div className="space-y-1.5">
              <div className="flex justify-between text-xs text-tv-muted">
                <span>Uploading and computing SHA-256 checksum…</span>
                <span className="font-mono text-tv-text tabular-nums">{progress}%</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-tv-bg-secondary">
                <div
                  className="h-full bg-gradient-to-r from-[#8B5CF6] to-[#3B82F6] transition-all duration-150"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-tv-border pt-4">
            <Link to="/documents" className="tv-btn-secondary">
              Cancel
            </Link>
            <button
              type="submit"
              disabled={!selectedFile || submitting}
              className="tv-btn-primary px-5"
            >
              {submitting ? 'Uploading…' : 'Upload to Vault'}
            </button>
          </div>
        </form>
      </div>
    </AppLayout>
  );
}
