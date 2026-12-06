export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function formatShortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
  }).format(date);
}

export function truncateHash(hash: string, prefix = 12, suffix = 8): string {
  if (!hash || hash === 'GENESIS') return 'GENESIS';
  if (hash.length <= prefix + suffix + 3) return hash;
  return `${hash.slice(0, prefix)}…${hash.slice(-suffix)}`;
}

export function formatEventLabel(eventType: string): string {
  const labels: Record<string, string> = {
    USER_REGISTER: 'Account registered',
    LOGIN_SUCCESS: 'Sign in succeeded',
    LOGIN_FAILURE: 'Sign in failed',
    LOGOUT: 'Signed out',
    PROFILE_UPDATE: 'Profile updated',
    PASSWORD_CHANGE: 'Password changed',
    DOCUMENT_UPLOAD: 'Document uploaded',
    DOCUMENT_VIEW: 'Document viewed',
    DOCUMENT_DOWNLOAD: 'Document downloaded',
    DOCUMENT_SHARE: 'Document shared',
    PERMISSION_UPDATE: 'Permission updated',
    ACCESS_REVOKE: 'Access revoked',
    DOCUMENT_DELETE: 'Document deleted',
    UNAUTHORIZED_ACCESS: 'Unauthorized access blocked',
  };
  return labels[eventType] || eventType;
}

export function generateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}
