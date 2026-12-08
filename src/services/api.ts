import axios, { AxiosError } from 'axios';
import type {
  AuditChainVerification,
  AuditLogItem,
  DashboardStats,
  DocumentDetailPermission,
  DocumentItem,
  DocumentPermissionItem,
  PermissionLevel,
  User,
} from '../types';
import { generateIdempotencyKey } from '../utils/format';

// Kept strictly in React/JS memory — never written to localStorage or sessionStorage
let inMemoryCsrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export type SessionExpiredHandler = (info: { code: string; url?: string }) => void;

let onSessionExpiredHandler: SessionExpiredHandler | null = null;

export function registerSessionExpiredHandler(
  handler: SessionExpiredHandler | null
): () => void {
  onSessionExpiredHandler = handler;
  return () => {
    if (onSessionExpiredHandler === handler) {
      onSessionExpiredHandler = null;
    }
  };
}

const AUTH_EXEMPT_PATH_RE = /(?:^|\/)auth\/(?:login|register)(?:[/?#]|$)/i;
const SESSION_INVALID_CODES = new Set(['SESSION_EXPIRED', 'UNAUTHENTICATED']);

export function isSessionInvalidationResponse(
  status?: number,
  code?: string,
  url?: string
): boolean {
  if (status !== 401) {
    return false;
  }
  if (!code || !SESSION_INVALID_CODES.has(code)) {
    return false;
  }
  if (url && AUTH_EXEMPT_PATH_RE.test(url)) {
    return false;
  }
  return true;
}

export const apiClient = axios.create({
  baseURL: '/api',
  withCredentials: true,
  headers: {
    'X-Requested-With': 'XMLHttpRequest',
  },
});

apiClient.interceptors.request.use((config) => {
  const method = (config.method || 'get').toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && inMemoryCsrfToken) {
    config.headers.set('X-CSRF-Token', inMemoryCsrfToken);
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    if (axios.isAxiosError(error)) {
      const axiosErr = error as AxiosError<{ error?: string; code?: string }>;
      const status = axiosErr.response?.status;
      const code = axiosErr.response?.data?.code;
      const requestUrl = axiosErr.config?.url;

      if (isSessionInvalidationResponse(status, code, requestUrl)) {
        setCsrfToken(null);
        if (onSessionExpiredHandler && code) {
          onSessionExpiredHandler({ code, url: requestUrl });
        }
      }
    }
    return Promise.reject(error);
  }
);

export function extractApiError(error: unknown, fallback = 'Request failed. Please try again.'): string {
  if (axios.isAxiosError(error)) {
    const axiosErr = error as AxiosError<{ error?: string }>;
    if (axiosErr.response?.data?.error) {
      return axiosErr.response.data.error;
    }
    if (axiosErr.response?.status === 401) {
      return 'Your session has expired. Please sign in again.';
    }
    if (axiosErr.response?.status === 403) {
      return 'You do not have permission to perform this action.';
    }
    if (axiosErr.response?.status === 404) {
      return 'The requested resource was not found or access has been revoked.';
    }
  }
  if (error instanceof Error && error.message) {
    return error.message;
  }
  return fallback;
}

// --- Auth API ---

export async function apiRegister(payload: { name: string; email: string; password: string }) {
  const res = await apiClient.post<{ user: User; csrfToken: string }>('/auth/register', payload);
  setCsrfToken(res.data.csrfToken);
  return res.data;
}

export async function apiLogin(payload: { email: string; password: string }) {
  const res = await apiClient.post<{ user: User; csrfToken: string }>('/auth/login', payload);
  setCsrfToken(res.data.csrfToken);
  return res.data;
}

export async function apiLogout() {
  await apiClient.post('/auth/logout');
  setCsrfToken(null);
}

export async function apiGetMe() {
  const res = await apiClient.get<{
    user: User;
    csrfToken: string;
    sessionExpiresAt: string;
  }>('/auth/me');
  setCsrfToken(res.data.csrfToken);
  return res.data;
}

export async function apiUpdateProfile(name: string) {
  const res = await apiClient.patch<{ user: User }>('/auth/profile', { name });
  return res.data;
}

export async function apiChangePassword(payload: {
  currentPassword: string;
  newPassword: string;
}) {
  const res = await apiClient.post<{
    updated: boolean;
    csrfToken?: string;
    sessionExpiresAt?: string;
  }>('/auth/change-password', payload);
  if (res.data.csrfToken) {
    setCsrfToken(res.data.csrfToken);
  }
  return res.data;
}

export async function apiGetDashboard() {
  const res = await apiClient.get<{
    stats: DashboardStats;
    recentActivity: AuditLogItem[];
  }>('/auth/dashboard');
  return res.data;
}

// --- Documents API ---

export async function apiUploadDocument(
  file: File,
  description: string,
  onProgress?: (percent: number) => void,
  idempotencyKey = generateIdempotencyKey()
) {
  const formData = new FormData();
  formData.append('file', file);
  if (description.trim()) {
    formData.append('description', description.trim());
  }

  const res = await apiClient.post<{ document: DocumentItem }>('/documents', formData, {
    headers: {
      'Idempotency-Key': idempotencyKey,
    },
    onUploadProgress: (evt) => {
      if (onProgress && evt.total) {
        onProgress(Math.round((evt.loaded / evt.total) * 100));
      }
    },
  });
  return res.data;
}

export async function apiListMyDocuments() {
  const res = await apiClient.get<{ documents: DocumentItem[] }>('/documents');
  return res.data.documents;
}

export async function apiGetDocumentDetails(id: string) {
  const res = await apiClient.get<{
    document: DocumentItem;
    permissions?: DocumentDetailPermission[];
  }>(`/documents/${id}`);
  return res.data;
}

export async function apiFetchDocumentViewBlob(id: string) {
  const res = await apiClient.get<Blob>(`/documents/${id}/view`, {
    responseType: 'blob',
  });
  return {
    blob: res.data,
    contentType: (res.headers['content-type'] as string) || res.data.type || 'application/octet-stream',
  };
}

export async function apiDownloadDocument(id: string, fallbackName: string) {
  const res = await apiClient.get<Blob>(`/documents/${id}/download`, {
    responseType: 'blob',
  });
  const blobUrl = URL.createObjectURL(res.data);
  const link = document.createElement('a');
  link.href = blobUrl;
  link.download = fallbackName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(blobUrl), 5000);
}

export async function apiDeleteDocument(id: string, idempotencyKey = generateIdempotencyKey()) {
  const res = await apiClient.delete<{ deleted: boolean; documentId: string }>(`/documents/${id}`, {
    headers: { 'Idempotency-Key': idempotencyKey },
  });
  return res.data;
}

// --- Sharing & Permissions API ---

export async function apiShareDocument(
  documentId: string,
  payload: { recipientEmail: string; permission: PermissionLevel },
  idempotencyKey = generateIdempotencyKey()
) {
  const res = await apiClient.post<{ permission: DocumentPermissionItem }>(
    `/documents/${documentId}/share`,
    payload,
    { headers: { 'Idempotency-Key': idempotencyKey } }
  );
  return res.data;
}

export async function apiListSharedWithMe() {
  const res = await apiClient.get<{ shares: DocumentPermissionItem[] }>('/documents/shared-with-me');
  return res.data.shares;
}

export async function apiListSharedByMe() {
  const res = await apiClient.get<{ shares: DocumentPermissionItem[] }>('/documents/shared-by-me');
  return res.data.shares;
}

export async function apiListDocumentPermissions(documentId: string) {
  const res = await apiClient.get<{ permissions: DocumentPermissionItem[] }>(
    `/documents/${documentId}/permissions`
  );
  return res.data.permissions;
}

export async function apiUpdatePermission(
  permissionId: string,
  permission: PermissionLevel,
  idempotencyKey = generateIdempotencyKey()
) {
  const res = await apiClient.patch<{ permission: DocumentPermissionItem }>(
    `/permissions/${permissionId}`,
    { permission },
    { headers: { 'Idempotency-Key': idempotencyKey } }
  );
  return res.data;
}

export async function apiRevokePermission(
  permissionId: string,
  idempotencyKey = generateIdempotencyKey()
) {
  const res = await apiClient.delete<{ revoked: boolean; permission: DocumentPermissionItem }>(
    `/permissions/${permissionId}`,
    { headers: { 'Idempotency-Key': idempotencyKey } }
  );
  return res.data;
}

// --- Audit Logs API ---

export async function apiListAuditLogs(params?: {
  eventType?: string;
  documentId?: string;
  limit?: number;
}) {
  const res = await apiClient.get<{ logs: AuditLogItem[] }>('/audit-logs', { params });
  return res.data.logs;
}

export async function apiVerifyAuditChain() {
  const res = await apiClient.get<{ verification: AuditChainVerification }>('/audit-logs/verify');
  return res.data.verification;
}
