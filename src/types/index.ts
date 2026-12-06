export interface User {
  id: string;
  email: string;
  name: string;
  createdAt: string;
  updatedAt: string;
}

export type PermissionLevel = 'VIEW' | 'DOWNLOAD';
export type AccessRole = 'OWNER' | 'VIEW' | 'DOWNLOAD';

export interface DocumentItem {
  id: string;
  originalName: string;
  mimeType: string;
  extension: string;
  sizeBytes: number;
  sha256Checksum: string;
  description: string | null;
  createdAt: string;
  updatedAt: string;
  owner: {
    id: string;
    name: string;
    email: string;
  };
  accessRole: AccessRole;
  activeShareCount?: number;
}

export interface DocumentPermissionItem {
  id: string;
  documentId: string;
  permission: PermissionLevel;
  status: 'ACTIVE' | 'REVOKED';
  grantedAt: string;
  updatedAt: string;
  revokedAt: string | null;
  document: {
    id: string;
    originalName: string;
    mimeType: string;
    extension: string;
    sizeBytes: number;
    createdAt: string;
  };
  owner: {
    id: string;
    name: string;
    email: string;
  };
  recipient: {
    id: string;
    name: string;
    email: string;
  };
}

export interface DocumentDetailPermission {
  id: string;
  permission: PermissionLevel;
  grantedAt: string;
  updatedAt: string;
  revokedAt: string | null;
  recipient: {
    id: string;
    name: string;
    email: string;
  };
}

export interface AuditLogItem {
  id: string;
  sequence: number;
  eventType: string;
  actorId: string | null;
  actor: { id: string; name: string; email: string } | null;
  recipientId: string | null;
  recipient: { id: string; name: string; email: string } | null;
  documentId: string | null;
  documentName: string | null;
  metadata: Record<string, unknown>;
  previousHash: string;
  currentHash: string;
  createdAt: string;
}

export interface AuditChainVerification {
  valid: boolean;
  totalEvents: number;
  checkedAt: string;
  latestHash: string;
  firstInvalidSequence?: number;
  firstInvalidId?: string;
  reason?: string;
}

export interface DashboardStats {
  totalUploaded: number;
  sharedByMe: number;
  sharedWithMe: number;
  activeSessions: number;
}
