import { describe, expect, it, vi } from 'vitest';
import { buildProtectedRedirectState } from '../../src/components/ProtectedRoute.js';
import { authenticateAndVerifySession } from '../../src/hooks/useAuth.js';
import { resolvePostLoginRedirect } from '../../src/pages/LoginPage.js';
import {
  NON_OWNER_PERMISSION_NOTICE,
  resolveManagedDocumentTarget,
} from '../../src/pages/ManagePermissionsPage.js';
import { isSessionInvalidationResponse } from '../../src/services/api.js';
import type { User } from '../../src/types/index.js';

const ACCOUNT_A_DOC_ID = '8a004ec1-bfd0-480f-a11c-b23b8168a5bb';
const ACCOUNT_B_DOC_ID = '11111111-2222-4333-8444-555555555555';

const accountBUser: User = {
  id: 'cd68f558-70f0-42e2-afd5-fe99d303635a',
  email: 'accountb@example.com',
  name: 'Account B',
  createdAt: '2026-12-08T00:00:00.000Z',
  updatedAt: '2026-12-08T00:00:00.000Z',
};

describe('Frontend Logout Redirect & Permission-Ledger Ownership Regression Suite', () => {
  it('1–3. Account A logging out from /documents/:id/permissions clears redirect state so Account B lands on /dashboard', async () => {
    const accountAPath = `/documents/${ACCOUNT_A_DOC_ID}/permissions`;

    // Step 1: Account A clicks Sign Out while on a document-specific permissions URL.
    // ProtectedRoute observes didExplicitLogout=true and emits { loggedOut: true } without `from`.
    const redirectStateFromProtectedRoute = buildProtectedRedirectState(accountAPath, true);
    expect(redirectStateFromProtectedRoute).toEqual({ loggedOut: true });
    expect(redirectStateFromProtectedRoute.from).toBeUndefined();

    // Even if a stale `from` were somehow present alongside `loggedOut: true`,
    // explicit logout ALWAYS takes precedence.
    expect(
      resolvePostLoginRedirect({
        from: accountAPath,
        loggedOut: true,
      })
    ).toBe('/dashboard');

    // Step 2: Account B authenticates in the same browser tab/session.
    let activeUser: User | null = null;
    let expiresAt: string | null = null;
    const clearCsrfToken = vi.fn();

    await authenticateAndVerifySession(
      async () => ({ user: accountBUser, csrfToken: 'csrf-b' }),
      async () => ({
        user: accountBUser,
        sessionExpiresAt: '2026-12-09T00:00:00.000Z',
      }),
      {
        setUser: (u) => {
          activeUser = u;
        },
        setSessionExpiresAt: (exp) => {
          expiresAt = exp;
        },
        clearCsrfToken,
      }
    );

    expect(activeUser).toEqual(accountBUser);
    expect(expiresAt).toBe('2026-12-09T00:00:00.000Z');
    expect(clearCsrfToken).not.toHaveBeenCalled();

    // Step 3: Account B is redirected to /dashboard, never Account A's previous URL.
    const postLoginTarget = resolvePostLoginRedirect(redirectStateFromProtectedRoute);
    expect(postLoginTarget).toBe('/dashboard');
    expect(postLoginTarget).not.toContain(ACCOUNT_A_DOC_ID);
  });

  it('4. ManagePermissionsPage never requests permissions for a document not owned by the current user', async () => {
    const fetchOwnedDocs = vi.fn(async () => [] as Array<{ id: string }>);
    const fetchPermissions = vi.fn(async (_docId: string) => []);
    const navigateToOverview = vi.fn();

    // Simulate ManagePermissionsPage mount on Account A's document URL while signed in as Account B
    const ownedDocs = await fetchOwnedDocs();
    const resolution = resolveManagedDocumentTarget(ownedDocs, ACCOUNT_A_DOC_ID);

    expect(fetchOwnedDocs).toHaveBeenCalledTimes(1);
    expect(resolution.shouldRedirectToOverview).toBe(true);
    expect(resolution.shouldFetchPermissions).toBe(false);
    expect(resolution.selectedDocId).toBe('');
    expect(resolution.nonOwnerRouteNotice).toBe(NON_OWNER_PERMISSION_NOTICE);

    if (resolution.shouldRedirectToOverview) {
      navigateToOverview('/permissions', {
        replace: true,
        state: { ownershipNotice: resolution.nonOwnerRouteNotice },
      });
    } else if (resolution.shouldFetchPermissions && resolution.selectedDocId) {
      await fetchPermissions(resolution.selectedDocId);
    }

    // Critical guarantee: apiListDocumentPermissions was NEVER called for Account A's document
    expect(fetchPermissions).not.toHaveBeenCalled();
    expect(navigateToOverview).toHaveBeenCalledWith('/permissions', {
      replace: true,
      state: { ownershipNotice: NON_OWNER_PERMISSION_NOTICE },
    });

    // Also verify when Account B owns a different document: still redirects and never queries Account A's doc
    const resolutionWithOtherDoc = resolveManagedDocumentTarget(
      [{ id: ACCOUNT_B_DOC_ID }],
      ACCOUNT_A_DOC_ID
    );
    expect(resolutionWithOtherDoc.shouldRedirectToOverview).toBe(true);
    expect(resolutionWithOtherDoc.selectedDocId).toBe(ACCOUNT_B_DOC_ID);
    expect(resolutionWithOtherDoc.selectedDocId).not.toBe(ACCOUNT_A_DOC_ID);
    expect(resolutionWithOtherDoc.nonOwnerRouteNotice).toBe(NON_OWNER_PERMISSION_NOTICE);
  });

  it('5. Document owner can still open their own Permission Ledger via /documents/:id/permissions or /permissions', async () => {
    const fetchOwnedDocs = vi.fn(async () => [{ id: ACCOUNT_A_DOC_ID }]);
    const fetchPermissions = vi.fn(async (docId: string) => [{ id: 'perm-1', documentId: docId }]);

    // Direct owner navigation to /documents/:id/permissions
    const ownedDocs = await fetchOwnedDocs();
    const directResolution = resolveManagedDocumentTarget(ownedDocs, ACCOUNT_A_DOC_ID);
    expect(directResolution).toEqual({
      selectedDocId: ACCOUNT_A_DOC_ID,
      shouldFetchPermissions: true,
      nonOwnerRouteNotice: null,
      shouldRedirectToOverview: false,
    });

    if (!directResolution.shouldRedirectToOverview && directResolution.shouldFetchPermissions) {
      await fetchPermissions(directResolution.selectedDocId);
    }
    expect(fetchPermissions).toHaveBeenCalledTimes(1);
    expect(fetchPermissions).toHaveBeenCalledWith(ACCOUNT_A_DOC_ID);

    // Overview navigation to /permissions selects the owner's first document
    const overviewResolution = resolveManagedDocumentTarget(ownedDocs, undefined);
    expect(overviewResolution).toEqual({
      selectedDocId: ACCOUNT_A_DOC_ID,
      shouldFetchPermissions: true,
      nonOwnerRouteNotice: null,
      shouldRedirectToOverview: false,
    });

    // Empty state when user owns no documents on /permissions
    const emptyResolution = resolveManagedDocumentTarget([], undefined);
    expect(emptyResolution).toEqual({
      selectedDocId: '',
      shouldFetchPermissions: false,
      nonOwnerRouteNotice: null,
      shouldRedirectToOverview: false,
    });
  });

  it('6. Normal login and legitimate unauthenticated protected-route redirects continue working safely', () => {
    // Direct visit to /login without state -> /dashboard
    expect(resolvePostLoginRedirect(null)).toBe('/dashboard');
    expect(resolvePostLoginRedirect(undefined)).toBe('/dashboard');
    expect(resolvePostLoginRedirect({})).toBe('/dashboard');

    // Legitimate unauthenticated navigation to /shared-with-me -> preserved after login
    const unauthState = buildProtectedRedirectState('/shared-with-me', false);
    expect(unauthState).toEqual({ from: '/shared-with-me' });
    expect(resolvePostLoginRedirect(unauthState)).toBe('/shared-with-me');

    // Reject open-redirect / auth-loop targets
    expect(resolvePostLoginRedirect({ from: '//evil.example.com/phish' })).toBe('/dashboard');
    expect(resolvePostLoginRedirect({ from: 'https://evil.example.com' })).toBe('/dashboard');
    expect(resolvePostLoginRedirect({ from: '/login' })).toBe('/dashboard');
    expect(resolvePostLoginRedirect({ from: '/register' })).toBe('/dashboard');
  });

  it('7. Existing session-expiration detection and redirect behaviour remain intact', () => {
    // Axios 401 session invalidation checks remain unchanged
    expect(isSessionInvalidationResponse(401, 'SESSION_EXPIRED', '/documents')).toBe(true);
    expect(isSessionInvalidationResponse(401, 'UNAUTHENTICATED', '/auth/dashboard')).toBe(true);
    expect(isSessionInvalidationResponse(401, 'SESSION_EXPIRED', '/auth/login')).toBe(false);
    expect(isSessionInvalidationResponse(401, 'UNAUTHENTICATED', '/auth/register')).toBe(false);
    expect(isSessionInvalidationResponse(403, 'INVALID_CSRF_TOKEN', '/documents')).toBe(false);

    // Session expiration clears auth state with didExplicitLogout=false, preserving route state
    const expiredRedirectState = buildProtectedRedirectState('/documents', false);
    expect(expiredRedirectState).toEqual({ from: '/documents' });
    expect(resolvePostLoginRedirect(expiredRedirectState)).toBe('/documents');
  });
});
