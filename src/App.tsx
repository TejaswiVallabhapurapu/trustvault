import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppPortalBackdrop } from './components/AppPortalBackdrop';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AuthProvider } from './hooks/useAuth';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { DashboardPage } from './pages/DashboardPage';
import { DocumentDetailsPage } from './pages/DocumentDetailsPage';
import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { ManagePermissionsPage } from './pages/ManagePermissionsPage';
import { MyDocumentsPage } from './pages/MyDocumentsPage';
import { ProfileSettingsPage } from './pages/ProfileSettingsPage';
import { RegisterPage } from './pages/RegisterPage';
import { SharedByMePage } from './pages/SharedByMePage';
import { SharedWithMePage } from './pages/SharedWithMePage';
import { UploadDocumentPage } from './pages/UploadDocumentPage';

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppPortalBackdrop />
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/login" element={<LoginPage />} />

          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <DashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/documents"
            element={
              <ProtectedRoute>
                <MyDocumentsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/upload"
            element={
              <ProtectedRoute>
                <UploadDocumentPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/shared-with-me"
            element={
              <ProtectedRoute>
                <SharedWithMePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/shared-by-me"
            element={
              <ProtectedRoute>
                <SharedByMePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/documents/:id"
            element={
              <ProtectedRoute>
                <DocumentDetailsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/documents/:id/permissions"
            element={
              <ProtectedRoute>
                <ManagePermissionsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/permissions"
            element={
              <ProtectedRoute>
                <ManagePermissionsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/audit-logs"
            element={
              <ProtectedRoute>
                <AuditLogsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <ProfileSettingsPage />
              </ProtectedRoute>
            }
          />

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
