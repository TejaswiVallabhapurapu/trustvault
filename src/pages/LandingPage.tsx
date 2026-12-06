import { Link, useNavigate } from 'react-router-dom';
import { ArrowDown, Shield } from 'lucide-react';
import { AnimatedAuthButton } from '../components/AnimatedAuthButton';
import { PortalFieldScene } from '../components/landing/PortalFieldScene';
import { useAuth } from '../hooks/useAuth';
import './LandingPage.css';

const SECURITY_PILLARS = [
  {
    index: '01',
    title: 'Controlled Sharing',
    description:
      'Share privately stored files exclusively with registered recipients under explicit VIEW or DOWNLOAD permissions.',
  },
  {
    index: '02',
    title: 'Immediate Revocation',
    description:
      'Every request checks live SQLite permission records—revoked recipients are blocked on the very next server call.',
  },
  {
    index: '03',
    title: 'Verified Activity Records',
    description:
      'Uploads, views, downloads, permission changes, and blocked attempts are linked in a tamper-evident SHA-256 audit log.',
  },
];

export function LandingPage() {
  const { user } = useAuth();
  const navigate = useNavigate();

  function handleOpenVault() {
    navigate(user ? '/dashboard' : '/register');
  }

  return (
    <div className="tv-portal-page">
      {/* Full-Viewport Edge-to-Edge ThreeUI PortalFieldCollection Background */}
      <div className="tv-portal-bg">
        <PortalFieldScene />
      </div>

      {/* Subtle Readability Scrim (pointer-events: none so pointer-reactive lighting works everywhere) */}
      <div className="tv-portal-scrim" aria-hidden="true" />

      {/* Minimal Layered Content Shell */}
      <div className="tv-portal-shell">
        {/* Top Navigation */}
        <header className="tv-portal-header">
          <div className="tv-portal-header-inner">
            <Link to="/" className="tv-portal-brand">
              <span className="tv-portal-brand-mark">
                <Shield className="h-[18px] w-[18px]" aria-hidden="true" />
              </span>
              <span className="tv-portal-brand-name">TrustVault</span>
            </Link>

            <div className="tv-portal-nav-actions">
              {user ? (
                <Link
                  to="/dashboard"
                  className="tv-portal-nav-btn tv-portal-nav-btn--signup"
                >
                  Dashboard
                </Link>
              ) : (
                <>
                  <Link
                    to="/login"
                    className="tv-portal-nav-btn tv-portal-nav-btn--signin"
                  >
                    Sign In
                  </Link>
                  <Link
                    to="/register"
                    className="tv-portal-nav-btn tv-portal-nav-btn--signup"
                  >
                    Sign Up
                  </Link>
                </>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1">
          {/* Main Full-Screen Hero Section */}
          <section className="tv-portal-hero" aria-label="TrustVault hero">
            <div className="tv-portal-hero-inner">
              <p className="tv-portal-kicker">
                Private Document Exchange · Server-Enforced Access
              </p>

              <h1 className="tv-portal-heading">
                YOUR DOCUMENTS. YOUR CONTROL.
              </h1>

              <p className="tv-portal-description">
                Securely store, share, and manage your important documents with complete control over access.
              </p>

              <div className="tv-portal-cta-row">
                <AnimatedAuthButton
                  label="OPEN VAULT"
                  size="compact"
                  emphasis="primary"
                  onClick={handleOpenVault}
                />
                <a href="#verified-trust" className="tv-portal-secondary-btn">
                  <span>LEARN MORE</span>
                  <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                </a>
              </div>
            </div>
          </section>

          {/* Minimal Security Message Below Hero */}
          <section
            id="verified-trust"
            className="tv-portal-trust-section"
            aria-label="TrustVault security overview"
          >
            <div className="tv-portal-trust-inner">
              <div className="tv-portal-trust-divider" aria-hidden="true" />

              <h2 className="tv-portal-trust-heading">
                IMMEDIATE REVOCATION. VERIFIED TRUST.
              </h2>

              <p className="tv-portal-trust-copy">
                Keep your sensitive documents private with controlled sharing, permission management, and transparent activity records.
              </p>

              <div className="tv-portal-pillars">
                {SECURITY_PILLARS.map((item) => (
                  <div key={item.index}>
                    <p className="tv-portal-pillar-index">{item.index}</p>
                    <h3 className="tv-portal-pillar-title">{item.title}</h3>
                    <p className="tv-portal-pillar-text">{item.description}</p>
                  </div>
                ))}
              </div>
            </div>
          </section>
        </main>

        {/* Minimal Transparent Footer */}
        <footer className="tv-portal-footer">
          <div className="tv-portal-footer-inner">
            <div className="flex items-center gap-2 text-[#E2E8F0]">
              <Shield className="h-4 w-4 text-[#34D399]" aria-hidden="true" />
              <span>TrustVault — Secure Document Sharing System</span>
            </div>

            <div className="tv-portal-footer-links">
              {user ? (
                <Link to="/dashboard" className="tv-portal-footer-link">
                  Open Vault
                </Link>
              ) : (
                <>
                  <Link to="/login" className="tv-portal-footer-link">
                    Sign In
                  </Link>
                  <Link to="/register" className="tv-portal-footer-link">
                    Sign Up
                  </Link>
                </>
              )}
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
