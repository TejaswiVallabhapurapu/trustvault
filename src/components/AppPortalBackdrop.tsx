import { useLocation } from 'react-router-dom';
import { PortalFieldScene } from './landing/PortalFieldScene';

/**
 * Renders a single persistent instance of the Landing Page's WebGL PortalFieldScene
 * and readability scrim behind every non-landing route so that:
 * - LandingPage renders untouched on `/` with no duplicate WebGL context.
 * - All auth and authenticated pages share the exact same portal background seamlessly
 *   without recreating WebGL contexts across route transitions.
 */
export function AppPortalBackdrop() {
  const { pathname } = useLocation();

  if (pathname === '/') {
    return null;
  }

  return (
    <>
      <div className="tv-shared-portal-bg" aria-hidden="true">
        <PortalFieldScene />
      </div>
      <div className="tv-shared-portal-scrim" aria-hidden="true" />
    </>
  );
}
