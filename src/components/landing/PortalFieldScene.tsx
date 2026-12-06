import { memo } from 'react';
import { PortalFieldCollection } from '@designcodeio/threeui';
import '@designcodeio/threeui/style.css';

export const PortalFieldScene = memo(function PortalFieldScene() {
  return (
    <div className="shader-frame" aria-label="Interactive TrustVault portal visual">
      <PortalFieldCollection
        speed={1.00}
        size={1.00}
        length={1.00}
        density={1.00}
        opacity={1.00}
        hue={0}
        saturation={1.00}
        brightness={1.00}
      />
    </div>
  );
});
