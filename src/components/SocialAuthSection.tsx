import { useState } from 'react';

type SocialProvider = 'Google' | 'GitHub' | 'X';

function GoogleIcon() {
  return (
    <svg
      className="tv-social-icon"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M21.35 12.23c0-.68-.06-1.34-.18-1.97H12v3.73h5.24a4.48 4.48 0 0 1-1.94 2.94v2.44h3.14c1.84-1.69 2.91-4.18 2.91-7.14Z"
        fill="currentColor"
      />
      <path
        d="M12 21.75c2.63 0 4.84-.87 6.45-2.38l-3.14-2.44c-.87.58-1.99.93-3.31.93-2.55 0-4.7-1.72-5.47-4.03H3.29v2.52A9.74 9.74 0 0 0 12 21.75Z"
        fill="currentColor"
        fillOpacity="0.88"
      />
      <path
        d="M6.53 13.83a5.86 5.86 0 0 1 0-3.66V7.65H3.29a9.75 9.75 0 0 0 0 8.7l3.24-2.52Z"
        fill="currentColor"
        fillOpacity="0.76"
      />
      <path
        d="M12 6.14c1.43 0 2.71.49 3.72 1.46l2.79-2.79C16.83 3.24 14.63 2.25 12 2.25A9.74 9.74 0 0 0 3.29 7.65l3.24 2.52c.77-2.31 2.92-4.03 5.47-4.03Z"
        fill="currentColor"
        fillOpacity="0.92"
      />
    </svg>
  );
}

function GitHubIcon() {
  return (
    <svg
      className="tv-social-icon"
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
    >
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2Z"
      />
    </svg>
  );
}

function XIcon() {
  return (
    <svg
      className="tv-social-icon"
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
    >
      <path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231 5.45-6.231Zm-1.161 17.52h1.833L7.084 4.126H5.117L17.083 19.77Z" />
    </svg>
  );
}

const PROVIDERS: Array<{ id: SocialProvider; label: string; icon: () => React.JSX.Element }> = [
  { id: 'Google', label: 'Google', icon: GoogleIcon },
  { id: 'GitHub', label: 'GitHub', icon: GitHubIcon },
  { id: 'X', label: 'X', icon: XIcon },
];

export function SocialAuthSection() {
  const [selectedProvider, setSelectedProvider] = useState<SocialProvider | null>(null);

  return (
    <div className="tv-social-section">
      <div className="tv-social-divider" role="separator" aria-label="Or continue with">
        <span className="tv-social-divider-line" aria-hidden="true" />
        <span className="tv-social-divider-text">OR CONTINUE WITH</span>
        <span className="tv-social-divider-line" aria-hidden="true" />
      </div>

      <div className="tv-social-grid">
        {PROVIDERS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setSelectedProvider(id)}
            aria-describedby="tv-oauth-config-hint"
            className="tv-social-btn"
          >
            <Icon />
            <span className="tv-social-btn-label">{label}</span>
          </button>
        ))}
      </div>

      {selectedProvider ? (
        <div className="tv-dossier-info-note mt-3" role="status">
          <span>
            {selectedProvider} OAuth is not configured on this local TrustVault instance. Add provider OAuth credentials in the backend or continue with your email and password above.
          </span>
          <button
            type="button"
            onClick={() => setSelectedProvider(null)}
            className="tv-dossier-info-close"
            aria-label="Dismiss OAuth notice"
          >
            Dismiss
          </button>
        </div>
      ) : (
        <p id="tv-oauth-config-hint" className="tv-social-hint">
          OAuth providers require backend configuration on this local instance.
        </p>
      )}
    </div>
  );
}
