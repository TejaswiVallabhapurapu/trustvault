import React, { useEffect, useRef, useState } from 'react';
import './AnimatedAuthButton.css';

export interface AnimatedAuthButtonProps {
  label: string;
  loadingLabel?: string;
  onClick?: (event: React.MouseEvent<HTMLButtonElement>) => void;
  type?: 'button' | 'submit' | 'reset';
  disabled?: boolean;
  loading?: boolean;
  size?: 'default' | 'compact' | 'sm';
  emphasis?: 'primary' | 'secondary';
  className?: string;
}

export function AnimatedAuthButton({
  label,
  loadingLabel,
  onClick,
  type = 'button',
  disabled = false,
  loading = false,
  size = 'default',
  emphasis = 'primary',
  className = '',
}: AnimatedAuthButtonProps) {
  const [isPressed, setIsPressed] = useState(false);
  const [isInteracting, setIsInteracting] = useState(false);
  const burstTimerRef = useRef<number | null>(null);

  const isDisabled = disabled || loading;

  useEffect(() => {
    return () => {
      if (burstTimerRef.current !== null) {
        window.clearTimeout(burstTimerRef.current);
      }
    };
  }, []);

  function triggerInteractionBurst() {
    setIsInteracting(true);
    if (burstTimerRef.current !== null) {
      window.clearTimeout(burstTimerRef.current);
    }
    burstTimerRef.current = window.setTimeout(() => {
      setIsInteracting(false);
      burstTimerRef.current = null;
    }, 650);
  }

  function handleClick(event: React.MouseEvent<HTMLButtonElement>) {
    if (isDisabled) {
      event.preventDefault();
      return;
    }
    triggerInteractionBurst();
    onClick?.(event);
  }

  function handleKeyDown(event: React.KeyboardEvent<HTMLButtonElement>) {
    if (isDisabled) return;
    if (event.key === ' ' || event.key === 'Enter') {
      setIsPressed(true);
      triggerInteractionBurst();
    }
  }

  function handleKeyUp(event: React.KeyboardEvent<HTMLButtonElement>) {
    if (event.key === ' ' || event.key === 'Enter') {
      setIsPressed(false);
    }
  }

  const displayLabel = loading ? loadingLabel || 'VERIFYING…' : label;

  return (
    <div
      className={[
        'tv-auth-pill-wrap',
        size === 'compact' ? 'tv-auth-pill-wrap--compact' : '',
        className,
      ]
        .filter(Boolean)
        .join(' ')}
    >
      <button
        type={type}
        disabled={isDisabled}
        aria-busy={loading}
        onClick={handleClick}
        onPointerDown={() => {
          if (!isDisabled) {
            setIsPressed(true);
            triggerInteractionBurst();
          }
        }}
        onPointerUp={() => setIsPressed(false)}
        onPointerLeave={() => setIsPressed(false)}
        onPointerCancel={() => setIsPressed(false)}
        onKeyDown={handleKeyDown}
        onKeyUp={handleKeyUp}
        className={[
          'tv-auth-pill',
          size === 'compact' ? 'tv-auth-pill--compact' : '',
          size === 'sm' ? 'tv-auth-pill--sm' : '',
          emphasis === 'secondary' ? 'tv-auth-pill--secondary' : 'tv-auth-pill--primary',
          isPressed ? 'is-pressed' : '',
          isInteracting ? 'is-interacting' : '',
          loading ? 'is-loading' : '',
        ]
          .filter(Boolean)
          .join(' ')}
      >
        <span className="tv-auth-pill-label-area">
          <span className="tv-auth-pill-label">{displayLabel}</span>
        </span>

        <span className="tv-auth-orb-socket" aria-hidden="true">
          {/* Rotating dotted ring */}
          <svg
            className="tv-auth-dotted-ring"
            viewBox="0 0 60 60"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
          >
            <circle
              cx="30"
              cy="30"
              r="27.5"
              stroke="#34D399"
              strokeWidth="1.6"
              strokeLinecap="round"
              strokeDasharray="2 5.2"
              strokeOpacity="0.92"
            />
          </svg>

          {/* 3D Glass Orb with Green Liquid, Bubbles, Sparkles & Biometric Fingerprint */}
          <span className="tv-auth-orb">
            <span className="tv-auth-liquid">
              <span className="tv-auth-liquid-wave tv-auth-liquid-wave--back" />
              <span className="tv-auth-liquid-wave tv-auth-liquid-wave--front" />
              <span className="tv-auth-bubble tv-auth-bubble--1" />
              <span className="tv-auth-bubble tv-auth-bubble--2" />
              <span className="tv-auth-bubble tv-auth-bubble--3" />
              <span className="tv-auth-bubble tv-auth-bubble--4" />
              <span className="tv-auth-bubble tv-auth-bubble--5" />
              <span className="tv-auth-bubble tv-auth-bubble--6" />
              <span className="tv-auth-sparkle tv-auth-sparkle--1" />
              <span className="tv-auth-sparkle tv-auth-sparkle--2" />
              <span className="tv-auth-sparkle tv-auth-sparkle--3" />
              <span className="tv-auth-sparkle tv-auth-sparkle--4" />
            </span>

            <span className="tv-auth-fingerprint-layer">
              <svg
                className="tv-auth-fingerprint-svg"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.65"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path
                  className="tv-auth-fp-path"
                  d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"
                />
                <path
                  className="tv-auth-fp-path"
                  d="M14 13.12c0 2.38 0 6.38-1 8.88"
                />
                <path className="tv-auth-fp-path" d="M17.29 21.02c.12-.6.43-2.3.5-3.02" />
                <path className="tv-auth-fp-path" d="M2 12a10 10 0 0 1 18-6" />
                <path className="tv-auth-fp-path" d="M2 16h.01" />
                <path className="tv-auth-fp-path" d="M21.8 16c.2-2 .131-5.354 0-6" />
                <path className="tv-auth-fp-path" d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2" />
                <path className="tv-auth-fp-path" d="M8.65 22c.21-.66.45-1.32.57-2" />
                <path className="tv-auth-fp-path" d="M9 6.8a6 6 0 0 1 9 5.2v2" />
              </svg>
              <span className="tv-auth-scan-beam" />
            </span>

            <span className="tv-auth-orb-glass" />
          </span>
        </span>
      </button>
    </div>
  );
}
