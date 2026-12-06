import React from 'react';

interface EmptyStateProps {
  title: string;
  description: string;
  action?: React.ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="tv-card flex flex-col items-center justify-center px-6 py-14 text-center">
      <h3 className="text-base font-semibold text-tv-text">{title}</h3>
      <p className="mt-1.5 max-w-md text-sm leading-relaxed text-tv-muted">{description}</p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}
