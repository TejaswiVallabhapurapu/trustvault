import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

interface AlertBannerProps {
  variant: 'error' | 'success' | 'info';
  message: string;
  onDismiss?: () => void;
}

export function AlertBanner({ variant, message, onDismiss }: AlertBannerProps) {
  const styles = {
    error: 'bg-[#EF4444]/12 border-[#EF4444]/35 text-[#FECACA]',
    success: 'bg-[#22C55E]/12 border-[#22C55E]/35 text-[#BBF7D0]',
    info: 'bg-[#3B82F6]/12 border-[#3B82F6]/35 text-[#BFDBFE]',
  }[variant];

  const iconColor = {
    error: 'text-[#EF4444]',
    success: 'text-[#22C55E]',
    info: 'text-[#3B82F6]',
  }[variant];

  const Icon =
    variant === 'error' ? AlertCircle : variant === 'success' ? CheckCircle2 : Info;

  return (
    <div
      role={variant === 'error' ? 'alert' : 'status'}
      className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${styles}`}
    >
      <div className="flex items-start gap-2.5">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} aria-hidden="true" />
        <p className="leading-relaxed">{message}</p>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss message"
          className="rounded p-1 opacity-75 transition-opacity hover:opacity-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#8B5CF6]"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
