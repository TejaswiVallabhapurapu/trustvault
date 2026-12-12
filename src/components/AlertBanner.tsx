import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

interface AlertBannerProps {
  variant: 'error' | 'success' | 'info';
  message: string;
  onDismiss?: () => void;
}

export function AlertBanner({ variant, message, onDismiss }: AlertBannerProps) {
  const styles = {
    error: 'bg-[#190A0D]/90 border-[#EF4444]/40 text-[#FECACA] backdrop-blur-md',
    success: 'bg-[#071813]/90 border-[#34D399]/38 text-[#D1FAE5] backdrop-blur-md',
    info: 'bg-[#091414]/90 border-[#34D399]/30 text-[#D1FAE5] backdrop-blur-md',
  }[variant];

  const iconColor = {
    error: 'text-[#F87171]',
    success: 'text-[#34D399]',
    info: 'text-[#6EE7B7]',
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
          className="rounded p-1 opacity-75 transition-opacity duration-150 hover:opacity-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#34D399]"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
