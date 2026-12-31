import type { ReactNode } from 'react';
import { AlertIcon, HistoryIcon } from './Icons';

export function LoadingState({ label = 'Loading arena records…' }: { label?: string }) {
  return (
    <div className="async-state async-state--loading" role="status" aria-live="polite">
      <div className="async-state__pulse" aria-hidden="true" />
      <span className="eyebrow">SYNCING ARCHIVE</span>
      <h2>{label}</h2>
      <div className="async-state__skeleton" aria-hidden="true">
        <span />
        <span />
        <span />
      </div>
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="async-state async-state--error" role="alert">
      <span className="async-state__icon" aria-hidden="true">
        <AlertIcon />
      </span>
      <span className="eyebrow">ARCHIVE LINK UNAVAILABLE</span>
      <h2>Records could not be loaded</h2>
      <p>{message}</p>
      {onRetry && (
        <button type="button" className="button button--outline" onClick={onRetry}>
          Retry archive sync
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <div className="async-state async-state--empty">
      <span className="async-state__icon" aria-hidden="true">
        <HistoryIcon />
      </span>
      <span className="eyebrow">NO RECORDS</span>
      <h2>{title}</h2>
      <p>{children}</p>
    </div>
  );
}
