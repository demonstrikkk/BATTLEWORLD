import type { ReactNode } from 'react';
import { useArenaGateway } from '../services/ArenaGatewayContext';

export function PageIntro({
  eyebrow,
  title,
  description,
  aside,
}: {
  eyebrow: string;
  title: ReactNode;
  description: string;
  aside?: ReactNode;
}) {
  return (
    <header className="page-intro">
      <div className="page-intro__copy">
        <span className="eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {aside && <div className="page-intro__aside">{aside}</div>}
    </header>
  );
}

export function ArchiveModeNote() {
  const gateway = useArenaGateway();
  return (
    <div className={`archive-mode-note archive-mode-note--${gateway.mode}`} role="note">
      <span className={`feed-mode feed-mode--${gateway.mode}`}>
        <i aria-hidden="true" />
        {gateway.mode === 'mock' ? 'SIMULATION ARCHIVE' : 'LIVE ARCHIVE'}
      </span>
      <p>
        {gateway.mode === 'mock'
          ? 'Records contain deterministic demonstration data plus completed local simulations. No live Arena Runner is connected.'
          : gateway.modeDescription}
      </p>
    </div>
  );
}
