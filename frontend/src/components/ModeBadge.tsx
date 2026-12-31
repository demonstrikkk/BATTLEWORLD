import { useArenaGateway } from '../services/ArenaGatewayContext';

export function ModeBadge() {
  const gateway = useArenaGateway();
  const isMock = gateway.mode === 'mock';

  return (
    <details className="mode-details">
      <summary
        className={`mode-pill ${isMock ? 'mode-pill--mock' : 'mode-pill--live'}`}
        aria-label={`Current transport mode: ${isMock ? 'simulation mock' : 'live arena'}. Open details.`}
      >
        <span className="mode-pill__dot" aria-hidden="true" />
        {isMock ? 'SIMULATION' : 'LIVE ARENA'}
      </summary>
      <div className="mode-popover" role="status">
        <span className="eyebrow">{isMock ? 'MOCK TRANSPORT' : 'LIVE TRANSPORT'}</span>
        <strong>{isMock ? 'Simulated battle feed' : 'Live connection pending'}</strong>
        <p>{gateway.modeDescription}</p>
        <div className="mode-popover__split">
          <span>
            <i className="status-dot status-dot--amber" aria-hidden="true" />
            Mock mode: deterministic local events
          </span>
          <span>
            <i className="status-dot status-dot--muted" aria-hidden="true" />
            Live runner: {isMock ? 'not connected' : 'configured transport only'}
          </span>
        </div>
      </div>
    </details>
  );
}
