import { Link } from 'react-router-dom';
import type { BattleResult } from '../types/arena';
import { formatDateTime } from '../utils/format';
import { ArrowUpRightIcon } from './Icons';

export function MissionHistory({
  results,
  compact = false,
}: {
  results: BattleResult[];
  compact?: boolean;
}) {
  if (results.length === 0) {
    return <p className="mission-history__empty">No completed investigations recorded yet.</p>;
  }

  return (
    <div className={`mission-history ${compact ? 'mission-history--compact' : ''}`}>
      <div className="mission-history__head" aria-hidden="true">
        <span>BATTLE</span>
        <span>INVESTIGATION</span>
        <span>OUTCOME</span>
        <span>BLUE HP</span>
        <span>ENGAGEMENT</span>
        <span>FINISHED</span>
        <span />
      </div>
      <ol className="mission-history__rows">
        {results.map((result) => (
          <li key={result.id} className="mission-history__row">
            <div className="mission-history__cell mission-history__id" data-label="Battle">
              {result.battleId}
            </div>
            <div className="mission-history__cell mission-history__command" data-label="Investigation">
              <strong>{result.command}</strong>
              <span>{result.scenario === 'defense-drill' ? 'Defensive drill' : 'Full audit'}</span>
            </div>
            <div className="mission-history__cell" data-label="Outcome">
              <span className={`outcome-pill outcome-pill--${result.outcome.toLowerCase()}`}>
                {result.outcome}
              </span>
            </div>
            <div className="mission-history__cell mission-history__metric" data-label="Blue HP">
              <strong>{result.blueHpRemaining}</strong>
              <span>/ 100</span>
            </div>
            <div className="mission-history__cell mission-history__engagement" data-label="Engagement">
              <span>{result.exploitsLanded} exploits</span>
              <span>{result.patchesAccepted} patches</span>
              <span>Phase {result.phaseReached}</span>
            </div>
            <div className="mission-history__cell mission-history__date" data-label="Finished">
              {formatDateTime(result.finishedAt)}
            </div>
            <div className="mission-history__cell mission-history__link" data-label="View">
              <Link to={`/results#${result.battleId}`} aria-label={`Inspect result ${result.battleId}`}>
                <ArrowUpRightIcon />
              </Link>
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}
