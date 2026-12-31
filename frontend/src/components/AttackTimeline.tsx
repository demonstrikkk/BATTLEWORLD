import type { TimelineEntry } from '../types/arena';
import { formatClock } from '../utils/format';

const ACTOR_LABEL: Record<TimelineEntry['actor'], string> = {
  operator: 'OPERATOR',
  red: 'EMPEROR DOOM',
  blue: 'NOMAD GLADIATOR',
  patch: 'PATCH OPS',
  gate: 'VERIFICATION',
  approval: 'AUTHORIZATION',
  system: 'ARENA CONTROL',
};

export function AttackTimeline({ timeline }: { timeline: TimelineEntry[] }) {
  const entries = timeline.slice(-12);

  return (
    <section className="timeline-panel" aria-label="Activity timeline">
      <div className="section-micro-head">
        <span className="eyebrow">ACTIVITY TIMELINE</span>
        <span className="section-micro-head__rule" />
        <span className="section-micro-head__meta">{timeline.length} EVENTS</span>
      </div>
      {entries.length === 0 ? (
        <p className="timeline-panel__empty">
          No telemetry yet. Issue an investigation command to open the engagement log.
        </p>
      ) : (
        <ol className="timeline">
          {entries.map((entry) => (
            <li key={entry.id} className={`timeline__item timeline__item--${entry.tone}`}>
              <span className="timeline__marker" aria-hidden="true" />
              <div className="timeline__content">
                <div className="timeline__meta">
                  <span>{ACTOR_LABEL[entry.actor] ?? entry.actor.toUpperCase()}</span>
                  <time dateTime={entry.at}>{formatClock(entry.at)}</time>
                </div>
                <strong>{entry.title}</strong>
                <p>{entry.detail}</p>
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
