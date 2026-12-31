import type { BattleSession } from '../types/arena';
import { PHASES } from '../data/vulnerabilities';
import { BattleCore } from './BattleCore';

const PARTICLES = [
  { left: '8%', top: '22%', delay: '0s', duration: '7s', tone: 'red' },
  { left: '16%', top: '68%', delay: '1.4s', duration: '9s', tone: 'red' },
  { left: '27%', top: '38%', delay: '2.1s', duration: '8s', tone: 'gold' },
  { left: '37%', top: '78%', delay: '0.7s', duration: '10s', tone: 'blue' },
  { left: '47%', top: '14%', delay: '2.8s', duration: '9s', tone: 'blue' },
  { left: '58%', top: '74%', delay: '1.1s', duration: '8s', tone: 'blue' },
  { left: '68%', top: '22%', delay: '3.3s', duration: '11s', tone: 'blue' },
  { left: '78%', top: '62%', delay: '0.4s', duration: '7s', tone: 'blue' },
  { left: '88%', top: '34%', delay: '2.4s', duration: '9s', tone: 'blue' },
];

export function BattleField({ session }: { session: BattleSession }) {
  const attacking = session.redStatus === 'ATTACKING';
  const impacting = session.redStatus === 'EXPLOIT_SUCCESS';
  const shielding =
    session.blueStatus === 'DEFENDING' ||
    session.blueStatus === 'PATCH_VERIFIED' ||
    session.blueStatus === 'HUMAN_APPROVAL_REQUIRED';

  return (
    <section
      className="battlefield"
      aria-label="Central battlefield between EMPEROR DOOM and NOMAD GLADIATOR"
      data-red={session.redStatus}
      data-blue={session.blueStatus}
      data-status={session.status}
      data-attacking={attacking ? 'true' : 'false'}
      data-impacting={impacting ? 'true' : 'false'}
      data-shielding={shielding ? 'true' : 'false'}
    >
      <div className="battlefield__ambient battlefield__ambient--red" aria-hidden="true" />
      <div className="battlefield__ambient battlefield__ambient--blue" aria-hidden="true" />
      <div className="battlefield__grid" aria-hidden="true" />
      <div className="battlefield__particles" aria-hidden="true">
        {PARTICLES.map((particle, index) => (
          <span
            key={index}
            className={`field-particle field-particle--${particle.tone}`}
            style={{
              left: particle.left,
              top: particle.top,
              animationDelay: particle.delay,
              animationDuration: particle.duration,
            }}
          />
        ))}
      </div>

      <div className="battlefield__header">
        <span className="eyebrow">TACTICAL CORE // DUAL-AGENT CONTACT</span>
        <span className="battlefield__coords">GRID 07·Ω // INTEGRITY CHANNEL OPEN</span>
      </div>

      <div className="battlefield__engagement">
        <div className="energy-rail energy-rail--red" aria-hidden="true">
          <span className="energy-rail__label">DOOM STRIKE VECTOR</span>
          <div className="energy-rail__track">
            {Array.from({ length: 6 }).map((_, index) => (
              <i key={index} style={{ animationDelay: `${index * 0.14}s` }} />
            ))}
          </div>
        </div>

        <div className="battlefield__core-wrap">
          <span className="battlefield__side-label battlefield__side-label--red">RED PRESSURE</span>
          <BattleCore session={session} />
          <span className="battlefield__side-label battlefield__side-label--blue">AEGIS RESPONSE</span>
          {impacting && (
            <div className="field-impact" aria-hidden="true">
              <span />
              <span />
              <span />
            </div>
          )}
          {attacking && (
            <div className="strike-packet" aria-hidden="true">
              <span />
              <span />
              <span />
            </div>
          )}
          {session.status === 'AWAITING_APPROVAL' && (
            <div className="battlefield__pause" role="status">
              <span className="status-dot status-dot--amber" aria-hidden="true" />
              HUMAN AUTHORIZATION HOLD
            </div>
          )}
        </div>

        <div className="energy-rail energy-rail--blue" aria-hidden="true">
          <span className="energy-rail__label">AEGIS DEFENSE VECTOR</span>
          <div className="energy-rail__track">
            {Array.from({ length: 6 }).map((_, index) => (
              <i key={index} style={{ animationDelay: `${index * 0.14}s` }} />
            ))}
          </div>
        </div>
      </div>

      <div className="phase-track" aria-label="Four escalation phases">
        {PHASES.map((phase) => {
          const state =
            session.phase > phase.phase
              ? 'complete'
              : session.phase === phase.phase && session.status !== 'READY'
                ? 'active'
                : 'pending';
          return (
            <div key={phase.phase} className={`phase-track__node phase-track__node--${state}`}>
              <div className="phase-track__marker">
                <span>{phase.phase}</span>
              </div>
              <div className="phase-track__text">
                <strong>{phase.difficulty}</strong>
                <span>-{phase.hpDamage} HP</span>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
