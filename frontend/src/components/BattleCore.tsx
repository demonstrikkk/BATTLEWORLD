import type { CSSProperties } from 'react';
import type { BattleSession } from '../types/arena';
import { getPhaseDefinition, getVulnerability } from '../data/vulnerabilities';
import { formatAgentStatus } from '../utils/format';

const RADIUS = 88;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

function integrityLabel(hp: number): string {
  if (hp <= 0) return 'CORE BREACHED';
  if (hp <= 25) return 'CRITICAL';
  if (hp <= 50) return 'STRAINED';
  if (hp <= 75) return 'HOLDING';
  return 'FORTIFIED';
}

export function BattleCore({ session }: { session: BattleSession }) {
  const phase = getPhaseDefinition(session.phase);
  const vulnerability = getVulnerability(session.vulnerabilityId);
  const offset = CIRCUMFERENCE * (1 - session.blueHp / 100);
  const style = {
    '--hp-offset': `${offset}`,
    '--hp-progress': `${session.blueHp}%`,
  } as CSSProperties;

  return (
    <div
      className="battle-core"
      style={style}
      data-red={session.redStatus}
      data-blue={session.blueStatus}
      data-status={session.status}
    >
      <div className="battle-core__halo" aria-hidden="true" />
      <div className="battle-core__ring">
        <svg viewBox="0 0 220 220" className="battle-core__svg" aria-hidden="true">
          <defs>
            <linearGradient id="coreHpGradient" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#7ce9ff" />
              <stop offset="0.48" stopColor="#2f93ff" />
              <stop offset="1" stopColor="#b3f6ff" />
            </linearGradient>
            <filter id="coreGlow" x="-40%" y="-40%" width="180%" height="180%">
              <feGaussianBlur stdDeviation="4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>
          <circle cx="110" cy="110" r="103" className="battle-core__outer-track" />
          <circle cx="110" cy="110" r="96" className="battle-core__inner-track" />
          {Array.from({ length: 24 }).map((_, index) => (
            <line
              key={index}
              x1="110"
              y1="5"
              x2="110"
              y2={index % 3 === 0 ? '14' : '10'}
              className="battle-core__tick"
              transform={`rotate(${index * 15} 110 110)`}
            />
          ))}
          <circle
            cx="110"
            cy="110"
            r={RADIUS}
            className="battle-core__progress"
            strokeDasharray={CIRCUMFERENCE}
            strokeDashoffset={offset}
            filter="url(#coreGlow)"
          />
        </svg>
        <span className="battle-core__impact-flare" aria-hidden="true" />
        <span className="battle-core__shield-wave" aria-hidden="true" />
        <div className="battle-core__center">
          <span className="eyebrow">GLOBAL BLUE HP</span>
          <div className="battle-core__hp">
            <strong>{session.blueHp}</strong>
            <span>/100</span>
          </div>
          <span className={`battle-core__condition battle-core__condition--${integrityLabel(session.blueHp).toLowerCase().replace(' ', '-')}`}>
            {integrityLabel(session.blueHp)}
          </span>
        </div>
      </div>

      <div className="battle-core__readouts">
        <div className="core-readout">
          <span>ACTIVE TARGET</span>
          <strong>{vulnerability ? `${vulnerability.id} // ${vulnerability.name}` : 'AWAITING COMMAND'}</strong>
        </div>
        <div className="core-readout">
          <span>PHASE</span>
          <strong>
            {phase.phase} / 4 · {phase.difficulty}
          </strong>
        </div>
        <div className="core-readout">
          <span>STRIKE CHAIN</span>
          <strong className={session.strikes > 0 ? 'text-danger' : ''}>
            ×{session.strikes}
          </strong>
        </div>
        <div className="core-readout">
          <span>ATTACK / PATCH</span>
          <strong>
            {formatAgentStatus(session.redStatus)} · {formatAgentStatus(session.blueStatus)}
          </strong>
        </div>
      </div>
    </div>
  );
}
