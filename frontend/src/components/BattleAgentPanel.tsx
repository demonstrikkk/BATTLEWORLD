import type { BattleSession } from '../types/arena';
import { TARGET_FILES, getVulnerability } from '../data/vulnerabilities';
import { AgentCharacter } from './AgentCharacter';
import { AgentStatus } from './AgentStatus';

function aegisLabel(session: BattleSession): string {
  if (session.status === 'VICTORY') return 'PERIMETER SECURED';
  if (session.status === 'DEFEAT') return 'SHIELD COLLAPSED';
  if (session.blueStatus === 'PATCH_VERIFIED' || session.blueStatus === 'DEFENDING') return 'AEGIS LOCKED';
  if (session.blueStatus === 'HUMAN_APPROVAL_REQUIRED') return 'SHIELD ON HOLD';
  if (session.blueStatus === 'PATCHING' || session.blueStatus === 'ANALYZING') return 'SHIELD RECHARGING';
  return session.status === 'READY' ? 'AEGIS STANDBY' : 'AEGIS ONLINE';
}

export function BattleAgentPanel({
  side,
  session,
}: {
  side: 'red' | 'blue';
  session: BattleSession;
}) {
  const isRed = side === 'red';
  const status = isRed ? session.redStatus : session.blueStatus;
  const vulnerability = getVulnerability(session.vulnerabilityId);
  const recent = session.timeline
    .filter((entry) => {
      if (isRed) return entry.actor === 'red';
      return entry.actor === 'blue' || entry.actor === 'patch';
    })
    .slice(-2)
    .reverse();

  return (
    <section
      className={`battle-agent battle-agent--${side}`}
      aria-label={isRed ? 'EMPEROR DOOM, Red Agent' : 'NOMAD GLADIATOR, Blue Agent'}
      data-status={status}
    >
      <div className="battle-agent__header">
        <div>
          <span className="eyebrow">{isRed ? 'RED AGENT // AI ATTACKER' : 'BLUE AGENT // AI DEFENDER'}</span>
          <h2>{isRed ? 'EMPEROR DOOM' : 'NOMAD GLADIATOR'}</h2>
        </div>
        <div className="battle-agent__index">{isRed ? 'Ω-01' : 'Δ-02'}</div>
      </div>

      <div className="battle-agent__portrait">
        <AgentCharacter agent={side} status={status} variant="battle" />
        <span className="battle-agent__plate">{isRed ? 'CRIMSON SOVEREIGN' : 'AEGIS GLADIATOR'}</span>
      </div>

      <div className="battle-agent__status">
        <AgentStatus agent={side} status={status} showDescription />
      </div>

      {isRed ? (
        <div className="battle-agent__readout">
          <span className="eyebrow">CURRENT VULNERABILITY</span>
          <strong>{vulnerability ? `${vulnerability.id} // ${vulnerability.name}` : 'No target selected'}</strong>
          <span>
            {vulnerability
              ? `${vulnerability.method} ${vulnerability.endpoint} · ${vulnerability.cwe} · -${vulnerability.hpDamage} HP`
              : 'Issue a command to begin the hunt.'}
          </span>
        </div>
      ) : (
        <div className="battle-agent__readout">
          <div className="battle-agent__readout-top">
            <span className="eyebrow">DEFENSE SHIELD STATUS</span>
            <span className="aegis-pill">{aegisLabel(session)}</span>
          </div>
          <strong>
            {vulnerability
              ? `PATCHING ${TARGET_FILES[vulnerability.id] ?? 'SOURCE'}`
              : 'COUNTERMEASURE DECK READY'}
          </strong>
          <span>
            {vulnerability
              ? `Attempt ${session.patches.filter((item) => item.vulnerabilityId === vulnerability.id).length || '—'} · Gate 1 ${session.gates.security} · Gate 2 ${session.gates.functional}`
              : 'Awaiting exploit telemetry.'}
          </span>
        </div>
      )}

      <div className="battle-agent__activity">
        <span className="eyebrow">RECENT ACTIVITY</span>
        {recent.length === 0 ? (
          <p className="battle-agent__quiet">
            {isRed ? 'Standing by for an investigation command.' : 'Shield stable. No patch required.'}
          </p>
        ) : (
          <ul>
            {recent.map((entry) => (
              <li key={entry.id} className={`activity-line activity-line--${entry.tone}`}>
                <span className="activity-line__dot" aria-hidden="true" />
                <span>{entry.detail}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
