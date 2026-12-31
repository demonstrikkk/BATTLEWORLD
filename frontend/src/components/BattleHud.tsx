import type { BattleSession } from '../types/arena';
import { getPhaseDefinition, getVulnerability } from '../data/vulnerabilities';
import { formatAgentStatus, pad2 } from '../utils/format';

function battleStatusLabel(status: BattleSession['status']): string {
  switch (status) {
    case 'READY':
      return 'STANDBY';
    case 'ACTIVE':
      return 'ENGAGED';
    case 'AWAITING_APPROVAL':
      return 'AUTH HOLD';
    case 'VICTORY':
      return 'BLUE VICTORY';
    case 'DEFEAT':
      return 'RED VICTORY';
  }
}

export function BattleHud({ session }: { session: BattleSession }) {
  const phase = getPhaseDefinition(session.phase);
  const vulnerability = getVulnerability(session.vulnerabilityId);

  return (
    <section className="battle-hud" aria-label="Battle status HUD">
      <div className="hud-cell hud-cell--hp">
        <span className="hud-label">GLOBAL BLUE HP</span>
        <div className="hud-hp">
          <strong>{pad2(session.blueHp)}</strong>
          <span>/100</span>
        </div>
        <div className="hud-hp-bar" aria-hidden="true">
          <span style={{ width: `${session.blueHp}%` }} />
        </div>
      </div>

      <div className="hud-cell">
        <span className="hud-label">CURRENT PHASE</span>
        <strong>
          {phase.phase} · {phase.difficulty}
        </strong>
        <span className="hud-sub">-{phase.hpDamage} HP per verified strike</span>
      </div>

      <div className="hud-cell hud-cell--target">
        <span className="hud-label">CURRENT VULNERABILITY</span>
        <strong>{vulnerability ? `${vulnerability.id} // ${vulnerability.name}` : 'NONE'}</strong>
        <span className="hud-sub">
          {vulnerability ? `${vulnerability.cwe} · ${vulnerability.method} ${vulnerability.endpoint}` : 'Awaiting investigation command'}
        </span>
      </div>

      <div className="hud-cell hud-cell--strike">
        <span className="hud-label">STRIKE CHAIN</span>
        <strong className={session.strikes > 0 ? 'text-danger' : ''}>
          {pad2(session.strikes)}
        </strong>
        <span className="hud-sub">Consecutive verified exploits</span>
      </div>

      <div className="hud-cell hud-cell--agent">
        <span className="hud-label">RED AGENT // DOOM</span>
        <strong className="hud-agent hud-agent--red">{formatAgentStatus(session.redStatus)}</strong>
      </div>

      <div className="hud-cell hud-cell--agent">
        <span className="hud-label">BLUE AGENT // NOMAD</span>
        <strong className="hud-agent hud-agent--blue">{formatAgentStatus(session.blueStatus)}</strong>
      </div>

      <div className={`hud-cell hud-cell--status status-${session.status.toLowerCase()}`}>
        <span className="hud-label">BATTLE STATUS</span>
        <strong>{battleStatusLabel(session.status)}</strong>
        <span className="hud-sub">{session.id ?? 'NO ACTIVE ENGAGEMENT'}</span>
      </div>
    </section>
  );
}
