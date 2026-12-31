import { Link } from 'react-router-dom';
import { AttackTimeline } from '../components/AttackTimeline';
import { BattleAgentPanel } from '../components/BattleAgentPanel';
import { BattleField } from '../components/BattleField';
import { BattleHud } from '../components/BattleHud';
import { CommandConsole } from '../components/CommandConsole';
import { Header } from '../components/Header';
import { VerificationGatesPanel } from '../components/VerificationGate';
import { ArrowUpRightIcon } from '../components/Icons';
import { useArenaGateway } from '../services/ArenaGatewayContext';
import { useBattle } from '../state/BattleContext';
import { formatDateTime } from '../utils/format';

const ARCHIVE_LINKS = [
  { to: '/history', label: 'Investigation history', detail: 'Every completed battle record' },
  { to: '/patches', label: 'Patch logs', detail: 'Attempts, failures, accepted revisions' },
  { to: '/approvals', label: 'Approval history', detail: 'Human authorization decisions' },
  { to: '/vulnerabilities', label: 'Vulnerability matrix', detail: '12 scenarios and evidence IDs' },
  { to: '/results', label: 'Battle results', detail: 'Outcomes, HP and phase telemetry' },
];

export function ArenaPage() {
  const gateway = useArenaGateway();
  const { session, mode, submission, submitProject, decideApproval } = useBattle();

  return (
    <div className="site-shell app-shell arena-shell">
      <Header variant="app" />
      <main id="main-content" className="arena-page">
        <div className="arena-topline">
          <div>
            <span className="eyebrow">ARENA COMMAND // ACTIVE ENGAGEMENT</span>
            <h1>
              The battlefield <span>is live.</span>
            </h1>
          </div>
          <div className="arena-topline__meta">
            <div className="arena-meta-item">
              <span>SESSION</span>
              <strong>{session.id ?? 'NO ENGAGEMENT'}</strong>
            </div>
            <div className="arena-meta-item">
              <span>MODE</span>
              <strong className={mode === 'mock' ? 'text-amber' : 'text-green'}>
                {mode === 'mock' ? 'SIMULATION' : 'LIVE'}
              </strong>
            </div>
            <div className="arena-meta-item">
              <span>OPENED</span>
              <strong>{session.startedAt ? formatDateTime(session.startedAt) : '—'}</strong>
            </div>
          </div>
        </div>

        <div className={`mode-banner mode-banner--${mode}`} role="note">
          <span className="mode-banner__badge">
            <i className="status-dot" aria-hidden="true" />
            {mode === 'mock' ? 'SIMULATED TELEMETRY' : 'LIVE PROJECT INTAKE'}
          </span>
          <p>{gateway.modeDescription}</p>
          {mode === 'mock' && (
            <span className="mode-banner__sim">Events are deterministic local demonstrations, not backend activity.</span>
          )}
          {mode === 'live' && (
            <span className="mode-banner__sim">Uploaded archives are validated and analyzed by the backend before Red starts.</span>
          )}
        </div>

        <BattleHud session={session} />

        <section className="battle-stage" aria-label="Battle arena">
          <BattleAgentPanel side="red" session={session} />
          <BattleField session={session} />
          <BattleAgentPanel side="blue" session={session} />
        </section>

        <div className="arena-deck">
          <CommandConsole
            session={session}
            mode={mode}
            submission={submission}
            onProject={submitProject}
            onDecision={decideApproval}
          />
          <aside className="arena-deck__side" aria-label="Verification and activity">
            <VerificationGatesPanel
              security={session.gates.security}
              functional={session.gates.functional}
              securityDetail={session.gateDetails.security}
              functionalDetail={session.gateDetails.functional}
            />
            <AttackTimeline timeline={session.timeline} />
          </aside>
        </div>

        <section className="arena-archive" aria-label="Mission archive">
          <div className="section-micro-head">
            <span className="eyebrow">MISSION ARCHIVE // RECORD VIEWS</span>
            <span className="section-micro-head__rule" />
            <span className="section-micro-head__meta">PERSISTENT VIEWS</span>
          </div>
          <div className="archive-links">
            {ARCHIVE_LINKS.map((link) => (
              <Link key={link.to} to={link.to} className="archive-link">
                <span>
                  <strong>{link.label}</strong>
                  <small>{link.detail}</small>
                </span>
                <ArrowUpRightIcon />
              </Link>
            ))}
          </div>
        </section>
      </main>
    </div>
  );
}
