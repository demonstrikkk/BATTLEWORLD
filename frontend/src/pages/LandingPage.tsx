import { Link } from 'react-router-dom';
import { AgentCharacter } from '../components/AgentCharacter';
import { Footer } from '../components/Footer';
import { Header } from '../components/Header';
import {
  ArrowRightIcon,
  ArrowUpRightIcon,
  CoreIcon,
  ShieldIcon,
} from '../components/Icons';
import { VerificationGate } from '../components/VerificationGate';
import { PHASES, vulnerabilitiesForPhase } from '../data/vulnerabilities';
import { formatAgentStatus } from '../utils/format';

const STATS = [
  { value: '12', label: 'Controlled scenarios', detail: 'Full exploit-to-evidence coverage' },
  { value: '04', label: 'Escalation phases', detail: '5 / 10 / 15 / 20 HP damage' },
  { value: '02', label: 'Verification gates', detail: 'Security + functional regression' },
  { value: '100', label: 'Blue core HP', detail: 'Damage is permanent until the battle ends' },
];

const PROTOCOL_STEPS = [
  {
    number: '01',
    actor: 'RED // EMPEROR DOOM',
    tone: 'red',
    title: 'Probe and breach',
    text: 'EMPEROR DOOM reads the active target, selects an attack class, and fires a controlled exploit at a real endpoint. A strike only counts when a runtime Proof-of-Exploit canary is captured.',
  },
  {
    number: '02',
    actor: 'ARENA CONTROL',
    tone: 'gold',
    title: 'Scale the phase',
    text: 'The engagement escalates through Easy, Medium, Hard and Critical phases. Every verified exploit removes the phase damage from the global Blue HP pool — never from a cosmetic score.',
  },
  {
    number: '03',
    actor: 'BLUE // NOMAD GLADIATOR',
    tone: 'blue',
    title: 'Patch and prove',
    text: 'NOMAD GLADIATOR diagnoses the root cause, edits one tracked target file, and submits the revision to two gates. The original exploit must die; legitimate behavior must survive.',
  },
  {
    number: '04',
    actor: 'HUMAN AUTHORIZATION',
    tone: 'green',
    title: 'Approve the change',
    text: 'Security-sensitive changes pause for operator review with the exploit evidence and every patch attempt attached. Rejected patches roll back; a revised attempt must clear both gates again.',
  },
];

export function LandingPage() {
  return (
    <div className="site-shell landing-shell">
      <Header variant="landing" />
      <main id="main-content">
        <section className="hero" aria-labelledby="hero-title">
          <div className="hero__backdrop" aria-hidden="true">
            <div className="hero__glow hero__glow--red" />
            <div className="hero__glow hero__glow--blue" />
            <div className="hero__grid" />
            <div className="hero__scan" />
            <div className="hero__particles">
              {Array.from({ length: 22 }).map((_, index) => (
                <span key={index} className={`hero-particle hero-particle--${index % 3 === 0 ? 'red' : 'blue'}`} />
              ))}
            </div>
          </div>

          <div className="hero__content">
            <div className="hero__copy">
              <div className="kicker">
                <span className="status-dot status-dot--red" aria-hidden="true" />
                AUTONOMOUS CYBER WARFARE // DUAL-AGENT ARENA
              </div>
              <h1 id="hero-title" className="hero__title">
                <span>TWO MINDS.</span>
                <span className="hero__title-accent">ONE BREACH.</span>
                <span className="hero__title-edge">ZERO MERCY.</span>
              </h1>
              <p className="hero__lede">
                <strong className="text-red">EMPEROR DOOM</strong> hunts for weaknesses.
                <strong className="text-blue"> NOMAD GLADIATOR</strong> answers with source patches.
                Every claim must survive runtime evidence and two verification gates.
              </p>
              <div className="hero__actions">
                <Link to="/arena" className="button button--gold button--large">
                  <span>Enter the Arena</span>
                  <ArrowUpRightIcon />
                </Link>
                <a href="#protocol" className="button button--ghost button--large">
                  <span>Inspect the protocol</span>
                  <ArrowRightIcon />
                </a>
              </div>
              <div className="hero__telemetry">
                <div>
                  <span className="eyebrow">RED PROTOCOL</span>
                  <strong className="text-red">EXPLOIT → POE</strong>
                </div>
                <span className="hero__telemetry-divider" aria-hidden="true" />
                <div>
                  <span className="eyebrow">BLUE PROTOCOL</span>
                  <strong className="text-blue">PATCH → DUAL GATE</strong>
                </div>
                <span className="hero__telemetry-divider" aria-hidden="true" />
                <div>
                  <span className="eyebrow">ARENA MODE</span>
                  <strong>SIMULATION READY</strong>
                </div>
              </div>
            </div>

            <div className="hero__clash" aria-label="EMPEROR DOOM facing NOMAD GLADIATOR">
              <div className="hero__clash-line" aria-hidden="true" />
              <div className="hero-fighter hero-fighter--red">
                <div className="hero-fighter__tag">
                  <span className="status-dot status-dot--red" aria-hidden="true" />
                  RED AGENT
                </div>
                <AgentCharacter agent="red" status="ATTACKING" variant="hero" />
                <div className="hero-fighter__nameplate">
                  <span>AI ATTACKER</span>
                  <strong>EMPEROR DOOM</strong>
                  <small>STATUS // {formatAgentStatus('ATTACKING')}</small>
                </div>
              </div>

              <div className="hero__vs" aria-hidden="true">
                <span className="hero__vs-ring" />
                <span className="hero__vs-ring hero__vs-ring--outer" />
                <span className="hero__vs-text">VS</span>
                <span className="hero__vs-caption">ARENA CORE</span>
              </div>

              <div className="hero-fighter hero-fighter--blue">
                <div className="hero-fighter__tag">
                  <span className="status-dot status-dot--blue" aria-hidden="true" />
                  BLUE AGENT
                </div>
                <AgentCharacter agent="blue" status="DEFENDING" variant="hero" />
                <div className="hero-fighter__nameplate">
                  <span>AI DEFENDER</span>
                  <strong>NOMAD GLADIATOR</strong>
                  <small>STATUS // {formatAgentStatus('DEFENDING')}</small>
                </div>
              </div>
            </div>
          </div>

          <div className="hero__stats" aria-label="Implemented platform capabilities">
            {STATS.map((stat) => (
              <div key={stat.label} className="hero-stat">
                <strong>{stat.value}</strong>
                <div>
                  <span>{stat.label}</span>
                  <small>{stat.detail}</small>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section id="agents" className="landing-section landing-section--agents">
          <div className="section-heading">
            <div>
              <span className="eyebrow">01 // THE COMBATANTS</span>
              <h2>
                Meet the two minds
                <br />
                inside the arena.
              </h2>
            </div>
            <p>
              Two distinct agents with opposing objectives. No shared cheat codes, no hand-waved
              outcomes. Every action has an owner, an artifact, and a consequence.
            </p>
          </div>

          <div className="dossiers">
            <article className="dossier dossier--red">
              <div className="dossier__visual">
                <span className="dossier__index">RED // 01</span>
                <AgentCharacter agent="red" status="ATTACKING" variant="record" />
                <div className="dossier__scan-label">THREAT CLASS // ADVERSARIAL</div>
              </div>
              <div className="dossier__body">
                <div className="dossier__heading">
                  <div>
                    <span className="eyebrow">AI ATTACKER</span>
                    <h3>EMPEROR DOOM</h3>
                  </div>
                  <span className="dossier__role">OFFENSE</span>
                </div>
                <p className="dossier__lede">
                  Relentless, methodical, and built to find the edge case everyone else ignored.
                  EMPEROR DOOM reads the attack surface, chooses a vector, and strikes until a runtime
                  canary proves the breach.
                </p>
                <div className="dossier__traits">
                  <span>SQL injection</span>
                  <span>Access control</span>
                  <span>SSRF</span>
                  <span>Prompt injection</span>
                  <span>Unsafe upload</span>
                </div>
                <div className="dossier__status-row">
                  <span>STATE SET</span>
                  <div>
                    {(['IDLE', 'ANALYZING', 'ATTACKING', 'EXPLOIT_SUCCESS', 'ATTACK_BLOCKED'] as const).map(
                      (status) => (
                        <span key={status} className={`mini-state mini-state--red mini-state--${status.toLowerCase()}`}>
                          {formatAgentStatus(status)}
                        </span>
                      )
                    )}
                  </div>
                </div>
              </div>
            </article>

            <article className="dossier dossier--blue">
              <div className="dossier__visual">
                <span className="dossier__index">BLUE // 02</span>
                <AgentCharacter agent="blue" status="DEFENDING" variant="record" />
                <div className="dossier__scan-label">DEFENSE CLASS // AEGIS</div>
              </div>
              <div className="dossier__body">
                <div className="dossier__heading">
                  <div>
                    <span className="eyebrow">AI DEFENDER</span>
                    <h3>NOMAD GLADIATOR</h3>
                  </div>
                  <span className="dossier__role">DEFENSE</span>
                </div>
                <p className="dossier__lede">
                  Disciplined and evidence-driven. NOMAD GLADIATOR diagnoses the root cause, makes a
                  minimal source patch, and refuses to call it fixed until both security and
                  legitimate behavior are proven.
                </p>
                <div className="dossier__traits">
                  <span>Source patches</span>
                  <span>Gate 1 replay</span>
                  <span>Gate 2 regression</span>
                  <span>Rollback safety</span>
                  <span>Human approval</span>
                </div>
                <div className="dossier__status-row">
                  <span>STATE SET</span>
                  <div>
                    {(
                      [
                        'IDLE',
                        'ANALYZING',
                        'PATCHING',
                        'DEFENDING',
                        'PATCH_VERIFIED',
                        'HUMAN_APPROVAL_REQUIRED',
                      ] as const
                    ).map((status) => (
                      <span key={status} className={`mini-state mini-state--blue mini-state--${status.toLowerCase()}`}>
                        {formatAgentStatus(status)}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </article>
          </div>
        </section>

        <section id="protocol" className="landing-section landing-section--protocol">
          <div className="section-heading">
            <div>
              <span className="eyebrow">02 // BATTLE PROTOCOL</span>
              <h2>How the battle works.</h2>
            </div>
            <p>
              A closed-loop engagement from exploit to verified remediation. The arena is designed
              around proof — not opinion.
            </p>
          </div>
          <div className="protocol-grid">
            {PROTOCOL_STEPS.map((step) => (
              <article key={step.number} className={`protocol-step protocol-step--${step.tone}`}>
                <div className="protocol-step__top">
                  <span className="protocol-step__number">{step.number}</span>
                  <span className="protocol-step__actor">{step.actor}</span>
                </div>
                <h3>{step.title}</h3>
                <p>{step.text}</p>
                <span className="protocol-step__line" aria-hidden="true" />
              </article>
            ))}
          </div>
          <div className="protocol-flow" aria-label="Battle flow">
            {['COMMAND', 'EXPLOIT', 'POE VERIFIED', 'PATCH', 'GATE 1', 'GATE 2', 'APPROVAL', 'ACCEPT'].map(
              (item, index) => (
                <div key={item} className="protocol-flow__item">
                  <span>{String(index + 1).padStart(2, '0')}</span>
                  <strong>{item}</strong>
                </div>
              )
            )}
          </div>
        </section>

        <section id="phases" className="landing-section landing-section--phases">
          <div className="section-heading">
            <div>
              <span className="eyebrow">03 // ESCALATION LADDER</span>
              <h2>Four phases. Rising stakes.</h2>
            </div>
            <p>
              Each phase changes the attack class and the damage a confirmed exploit removes from the
              global Blue HP pool. The vulnerability strike chain is tracked separately from HP.
            </p>
          </div>
          <div className="phase-grid">
            {PHASES.map((phase) => {
              const items = vulnerabilitiesForPhase(phase.phase);
              return (
                <article key={phase.phase} className={`phase-card phase-card--${phase.difficulty.toLowerCase()}`}>
                  <div className="phase-card__head">
                    <span className="phase-card__number">PHASE {String(phase.phase).padStart(2, '0')}</span>
                    <span className="phase-card__difficulty">{phase.difficulty}</span>
                  </div>
                  <h3>{phase.codename}</h3>
                  <div className="phase-card__damage">
                    <span>HP DAMAGE PER EXPLOIT</span>
                    <strong>-{phase.hpDamage}</strong>
                  </div>
                  <p>{phase.summary}</p>
                  <ul>
                    {items.map((item) => (
                      <li key={item.id}>
                        <span>{item.id}</span>
                        {item.name}
                      </li>
                    ))}
                  </ul>
                </article>
              );
            })}
          </div>
        </section>

        <section id="gates" className="landing-section landing-section--gates">
          <div className="section-heading">
            <div>
              <span className="eyebrow">04 // DUAL-GATE VERIFICATION</span>
              <h2>A patch is guilty until proven safe.</h2>
            </div>
            <p>
              Passing one gate is not enough. A patch is accepted only when the original exploit is
              blocked and legitimate functionality still works.
            </p>
          </div>
          <div className="landing-gates">
            <VerificationGate
              gateNumber={1}
              kind="shield"
              status="PENDING"
              detail="Replay the exact exploit that produced the Proof-of-Exploit canary. If the canary returns, Gate 1 fails."
            />
            <div className="landing-gates__and" aria-hidden="true">
              <span className="landing-gates__and-line" />
              <strong>AND</strong>
              <span className="landing-gates__and-line" />
            </div>
            <VerificationGate
              gateNumber={2}
              kind="core"
              status="PENDING"
              detail="Run the legitimate behavior path and regression assertions. If the fix breaks normal use, Gate 2 fails."
            />
          </div>
          <div className="gate-verdicts">
            <div className="gate-verdict gate-verdict--pass">
              <ShieldIcon />
              <div>
                <strong>Gate 1 PASS + Gate 2 PASS</strong>
                <span>Patch is accepted — unless human approval is required.</span>
              </div>
            </div>
            <div className="gate-verdict gate-verdict--fail">
              <CoreIcon />
              <div>
                <strong>Either gate fails</strong>
                <span>Patch is rejected, rolled back, and must be revised.</span>
              </div>
            </div>
          </div>
        </section>

        <section id="evidence" className="landing-section landing-section--evidence">
          <div className="evidence-story">
            <div className="evidence-story__copy">
              <span className="eyebrow">05 // WHY EVIDENCE WINS</span>
              <h2>
                An alert is noise.
                <br />
                A captured canary is proof.
              </h2>
              <p>
                Every vulnerability carries a stable public identifier such as{' '}
                <code>BW-CANARY-V04</code>, while the runtime value is generated per run and held by
                the target. A successful exploit must return that exact value from the vulnerable
                endpoint. A 200 response alone never counts.
              </p>
              <p>
                The same evidence follows the patch into verification. Gate 1 replays the exploit and
                expects silence. Gate 2 protects the legitimate path. Human review sees the proof,
                the patch attempts, and the gate outcomes before accepting a risky change.
              </p>
              <Link to="/vulnerabilities" className="text-link text-link--large">
                Inspect all 12 vulnerability profiles <ArrowUpRightIcon />
              </Link>
            </div>
            <div className="evidence-chain" aria-label="Evidence chain">
              {[
                { label: '01', title: 'END POINT', text: 'Controlled route', icon: '⌁' },
                { label: '02', title: 'EXPLOIT', text: 'Controlled probe', icon: '⌁' },
                { label: '03', title: 'RUNTIME CANARY', text: 'Exact value captured', icon: '◈' },
                { label: '04', title: 'PATCH', text: 'Minimal source change', icon: '⌁' },
                { label: '05', title: 'DUAL GATE', text: 'Security + regression', icon: '⌁' },
              ].map((item, index) => (
                <div key={item.label} className="evidence-chain__node">
                  <span className="evidence-chain__index">{item.label}</span>
                  <div className="evidence-chain__orb" aria-hidden="true">
                    {item.icon}
                  </div>
                  <strong>{item.title}</strong>
                  <span>{item.text}</span>
                  {index < 4 && <i className="evidence-chain__connector" aria-hidden="true" />}
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="landing-cta" aria-labelledby="cta-title">
          <div className="landing-cta__grid" aria-hidden="true" />
          <span className="eyebrow">ARENA ACCESS // READY</span>
          <h2 id="cta-title">The next exploit is already in motion.</h2>
          <p>
            Enter the command center, launch an investigation, and watch EMPEROR DOOM and NOMAD
            GLADIATOR fight over the truth.
          </p>
          <Link to="/arena" className="button button--gold button--large">
            <span>Enter the Arena</span>
            <ArrowUpRightIcon />
          </Link>
          <span className="landing-cta__note">
            Local simulation available now · Live Arena Runner transport pending integration
          </span>
        </section>
      </main>
      <Footer />
    </div>
  );
}
