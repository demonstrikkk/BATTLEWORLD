import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Header } from '../components/Header';
import { Footer } from '../components/Footer';
import { PageIntro, ArchiveModeNote } from '../components/PageIntro';
import { ArrowUpRightIcon, LockIcon } from '../components/Icons';
import { PHASES, VULNERABILITIES } from '../data/vulnerabilities';

type PhaseFilter = 'ALL' | 1 | 2 | 3 | 4;

export function VulnerabilitiesPage() {
  const [filter, setFilter] = useState<PhaseFilter>('ALL');

  const filtered = useMemo(
    () => (filter === 'ALL' ? VULNERABILITIES : VULNERABILITIES.filter((item) => item.phase === filter)),
    [filter]
  );

  return (
    <div className="site-shell app-shell records-shell">
      <Header variant="app" />
      <main id="main-content" className="records-page">
        <PageIntro
          eyebrow="ARSENAL // VULNERABILITY MATRIX"
          title={
            <>
              Twelve controlled flaws. <span>One escalation ladder.</span>
            </>
          }
          description="Each profile is a real route in the local vulnerable target, paired with a legitimate behavior that must keep working after remediation. Every exploit proves success with a unique runtime canary."
          aside={
            <Link to="/arena" className="button button--gold">
              <span>Return to Arena</span>
              <ArrowUpRightIcon />
            </Link>
          }
        />
        <ArchiveModeNote />

        <div className="vuln-summary">
          {PHASES.map((phase) => {
            const count = VULNERABILITIES.filter((item) => item.phase === phase.phase).length;
            return (
              <div key={phase.phase} className={`vuln-summary__phase phase-tone--${phase.difficulty.toLowerCase()}`}>
                <span className="eyebrow">PHASE {String(phase.phase).padStart(2, '0')} // {phase.difficulty.toUpperCase()}</span>
                <strong>{phase.codename}</strong>
                <div>
                  <span>{count} scenarios</span>
                  <span>-{phase.hpDamage} HP each</span>
                </div>
              </div>
            );
          })}
        </div>

        <div className="record-toolbar">
          <span className="eyebrow">FILTER BY PHASE</span>
          <div className="filter-group" role="group" aria-label="Filter vulnerabilities by phase">
            <button
              type="button"
              className={`filter-button ${filter === 'ALL' ? 'filter-button--active' : ''}`}
              aria-pressed={filter === 'ALL'}
              onClick={() => setFilter('ALL')}
            >
              All 12
            </button>
            {PHASES.map((phase) => (
              <button
                key={phase.phase}
                type="button"
                className={`filter-button ${filter === phase.phase ? 'filter-button--active' : ''}`}
                aria-pressed={filter === phase.phase}
                onClick={() => setFilter(phase.phase)}
              >
                Phase {phase.phase}
              </button>
            ))}
          </div>
        </div>

        <div className="vuln-grid">
          {filtered.map((vulnerability) => (
            <Link
              key={vulnerability.id}
              to={`/vulnerabilities/${vulnerability.id}`}
              className={`vuln-card phase-tone--${vulnerability.difficulty.toLowerCase()}`}
            >
              <div className="vuln-card__top">
                <span className="vuln-card__id">{vulnerability.id}</span>
                <span className="vuln-card__phase">
                  PHASE {vulnerability.phase} · {vulnerability.difficulty.toUpperCase()}
                </span>
              </div>
              <h2>{vulnerability.name}</h2>
              <div className="vuln-card__meta">
                <span>{vulnerability.cwe}</span>
                <span>{vulnerability.category}</span>
                {vulnerability.authRequired && (
                  <span className="vuln-card__auth">
                    <LockIcon /> Auth required
                  </span>
                )}
              </div>
              <div className="vuln-card__route">
                <b>{vulnerability.method}</b>
                <code>{vulnerability.endpoint}</code>
              </div>
              <p>{vulnerability.description}</p>
              <div className="vuln-card__footer">
                <span>
                  CANARY ID <code>{vulnerability.evidenceIdentifier}</code>
                </span>
                <span className="vuln-card__damage">-{vulnerability.hpDamage} HP</span>
                <ArrowUpRightIcon />
              </div>
            </Link>
          ))}
        </div>
      </main>
      <Footer compact />
    </div>
  );
}
