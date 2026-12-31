import { useEffect } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Header } from '../components/Header';
import { Footer } from '../components/Footer';
import { PageIntro, ArchiveModeNote } from '../components/PageIntro';
import { EmptyState, ErrorState, LoadingState } from '../components/AsyncState';
import { ArrowUpRightIcon } from '../components/Icons';
import { useHistory } from '../hooks/useArenaRecords';
import { formatDateTime } from '../utils/format';

export function ResultsPage() {
  const { data, loading, error, reload } = useHistory();
  const location = useLocation();

  useEffect(() => {
    if (!data || !location.hash) return;
    const element = document.getElementById(location.hash.slice(1));
    element?.scrollIntoView?.({ block: 'start' });
  }, [data, location.hash]);

  return (
    <div className="site-shell app-shell records-shell">
      <Header variant="app" />
      <main id="main-content" className="records-page">
        <PageIntro
          eyebrow="ARCHIVE // BATTLE RESULTS"
          title={
            <>
              The outcome is <span>measured.</span>
            </>
          }
          description="Final reports from completed local engagements. Blue HP remaining, phase reached, exploits landed, accepted patches, and maximum strike chain are preserved for every battle."
          aside={
            <Link to="/arena" className="button button--gold">
              <span>Start another battle</span>
              <ArrowUpRightIcon />
            </Link>
          }
        />
        <ArchiveModeNote />

        {loading && <LoadingState label="Compiling battle results…" />}
        {error && <ErrorState message={error} onRetry={reload} />}
        {!loading && !error && data && (
          <>
            {data.length === 0 ? (
              <EmptyState title="No completed battles yet.">
                Enter the Arena and issue a command to generate the first battle result.
              </EmptyState>
            ) : (
              <div className="result-list">
                {data.map((result) => (
                  <article
                    key={result.id}
                    id={result.battleId}
                    className={`result-card result-card--${result.outcome.toLowerCase()}`}
                  >
                    <div className="result-card__banner">
                      <div>
                        <span className="eyebrow">
                          {result.battleId} //{' '}
                          {result.scenario === 'defense-drill' ? 'DEFENSIVE DRILL' : 'FULL AUDIT'}
                        </span>
                        <h2>{result.outcome === 'VICTORY' ? 'Blue holds the line.' : 'Blue core breached.'}</h2>
                        <p className="result-card__command">&gt; {result.command}</p>
                      </div>
                      <div className="result-card__outcome">
                        <span>FINAL OUTCOME</span>
                        <strong>{result.outcome}</strong>
                        <small>{result.summary}</small>
                      </div>
                    </div>

                    <div className="result-card__metrics">
                      <div className="result-metric result-metric--hp">
                        <span>GLOBAL BLUE HP</span>
                        <strong>
                          {result.blueHpRemaining}
                          <small>/ 100</small>
                        </strong>
                        <div
                          className="result-metric__bar"
                          role="img"
                          aria-label={`${result.blueHpRemaining} of 100 Blue HP remaining`}
                        >
                          <i style={{ width: `${result.blueHpRemaining}%` }} />
                        </div>
                      </div>
                      <div className="result-metric">
                        <span>PHASE REACHED</span>
                        <strong>{result.phaseReached}</strong>
                        <small>of 4 escalation phases</small>
                      </div>
                      <div className="result-metric">
                        <span>EXPLOITS LANDED</span>
                        <strong>{result.exploitsLanded}</strong>
                        <small>Canary-verified attacks</small>
                      </div>
                      <div className="result-metric">
                        <span>PATCHES ACCEPTED</span>
                        <strong>{result.patchesAccepted}</strong>
                        <small>Passed both gates</small>
                      </div>
                      <div className="result-metric">
                        <span>MAX STRIKE CHAIN</span>
                        <strong>{result.maxStrikeChain}</strong>
                        <small>Consecutive unblocked strikes</small>
                      </div>
                    </div>

                    <div className="result-card__detail">
                      <div>
                        <span className="eyebrow">VULNERABILITIES ENGAGED</span>
                        {result.vulnerabilitiesEngaged.length > 0 ? (
                          <div className="result-card__chips">
                            {result.vulnerabilitiesEngaged.map((id) => (
                              <Link key={id} to={`/vulnerabilities/${id}`} className="result-chip">
                                {id}
                              </Link>
                            ))}
                          </div>
                        ) : (
                          <p className="result-card__none">No vulnerability was engaged.</p>
                        )}
                      </div>
                      <dl className="result-card__times">
                        <div>
                          <dt>Started</dt>
                          <dd>{formatDateTime(result.startedAt)}</dd>
                        </div>
                        <div>
                          <dt>Finished</dt>
                          <dd>{formatDateTime(result.finishedAt)}</dd>
                        </div>
                        <div>
                          <dt>Scenario</dt>
                          <dd>{result.scenario === 'defense-drill' ? 'Defensive drill' : 'Full audit'}</dd>
                        </div>
                      </dl>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </>
        )}
      </main>
      <Footer compact />
    </div>
  );
}
