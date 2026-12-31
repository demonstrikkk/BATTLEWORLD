import { useMemo, useState } from 'react';
import { Header } from '../components/Header';
import { Footer } from '../components/Footer';
import { PageIntro, ArchiveModeNote } from '../components/PageIntro';
import { EmptyState, ErrorState, LoadingState } from '../components/AsyncState';
import { usePatches } from '../hooks/useArenaRecords';
import { getVulnerability } from '../data/vulnerabilities';
import { formatDateTime } from '../utils/format';
import { Link } from 'react-router-dom';
import { ArrowUpRightIcon } from '../components/Icons';

type PatchFilter = 'ALL' | 'ACCEPTED' | 'FAILED' | 'REJECTED';

export function PatchLogsPage() {
  const { data, loading, error, reload } = usePatches();
  const [filter, setFilter] = useState<PatchFilter>('ALL');

  const counts = useMemo(() => {
    const patches = data ?? [];
    return {
      total: patches.length,
      accepted: patches.filter((item) => item.status === 'ACCEPTED').length,
      failed: patches.filter((item) => item.status === 'FAILED').length,
      rejected: patches.filter((item) => item.status === 'REJECTED').length,
    };
  }, [data]);

  const filtered = useMemo(() => {
    const patches = data ?? [];
    return filter === 'ALL' ? patches : patches.filter((item) => item.status === filter);
  }, [data, filter]);

  return (
    <div className="site-shell app-shell records-shell">
      <Header variant="app" />
      <main id="main-content" className="records-page">
        <PageIntro
          eyebrow="ARCHIVE // PATCH LOGS"
          title={
            <>
              Every revision is <span>accountable.</span>
            </>
          }
          description="Inspect drafted, rejected, and accepted source patch attempts. Failed attempts remain in the log with their gate feedback so the remediation path is auditable."
          aside={
            <Link to="/arena" className="button button--gold">
              <span>Return to Arena</span>
              <ArrowUpRightIcon />
            </Link>
          }
        />
        <ArchiveModeNote />

        {loading && <LoadingState label="Loading patch archive…" />}
        {error && <ErrorState message={error} onRetry={reload} />}
        {!loading && !error && data && (
          <>
            <div className="record-metrics">
              <div className="record-metric">
                <span className="eyebrow">PATCH ATTEMPTS</span>
                <strong>{String(counts.total).padStart(2, '0')}</strong>
                <small>Full attempt history</small>
              </div>
              <div className="record-metric record-metric--green">
                <span className="eyebrow">ACCEPTED</span>
                <strong>{String(counts.accepted).padStart(2, '0')}</strong>
                <small>Both gates passed and accepted</small>
              </div>
              <div className="record-metric record-metric--red">
                <span className="eyebrow">FAILED GATES</span>
                <strong>{String(counts.failed).padStart(2, '0')}</strong>
                <small>Gate feedback available</small>
              </div>
              <div className="record-metric record-metric--amber">
                <span className="eyebrow">HUMAN REJECTED</span>
                <strong>{String(counts.rejected).padStart(2, '0')}</strong>
                <small>Rolled back by operator</small>
              </div>
            </div>

            <div className="record-toolbar">
              <span className="eyebrow">FILTER BY STATUS</span>
              <div className="filter-group" role="group" aria-label="Filter patch logs by status">
                {(['ALL', 'ACCEPTED', 'FAILED', 'REJECTED'] as const).map((item) => (
                  <button
                    key={item}
                    type="button"
                    className={`filter-button ${filter === item ? 'filter-button--active' : ''}`}
                    aria-pressed={filter === item}
                    onClick={() => setFilter(item)}
                  >
                    {item === 'ALL' ? 'All attempts' : item.toLowerCase()}
                  </button>
                ))}
              </div>
            </div>

            {filtered.length === 0 ? (
              <EmptyState title="No patch attempts match this filter.">
                Try another status or return to the Arena to generate a new mission.
              </EmptyState>
            ) : (
              <ol className="patch-log-list">
                {filtered.map((attempt) => {
                  const vulnerability = getVulnerability(attempt.vulnerabilityId);
                  return (
                    <li
                      key={attempt.id}
                      className={`patch-log-card patch-log-card--${attempt.status.toLowerCase()}`}
                    >
                      <div className="patch-log-card__rail">
                        <span className="patch-log-card__attempt">0{attempt.attempt}</span>
                        <span className="patch-log-card__line" aria-hidden="true" />
                      </div>
                      <div className="patch-log-card__body">
                        <div className="patch-log-card__top">
                          <div>
                            <span className="eyebrow">
                              {attempt.battleId} // {attempt.vulnerabilityId}
                            </span>
                            <h2>
                              {vulnerability ? vulnerability.name : attempt.vulnerabilityId}
                            </h2>
                          </div>
                          <span className={`patch-status patch-status--${attempt.status.toLowerCase()}`}>
                            {attempt.status}
                          </span>
                        </div>
                        <div className="patch-log-card__file">{attempt.file}</div>
                        <p>{attempt.summary}</p>
                        {attempt.gateDetail && (
                          <div className="patch-log-card__gate">
                            <span>VERIFICATION FEEDBACK</span>
                            <p>{attempt.gateDetail}</p>
                          </div>
                        )}
                        <div className="patch-log-card__meta">
                          <span>Attempt {attempt.attempt}</span>
                          <span>Recorded {formatDateTime(attempt.createdAt)}</span>
                          <Link to={`/vulnerabilities/${attempt.vulnerabilityId}`} className="text-link">
                            Vulnerability detail <ArrowUpRightIcon />
                          </Link>
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
          </>
        )}
      </main>
      <Footer compact />
    </div>
  );
}
