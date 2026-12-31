import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Header } from '../components/Header';
import { Footer } from '../components/Footer';
import { PageIntro, ArchiveModeNote } from '../components/PageIntro';
import { EmptyState, ErrorState, LoadingState } from '../components/AsyncState';
import { ArrowUpRightIcon, LockIcon } from '../components/Icons';
import { useApprovals } from '../hooks/useArenaRecords';
import { getVulnerability } from '../data/vulnerabilities';
import { formatDateTime } from '../utils/format';
import type { ApprovalStatus } from '../types/arena';

type ApprovalFilter = 'ALL' | ApprovalStatus;

export function ApprovalsPage() {
  const { data, loading, error, reload } = useApprovals();
  const [filter, setFilter] = useState<ApprovalFilter>('ALL');

  const counts = useMemo(() => {
    const approvals = data ?? [];
    return {
      total: approvals.length,
      pending: approvals.filter((item) => item.status === 'PENDING').length,
      approved: approvals.filter((item) => item.status === 'APPROVED').length,
      rejected: approvals.filter((item) => item.status === 'REJECTED').length,
    };
  }, [data]);

  const filtered = useMemo(() => {
    const approvals = data ?? [];
    return filter === 'ALL' ? approvals : approvals.filter((item) => item.status === filter);
  }, [data, filter]);

  return (
    <div className="site-shell app-shell records-shell">
      <Header variant="app" />
      <main id="main-content" className="records-page">
        <PageIntro
          eyebrow="ARCHIVE // APPROVAL HISTORY"
          title={
            <>
              High-risk changes require <span>a human.</span>
            </>
          }
          description="Security-sensitive patches pause for operator authorization. This log preserves every request, its stated reason, the patch attempt count, and the final decision."
          aside={
            <Link to="/arena" className="button button--gold">
              <span>Return to Arena</span>
              <ArrowUpRightIcon />
            </Link>
          }
        />
        <ArchiveModeNote />

        {loading && <LoadingState label="Opening approval archive…" />}
        {error && <ErrorState message={error} onRetry={reload} />}
        {!loading && !error && data && (
          <>
            <div className="record-metrics">
              <div className="record-metric">
                <span className="eyebrow">REQUESTS</span>
                <strong>{String(counts.total).padStart(2, '0')}</strong>
                <small>Operator decisions on record</small>
              </div>
              <div className="record-metric record-metric--amber">
                <span className="eyebrow">PENDING</span>
                <strong>{String(counts.pending).padStart(2, '0')}</strong>
                <small>Awaiting an operator</small>
              </div>
              <div className="record-metric record-metric--green">
                <span className="eyebrow">APPROVED</span>
                <strong>{String(counts.approved).padStart(2, '0')}</strong>
                <small>Patch authorized to apply</small>
              </div>
              <div className="record-metric record-metric--red">
                <span className="eyebrow">REJECTED</span>
                <strong>{String(counts.rejected).padStart(2, '0')}</strong>
                <small>Patch rolled back</small>
              </div>
            </div>

            <div className="record-toolbar">
              <span className="eyebrow">FILTER BY DECISION</span>
              <div className="filter-group" role="group" aria-label="Filter approvals by status">
                {(['ALL', 'PENDING', 'APPROVED', 'REJECTED'] as const).map((item) => (
                  <button
                    key={item}
                    type="button"
                    className={`filter-button ${filter === item ? 'filter-button--active' : ''}`}
                    aria-pressed={filter === item}
                    onClick={() => setFilter(item)}
                  >
                    {item === 'ALL' ? 'All requests' : item.toLowerCase()}
                  </button>
                ))}
              </div>
            </div>

            {filtered.length === 0 ? (
              <EmptyState title="No approval requests match this filter.">
                Change the decision filter or run an investigation that reaches an approval checkpoint.
              </EmptyState>
            ) : (
              <ol className="approval-log-list">
                {filtered.map((record) => {
                  const vulnerability = getVulnerability(record.vulnerabilityId);
                  return (
                    <li
                      key={record.id}
                      className={`approval-log-card approval-log-card--${record.status.toLowerCase()}`}
                    >
                      <div className="approval-log-card__icon" aria-hidden="true">
                        <LockIcon />
                      </div>
                      <div className="approval-log-card__body">
                        <div className="approval-log-card__top">
                          <div>
                            <span className="eyebrow">
                              {record.id} // {record.vulnerabilityId}
                            </span>
                            <h2>{vulnerability ? vulnerability.name : record.vulnerabilityId}</h2>
                          </div>
                          <span className={`approval-status approval-status--${record.status.toLowerCase()}`}>
                            {record.status}
                          </span>
                        </div>
                        <p className="approval-log-card__reason">{record.reason}</p>
                        <div className="approval-log-card__meta">
                          <span>
                            <b>Battle</b> {record.battleId}
                          </span>
                          <span>
                            <b>Requested</b> {formatDateTime(record.requestedAt)}
                          </span>
                          <span>
                            <b>Decided</b>{' '}
                            {record.decidedAt ? formatDateTime(record.decidedAt) : 'Awaiting operator'}
                          </span>
                          <span>
                            <b>Attempts</b> {record.attempts}
                          </span>
                          <Link to={`/vulnerabilities/${record.vulnerabilityId}`} className="text-link">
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
