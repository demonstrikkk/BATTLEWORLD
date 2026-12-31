import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Header } from '../components/Header';
import { Footer } from '../components/Footer';
import { PageIntro, ArchiveModeNote } from '../components/PageIntro';
import { MissionHistory } from '../components/MissionHistory';
import { EmptyState, ErrorState, LoadingState } from '../components/AsyncState';
import { ArrowUpRightIcon } from '../components/Icons';
import { useHistory } from '../hooks/useArenaRecords';

type OutcomeFilter = 'ALL' | 'VICTORY' | 'DEFEAT';

export function HistoryPage() {
  const { data, loading, error, reload } = useHistory();
  const [filter, setFilter] = useState<OutcomeFilter>('ALL');

  const stats = useMemo(() => {
    const results = data ?? [];
    return {
      total: results.length,
      victories: results.filter((item) => item.outcome === 'VICTORY').length,
      defeats: results.filter((item) => item.outcome === 'DEFEAT').length,
      bestHp: results.reduce((best, item) => Math.max(best, item.blueHpRemaining), 0),
    };
  }, [data]);

  const filtered = useMemo(() => {
    const results = data ?? [];
    return filter === 'ALL' ? results : results.filter((item) => item.outcome === filter);
  }, [data, filter]);

  return (
    <div className="site-shell app-shell records-shell">
      <Header variant="app" />
      <main id="main-content" className="records-page">
        <PageIntro
          eyebrow="ARCHIVE // INVESTIGATION HISTORY"
          title={
            <>
              Every engagement leaves <span>a trace.</span>
            </>
          }
          description="Review completed battles, the operator command that opened them, the final Blue integrity, and how far EMPEROR DOOM pushed the escalation ladder."
          aside={
            <Link to="/arena" className="button button--gold">
              <span>Return to Arena</span>
              <ArrowUpRightIcon />
            </Link>
          }
        />
        <ArchiveModeNote />

        {loading && <LoadingState label="Opening investigation archive…" />}
        {error && <ErrorState message={error} onRetry={reload} />}
        {!loading && !error && data && (
          <>
            <div className="record-metrics">
              <div className="record-metric">
                <span className="eyebrow">COMPLETED BATTLES</span>
                <strong>{String(stats.total).padStart(2, '0')}</strong>
                <small>Recorded simulation engagements</small>
              </div>
              <div className="record-metric record-metric--green">
                <span className="eyebrow">BLUE VICTORIES</span>
                <strong>{String(stats.victories).padStart(2, '0')}</strong>
                <small>NOMAD GLADIATOR holds the line</small>
              </div>
              <div className="record-metric record-metric--red">
                <span className="eyebrow">RED VICTORIES</span>
                <strong>{String(stats.defeats).padStart(2, '0')}</strong>
                <small>Blue core reduced to zero</small>
              </div>
              <div className="record-metric">
                <span className="eyebrow">BEST REMAINING HP</span>
                <strong>{String(stats.bestHp).padStart(2, '0')}</strong>
                <small>Highest surviving Blue integrity</small>
              </div>
            </div>

            <div className="record-toolbar">
              <span className="eyebrow">FILTER BY OUTCOME</span>
              <div className="filter-group" role="group" aria-label="Filter investigations by outcome">
                {(['ALL', 'VICTORY', 'DEFEAT'] as const).map((item) => (
                  <button
                    key={item}
                    type="button"
                    className={`filter-button ${filter === item ? 'filter-button--active' : ''}`}
                    aria-pressed={filter === item}
                    onClick={() => setFilter(item)}
                  >
                    {item === 'ALL' ? 'All battles' : item === 'VICTORY' ? 'Blue victory' : 'Red victory'}
                  </button>
                ))}
              </div>
            </div>

            {filtered.length === 0 ? (
              <EmptyState title="No investigations match this filter.">
                Change the outcome filter or return to the Arena to start a new engagement.
              </EmptyState>
            ) : (
              <MissionHistory results={filtered} />
            )}
          </>
        )}
      </main>
      <Footer compact />
    </div>
  );
}
