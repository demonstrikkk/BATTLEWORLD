import { useState } from 'react';
import type { ApprovalDecision, ApprovalRequest, ArenaMode } from '../types/arena';
import { getVulnerability } from '../data/vulnerabilities';
import { formatDateTime } from '../utils/format';
import { LockIcon } from './Icons';

interface ApprovalPanelProps {
  approval: ApprovalRequest;
  mode: ArenaMode;
  onDecision?: (approvalId: string, decision: ApprovalDecision) => Promise<{
    ok: boolean;
    error?: string;
  }>;
}

export function ApprovalPanel({ approval, mode, onDecision }: ApprovalPanelProps) {
  const [submitting, setSubmitting] = useState<ApprovalDecision | null>(null);
  const [error, setError] = useState<string | null>(null);
  const vulnerability = getVulnerability(approval.vulnerabilityId);
  const pending = approval.status === 'PENDING';
  const headingId = `approval-title-${approval.id}`;

  async function handleDecision(decision: ApprovalDecision) {
    if (!onDecision || !pending) return;
    setSubmitting(decision);
    setError(null);
    try {
      const result = await onDecision(approval.id, decision);
      if (!result.ok) {
        setError(result.error ?? 'The approval request could not be completed.');
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'The approval request failed.');
    } finally {
      setSubmitting(null);
    }
  }

  return (
    <section
      className={`approval-panel approval-panel--${approval.status.toLowerCase()}`}
      aria-labelledby={headingId}
    >
      <div className="approval-panel__top">
        <div className="approval-panel__heading">
          <span className="approval-panel__icon" aria-hidden="true">
            <LockIcon />
          </span>
          <div>
            <span className="eyebrow">HUMAN-IN-THE-LOOP // AUTHORIZATION GATE</span>
            <h3 id={headingId}>
              {approval.status === 'PENDING'
                ? 'Operator decision required'
                : approval.status === 'APPROVED'
                  ? 'Operator decision approved'
                  : 'Operator decision rejected'}
            </h3>
          </div>
        </div>
        <span className={`approval-status approval-status--${approval.status.toLowerCase()}`}>
          {approval.status}
        </span>
      </div>

      {vulnerability && (
        <div className="approval-panel__target">
          <span className="approval-panel__target-id">{vulnerability.id}</span>
          <div>
            <strong>{vulnerability.name}</strong>
            <span>
              {vulnerability.cwe} · {vulnerability.method} {vulnerability.endpoint} ·{' '}
              {vulnerability.difficulty}
            </span>
          </div>
          <span className="approval-panel__hp">-{vulnerability.hpDamage} HP</span>
        </div>
      )}

      <div className="approval-panel__grid">
        <div className="approval-panel__block">
          <span className="approval-panel__label">WHY APPROVAL IS REQUIRED</span>
          <p>{approval.reason}</p>
        </div>
        <div className="approval-panel__block">
          <span className="approval-panel__label">RELEVANT EVIDENCE</span>
          <p>{approval.evidence}</p>
        </div>
      </div>

      <div className="approval-panel__attempts">
        <span className="approval-panel__label">
          PATCH ATTEMPTS // {approval.attempts.length}
        </span>
        <ol>
          {approval.attempts.map((attempt) => (
            <li key={attempt.id}>
              <span className="approval-attempt__number">0{attempt.attempt}</span>
              <div>
                <strong>
                  {attempt.file} · {attempt.status}
                </strong>
                <p>{attempt.summary}</p>
                {attempt.gateDetail && <small>{attempt.gateDetail}</small>}
              </div>
            </li>
          ))}
        </ol>
      </div>

      {approval.status === 'PENDING' && (
        <div className="approval-panel__actions">
          <div className="approval-panel__note">
            {mode === 'mock' ? (
              <>
                <span className="status-dot status-dot--amber" aria-hidden="true" />
                LOCAL DEMONSTRATION STATE — decision affects this simulation session only.
              </>
            ) : (
              <>
                <span className="status-dot status-dot--amber" aria-hidden="true" />
                LIVE AUTHORIZATION — this decision is transmitted to the running Arena battle.
              </>
            )}
          </div>
          <div className="approval-panel__buttons">
            <button
              type="button"
              className="button button--danger-ghost"
              disabled={!pending || submitting !== null}
              onClick={() => handleDecision('rejected')}
            >
              {submitting === 'rejected' ? 'Transmitting…' : 'Reject patch'}
            </button>
            <button
              type="button"
              className="button button--gold"
              disabled={!pending || submitting !== null}
              onClick={() => handleDecision('approved')}
            >
              {submitting === 'approved' ? 'Authorizing…' : 'Approve patch'}
            </button>
          </div>
        </div>
      )}

      {approval.status !== 'PENDING' && approval.decidedAt && (
        <p className="approval-panel__resolved">
          {approval.status === 'APPROVED'
            ? 'Operator authorization granted.'
            : 'Operator authorization denied. Patch reverted.'}{' '}
          Recorded {formatDateTime(approval.decidedAt)}.
        </p>
      )}

      {error && (
        <p className="approval-panel__error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
