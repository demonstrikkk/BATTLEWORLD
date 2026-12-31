import type { GateStatus } from '../types/arena';
import { CoreIcon, ShieldIcon } from './Icons';

const STATUS_LABEL: Record<GateStatus, string> = {
  PENDING: 'PENDING',
  RUNNING: 'RUNNING',
  PASSED: 'PASSED',
  FAILED: 'FAILED',
  INCONCLUSIVE: 'INCONCLUSIVE',
};

export interface VerificationGateProps {
  gateNumber: 1 | 2;
  kind: 'shield' | 'core';
  status: GateStatus;
  detail: string;
}

export function VerificationGate({
  gateNumber,
  kind,
  status,
  detail,
}: VerificationGateProps) {
  const title =
    gateNumber === 1 ? 'SECURITY VERIFICATION' : 'FUNCTIONAL REGRESSION';
  const subtitle =
    gateNumber === 1
      ? 'Original exploit replay must be blocked.'
      : 'Legitimate behavior must remain intact.';
  const Icon = kind === 'shield' ? ShieldIcon : CoreIcon;

  return (
    <article
      className={`verification-gate verification-gate--${kind} verification-gate--${status.toLowerCase()}`}
      data-status={status}
      aria-label={`Gate ${gateNumber}: ${title}, ${STATUS_LABEL[status]}`}
    >
      <div className="verification-gate__icon" aria-hidden="true">
        <span className="verification-gate__ping" />
        <Icon />
      </div>
      <div className="verification-gate__body">
        <div className="verification-gate__topline">
          <span className="verification-gate__index">GATE {gateNumber}</span>
          <span className={`gate-status gate-status--${status.toLowerCase()}`}>
            <i aria-hidden="true" />
            {STATUS_LABEL[status]}
          </span>
        </div>
        <h3>{title}</h3>
        <p className="verification-gate__subtitle">{subtitle}</p>
        <p className="verification-gate__detail">{detail}</p>
        {status === 'RUNNING' && <span className="verification-gate__sweep" aria-hidden="true" />}
      </div>
    </article>
  );
}

export function VerificationGatesPanel({
  security,
  functional,
  securityDetail,
  functionalDetail,
}: {
  security: GateStatus;
  functional: GateStatus;
  securityDetail: string;
  functionalDetail: string;
}) {
  const bothPassed = security === 'PASSED' && functional === 'PASSED';
  const hasFailure = security === 'FAILED' || functional === 'FAILED';
  const summary = bothPassed
    ? 'Both gates cleared. Patch is eligible for acceptance.'
    : hasFailure
      ? 'Patch blocked. Resolve the failed verification before acceptance.'
      : security === 'INCONCLUSIVE' || functional === 'INCONCLUSIVE'
        ? 'Verification incomplete. Re-run both gates on a valid patch.'
        : security === 'RUNNING' || functional === 'RUNNING'
          ? 'Verification in progress. Do not accept the patch yet.'
          : 'Awaiting a patch candidate. Both gates must pass for acceptance.';

  return (
    <section className="verification-panel" aria-label="Two verification gates">
      <div className="section-micro-head">
        <span className="eyebrow">DUAL-GATE VERIFICATION</span>
        <span className="section-micro-head__rule" />
        <span className="section-micro-head__meta">2 / 2 REQUIRED</span>
      </div>
      <div className="verification-panel__gates">
        <VerificationGate
          gateNumber={1}
          kind="shield"
          status={security}
          detail={securityDetail}
        />
        <VerificationGate
          gateNumber={2}
          kind="core"
          status={functional}
          detail={functionalDetail}
        />
      </div>
      <p
        className={`verification-panel__rule ${
          bothPassed ? 'verification-panel__rule--pass' : hasFailure ? 'verification-panel__rule--fail' : ''
        }`}
      >
        <span aria-hidden="true">{bothPassed ? '✓' : hasFailure ? '!' : '◇'}</span>
        {summary}
      </p>
    </section>
  );
}
