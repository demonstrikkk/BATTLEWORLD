import type { BlueStatus, RedStatus } from '../types/arena';
import { formatAgentStatus } from '../utils/format';

const RED_DESCRIPTIONS: Record<RedStatus, string> = {
  IDLE: 'Waiting for the next tactical command.',
  ANALYZING: 'Mapping the active endpoint and selecting an exploit path.',
  ATTACKING: 'A strike is in flight against the Blue perimeter.',
  EXPLOIT_SUCCESS: 'Proof-of-Exploit confirmed. The core has taken damage.',
  ATTACK_BLOCKED: 'The patched route rejected the replay. No canary returned.',
};

const BLUE_DESCRIPTIONS: Record<BlueStatus, string> = {
  IDLE: 'Perimeter quiet. Defensive core standing by.',
  ANALYZING: 'Tracing the root cause and preparing a minimal source patch.',
  PATCHING: 'Drafting or revising a candidate patch for the active route.',
  DEFENDING: 'Aegis active. Replying to the latest attack with a verified control.',
  PATCH_VERIFIED: 'Both gates passed. The accepted patch is holding.',
  HUMAN_APPROVAL_REQUIRED: 'Patch is verified but paused for operator authorization.',
};

export function getAgentStatusDescription(
  agent: 'red' | 'blue',
  status: RedStatus | BlueStatus
): string {
  if (agent === 'red') return RED_DESCRIPTIONS[status as RedStatus] ?? 'Status telemetry unavailable.';
  return BLUE_DESCRIPTIONS[status as BlueStatus] ?? 'Status telemetry unavailable.';
}

export function AgentStatus({
  agent,
  status,
  showDescription = false,
}: {
  agent: 'red' | 'blue';
  status: RedStatus | BlueStatus;
  showDescription?: boolean;
}) {
  const label = formatAgentStatus(status);
  return (
    <div className={`agent-status agent-status--${agent}`} data-status={status}>
      <span className="agent-status__badge">
        <i aria-hidden="true" />
        <span>{label}</span>
      </span>
      {showDescription && (
        <p className="agent-status__description">{getAgentStatusDescription(agent, status)}</p>
      )}
    </div>
  );
}
