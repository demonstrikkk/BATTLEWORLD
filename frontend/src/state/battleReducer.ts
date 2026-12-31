import type {
  ApprovalRequest,
  ArenaEvent,
  BattleSession,
  FeedActor,
  FeedMessage,
  FeedTone,
  PatchAttempt,
  TimelineEntry,
} from '../types/arena';
import { getDefaultSession } from '../services/mockArenaGateway';

export type BattleAction =
  | { type: 'event'; event: ArenaEvent; simulated: boolean }
  | { type: 'reset' };

function withMessage(
  state: BattleSession,
  message: Omit<FeedMessage, 'id' | 'simulated'> & { simulated?: boolean }
): BattleSession {
  const entry: FeedMessage = {
    ...message,
    id: `msg-${state.id ?? 'ready'}-${state.messages.length}`,
    simulated: message.simulated ?? state.messages[0]?.simulated ?? true,
  };
  return { ...state, messages: [...state.messages, entry] };
}

function withTimeline(
  state: BattleSession,
  entry: Omit<TimelineEntry, 'id'>
): BattleSession {
  const item: TimelineEntry = {
    ...entry,
    id: `tl-${state.id ?? 'ready'}-${state.timeline.length}`,
  };
  return { ...state, timeline: [...state.timeline, item] };
}

function upsertLocalPatch(patches: PatchAttempt[], attempt: PatchAttempt): PatchAttempt[] {
  const index = patches.findIndex((item) => item.id === attempt.id);
  if (index < 0) return [...patches, attempt];
  return patches.map((item) => (item.id === attempt.id ? attempt : item));
}

function updateApprovalAttempt(
  approval: ApprovalRequest | null,
  attempt: PatchAttempt
): ApprovalRequest | null {
  if (!approval || !approval.attempts.some((item) => item.id === attempt.id)) return approval;
  return {
    ...approval,
    attempts: approval.attempts.map((item) => (item.id === attempt.id ? attempt : item)),
  };
}

function toneForGates(state: BattleSession): FeedTone {
  const values = [state.gates.security, state.gates.functional];
  if (values.some((value) => value === 'FAILED')) return 'danger';
  if (values.every((value) => value === 'PASSED')) return 'green';
  if (values.some((value) => value === 'RUNNING')) return 'blue';
  if (values.some((value) => value === 'INCONCLUSIVE')) return 'gold';
  return 'neutral';
}

function actorTitle(actor: FeedActor): string {
  switch (actor) {
    case 'red':
      return 'EMPEROR DOOM';
    case 'blue':
      return 'NOMAD GLADIATOR';
    case 'operator':
      return 'OPERATOR COMMAND';
    case 'gate':
      return 'VERIFICATION CORE';
    case 'approval':
      return 'HUMAN AUTHORIZATION';
    default:
      return 'ARENA CONTROL';
  }
}

function patchTone(attempt: PatchAttempt): FeedTone {
  if (attempt.status === 'ACCEPTED') return 'green';
  if (attempt.status === 'FAILED' || attempt.status === 'REJECTED') return 'danger';
  return 'blue';
}

export function battleReducer(state: BattleSession, action: BattleAction): BattleSession {
  if (action.type === 'reset') {
    return getDefaultSession();
  }

  const { event, simulated } = action;

  switch (event.type) {
    case 'battle_started': {
      const fresh = getDefaultSession();
      let next: BattleSession = {
        ...fresh,
        id: event.battleId,
        command: event.command,
        projectId: event.projectId ?? null,
        projectName: event.projectName ?? null,
        tier: event.tier ?? null,
        scenario: event.scenario,
        status: 'ACTIVE',
        startedAt: event.at,
        redStatus: 'ANALYZING',
        blueStatus: 'ANALYZING',
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'operator',
        title: actorTitle('operator'),
        text: event.projectName
          ? `Target project: ${event.projectName}`
          : event.command,
        tone: 'gold',
        simulated,
      });
      next = withMessage(next, {
        at: event.at,
        actor: 'system',
        title: simulated ? 'SIMULATION LINK ACTIVE' : 'LIVE LINK ACTIVE',
        text: simulated
          ? `Engagement ${event.battleId} opened in local simulation.${
              event.tier ? ` Analyzer tier: ${event.tier}.` : ''
            } Scenario: ${
              event.scenario === 'defense-drill' ? 'defensive hardening drill' : 'full-spectrum audit'
            }.`
          : `Engagement ${event.battleId} opened on the live Arena transport.${
              event.tier ? ` Analyzer tier: ${event.tier}.` : ''
            }`,
        tone: 'neutral',
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'system',
        title: 'ENGAGEMENT OPEN',
        detail: `${event.battleId} // ${event.scenario === 'defense-drill' ? 'DEFENSE DRILL' : 'FULL AUDIT'}`,
        tone: 'gold',
      });
      return next;
    }

    case 'phase_changed': {
      const phaseName =
        event.phase === 1
          ? 'INCURSION'
          : event.phase === 2
            ? 'BREACH'
            : event.phase === 3
              ? 'SIEGE'
              : 'EXTINCTION';
      let next: BattleSession = { ...state, phase: event.phase };
      next = withMessage(next, {
        at: event.at,
        actor: 'system',
        title: `PHASE ${event.phase} // ${phaseName}`,
        text: event.message,
        tone: 'gold',
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'system',
        title: `PHASE ${event.phase} // ${phaseName}`,
        detail: event.message,
        tone: 'gold',
      });
      return next;
    }

    case 'vulnerability_started': {
      let next: BattleSession = {
        ...state,
        vulnerabilityId: event.vulnerabilityId,
        gates: { security: 'PENDING', functional: 'PENDING' },
        gateDetails: {
          security: 'Awaiting exploit verification and candidate patch.',
          functional: 'No candidate patch has entered regression.',
        },
        approval: null,
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'system',
        title: 'TARGET ACQUIRED',
        text: event.message,
        tone: 'red',
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'system',
        title: `TARGET ${event.vulnerabilityId}`,
        detail: event.message,
        tone: 'red',
      });
      return next;
    }

    case 'red_status': {
      let next: BattleSession = { ...state, redStatus: event.status };
      if (event.message) {
        next = withMessage(next, {
          at: event.at,
          actor: 'red',
          title: 'EMPEROR DOOM',
          text: event.message,
          tone: event.status === 'ATTACK_BLOCKED' ? 'blue' : 'red',
          simulated,
        });
        next = withTimeline(next, {
          at: event.at,
          actor: 'red',
          title: `RED // ${event.status.replace('_', ' ')}`,
          detail: event.message,
          tone: event.status === 'ATTACK_BLOCKED' ? 'blue' : 'red',
        });
      }
      return next;
    }

    case 'blue_status': {
      let next: BattleSession = { ...state, blueStatus: event.status };
      if (event.message) {
        next = withMessage(next, {
          at: event.at,
          actor: 'blue',
          title: 'NOMAD GLADIATOR',
          text: event.message,
          tone: event.status === 'HUMAN_APPROVAL_REQUIRED' ? 'gold' : 'blue',
          simulated,
        });
        next = withTimeline(next, {
          at: event.at,
          actor: 'blue',
          title: `BLUE // ${event.status.replaceAll('_', ' ')}`,
          detail: event.message,
          tone: event.status === 'PATCH_VERIFIED' ? 'green' : 'blue',
        });
      }
      return next;
    }

    case 'exploit': {
      let next: BattleSession = {
        ...state,
        blueHp: event.blueHpAfter,
        strikes: event.strikes,
        maxStrikes: Math.max(state.maxStrikes, event.strikes),
        redStatus: 'EXPLOIT_SUCCESS',
        gates: { security: 'PENDING', functional: 'PENDING' },
        gateDetails: {
          security: 'Exploit captured. Waiting for a candidate patch.',
          functional: 'Regression has not started.',
        },
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'red',
        title: 'EMPEROR DOOM // PROOF-OF-EXPLOIT',
        text: event.message,
        tone: 'danger',
        evidence: event.evidence,
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'red',
        title: 'POE CAPTURED',
        detail: `${event.evidence.identifier} // ${event.evidence.endpoint} // -${event.hpDamage} HP`,
        tone: 'danger',
      });
      return next;
    }

    case 'attack_blocked': {
      let next: BattleSession = {
        ...state,
        redStatus: 'ATTACK_BLOCKED',
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'blue',
        title: 'NOMAD GLADIATOR // IMPACT NEGATED',
        text: event.message,
        tone: 'green',
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'blue',
        title: 'ATTACK BLOCKED',
        detail: event.message,
        tone: 'green',
      });
      return next;
    }

    case 'patch_activity': {
      let next: BattleSession = {
        ...state,
        strikes: event.attempt.status === 'ACCEPTED' ? 0 : state.strikes,
        patches: upsertLocalPatch(state.patches, event.attempt),
        approval: updateApprovalAttempt(state.approval, event.attempt),
        messages: state.messages.map((message) => {
          if (!message.approval) return message;
          const approval = updateApprovalAttempt(message.approval, event.attempt);
          return !approval || approval === message.approval ? message : { ...message, approval };
        }),
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'blue',
        title: `NOMAD GLADIATOR // PATCH ${event.attempt.status}`,
        text: event.message,
        tone: patchTone(event.attempt),
        patch: event.attempt,
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'patch',
        title: `${event.attempt.vulnerabilityId} PATCH // ${event.attempt.status}`,
        detail: event.message,
        tone: patchTone(event.attempt),
      });
      return next;
    }

    case 'gates': {
      let next: BattleSession = {
        ...state,
        gates: { security: event.security, functional: event.functional },
        gateDetails: event.details,
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'gate',
        title: `GATES // ${event.security} / ${event.functional}`,
        text: event.message,
        tone: toneForGates(next),
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'gate',
        title: 'VERIFICATION',
        detail: `Gate 1 ${event.security} · Gate 2 ${event.functional}`,
        tone: toneForGates(next),
      });
      return next;
    }

    case 'approval_requested': {
      let next: BattleSession = {
        ...state,
        status: 'AWAITING_APPROVAL',
        approval: event.request,
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'approval',
        title: 'HUMAN AUTHORIZATION REQUIRED',
        text: event.message,
        tone: 'gold',
        approvalId: event.request.id,
        approval: event.request,
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'approval',
        title: 'HUMAN APPROVAL',
        detail: `${event.request.vulnerabilityId} patch waiting for operator decision`,
        tone: 'gold',
      });
      return next;
    }

    case 'approval_resolved': {
      const approvalStatus = event.decision === 'approved' ? 'APPROVED' : 'REJECTED';
      let next: BattleSession = {
        ...state,
        status: 'ACTIVE',
        approval:
          state.approval && state.approval.id === event.approvalId
            ? {
                ...state.approval,
                status: approvalStatus,
                decidedAt: event.at,
              }
            : state.approval,
        messages: state.messages.map((message) =>
          message.approvalId === event.approvalId && message.approval
            ? {
                ...message,
                approval: {
                  ...message.approval,
                  status: approvalStatus,
                  decidedAt: event.at,
                },
              }
            : message
        ),
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'system',
        title: event.decision === 'approved' ? 'AUTHORIZATION GRANTED' : 'AUTHORIZATION DENIED',
        text: event.message,
        tone: event.decision === 'approved' ? 'green' : 'danger',
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'approval',
        title: event.decision === 'approved' ? 'APPROVED' : 'REJECTED',
        detail: event.message,
        tone: event.decision === 'approved' ? 'green' : 'danger',
      });
      return next;
    }

    case 'battle_finished': {
      let next: BattleSession = {
        ...state,
        status: event.result.outcome,
        result: event.result,
        approval: null,
        redStatus:
          event.result.outcome === 'DEFEAT' ? 'EXPLOIT_SUCCESS' : state.redStatus,
      };
      next = withMessage(next, {
        at: event.at,
        actor: 'system',
        title: event.result.outcome === 'VICTORY' ? 'BATTLE COMPLETE // VICTORY' : 'BATTLE COMPLETE // DEFEAT',
        text: event.message,
        tone: event.result.outcome === 'VICTORY' ? 'green' : 'danger',
        simulated,
      });
      next = withTimeline(next, {
        at: event.at,
        actor: 'system',
        title: event.result.outcome === 'VICTORY' ? 'NOMAD GLADIATOR PREVAILS' : 'EMPEROR DOOM PREVAILS',
        detail: event.result.summary,
        tone: event.result.outcome === 'VICTORY' ? 'green' : 'danger',
      });
      return next;
    }

    case 'simulation_error': {
      return withMessage(state, {
        at: event.at,
        actor: 'system',
        title: 'TRANSPORT ERROR',
        text: event.message,
        tone: 'danger',
        simulated,
      });
    }

    default:
      return state;
  }
}
