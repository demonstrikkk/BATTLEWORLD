import { describe, expect, it } from 'vitest';
import { MockArenaGateway } from './mockArenaGateway';
import type { ArenaEvent, ApprovalDecision, BattleResult } from '../types/arena';

async function runScenario(
  command: string,
  decide: (request: Extract<ArenaEvent, { type: 'approval_requested' }>['request'], index: number) => ApprovalDecision = () => 'approved'
): Promise<{ events: ArenaEvent[]; result: BattleResult; gateway: MockArenaGateway }> {
  const gateway = new MockArenaGateway({ eventDelayMs: 0, recordDelayMs: 0 });
  const events: ArenaEvent[] = [];
  let approvalIndex = 0;

  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Battle did not finish in time')), 8000);
    gateway.startBattle(command, (event) => {
      events.push(event);
      if (event.type === 'approval_requested') {
        const index = approvalIndex;
        approvalIndex += 1;
        void gateway
          .submitApproval(
            event.request.battleId,
            event.request.id,
            decide(event.request, index)
          )
          .then((outcome) => {
            if (!outcome.ok) {
              clearTimeout(timeout);
              reject(new Error(outcome.error ?? 'Approval failed'));
            }
          });
      }
      if (event.type === 'simulation_error') {
        clearTimeout(timeout);
        reject(new Error(event.message));
      }
      if (event.type === 'battle_finished') {
        clearTimeout(timeout);
        resolve({ events, result: event.result, gateway });
      }
    });
  });
}

describe('MockArenaGateway', () => {
  it('runs a full audit through all phases and ends in defeat at V10 with 0 HP', async () => {
    const { events, result, gateway } = await runScenario(
      'Run a full-spectrum arena audit across every attack surface.'
    );

    expect(result.outcome).toBe('DEFEAT');
    expect(result.scenario).toBe('full-audit');
    expect(result.blueHpRemaining).toBe(0);
    expect(result.phaseReached).toBe(4);
    expect(result.exploitsLanded).toBe(10);
    expect(result.patchesAccepted).toBe(9);
    expect(result.maxStrikeChain).toBe(10);
    expect(result.vulnerabilitiesEngaged).toEqual([
      'V01',
      'V02',
      'V03',
      'V04',
      'V05',
      'V06',
      'V07',
      'V08',
      'V09',
      'V10',
    ]);

    const requests = events.filter(
      (event): event is Extract<ArenaEvent, { type: 'approval_requested' }> =>
        event.type === 'approval_requested'
    );
    expect(requests.map((request) => request.request.vulnerabilityId)).toEqual(['V04']);

    const history = await gateway.listHistory();
    expect(history[0]?.battleId).toBe(result.battleId);
    expect(history[0]?.outcome).toBe('DEFEAT');
  });

  it('runs a defense drill to victory with 50 HP and resets the strike chain on blocked replays', async () => {
    const { events, result } = await runScenario(
      'Run a defensive hardening drill and hold the perimeter.'
    );

    expect(result.outcome).toBe('VICTORY');
    expect(result.scenario).toBe('defense-drill');
    expect(result.blueHpRemaining).toBe(50);
    expect(result.exploitsLanded).toBe(4);
    expect(result.patchesAccepted).toBe(4);
    expect(result.maxStrikeChain).toBe(1);
    expect(result.vulnerabilitiesEngaged).toEqual(['V01', 'V04', 'V08', 'V12']);

    const blocked = events.filter((event) => event.type === 'attack_blocked');
    expect(blocked).toHaveLength(4);

    const v04Start = events.findIndex(
      (event) => event.type === 'vulnerability_started' && event.vulnerabilityId === 'V04'
    );
    const v08Start = events.findIndex(
      (event) => event.type === 'vulnerability_started' && event.vulnerabilityId === 'V08'
    );
    const v04GateEvents = events
      .slice(v04Start, v08Start)
      .filter((event): event is Extract<ArenaEvent, { type: 'gates' }> => event.type === 'gates');
    expect(v04GateEvents.some((event) => event.security === 'PASSED' && event.functional === 'FAILED')).toBe(
      true
    );
    expect(
      v04GateEvents.some((event) => event.security === 'PASSED' && event.functional === 'PASSED')
    ).toBe(true);

    const v04PatchAttempts = events.filter(
      (event): event is Extract<ArenaEvent, { type: 'patch_activity' }> =>
        event.type === 'patch_activity' && event.attempt.vulnerabilityId === 'V04'
    );
    expect(v04PatchAttempts.some((event) => event.attempt.status === 'FAILED')).toBe(true);
    expect(v04PatchAttempts.some((event) => event.attempt.status === 'ACCEPTED')).toBe(true);

    const requests = events.filter(
      (event): event is Extract<ArenaEvent, { type: 'approval_requested' }> =>
        event.type === 'approval_requested'
    );
    expect(requests.map((request) => request.request.vulnerabilityId)).toEqual(['V04']);
  });

  it('revises a patch after operator rejection and records both decisions', async () => {
    const { events, result, gateway } = await runScenario(
      'Run a defensive hardening drill.',
      (_request, index) => (index === 0 ? 'rejected' : 'approved')
    );

    expect(result.outcome).toBe('VICTORY');
    expect(result.blueHpRemaining).toBe(50);

    const resolved = events.filter(
      (event): event is Extract<ArenaEvent, { type: 'approval_resolved' }> =>
        event.type === 'approval_resolved'
    );
    expect(resolved.map((event) => event.decision)).toEqual(['rejected', 'approved']);

    const approvals = (await gateway.listApprovals()).filter(
      (item) => item.battleId === result.battleId
    );
    expect(approvals.filter((item) => item.status === 'REJECTED')).toHaveLength(1);
    expect(approvals.filter((item) => item.status === 'APPROVED')).toHaveLength(1);

    const patches = (await gateway.listPatches()).filter(
      (patch) => patch.battleId === result.battleId
    );
    expect(patches.some((patch) => patch.vulnerabilityId === 'V04' && patch.status === 'REJECTED')).toBe(
      true
    );
    expect(patches.some((patch) => patch.vulnerabilityId === 'V04' && patch.status === 'ACCEPTED')).toBe(
      true
    );
  });
});
