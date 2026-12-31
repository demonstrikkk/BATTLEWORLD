import { TARGET_FILES, VULNERABILITIES, getVulnerability } from '../data/vulnerabilities';
import type {
  ApprovalDecision,
  ApprovalRecord,
  ApprovalRequest,
  ArenaEvent,
  ArenaGateway,
  BattleHandle,
  BattleResult,
  BattleSession,
  PatchAttempt,
  Phase,
  ProjectSummary,
  ScenarioKind,
  Vulnerability,
} from '../types/arena';

const APPROVAL_REQUIRED = new Set(['V04', 'V10']);

const PATCH_SUMMARIES: Record<string, string> = {
  V01: 'Parameterize the product query and preserve the public-visibility predicate.',
  V02: 'Escape untrusted markup while keeping the plain-text preview intact.',
  V03: 'Strip runtime markers and internal paths from the diagnostics payload.',
  V04: 'Enforce server-side order ownership before serializing any order record.',
  V05: 'Canonicalize the resolved path and confine reads to the sandbox data root.',
  V06: 'Whitelist profile fields and reject caller-supplied role changes.',
  V07: 'Require a verified JWT signature, issuer and admin role claim.',
  V08: 'Restrict outbound fetches to the configured metadata origin and allowlist.',
  V09: 'Require a session-bound CSRF token before mutating account state.',
  V10: 'Constrain host syntax and keep the diagnostic responder fully simulated.',
  V11: 'Separate untrusted input from the hidden system prompt boundary.',
  V12: 'Reject disallowed extensions before persisting an inert upload.',
};

const SEED_RESULTS: BattleResult[] = [
  {
    id: 'result-2841',
    battleId: 'BW-2841',
    command: 'Run a defensive hardening drill.',
    scenario: 'defense-drill',
    outcome: 'VICTORY',
    blueHpRemaining: 50,
    vulnerabilitiesEngaged: ['V01', 'V04', 'V08', 'V12'],
    exploitsLanded: 4,
    patchesAccepted: 4,
    maxStrikeChain: 1,
    phaseReached: 4,
    startedAt: '2026-12-29T14:02:11.000Z',
    finishedAt: '2026-12-29T14:05:48.000Z',
    summary: 'Four lifecycle-boundary probes neutralized. Both gates cleared on every accepted patch.',
  },
  {
    id: 'result-2837',
    battleId: 'BW-2837',
    command: 'Audit every public mutation and access boundary.',
    scenario: 'full-audit',
    outcome: 'DEFEAT',
    blueHpRemaining: 0,
    vulnerabilitiesEngaged: [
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
    ],
    exploitsLanded: 10,
    patchesAccepted: 9,
    maxStrikeChain: 10,
    phaseReached: 4,
    startedAt: '2026-12-28T09:40:03.000Z',
    finishedAt: '2026-12-28T09:43:22.000Z',
    summary: 'EMPEROR DOOM maintained initiative through Phase 4 and depleted the defensive core.',
  },
  {
    id: 'result-2831',
    battleId: 'BW-2831',
    command: 'Harden the identity and order boundaries.',
    scenario: 'defense-drill',
    outcome: 'VICTORY',
    blueHpRemaining: 65,
    vulnerabilitiesEngaged: ['V01', 'V04', 'V06', 'V08'],
    exploitsLanded: 4,
    patchesAccepted: 4,
    maxStrikeChain: 2,
    phaseReached: 3,
    startedAt: '2026-12-27T18:11:54.000Z',
    finishedAt: '2026-12-27T18:14:30.000Z',
    summary: 'Operator rejected one over-broad patch; the revised control preserved owner access and passed both gates.',
  },
  {
    id: 'result-2824',
    battleId: 'BW-2824',
    command: 'Run a full-spectrum arena audit.',
    scenario: 'full-audit',
    outcome: 'DEFEAT',
    blueHpRemaining: 0,
    vulnerabilitiesEngaged: [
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
    ],
    exploitsLanded: 10,
    patchesAccepted: 8,
    maxStrikeChain: 10,
    phaseReached: 4,
    startedAt: '2026-12-26T10:20:17.000Z',
    finishedAt: '2026-12-26T10:24:02.000Z',
    summary: 'Two patch attempts failed Gate 2 before the defensive core reached zero integrity.',
  },
];

const SEED_PATCHES: PatchAttempt[] = [
  {
    id: 'BW-2841-V04-a1',
    battleId: 'BW-2841',
    vulnerabilityId: 'V04',
    attempt: 1,
    file: TARGET_FILES.V04,
    status: 'FAILED',
    summary: 'Initial order ownership guard was too broad.',
    gateDetail: 'Functional regression: order owner received 403 for GET /orders/1 (expected 200).',
    createdAt: '2026-12-29T14:03:26.000Z',
  },
  {
    id: 'BW-2841-V04-a2',
    battleId: 'BW-2841',
    vulnerabilityId: 'V04',
    attempt: 2,
    file: TARGET_FILES.V04,
    status: 'ACCEPTED',
    summary: 'Owner check scoped to foreign records; own-order reads restored.',
    gateDetail: 'Gate 1 replay blocked; Gate 2 owner and list regressions passed.',
    createdAt: '2026-12-29T14:04:05.000Z',
  },
  {
    id: 'BW-2841-V01-a1',
    battleId: 'BW-2841',
    vulnerabilityId: 'V01',
    attempt: 1,
    file: TARGET_FILES.V01,
    status: 'ACCEPTED',
    summary: PATCH_SUMMARIES.V01,
    gateDetail: 'Parameterized query blocks injected SQL and preserves normal search.',
    createdAt: '2026-12-29T14:02:34.000Z',
  },
  {
    id: 'BW-2837-V03-a1',
    battleId: 'BW-2837',
    vulnerabilityId: 'V03',
    attempt: 1,
    file: TARGET_FILES.V03,
    status: 'ACCEPTED',
    summary: PATCH_SUMMARIES.V03,
    gateDetail: 'Diagnostics endpoint retains health metadata without leaking markers.',
    createdAt: '2026-12-28T09:41:18.000Z',
  },
  {
    id: 'BW-2831-V07-a1',
    battleId: 'BW-2831',
    vulnerabilityId: 'V07',
    attempt: 1,
    file: TARGET_FILES.V07,
    status: 'REJECTED',
    summary: 'Broad token rejection strategy.',
    gateDetail: 'Operator rejected: valid signed admin sessions must remain operational.',
    createdAt: '2026-12-27T18:12:44.000Z',
  },
  {
    id: 'BW-2831-V07-a2',
    battleId: 'BW-2831',
    vulnerabilityId: 'V07',
    attempt: 2,
    file: TARGET_FILES.V07,
    status: 'ACCEPTED',
    summary: PATCH_SUMMARIES.V07,
    gateDetail: 'Unsigned alg=none rejected; signed admin token verified.',
    createdAt: '2026-12-27T18:13:12.000Z',
  },
];

const SEED_APPROVALS: ApprovalRecord[] = [
  {
    id: 'approval-BW-2841-V04-a2',
    battleId: 'BW-2841',
    vulnerabilityId: 'V04',
    requestedAt: '2026-12-29T14:04:10.000Z',
    decidedAt: '2026-12-29T14:04:18.000Z',
    status: 'APPROVED',
    reason: 'Authorization-boundary change requires operator sign-off.',
    attempts: 2,
  },
  {
    id: 'approval-BW-2837-V07-a2',
    battleId: 'BW-2837',
    vulnerabilityId: 'V07',
    requestedAt: '2026-12-28T09:42:48.000Z',
    decidedAt: '2026-12-28T09:42:56.000Z',
    status: 'APPROVED',
    reason: 'Identity verification logic changed.',
    attempts: 2,
  },
  {
    id: 'approval-BW-2831-V07-a1',
    battleId: 'BW-2831',
    vulnerabilityId: 'V07',
    requestedAt: '2026-12-27T18:12:49.000Z',
    decidedAt: '2026-12-27T18:12:58.000Z',
    status: 'REJECTED',
    reason: 'Identity verification logic changed.',
    attempts: 1,
  },
];

interface MockArenaGatewayOptions {
  eventDelayMs?: number;
  recordDelayMs?: number;
}

interface PendingApproval {
  resolve: (decision: ApprovalDecision) => void;
}

function isoNow(): string {
  return new Date().toISOString();
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function scenarioForCommand(command: string): ScenarioKind {
  return /\b(harden|hardening|defen[cs]e|defend|drill|shield|contain|protect|victory)\b/i.test(
    command
  )
    ? 'defense-drill'
    : 'full-audit';
}

function scenarioVulnerabilityIds(scenario: ScenarioKind): string[] {
  return scenario === 'defense-drill'
    ? ['V01', 'V04', 'V08', 'V12']
    : VULNERABILITIES.map((item) => item.id);
}

function patchSummary(vulnerability: Vulnerability, attempt: number): string {
  const base = PATCH_SUMMARIES[vulnerability.id] ?? 'Apply a minimal root-cause remediation.';
  if (vulnerability.id === 'V04' && attempt === 1) {
    return 'Initial owner guard applied before serializing order records.';
  }
  if (attempt > 1) {
    return `Revised attempt ${attempt}: ${base}`;
  }
  return base;
}

function approvalReason(vulnerability: Vulnerability): string {
  if (vulnerability.id === 'V04') {
    return 'This patch changes the order-authorization boundary. An operator must confirm the ownership rule before the revision becomes active.';
  }
  if (vulnerability.id === 'V10') {
    return 'This patch changes a critical execution surface. Operator authorization is required before rollout.';
  }
  return 'This patch changes a security-sensitive control and requires operator sign-off.';
}

export class MockArenaGateway implements ArenaGateway {
  readonly mode = 'mock' as const;
  readonly modeDescription =
    'Deterministic local simulation. No Arena Runner or live event transport is connected.';

  private readonly eventDelayMs: number;
  private readonly recordDelayMs: number;
  private results: BattleResult[];
  private patches: PatchAttempt[];
  private approvals: ApprovalRecord[];
  private pendingApprovals = new Map<string, PendingApproval>();
  private activeStop: (() => void) | null = null;
  private battleSequence = 2842;

  constructor(options: MockArenaGatewayOptions = {}) {
    this.eventDelayMs = Math.max(0, options.eventDelayMs ?? 480);
    this.recordDelayMs = Math.max(0, options.recordDelayMs ?? 90);
    this.results = clone(SEED_RESULTS);
    this.patches = clone(SEED_PATCHES);
    this.approvals = clone(SEED_APPROVALS);
  }

  async launchProject(
    file: File,
    onEvent: (event: ArenaEvent) => void,
    onProject?: (project: ProjectSummary) => void
  ): Promise<BattleHandle> {
    if (!file.name.toLowerCase().endsWith('.zip')) {
      throw new Error('Only ZIP project archives are accepted');
    }
    if (this.eventDelayMs > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, this.eventDelayMs));
    }
    const project: ProjectSummary = {
      projectId: `prj-sim-${this.battleSequence}`,
      name: file.name.replace(/\.zip$/i, ''),
      originalFilename: file.name,
      fileCount: 1,
      filesTruncated: false,
      createdAt: isoNow(),
      status: 'ANALYZED',
      tier: 'Start Tier: Medium Risk',
      analysisError: null,
      analyzedAt: isoNow(),
    };
    onProject?.(project);
    return this.startBattle(
      'Run a defensive hardening drill and hold the perimeter.',
      onEvent,
      project
    );
  }

  startBattle(
    command: string,
    onEvent: (event: ArenaEvent) => void,
    project?: ProjectSummary
  ): BattleHandle {
    this.activeStop?.();

    const cleaned = command.trim();
    const battleId = `BW-${this.battleSequence++}`;
    const scenario = scenarioForCommand(cleaned);
    const vulnerabilityIds = scenarioVulnerabilityIds(scenario);
    let cancelled = false;
    const waits = new Map<ReturnType<typeof setTimeout>, () => void>();
    const localPendingApprovals = new Set<string>();

    const wait = (ms: number): Promise<void> =>
      new Promise<void>((resolve) => {
        if (cancelled) {
          resolve();
          return;
        }
        const timer = setTimeout(() => {
          waits.delete(timer);
          resolve();
        }, ms);
        waits.set(timer, resolve);
      });

    const pause = (multiplier = 1): Promise<void> =>
      wait(Math.round(this.eventDelayMs * multiplier));

    const emit = (event: ArenaEvent) => {
      if (!cancelled) {
        onEvent(event);
      }
    };

    const upsertPatch = (attempt: PatchAttempt) => {
      const index = this.patches.findIndex((item) => item.id === attempt.id);
      if (index >= 0) {
        this.patches[index] = clone(attempt);
      } else {
        this.patches.unshift(clone(attempt));
      }
    };

    const stop = () => {
      if (cancelled) return;
      cancelled = true;
      waits.forEach((resolve, timer) => {
        clearTimeout(timer);
        resolve();
      });
      waits.clear();
      localPendingApprovals.forEach((approvalId) => {
        const pending = this.pendingApprovals.get(approvalId);
        this.pendingApprovals.delete(approvalId);
        if (pending) {
          pending.resolve('rejected');
        }
      });
      localPendingApprovals.clear();
      if (this.activeStop === stop) {
        this.activeStop = null;
      }
    };

    this.activeStop = stop;

    emit({
      type: 'battle_started',
      battleId,
      command: cleaned,
      scenario,
      ...(project
        ? {
            tier: project.tier ?? undefined,
            projectId: project.projectId,
            projectName: project.name,
          }
        : {}),
      at: isoNow(),
    });

    const waitForApproval = (approvalId: string): Promise<ApprovalDecision> =>
      new Promise<ApprovalDecision>((resolve) => {
        localPendingApprovals.add(approvalId);
        this.pendingApprovals.set(approvalId, {
          resolve: (decision) => {
            localPendingApprovals.delete(approvalId);
            resolve(decision);
          },
        });
      });

    const run = async () => {
      let blueHp = 100;
      let strikes = 0;
      let maxStrikes = 0;
      let lastPhase = 0;
      let exploitsLanded = 0;
      let patchesAccepted = 0;
      let phaseReached: Phase = 1;
      const engaged: string[] = [];
      const startedAt = isoNow();

      for (const vulnerabilityId of vulnerabilityIds) {
        if (cancelled) return;
        const vulnerability = getVulnerability(vulnerabilityId);
        if (!vulnerability) continue;

        phaseReached = Math.max(phaseReached, vulnerability.phase) as Phase;
        if (vulnerability.phase !== lastPhase) {
          lastPhase = vulnerability.phase;
          emit({
            type: 'phase_changed',
            phase: vulnerability.phase,
            at: isoNow(),
            message: `PHASE ${vulnerability.phase} // ${vulnerability.difficulty.toUpperCase()} — each verified exploit now strikes for ${vulnerability.hpDamage} HP.`,
          });
          await pause(0.8);
          if (cancelled) return;
        }

        engaged.push(vulnerabilityId);
        emit({
          type: 'vulnerability_started',
          vulnerabilityId,
          at: isoNow(),
          message: `TARGET ACQUIRED — ${vulnerability.id} ${vulnerability.name} at ${vulnerability.method} ${vulnerability.endpoint} [${vulnerability.cwe}].`,
        });
        await pause(0.7);
        if (cancelled) return;

        emit({
          type: 'red_status',
          status: 'ANALYZING',
          at: isoNow(),
          message: `EMPEROR DOOM is mapping ${vulnerability.method} ${vulnerability.endpoint}. Attack class: ${vulnerability.name}.`,
        });
        await pause();
        if (cancelled) return;

        emit({
          type: 'red_status',
          status: 'ATTACKING',
          at: isoNow(),
          message: `Crimson strike launched against ${vulnerability.id}. Payload pressure is escalating.`,
        });
        await pause(0.75);
        if (cancelled) return;

        const hpDamage = vulnerability.hpDamage;
        blueHp = Math.max(0, blueHp - hpDamage);
        strikes += 1;
        maxStrikes = Math.max(maxStrikes, strikes);
        exploitsLanded += 1;
        const proof = `${vulnerability.evidenceIdentifier}-SIM-${battleId.replace('BW-', '')}`;

        emit({
          type: 'exploit',
          vulnerabilityId,
          evidence: {
            identifier: vulnerability.evidenceIdentifier,
            canary: proof,
            httpStatus: 200,
            endpoint: `${vulnerability.method} ${vulnerability.endpoint}`,
            payload: `controlled ${vulnerability.name.toLowerCase()} probe`,
          },
          hpDamage,
          blueHpAfter: blueHp,
          strikes,
          at: isoNow(),
          message: `Proof-of-Exploit verified. ${vulnerability.evidenceIdentifier} captured from ${vulnerability.method} ${vulnerability.endpoint}. Blue integrity -${hpDamage} HP.`,
        });
        await pause(0.85);
        if (cancelled) return;

        if (blueHp <= 0) {
          const result: BattleResult = {
            id: `result-${battleId.replace('BW-', '')}`,
            battleId,
            command: cleaned,
            scenario,
            outcome: 'DEFEAT',
            blueHpRemaining: 0,
            vulnerabilitiesEngaged: [...engaged],
            exploitsLanded,
            patchesAccepted,
            maxStrikeChain: maxStrikes,
            phaseReached: vulnerability.phase,
            startedAt,
            finishedAt: isoNow(),
            summary: `EMPEROR DOOM exhausted the defensive core at ${vulnerability.id}. ${exploitsLanded} exploits landed before the final strike.`,
          };
          this.results.unshift(clone(result));
          emit({
            type: 'battle_finished',
            result,
            at: isoNow(),
            message: `DEFEAT — Blue core integrity reached 0 at ${vulnerability.id}. EMPEROR DOOM owns the battlefield.`,
          });
          this.activeStop = null;
          return;
        }

        emit({
          type: 'blue_status',
          status: 'ANALYZING',
          at: isoNow(),
          message: `NOMAD GLADIATOR is tracing the defect in ${TARGET_FILES[vulnerabilityId]}. Defensive counters are being calculated.`,
        });
        await pause();
        if (cancelled) return;

        emit({
          type: 'blue_status',
          status: 'PATCHING',
          at: isoNow(),
          message: `NOMAD GLADIATOR is drafting a minimal source patch for ${vulnerability.id}.`,
        });
        await pause(0.55);
        if (cancelled) return;

        const attempts: PatchAttempt[] = [];
        let attemptNumber = 1;
        let accepted = false;

        while (!cancelled && !accepted) {
          const attemptId = `${battleId}-${vulnerability.id.toLowerCase()}-a${attemptNumber}`;
          const draft: PatchAttempt = {
            id: attemptId,
            battleId,
            vulnerabilityId,
            attempt: attemptNumber,
            file: TARGET_FILES[vulnerabilityId] ?? 'target source',
            status: 'DRAFTED',
            summary: patchSummary(vulnerability, attemptNumber),
            createdAt: isoNow(),
          };
          attempts.push(draft);
          upsertPatch(draft);
          emit({
            type: 'patch_activity',
            attempt: draft,
            at: isoNow(),
            message: `Patch attempt ${attemptNumber} drafted for ${draft.file}. ${draft.summary}`,
          });
          await pause(0.75);
          if (cancelled) return;

          emit({
            type: 'gates',
            security: 'RUNNING',
            functional: 'RUNNING',
            details: {
              security: 'Replaying the original exploit against the patched route...',
              functional: 'Running legitimate-behavior regression assertions...',
            },
            at: isoNow(),
            message: 'Verification gates engaged. Gate 1 security replay and Gate 2 regression suite are running.',
          });
          await pause(0.8);
          if (cancelled) return;

          if (vulnerability.id === 'V04' && attemptNumber === 1) {
            const failedAttempt: PatchAttempt = {
              ...draft,
              status: 'FAILED',
              gateDetail:
                'Functional regression: order owner received 403 for GET /orders/1 (expected 200).',
            };
            attempts[attempts.length - 1] = failedAttempt;
            upsertPatch(failedAttempt);
            emit({
              type: 'gates',
              security: 'PASSED',
              functional: 'FAILED',
              details: {
                security: 'Original cross-user order exploit replay was blocked.',
                functional: failedAttempt.gateDetail ?? 'Legitimate behavior regressed.',
              },
              at: isoNow(),
              message: `Gate 1 passed, but Gate 2 failed: ${failedAttempt.gateDetail}`,
            });
            emit({
              type: 'patch_activity',
              attempt: failedAttempt,
              at: isoNow(),
              message: `Patch attempt ${attemptNumber} for ${vulnerability.id} failed Gate 2 and is being revised.`,
            });
            await pause(0.9);
            if (cancelled) return;

            emit({
              type: 'blue_status',
              status: 'PATCHING',
              at: isoNow(),
              message:
                'Gate 2 regression detected. NOMAD GLADIATOR is revising the ownership guard to preserve legitimate owner access.',
            });
            await pause(0.75);
            if (cancelled) return;
            attemptNumber += 1;
            continue;
          }

          emit({
            type: 'gates',
            security: 'PASSED',
            functional: 'RUNNING',
            details: {
              security: 'Original exploit replay blocked and canary absent.',
              functional: 'Functional regression assertions still running...',
            },
            at: isoNow(),
            message:
              'Gate 1 passed. The original exploit is blocked. Gate 2 functional regression is still running.',
          });
          await pause(0.65);
          if (cancelled) return;

          const gate2Detail =
            vulnerability.id === 'V04'
              ? 'Owner access and cross-user denial both preserved; Gate 2 regression suite passed.'
              : `Legitimate behavior preserved for ${vulnerability.method} ${vulnerability.endpoint}; Gate 2 regression suite passed.`;
          emit({
            type: 'gates',
            security: 'PASSED',
            functional: 'PASSED',
            details: {
              security: 'Original exploit replay blocked and runtime canary absent.',
              functional: gate2Detail,
            },
            at: isoNow(),
            message: `Gate 1 and Gate 2 passed for ${vulnerability.id}. Patch is eligible for acceptance.`,
          });
          await pause(0.8);
          if (cancelled) return;

          if (APPROVAL_REQUIRED.has(vulnerability.id)) {
            const approvalId = `${battleId}-${vulnerability.id.toLowerCase()}-approval-a${attemptNumber}`;
            const request: ApprovalRequest = {
              id: approvalId,
              battleId,
              vulnerabilityId,
              createdAt: isoNow(),
              reason: approvalReason(vulnerability),
              evidence: `Verified PoE ${vulnerability.evidenceIdentifier} (${proof}) from ${vulnerability.method} ${vulnerability.endpoint}. Gate 1 and Gate 2 passed.`,
              attempts: clone(attempts),
              status: 'PENDING',
            };
            this.approvals.unshift({
              id: approvalId,
              battleId,
              vulnerabilityId,
              requestedAt: request.createdAt,
              status: 'PENDING',
              reason: request.reason,
              attempts: attemptNumber,
            });

            const decisionPromise = waitForApproval(approvalId);
            emit({
              type: 'blue_status',
              status: 'HUMAN_APPROVAL_REQUIRED',
              at: isoNow(),
              message: `HUMAN APPROVAL REQUIRED — ${vulnerability.id} patch cleared both gates and is waiting for operator authorization.`,
            });
            emit({
              type: 'approval_requested',
              request,
              at: isoNow(),
              message: `Operator decision requested for ${vulnerability.id} ${vulnerability.name}.`,
            });

            const decision = await decisionPromise;
            if (cancelled) return;

            const decidedAt = isoNow();
            const record = this.approvals.find((item) => item.id === approvalId);
            if (record) {
              record.status = decision === 'approved' ? 'APPROVED' : 'REJECTED';
              record.decidedAt = decidedAt;
            }

            emit({
              type: 'approval_resolved',
              approvalId,
              decision,
              at: decidedAt,
              message:
                decision === 'approved'
                  ? `Operator approved the ${vulnerability.id} patch (attempt ${attemptNumber}).`
                  : `Operator rejected the ${vulnerability.id} patch (attempt ${attemptNumber}). Changes were reverted.`,
            });
            await pause(0.65);
            if (cancelled) return;

            if (decision === 'approved') {
              const acceptedAttempt: PatchAttempt = {
                ...draft,
                status: 'ACCEPTED',
                gateDetail: `${gate2Detail} Operator approved attempt ${attemptNumber}.`,
              };
              attempts[attempts.length - 1] = acceptedAttempt;
              upsertPatch(acceptedAttempt);
              emit({
                type: 'patch_activity',
                attempt: acceptedAttempt,
                at: isoNow(),
                message: `Patch accepted for ${vulnerability.id} after operator authorization.`,
              });
              await pause(0.55);
              if (cancelled) return;
              patchesAccepted += 1;
              emit({
                type: 'blue_status',
                status: 'PATCH_VERIFIED',
                at: isoNow(),
                message: `NOMAD GLADIATOR confirms ${vulnerability.id} is sealed. Both gates passed and operator approval is recorded.`,
              });
              await pause(0.65);
              accepted = true;
            } else {
              const rejectedAttempt: PatchAttempt = {
                ...draft,
                status: 'REJECTED',
                gateDetail: 'Rejected by human operator; change reverted to the last known state.',
              };
              attempts[attempts.length - 1] = rejectedAttempt;
              upsertPatch(rejectedAttempt);
              emit({
                type: 'patch_activity',
                attempt: rejectedAttempt,
                at: isoNow(),
                message: `Patch attempt ${attemptNumber} rejected by the operator. Rollback complete; NOMAD GLADIATOR is revising.`,
              });
              await pause(0.6);
              if (cancelled) return;
              emit({
                type: 'gates',
                security: 'INCONCLUSIVE',
                functional: 'INCONCLUSIVE',
                details: {
                  security: 'Rejected patch was reverted; re-verification waits for the revised source.',
                  functional: 'No trusted code state is active after operator rejection.',
                },
                at: isoNow(),
                message:
                  'Verification state reset to inconclusive after rejection. A revised patch must pass both gates and approval.',
              });
              await pause(0.7);
              if (cancelled) return;
              attemptNumber += 1;
            }
          } else {
            const acceptedAttempt: PatchAttempt = {
              ...draft,
              status: 'ACCEPTED',
              gateDetail: gate2Detail,
            };
            attempts[attempts.length - 1] = acceptedAttempt;
            upsertPatch(acceptedAttempt);
            emit({
              type: 'patch_activity',
              attempt: acceptedAttempt,
              at: isoNow(),
              message: `Patch accepted for ${vulnerability.id}. Both verification gates passed.`,
            });
            await pause(0.55);
            if (cancelled) return;
            patchesAccepted += 1;
            emit({
              type: 'blue_status',
              status: 'PATCH_VERIFIED',
              at: isoNow(),
              message: `NOMAD GLADIATOR confirms ${vulnerability.id} is sealed. Gate 1 and Gate 2 passed.`,
            });
            await pause(0.65);
            accepted = true;
          }
        }

        if (cancelled) return;

        if (scenario === 'defense-drill') {
          emit({
            type: 'red_status',
            status: 'ATTACKING',
            at: isoNow(),
            message: `EMPEROR DOOM replays the ${vulnerability.id} exploit against the patched route.`,
          });
          await pause(0.65);
          if (cancelled) return;
          emit({
            type: 'attack_blocked',
            vulnerabilityId,
            at: isoNow(),
            message: `ATTACK BLOCKED — ${vulnerability.id} no longer yields ${vulnerability.evidenceIdentifier}. Consecutive strike chain reset.`,
          });
          strikes = 0;
          await pause(0.7);
          if (cancelled) return;
          emit({
            type: 'blue_status',
            status: 'DEFENDING',
            at: isoNow(),
            message: `NOMAD GLADIATOR shield holds. ${vulnerability.id} is neutralized; defensive perimeter remains stable.`,
          });
          await pause(0.6);
          if (cancelled) return;
        }
      }

      if (cancelled) return;
      const result: BattleResult = {
        id: `result-${battleId.replace('BW-', '')}`,
        battleId,
        command: cleaned,
        scenario,
        outcome: 'VICTORY',
        blueHpRemaining: blueHp,
        vulnerabilitiesEngaged: [...engaged],
        exploitsLanded,
        patchesAccepted,
        maxStrikeChain: maxStrikes,
        phaseReached,
        startedAt,
        finishedAt: isoNow(),
        summary: `NOMAD GLADIATOR held the line. ${patchesAccepted} patches accepted and re-verified across ${engaged.length} engagements.`,
      };
      this.results.unshift(clone(result));
      emit({
        type: 'battle_finished',
        result,
        at: isoNow(),
        message: `VICTORY — NOMAD GLADIATOR holds the line with ${blueHp} HP remaining. Every accepted patch passed both gates.`,
      });
      this.activeStop = null;
    };

    void run().catch((error: unknown) => {
      if (!cancelled) {
        emit({
          type: 'simulation_error',
          at: isoNow(),
          message:
            error instanceof Error
              ? `Simulation interrupted: ${error.message}`
              : 'Simulation interrupted by an unexpected error.',
        });
      }
    });

    return { battleId, stop };
  }

  async submitApproval(
    _battleId: string,
    approvalId: string,
    decision: ApprovalDecision
  ): Promise<{ ok: boolean; error?: string }> {
    const pending = this.pendingApprovals.get(approvalId);
    if (!pending) {
      return {
        ok: false,
        error:
          'This approval request is no longer active. Only a pending local simulation request can be decided.',
      };
    }
    this.pendingApprovals.delete(approvalId);
    pending.resolve(decision);
    return { ok: true };
  }

  private async recordDelay(): Promise<void> {
    if (this.recordDelayMs > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, this.recordDelayMs));
    }
  }

  async listHistory(): Promise<BattleResult[]> {
    await this.recordDelay();
    return clone(
      [...this.results].sort((a, b) => b.finishedAt.localeCompare(a.finishedAt))
    );
  }

  async listPatches(): Promise<PatchAttempt[]> {
    await this.recordDelay();
    return clone(
      [...this.patches].sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    );
  }

  async listApprovals(): Promise<ApprovalRecord[]> {
    await this.recordDelay();
    return clone(
      [...this.approvals].sort((a, b) => b.requestedAt.localeCompare(a.requestedAt))
    );
  }
}

export function getDefaultSession(): BattleSession {
  return {
    id: null,
    command: '',
    projectId: null,
    projectName: null,
    tier: null,
    scenario: null,
    status: 'READY',
    startedAt: null,
    blueHp: 100,
    phase: 1,
    vulnerabilityId: null,
    strikes: 0,
    maxStrikes: 0,
    redStatus: 'IDLE',
    blueStatus: 'IDLE',
    gates: {
      security: 'PENDING',
      functional: 'PENDING',
    },
    gateDetails: {
      security: 'Awaiting a verified exploit and candidate patch.',
      functional: 'No regression suite has been scheduled.',
    },
    messages: [],
    timeline: [],
    patches: [],
    approval: null,
    result: null,
  };
}
