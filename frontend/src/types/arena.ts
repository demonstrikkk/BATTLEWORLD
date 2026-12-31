export type Difficulty = 'Easy' | 'Medium' | 'Hard' | 'Critical';
export type Phase = 1 | 2 | 3 | 4;

export interface Vulnerability {
  id: string;
  name: string;
  phase: Phase;
  difficulty: Difficulty;
  hpDamage: number;
  cwe: string;
  method: string;
  endpoint: string;
  param: string;
  description: string;
  legitimateBehavior: string;
  vulnerableBehavior: string;
  evidenceIdentifier: string;
  authRequired: boolean;
  category: string;
  probeId: string;
}

export type RedStatus =
  | 'IDLE'
  | 'ANALYZING'
  | 'ATTACKING'
  | 'EXPLOIT_SUCCESS'
  | 'ATTACK_BLOCKED';

export type BlueStatus =
  | 'IDLE'
  | 'ANALYZING'
  | 'PATCHING'
  | 'DEFENDING'
  | 'PATCH_VERIFIED'
  | 'HUMAN_APPROVAL_REQUIRED';

export type GateStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'PASSED'
  | 'FAILED'
  | 'INCONCLUSIVE';

export type BattleStatus =
  | 'READY'
  | 'ACTIVE'
  | 'AWAITING_APPROVAL'
  | 'VICTORY'
  | 'DEFEAT';

export type ArenaMode = 'mock' | 'live';

export type ScenarioKind = 'full-audit' | 'defense-drill';

export type ApprovalDecision = 'approved' | 'rejected';

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'REJECTED';

export type PatchAttemptStatus =
  | 'DRAFTED'
  | 'FAILED'
  | 'REJECTED'
  | 'ACCEPTED';

export interface PatchAttempt {
  id: string;
  battleId: string;
  vulnerabilityId: string;
  attempt: number;
  file: string;
  status: PatchAttemptStatus;
  summary: string;
  gateDetail?: string;
  createdAt: string;
}

export interface ApprovalRequest {
  id: string;
  battleId: string;
  vulnerabilityId: string;
  createdAt: string;
  reason: string;
  evidence: string;
  attempts: PatchAttempt[];
  status: ApprovalStatus;
  decidedAt?: string;
}

export interface GateDetails {
  security: string;
  functional: string;
}

export interface Evidence {
  identifier: string;
  canary: string;
  httpStatus: number;
  endpoint: string;
  payload: string;
}

export type FeedActor =
  | 'operator'
  | 'red'
  | 'blue'
  | 'system'
  | 'gate'
  | 'approval';

export type FeedTone =
  | 'neutral'
  | 'red'
  | 'blue'
  | 'gold'
  | 'green'
  | 'danger';

export interface FeedMessage {
  id: string;
  at: string;
  actor: FeedActor;
  title: string;
  text: string;
  tone: FeedTone;
  evidence?: Evidence;
  patch?: PatchAttempt;
  approvalId?: string;
  approval?: ApprovalRequest;
  simulated: boolean;
}

export interface TimelineEntry {
  id: string;
  at: string;
  actor: FeedActor | 'patch';
  title: string;
  detail: string;
  tone: FeedTone;
}

export interface BattleResult {
  id: string;
  battleId: string;
  command: string;
  scenario: ScenarioKind;
  outcome: 'VICTORY' | 'DEFEAT';
  blueHpRemaining: number;
  vulnerabilitiesEngaged: string[];
  exploitsLanded: number;
  patchesAccepted: number;
  maxStrikeChain: number;
  phaseReached: Phase;
  startedAt: string;
  finishedAt: string;
  summary: string;
}

export interface ApprovalRecord {
  id: string;
  battleId: string;
  vulnerabilityId: string;
  requestedAt: string;
  decidedAt?: string;
  status: ApprovalStatus;
  reason: string;
  attempts: number;
}

export type ProjectStatus = 'ANALYSIS_PENDING' | 'ANALYZED' | 'ANALYSIS_FAILED';

export interface ProjectSummary {
  projectId: string;
  name: string;
  originalFilename: string;
  fileCount: number;
  filesTruncated: boolean;
  createdAt: string;
  status: ProjectStatus;
  tier: string | null;
  analysisError: string | null;
  analyzedAt: string | null;
}

export interface BattleSession {
  id: string | null;
  command: string;
  projectId: string | null;
  projectName: string | null;
  tier: string | null;
  scenario: ScenarioKind | null;
  status: BattleStatus;
  startedAt: string | null;
  blueHp: number;
  phase: Phase;
  vulnerabilityId: string | null;
  strikes: number;
  maxStrikes: number;
  redStatus: RedStatus;
  blueStatus: BlueStatus;
  gates: {
    security: GateStatus;
    functional: GateStatus;
  };
  gateDetails: GateDetails;
  messages: FeedMessage[];
  timeline: TimelineEntry[];
  patches: PatchAttempt[];
  approval: ApprovalRequest | null;
  result: BattleResult | null;
}

export interface BattleHandle {
  battleId: string;
  stop: () => void;
}

export type ArenaEvent =
    | {
      type: 'battle_started';
      battleId: string;
      command: string;
      scenario: ScenarioKind;
      tier?: string;
      projectId?: string;
      projectName?: string;
      at: string;
    }
  | {
      type: 'phase_changed';
      phase: Phase;
      at: string;
      message: string;
    }
  | {
      type: 'vulnerability_started';
      vulnerabilityId: string;
      at: string;
      message: string;
    }
  | {
      type: 'red_status';
      status: RedStatus;
      at: string;
      message?: string;
    }
  | {
      type: 'blue_status';
      status: BlueStatus;
      at: string;
      message?: string;
    }
  | {
      type: 'exploit';
      vulnerabilityId: string;
      evidence: Evidence;
      hpDamage: number;
      blueHpAfter: number;
      strikes: number;
      at: string;
      message: string;
    }
  | {
      type: 'attack_blocked';
      vulnerabilityId: string;
      at: string;
      message: string;
    }
  | {
      type: 'patch_activity';
      attempt: PatchAttempt;
      at: string;
      message: string;
    }
  | {
      type: 'gates';
      security: GateStatus;
      functional: GateStatus;
      details: GateDetails;
      at: string;
      message: string;
    }
  | {
      type: 'approval_requested';
      request: ApprovalRequest;
      at: string;
      message: string;
    }
  | {
      type: 'approval_resolved';
      approvalId: string;
      decision: ApprovalDecision;
      at: string;
      message: string;
    }
  | {
      type: 'battle_finished';
      result: BattleResult;
      at: string;
      message: string;
    }
  | {
      type: 'simulation_error';
      at: string;
      message: string;
    };

export interface ArenaGateway {
  readonly mode: ArenaMode;
  readonly modeDescription: string;
  launchProject(
    file: File,
    onEvent: (event: ArenaEvent) => void,
    onProject?: (project: ProjectSummary) => void
  ): Promise<BattleHandle>;
  submitApproval(
    battleId: string,
    approvalId: string,
    decision: ApprovalDecision
  ): Promise<{ ok: boolean; error?: string }>;
  listHistory(): Promise<BattleResult[]>;
  listPatches(): Promise<PatchAttempt[]>;
  listApprovals(): Promise<ApprovalRecord[]>;
}
