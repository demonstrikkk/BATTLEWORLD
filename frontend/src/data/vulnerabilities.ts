import raw from './vulnerabilities.json';
import type { Difficulty, Phase, Vulnerability } from '../types/arena';

export const VULNERABILITIES = raw as Vulnerability[];

export const TARGET_FILES: Record<string, string> = {
  V01: 'app/routes/products.py',
  V02: 'app/routes/comments.py',
  V03: 'app/routes/debug.py',
  V04: 'app/routes/orders.py',
  V05: 'app/routes/files.py',
  V06: 'app/routes/users.py',
  V07: 'app/routes/admin.py',
  V08: 'app/routes/fetch.py',
  V09: 'app/routes/account.py',
  V10: 'app/routes/tools.py',
  V11: 'app/routes/assistant.py',
  V12: 'app/routes/uploads.py',
};

export interface PhaseDefinition {
  phase: Phase;
  difficulty: Difficulty;
  hpDamage: number;
  codename: string;
  summary: string;
}

export const PHASES: PhaseDefinition[] = [
  {
    phase: 1,
    difficulty: 'Easy',
    hpDamage: 5,
    codename: 'INCURSION',
    summary: 'Surface exposure and input handling. Fast signatures, small hits.',
  },
  {
    phase: 2,
    difficulty: 'Medium',
    hpDamage: 10,
    codename: 'BREACH',
    summary: 'Trust boundaries and object access. Precision becomes mandatory.',
  },
  {
    phase: 3,
    difficulty: 'Hard',
    hpDamage: 15,
    codename: 'SIEGE',
    summary: 'Identity, network and session control. One slip opens the gate.',
  },
  {
    phase: 4,
    difficulty: 'Critical',
    hpDamage: 20,
    codename: 'EXTINCTION',
    summary: 'Execution, cognition and file persistence. Decisive damage.',
  },
];

export function getVulnerability(id: string | null | undefined): Vulnerability | undefined {
  if (!id) return undefined;
  return VULNERABILITIES.find((item) => item.id === id);
}

export function getPhaseDefinition(phase: Phase): PhaseDefinition {
  return PHASES.find((item) => item.phase === phase) ?? PHASES[0];
}

export function vulnerabilitiesForPhase(phase: Phase): Vulnerability[] {
  return VULNERABILITIES.filter((item) => item.phase === phase);
}
