import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useReducer,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import type {
  ApprovalDecision,
  ArenaMode,
  BattleHandle,
  BattleSession,
  ProjectSummary,
} from '../types/arena';
import { useArenaGateway } from '../services/ArenaGatewayContext';
import { getDefaultSession } from '../services/mockArenaGateway';
import { battleReducer } from './battleReducer';

export type SubmissionStatus = 'idle' | 'uploading' | 'starting' | 'error';

export interface ProjectSubmissionState {
  status: SubmissionStatus;
  fileName: string | null;
  project: ProjectSummary | null;
  error: string | null;
}

interface BattleContextValue {
  session: BattleSession;
  mode: ArenaMode;
  submission: ProjectSubmissionState;
  submitProject: (file: File) => Promise<void>;
  decideApproval: (
    approvalId: string,
    decision: ApprovalDecision
  ) => Promise<{ ok: boolean; error?: string }>;
}

const INITIAL_SUBMISSION: ProjectSubmissionState = {
  status: 'idle',
  fileName: null,
  project: null,
  error: null,
};

const BattleContext = createContext<BattleContextValue | null>(null);

export function BattleProvider({ children }: { children: ReactNode }) {
  const gateway = useArenaGateway();
  const [session, dispatch] = useReducer(battleReducer, undefined, getDefaultSession);
  const [submission, setSubmission] = useState<ProjectSubmissionState>(INITIAL_SUBMISSION);
  const handleRef = useRef<BattleHandle | null>(null);
  const sessionRef = useRef(session);
  const mountedRef = useRef(true);
  const busyRef = useRef(false);
  sessionRef.current = session;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      handleRef.current?.stop();
      handleRef.current = null;
    };
  }, []);

  const submitProject = useCallback(
    async (file: File) => {
      if (busyRef.current) return;
      busyRef.current = true;
      handleRef.current?.stop();
      handleRef.current = null;
      dispatch({ type: 'reset' });
      setSubmission({
        status: 'uploading',
        fileName: file.name,
        project: null,
        error: null,
      });
      try {
        const handle = await gateway.launchProject(
          file,
          (event) => {
            dispatch({ type: 'event', event, simulated: gateway.mode === 'mock' });
          },
          (project) => {
            if (!mountedRef.current) return;
            setSubmission({
              status: 'starting',
              fileName: file.name,
              project,
              error: null,
            });
          }
        );
        if (!mountedRef.current) {
          handle.stop();
          return;
        }
        handleRef.current = handle;
        setSubmission((previous) => ({ ...previous, status: 'idle' }));
      } catch (caught) {
        if (!mountedRef.current) return;
        const message =
          caught instanceof Error
            ? caught.message
            : 'The project could not be submitted to the Arena.';
        setSubmission({
          status: 'error',
          fileName: file.name,
          project: null,
          error: message,
        });
      } finally {
        busyRef.current = false;
      }
    },
    [gateway]
  );

  const decideApproval = useCallback(
    (approvalId: string, decision: ApprovalDecision) => {
      const battleId = sessionRef.current.id;
      if (!battleId) {
        return Promise.resolve({
          ok: false,
          error: 'No active battle is available for this approval.',
        });
      }
      return gateway.submitApproval(battleId, approvalId, decision);
    },
    [gateway]
  );

  return (
    <BattleContext.Provider
      value={{ session, mode: gateway.mode, submission, submitProject, decideApproval }}
    >
      {children}
    </BattleContext.Provider>
  );
}

export function useBattle(): BattleContextValue {
  const context = useContext(BattleContext);
  if (!context) {
    throw new Error('useBattle must be used inside BattleProvider');
  }
  return context;
}
