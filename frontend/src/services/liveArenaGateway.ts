import type {
  ArenaEvent,
  ArenaGateway,
  BattleHandle,
  BattleResult,
  PatchAttempt,
  ApprovalDecision,
  ApprovalRecord,
  ProjectSummary,
} from '../types/arena';

const DEFAULT_API_URL = 'http://127.0.0.1:8100';

interface ApiProject {
  project_id: string;
  name: string;
  original_filename: string;
  file_count: number;
  files_truncated: boolean;
  created_at: string;
  status: ProjectSummary['status'];
  tier: string | null;
  analysis_error: string | null;
  analyzed_at: string | null;
}

type EventSourceFactory = (url: string) => EventSource;

function mapProject(raw: ApiProject): ProjectSummary {
  return {
    projectId: raw.project_id,
    name: raw.name,
    originalFilename: raw.original_filename,
    fileCount: raw.file_count,
    filesTruncated: raw.files_truncated,
    createdAt: raw.created_at,
    status: raw.status,
    tier: raw.tier,
    analysisError: raw.analysis_error,
    analyzedAt: raw.analyzed_at,
  };
}

function errorMessage(payload: unknown, fallback: string): string {
  if (payload && typeof payload === 'object' && 'detail' in payload) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === 'string' && detail.trim()) return detail;
  }
  return fallback;
}

function networkMessage(caught: unknown): string {
  return caught instanceof Error ? caught.message : 'The Arena API could not be reached.';
}

async function parseResponse<T>(response: Response, fallback: string): Promise<T> {
  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok) {
    throw new Error(errorMessage(payload, `${fallback} (HTTP ${response.status})`));
  }
  return payload as T;
}

/**
 * HTTP + SSE transport for the Step 7 Arena backend.
 * It uploads the project, waits for Analyzer classification, starts the live
 * battle, and consumes the real server-sent event stream.
 */
export class LiveArenaGateway implements ArenaGateway {
  readonly mode = 'live' as const;
  readonly modeDescription =
    'Live Arena backend. Projects are validated, isolated, classified by the Analyzer, and patched only inside the server workspace.';

  private readonly apiUrl: string;
  private readonly eventSourceFactory: EventSourceFactory;

  constructor(
    baseUrl: string | undefined = undefined,
    eventSourceFactory: EventSourceFactory = (url) => new EventSource(url)
  ) {
    this.apiUrl = (baseUrl || DEFAULT_API_URL).trim().replace(/\/+$/, '');
    this.eventSourceFactory = eventSourceFactory;
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    let response: Response;
    try {
      response = await fetch(`${this.apiUrl}${path}`, init);
    } catch (caught) {
      throw new Error(`LIVE ARENA API UNREACHABLE — ${networkMessage(caught)}`);
    }
    return parseResponse<T>(response, 'The live Arena API request failed');
  }

  async launchProject(
    file: File,
    onEvent: (event: ArenaEvent) => void,
    onProject?: (project: ProjectSummary) => void
  ): Promise<BattleHandle> {
    const form = new FormData();
    form.append('file', file, file.name);
    let uploadResponse: Response;
    try {
      uploadResponse = await fetch(`${this.apiUrl}/api/projects`, {
        method: 'POST',
        body: form,
      });
    } catch (caught) {
      throw new Error(`LIVE ARENA API UNREACHABLE — ${networkMessage(caught)}`);
    }
    const rawProject = await parseResponse<ApiProject>(
      uploadResponse,
      'Project upload failed'
    );
    const project = mapProject(rawProject);
    if (project.status !== 'ANALYZED' || !project.tier) {
      throw new Error(
        project.analysisError ??
          'The Analyzer did not return a valid starting tier for this project.'
      );
    }
    onProject?.(project);

    const started = await this.request<{ battle_id: string }>('/api/battles', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ project_id: project.projectId }),
    });

    const eventSource = this.eventSourceFactory(
      `${this.apiUrl}/api/battles/${encodeURIComponent(started.battle_id)}/events`
    );
    let stopped = false;
    let transportErrorEmitted = false;

    const stop = () => {
      stopped = true;
      eventSource.close();
    };

    eventSource.onmessage = (message) => {
      if (stopped) return;
      try {
        const event = JSON.parse(message.data) as ArenaEvent;
        if (event.type === 'battle_finished' || event.type === 'simulation_error') {
          onEvent(event);
          stop();
          return;
        }
        onEvent(event);
      } catch {
        if (!transportErrorEmitted) {
          transportErrorEmitted = true;
          onEvent({
            type: 'simulation_error',
            at: new Date().toISOString(),
            message: 'LIVE EVENT STREAM ERROR — Received an unreadable arena event.',
          });
          stop();
        }
      }
    };

    eventSource.onerror = () => {
      if (stopped || transportErrorEmitted) return;
      transportErrorEmitted = true;
      onEvent({
        type: 'simulation_error',
        at: new Date().toISOString(),
        message:
          'LIVE EVENT STREAM DISCONNECTED — The Arena battle may still be running. Reconnect or inspect the archive for the recorded result.',
      });
      stop();
    };

    return { battleId: started.battle_id, stop };
  }

  async submitApproval(
    battleId: string,
    approvalId: string,
    decision: ApprovalDecision
  ): Promise<{ ok: boolean; error?: string }> {
    try {
      await this.request(
        `/api/battles/${encodeURIComponent(battleId)}/approval?approval_id=${encodeURIComponent(approvalId)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ decision }),
        }
      );
      return { ok: true };
    } catch (caught) {
      return {
        ok: false,
        error: caught instanceof Error ? caught.message : 'Approval transmission failed.',
      };
    }
  }

  async listHistory(): Promise<BattleResult[]> {
    return this.request<BattleResult[]>('/api/history');
  }

  async listPatches(): Promise<PatchAttempt[]> {
    return this.request<PatchAttempt[]>('/api/patches');
  }

  async listApprovals(): Promise<ApprovalRecord[]> {
    return this.request<ApprovalRecord[]>('/api/approvals');
  }
}
