import { describe, expect, it, vi } from 'vitest';
import { LiveArenaGateway } from './liveArenaGateway';
import type { ArenaEvent, BattleResult, ProjectSummary } from '../types/arena';

class FakeEventSource {
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  closed = false;

  constructor(readonly url: string) {}

  close() {
    this.closed = true;
  }

  emit(payload: unknown) {
    this.onmessage?.({ data: JSON.stringify(payload) } as MessageEvent);
  }
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const API_PROJECT = {
  project_id: 'prj-abc123',
  name: 'vuln-shop-api',
  original_filename: 'vuln-shop-api.zip',
  file_count: 12,
  files_truncated: false,
  created_at: '2026-12-30T12:00:00Z',
  status: 'ANALYZED',
  tier: 'Start Tier: Hard Risk',
  analysis_error: null,
  analyzed_at: '2026-12-30T12:00:02Z',
};

describe('LiveArenaGateway', () => {
  it('uploads a project, waits for the Analyzer tier, starts a battle, and consumes SSE', async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fakeFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, init });
      if (url.endsWith('/api/projects')) return jsonResponse(API_PROJECT, 201);
      if (url.endsWith('/api/battles')) {
        return jsonResponse({ battle_id: 'BW-LIVE01', project_id: 'prj-abc123', status: 'STARTING' }, 202);
      }
      throw new Error(`Unexpected fetch ${url}`);
    });
    vi.stubGlobal('fetch', fakeFetch);

    const sources: FakeEventSource[] = [];
    const gateway = new LiveArenaGateway('http://arena.test/', (url) => {
      const created = new FakeEventSource(url);
      sources.push(created);
      return created as unknown as EventSource;
    });
    const received: ArenaEvent[] = [];
    let project: ProjectSummary | null = null;
    const file = new File(['PK\u0003\u0004demo'], 'vuln-shop-api.zip', {
      type: 'application/zip',
    });

    const handle = await gateway.launchProject(
      file,
      (event) => received.push(event),
      (summary) => {
        project = summary;
      }
    );

    expect(project).toMatchObject({
      projectId: 'prj-abc123',
      name: 'vuln-shop-api',
      tier: 'Start Tier: Hard Risk',
      status: 'ANALYZED',
    });
    expect(handle.battleId).toBe('BW-LIVE01');
    expect(calls[0]?.url).toBe('http://arena.test/api/projects');
    expect(calls[0]?.init?.method).toBe('POST');
    expect(calls[0]?.init?.body).toBeInstanceOf(FormData);
    expect(calls[1]?.url).toBe('http://arena.test/api/battles');
    expect(JSON.parse(String(calls[1]?.init?.body))).toEqual({ project_id: 'prj-abc123' });
    const source = sources[0];
    expect(source.url).toBe('http://arena.test/api/battles/BW-LIVE01/events');

    source.emit({
      type: 'battle_started',
      battleId: 'BW-LIVE01',
      command: 'vuln-shop-api',
      scenario: 'full-audit',
      projectId: 'prj-abc123',
      projectName: 'vuln-shop-api',
      tier: 'Start Tier: Hard Risk',
      at: '2026-12-30T12:00:03Z',
    });
    source.emit({ type: 'phase_changed', phase: 3, at: '2026-12-30T12:00:04Z', message: 'Phase 3' });
    expect(received.map((event) => event.type)).toEqual(['battle_started', 'phase_changed']);
    expect(source.closed).toBe(false);

    source.emit({
      type: 'battle_finished',
      result: {
        id: 'result-live01',
        battleId: 'BW-LIVE01',
        command: 'vuln-shop-api',
        scenario: 'full-audit',
        outcome: 'VICTORY',
        blueHpRemaining: 75,
        vulnerabilitiesEngaged: [],
        exploitsLanded: 0,
        patchesAccepted: 0,
        maxStrikeChain: 0,
        phaseReached: 3,
        startedAt: '2026-12-30T12:00:03Z',
        finishedAt: '2026-12-30T12:00:05Z',
        summary: 'Held.',
      },
      at: '2026-12-30T12:00:05Z',
      message: 'VICTORY',
    });
    expect(source.closed).toBe(true);
    expect(received.at(-1)?.type).toBe('battle_finished');
    source.emit({ type: 'simulation_error', at: '2026-12-30T12:00:06Z', message: 'ignored' });
    expect(received).toHaveLength(3);
    vi.unstubAllGlobals();
  });

  it('rejects an upload with the server detail instead of starting a fake battle', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        jsonResponse({ detail: 'Only ZIP project archives are accepted' }, 400)
      )
    );
    const gateway = new LiveArenaGateway('http://arena.test');
    const file = new File(['hello'], 'notes.txt', { type: 'text/plain' });

    await expect(gateway.launchProject(file, () => undefined)).rejects.toThrow(
      'Only ZIP project archives are accepted'
    );
    vi.unstubAllGlobals();
  });

  it('submits live approval decisions and loads archive endpoints', async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const result: BattleResult[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, init });
      if (url.includes('/approval?')) return jsonResponse({ accepted: true });
      if (url.endsWith('/api/history')) return jsonResponse(result);
      if (url.endsWith('/api/patches')) return jsonResponse([]);
      if (url.endsWith('/api/approvals')) return jsonResponse([]);
      throw new Error(`Unexpected fetch ${url}`);
    });
    vi.stubGlobal('fetch', fetchMock);
    const gateway = new LiveArenaGateway('http://arena.test');

    const approval = await gateway.submitApproval('BW-LIVE01', 'BW-LIVE01-v04-approval-1', 'approved');
    expect(approval).toEqual({ ok: true });
    expect(calls[0]?.url).toBe(
      'http://arena.test/api/battles/BW-LIVE01/approval?approval_id=BW-LIVE01-v04-approval-1'
    );
    expect(calls[0]?.init?.method).toBe('POST');
    expect(JSON.parse(String(calls[0]?.init?.body))).toEqual({ decision: 'approved' });

    expect(await gateway.listHistory()).toEqual([]);
    expect(await gateway.listPatches()).toEqual([]);
    expect(await gateway.listApprovals()).toEqual([]);
    vi.unstubAllGlobals();
  });
});
