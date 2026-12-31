import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { App } from '../App';
import { MockArenaGateway } from '../services/mockArenaGateway';
import { LiveArenaGateway } from '../services/liveArenaGateway';
import type { ArenaGateway } from '../types/arena';

function renderApp(initialPath: string, gateway: ArenaGateway) {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <App gateway={gateway} />
    </MemoryRouter>
  );
}

function fastGateway() {
  return new MockArenaGateway({ eventDelayMs: 0, recordDelayMs: 0 });
}

function zipFile(name = 'vuln-shop-api.zip') {
  return new File(['PK\u0003\u0004demo'], name, { type: 'application/zip' });
}

describe('BATTLEWORLD application', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });
  it('renders the landing page and navigates to the arena and back via the logo', async () => {
    const user = userEvent.setup();
    renderApp('/', fastGateway());

    expect(screen.getByRole('heading', { level: 1, name: /two minds/i })).toBeInTheDocument();
    expect(screen.getByText(/TWO MINDS\./)).toBeInTheDocument();
    expect(screen.getAllByText('EMPEROR DOOM', { selector: 'strong' }).length).toBeGreaterThan(0);
    expect(
      within(screen.getByRole('banner')).getByRole('link', { name: 'BATTLEWORLD home' })
    ).toBeInTheDocument();
    expect(screen.getByText('12', { selector: 'strong' })).toBeInTheDocument();

    await user.click(screen.getAllByRole('link', { name: /enter the arena/i })[0]);

    expect(await screen.findByRole('heading', { level: 1, name: /the battlefield/i })).toBeInTheDocument();
    expect(screen.getAllByText('SIMULATION').length).toBeGreaterThan(0);
    expect(screen.getByText(/Events are deterministic local demonstrations/)).toBeInTheDocument();

    await user.click(
      within(screen.getByRole('banner')).getByRole('link', { name: 'BATTLEWORLD home' })
    );
    expect(await screen.findByRole('heading', { level: 1, name: /two minds/i })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { level: 1, name: /the battlefield/i })).not.toBeInTheDocument();
  });

  it('runs a simulated defense drill, preserves state across navigation, and resolves approval', async () => {
    const user = userEvent.setup();
    renderApp('/arena', fastGateway());

    expect(screen.getByText('No active engagement.')).toBeInTheDocument();
    expect(
      screen.getByText(/Upload your project and let the Analyzer determine its starting security risk/)
    ).toBeInTheDocument();

    const fileInput = screen.getByLabelText('Project archive');
    await user.upload(fileInput, zipFile());
    expect(screen.getByLabelText('Selected project archive')).toHaveValue('vuln-shop-api.zip');
    const launchButton = screen.getByRole('button', { name: /launch project/i });
    expect(launchButton).toBeEnabled();
    await user.click(launchButton);

    const approveButton = await screen.findByRole(
      'button',
      { name: 'Approve patch' },
      { timeout: 12000 }
    );
    expect(approveButton).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Reject patch' })).toBeEnabled();
    expect(screen.getByText(/LOCAL DEMONSTRATION STATE/)).toBeInTheDocument();

    const hudAtHold = screen.getByLabelText('Battle status HUD');
    expect(within(hudAtHold).getByText('85')).toBeInTheDocument();
    expect(within(hudAtHold).getByText(/V04 \/\/ IDOR/)).toBeInTheDocument();
    const strikeCell = within(hudAtHold).getByText('STRIKE CHAIN').closest('.hud-cell');
    expect(strikeCell).not.toBeNull();
    expect(within(strikeCell as HTMLElement).getByText('01')).toBeInTheDocument();
    expect(within(hudAtHold).getByText('AUTH HOLD')).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: 'History' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: /every engagement leaves a trace/i })
    ).toBeInTheDocument();
    expect(await screen.findByText('BW-2841')).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: 'Arena' }));
    const restoredApprove = await screen.findByRole(
      'button',
      { name: 'Approve patch' },
      { timeout: 12000 }
    );
    expect(screen.getByText(/Operator decision required/)).toBeInTheDocument();

    await user.click(restoredApprove);

    await waitFor(
      () => {
        const hud = screen.getByLabelText('Battle status HUD');
        expect(within(hud).getByText('BLUE VICTORY')).toBeInTheDocument();
        expect(within(hud).getByText('50')).toBeInTheDocument();
      },
      { timeout: 15000 }
    );
    expect(
      await screen.findByText(/NOMAD GLADIATOR holds the line with 50 HP remaining/, undefined, {
        timeout: 15000,
      })
    ).toBeInTheDocument();
  }, 60000);

  it('shows a real live submission error and never fabricates events when the backend is offline', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('connection refused')));
    const user = userEvent.setup();
    renderApp('/arena', new LiveArenaGateway('http://127.0.0.1:8100'));

    expect(screen.getByText('LIVE PROJECT INTAKE')).toBeInTheDocument();
    expect(screen.getAllByText(/Live Arena backend/).length).toBeGreaterThan(0);

    await user.upload(screen.getByLabelText('Project archive'), zipFile());
    await user.click(screen.getByRole('button', { name: /launch project/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/LIVE ARENA API UNREACHABLE/);
    const hud = screen.getByLabelText('Battle status HUD');
    expect(within(hud).getByText('STANDBY')).toBeInTheDocument();
    expect(screen.queryByText(/LIVE LINK ACTIVE/)).not.toBeInTheDocument();
  });

  it('renders live project tiers and transmits approval with the active battle id', async () => {
    const calls: Array<{ battleId: string; approvalId: string; decision: string }> = [];
    let emit: ((event: import('../types/arena').ArenaEvent) => void) | null = null;
    const live: ArenaGateway = {
      mode: 'live',
      modeDescription: 'Live Arena backend test transport.',
      async launchProject(_file, onEvent, onProject) {
        emit = onEvent;
        onProject?.({
          projectId: 'prj-live-ui',
          name: 'vuln-shop-api',
          originalFilename: 'vuln-shop-api.zip',
          fileCount: 2,
          filesTruncated: false,
          createdAt: '2026-12-30T12:00:00Z',
          status: 'ANALYZED',
          tier: 'Start Tier: Hard Risk',
          analysisError: null,
          analyzedAt: '2026-12-30T12:00:01Z',
        });
        window.setTimeout(() => {
          onEvent({
            type: 'battle_started',
            battleId: 'BW-LIVEUI',
            command: 'vuln-shop-api',
            scenario: 'full-audit',
            tier: 'Start Tier: Hard Risk',
            projectId: 'prj-live-ui',
            projectName: 'vuln-shop-api',
            at: '2026-12-30T12:00:02Z',
          });
          onEvent({
            type: 'approval_requested',
            request: {
              id: 'BW-LIVEUI-approval-1',
              battleId: 'BW-LIVEUI',
              vulnerabilityId: 'V04',
              createdAt: '2026-12-30T12:00:03Z',
              reason: 'Five failed patch attempts.',
              evidence: 'Canary redacted.',
              attempts: [],
              status: 'PENDING',
            },
            at: '2026-12-30T12:00:03Z',
            message: 'Approval required.',
          });
        }, 0);
        return { battleId: 'BW-LIVEUI', stop: () => undefined };
      },
      async submitApproval(battleId, approvalId, decision) {
        calls.push({ battleId, approvalId, decision });
        window.setTimeout(() => {
          emit?.({
            type: 'approval_resolved',
            approvalId,
            decision,
            at: '2026-12-30T12:00:04Z',
            message: 'Operator approved.',
          });
        }, 0);
        return { ok: true };
      },
      async listHistory() {
        return [];
      },
      async listPatches() {
        return [];
      },
      async listApprovals() {
        return [];
      },
    };
    const user = userEvent.setup();
    renderApp('/arena', live);

    await user.upload(screen.getByLabelText('Project archive'), zipFile());
    await user.click(screen.getByRole('button', { name: /launch project/i }));

    expect(await screen.findByText(/Analyzer tier: Start Tier: Hard Risk/)).toBeInTheDocument();
    const approve = await screen.findByRole('button', { name: 'Approve patch' });
    expect(approve).toBeEnabled();
    expect(screen.getByText(/LIVE AUTHORIZATION/)).toBeInTheDocument();
    await user.click(approve);

    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({
      battleId: 'BW-LIVEUI',
      approvalId: 'BW-LIVEUI-approval-1',
      decision: 'approved',
    });
    expect(await screen.findByText('Operator decision approved')).toBeInTheDocument();
  });

  it('filters investigation history by outcome and shows seed records', async () => {
    const user = userEvent.setup();
    renderApp('/history', fastGateway());

    expect(await screen.findByText('BW-2841')).toBeInTheDocument();
    expect(screen.getByText('BW-2837')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /red victory/i }));
    expect(await screen.findByText('BW-2837')).toBeInTheDocument();
    expect(screen.queryByText('BW-2841')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /blue victory/i }));
    expect(await screen.findByText('BW-2841')).toBeInTheDocument();
    expect(screen.queryByText('BW-2837')).not.toBeInTheDocument();
  });

  it('opens a vulnerability profile from the matrix with route and evidence details', async () => {
    const user = userEvent.setup();
    renderApp('/vulnerabilities', fastGateway());

    expect(
      await screen.findByRole('heading', { level: 1, name: /twelve controlled flaws/i })
    ).toBeInTheDocument();
    expect(screen.getAllByText('IDOR').length).toBeGreaterThan(0);

    const idorLink = screen.getAllByRole('link').find((link) =>
      link.textContent?.includes('IDOR')
    );
    expect(idorLink).toBeDefined();
    await user.click(idorLink as HTMLElement);

    expect(await screen.findByRole('heading', { level: 1, name: /idor in breach/i })).toBeInTheDocument();
    expect(screen.getByText('What EMPEROR DOOM exploits')).toBeInTheDocument();
    expect(screen.getByText('What Gate 2 protects')).toBeInTheDocument();
    expect(screen.getByText('BW-CANARY-V04')).toBeInTheDocument();
    expect(screen.getByText('/orders/{id}')).toBeInTheDocument();
    expect(screen.getByText('app/routes/orders.py')).toBeInTheDocument();
  });

  it('loads patch, approval, and results archives without fake live data', async () => {
    const { unmount } = renderApp('/patches', fastGateway());
    expect(await screen.findByText('Initial order ownership guard was too broad.')).toBeInTheDocument();
    expect(screen.getByText(/order owner received 403/)).toBeInTheDocument();
    unmount();

    const approvalsView = renderApp('/approvals', fastGateway());
    expect(
      await screen.findByText('Authorization-boundary change requires operator sign-off.')
    ).toBeInTheDocument();
    approvalsView.unmount();

    renderApp('/results', fastGateway());
    expect((await screen.findAllByText('Blue holds the line.')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('Blue core breached.').length).toBeGreaterThan(0);
    expect(screen.getAllByText('SIMULATION ARCHIVE').length).toBeGreaterThan(0);
  });
});
