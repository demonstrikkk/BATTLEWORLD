import { useMemo } from 'react';
import { Route, Routes } from 'react-router-dom';
import type { ArenaGateway } from './types/arena';
import { ArenaGatewayProvider } from './services/ArenaGatewayContext';
import { createArenaGateway } from './services/gateway';
import { BattleProvider } from './state/BattleContext';
import { ApprovalsPage } from './pages/ApprovalsPage';
import { ArenaPage } from './pages/ArenaPage';
import { HistoryPage } from './pages/HistoryPage';
import { LandingPage } from './pages/LandingPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { PatchLogsPage } from './pages/PatchLogsPage';
import { ResultsPage } from './pages/ResultsPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';
import { VulnerabilityDetailPage } from './pages/VulnerabilityDetailPage';

export function App({ gateway: injectedGateway }: { gateway?: ArenaGateway } = {}) {
  const gateway = useMemo(() => injectedGateway ?? createArenaGateway(), [injectedGateway]);

  return (
    <ArenaGatewayProvider gateway={gateway}>
      <BattleProvider>
        <a href="#main-content" className="skip-link">
          Skip to main content
        </a>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/arena" element={<ArenaPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/patches" element={<PatchLogsPage />} />
          <Route path="/approvals" element={<ApprovalsPage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/vulnerabilities/:vulnerabilityId" element={<VulnerabilityDetailPage />} />
          <Route path="/results" element={<ResultsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </BattleProvider>
    </ArenaGatewayProvider>
  );
}
