import { useCallback, useEffect, useState } from 'react';
import type {
  ApprovalRecord,
  ArenaGateway,
  BattleResult,
  PatchAttempt,
} from '../types/arena';
import { useArenaGateway } from '../services/ArenaGatewayContext';

interface ResourceState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
}

function useResource<T>(loader: (gateway: ArenaGateway) => Promise<T>) {
  const gateway = useArenaGateway();
  const [refreshKey, setRefreshKey] = useState(0);
  const [state, setState] = useState<ResourceState<T>>({
    data: null,
    loading: true,
    error: null,
  });

  useEffect(() => {
    let active = true;
    setState((previous) => ({ ...previous, loading: true, error: null }));
    loader(gateway)
      .then((data) => {
        if (active) setState({ data, loading: false, error: null });
      })
      .catch((caught: unknown) => {
        if (!active) return;
        setState({
          data: null,
          loading: false,
          error:
            caught instanceof Error
              ? caught.message
              : 'This record view could not be loaded.',
        });
      });
    return () => {
      active = false;
    };
  }, [gateway, loader, refreshKey]);

  const reload = useCallback(() => setRefreshKey((value) => value + 1), []);
  return { ...state, reload };
}

const loadHistory = (gateway: ArenaGateway): Promise<BattleResult[]> =>
  gateway.listHistory();
const loadPatches = (gateway: ArenaGateway): Promise<PatchAttempt[]> =>
  gateway.listPatches();
const loadApprovals = (gateway: ArenaGateway): Promise<ApprovalRecord[]> =>
  gateway.listApprovals();

export function useHistory() {
  return useResource(loadHistory);
}

export function usePatches() {
  return useResource(loadPatches);
}

export function useApprovals() {
  return useResource(loadApprovals);
}
