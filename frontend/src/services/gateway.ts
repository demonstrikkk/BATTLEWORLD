import type { ArenaGateway } from '../types/arena';
import { LiveArenaGateway } from './liveArenaGateway';
import { MockArenaGateway } from './mockArenaGateway';

export const DEFAULT_MOCK_GATEWAY = new MockArenaGateway();

/**
 * Step 7 connects the frontend to the Arena backend by default.
 * `VITE_ARENA_TRANSPORT_MODE=mock` explicitly selects deterministic local
 * demonstration telemetry instead.
 */
export function createArenaGateway(): ArenaGateway {
  const configured = import.meta.env.VITE_ARENA_TRANSPORT_MODE;
  if (configured === 'mock') {
    return DEFAULT_MOCK_GATEWAY;
  }
  return new LiveArenaGateway(import.meta.env.VITE_ARENA_API_URL);
}
