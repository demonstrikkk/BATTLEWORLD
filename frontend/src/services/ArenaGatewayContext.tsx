import { createContext, useContext, type ReactNode } from 'react';
import type { ArenaGateway } from '../types/arena';

const ArenaGatewayContext = createContext<ArenaGateway | null>(null);

export function ArenaGatewayProvider({
  gateway,
  children,
}: {
  gateway: ArenaGateway;
  children: ReactNode;
}) {
  return (
    <ArenaGatewayContext.Provider value={gateway}>
      {children}
    </ArenaGatewayContext.Provider>
  );
}

export function useArenaGateway(): ArenaGateway {
  const gateway = useContext(ArenaGatewayContext);
  if (!gateway) {
    throw new Error('useArenaGateway must be used inside ArenaGatewayProvider');
  }
  return gateway;
}
