import doomArt from '../assets/emperor-doom.svg';
import nomadArt from '../assets/nomad-gladiator.svg';

export interface AgentCharacterProps {
  agent: 'red' | 'blue';
  status: string;
  variant?: 'hero' | 'battle' | 'record';
  className?: string;
}

const AGENT_META = {
  red: {
    name: 'EMPEROR DOOM',
    role: 'AI ATTACKER',
    art: doomArt,
    alt: 'EMPEROR DOOM, crimson-armored AI attacker with a horned crown and glowing red reactor core',
  },
  blue: {
    name: 'NOMAD GLADIATOR',
    role: 'AI DEFENDER',
    art: nomadArt,
    alt: 'NOMAD GLADIATOR, silver and electric-blue armored AI defender with a gladiator helm and cyan shield core',
  },
} as const;

export function AgentCharacter({
  agent,
  status,
  variant = 'battle',
  className = '',
}: AgentCharacterProps) {
  const meta = AGENT_META[agent];
  return (
    <div
      className={`agent-character agent-character--${agent} agent-character--${variant} ${className}`}
      data-status={status}
    >
      <div className="agent-character__aura" aria-hidden="true" />
      <div className="agent-character__orbit agent-character__orbit--one" aria-hidden="true" />
      <div className="agent-character__orbit agent-character__orbit--two" aria-hidden="true" />
      <div className="agent-character__figure">
        <img src={meta.art} alt={meta.alt} draggable={false} />
      </div>
      <div className="agent-character__scan" aria-hidden="true" />
      <div className="agent-character__sigil" aria-hidden="true">
        <span>{agent === 'red' ? 'Ω' : 'Δ'}</span>
      </div>
      <span className="sr-only">
        {meta.name}, {meta.role}, current status {status.replaceAll('_', ' ')}
      </span>
    </div>
  );
}

export { AGENT_META };
