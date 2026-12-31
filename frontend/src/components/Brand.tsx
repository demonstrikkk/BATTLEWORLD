import { Link } from 'react-router-dom';

export function BrandMark({ className = '' }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 48 48"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M24 2.5 43 13.2v21.6L24 45.5 5 34.8V13.2L24 2.5Z"
        fill="#08090c"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <path
        d="M24 7 38.8 15.3v17.4L24 41 9.2 32.7V15.3L24 7Z"
        stroke="currentColor"
        strokeWidth="0.8"
        opacity="0.5"
      />
      <path
        d="M16.5 17.5h5.2c3.1 0 5 1.4 5 4 0 1.8-.9 3-2.6 3.4 2 .4 3.2 1.7 3.2 3.8 0 2.9-2.1 4.3-5.5 4.3h-5.3v-15.5Zm4 2.8v3.5h1.2c1.4 0 2.1-.5 2.1-1.8 0-1.2-.7-1.7-2.1-1.7h-1.2Zm0 6.1v3.8h1.5c1.5 0 2.2-.6 2.2-1.9s-.7-1.9-2.2-1.9h-1.5Z"
        fill="currentColor"
      />
      <path
        d="M28.5 17.5h2.7l2 7.2 1.5-4.8h2.6l1.5 4.8 2-7.2h2.7l-3.2 10.5h-2.8l-1.5-4.6-1.5 4.6h-2.8l-3.2-10.5Z"
        fill="currentColor"
        opacity="0.92"
      />
      <path d="M24 2.5v4.5M24 41v4.5" stroke="currentColor" strokeWidth="1.2" />
    </svg>
  );
}

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <Link to="/" className={`brand ${compact ? 'brand--compact' : ''}`} aria-label="BATTLEWORLD home">
      <span className="brand__mark">
        <BrandMark />
      </span>
      <span className="brand__text">
        <span className="brand__word">
          BATTLE<span>WORLD</span>
        </span>
        {!compact && <span className="brand__sub">AI WARFARE ARENA</span>}
      </span>
    </Link>
  );
}
