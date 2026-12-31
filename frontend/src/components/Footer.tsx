import { Link } from 'react-router-dom';
import { Brand } from './Brand';
import { ArrowUpRightIcon } from './Icons';

export function Footer({ compact = false }: { compact?: boolean }) {
  return (
    <footer className={`site-footer ${compact ? 'site-footer--compact' : ''}`}>
      <div className="site-footer__inner">
        <div className="site-footer__brand">
          <Brand compact={compact} />
          <p>
            A controlled Red-versus-Blue security arena. Attack, patch and verify in local
            simulation until a live Arena Runner transport is connected.
          </p>
        </div>
        {!compact && (
          <div className="site-footer__columns">
            <div>
              <span className="eyebrow">Arena</span>
              <Link to="/arena">Battlefield</Link>
              <Link to="/vulnerabilities">Vulnerability matrix</Link>
              <Link to="/history">Investigation history</Link>
            </div>
            <div>
              <span className="eyebrow">Evidence</span>
              <Link to="/patches">Patch logs</Link>
              <Link to="/approvals">Approval history</Link>
              <Link to="/results">Battle results</Link>
            </div>
            <div>
              <span className="eyebrow">Protocol</span>
              <span>12 controlled scenarios</span>
              <span>4 escalation phases</span>
              <span>2 verification gates</span>
            </div>
          </div>
        )}
        <div className="site-footer__meta">
          <span>BATTLEWORLD // LOCAL SIMULATION PROTOCOL</span>
          <Link to="/arena" className="text-link">
            Enter the arena <ArrowUpRightIcon />
          </Link>
        </div>
      </div>
    </footer>
  );
}
