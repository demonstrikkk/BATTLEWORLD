import { Link } from 'react-router-dom';
import { Footer } from '../components/Footer';
import { Header } from '../components/Header';
import { ArrowRightIcon, ArrowUpRightIcon } from '../components/Icons';

export function NotFoundPage() {
  return (
    <div className="site-shell app-shell records-shell">
      <Header variant="app" />
      <main id="main-content" className="records-page">
        <div className="not-found">
          <div className="not-found__code" aria-hidden="true">
            4<span>0</span>4
          </div>
          <span className="eyebrow">SIGNAL LOST // ROUTE NOT FOUND</span>
          <h1>This corridor of the arena does not exist.</h1>
          <p>
            The address you requested is outside the battlefield. Return to the landing deck or
            jump straight into the command center.
          </p>
          <div className="not-found__actions">
            <Link to="/" className="button button--outline">
              <span>Return home</span>
              <ArrowRightIcon />
            </Link>
            <Link to="/arena" className="button button--gold">
              <span>Enter the Arena</span>
              <ArrowUpRightIcon />
            </Link>
          </div>
        </div>
      </main>
      <Footer compact />
    </div>
  );
}
