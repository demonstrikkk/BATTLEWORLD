import { useEffect, useState } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';
import { Brand } from './Brand';
import { MenuIcon, CloseIcon, ArrowUpRightIcon } from './Icons';
import { ModeBadge } from './ModeBadge';

const arenaLinks = [
  { to: '/arena', label: 'Arena' },
  { to: '/history', label: 'History' },
  { to: '/patches', label: 'Patch Logs' },
  { to: '/approvals', label: 'Approvals' },
  { to: '/vulnerabilities', label: 'Vulnerabilities' },
  { to: '/results', label: 'Results' },
];

const landingLinks = [
  { href: '#agents', label: 'Agents' },
  { href: '#protocol', label: 'Protocol' },
  { href: '#phases', label: 'Phases' },
  { href: '#gates', label: 'Gates' },
];

export function Header({ variant = 'landing' }: { variant?: 'landing' | 'app' }) {
  const [open, setOpen] = useState(false);
  const location = useLocation();

  useEffect(() => {
    setOpen(false);
  }, [location.pathname]);

  const isLanding = variant === 'landing';

  return (
    <header className={`site-header ${isLanding ? 'site-header--landing' : 'site-header--app'}`}>
      <div className="site-header__inner">
        <Brand />
        <nav className="site-nav site-nav--desktop" aria-label={isLanding ? 'Landing sections' : 'Arena navigation'}>
          {isLanding
            ? landingLinks.map((link) => (
                <a key={link.href} href={link.href} className="site-nav__link">
                  {link.label}
                </a>
              ))
            : arenaLinks.map((link) => (
                <NavLink
                  key={link.to}
                  to={link.to}
                  className={({ isActive }) =>
                    `site-nav__link ${isActive ? 'site-nav__link--active' : ''}`
                  }
                >
                  {link.label}
                </NavLink>
              ))}
        </nav>
        <div className="site-header__actions">
          {isLanding ? (
            <Link to="/arena" className="button button--gold button--small header-cta">
              <span>Enter Arena</span>
              <ArrowUpRightIcon />
            </Link>
          ) : (
            <div className="header-mode">
              <ModeBadge />
            </div>
          )}
          <button
            type="button"
            className="menu-toggle"
            aria-label={open ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={open}
            aria-controls="mobile-navigation"
            onClick={() => setOpen((value) => !value)}
          >
            {open ? <CloseIcon /> : <MenuIcon />}
          </button>
        </div>
      </div>
      {open && (
        <div id="mobile-navigation" className="mobile-nav">
          <nav className="mobile-nav__links" aria-label="Mobile navigation">
            {isLanding
              ? landingLinks.map((link) => (
                  <a key={link.href} href={link.href} className="mobile-nav__link" onClick={() => setOpen(false)}>
                    <span>{link.label}</span>
                    <span aria-hidden="true">0{landingLinks.indexOf(link) + 1}</span>
                  </a>
                ))
              : arenaLinks.map((link) => (
                  <NavLink
                    key={link.to}
                    to={link.to}
                    className={({ isActive }) =>
                      `mobile-nav__link ${isActive ? 'mobile-nav__link--active' : ''}`
                    }
                    onClick={() => setOpen(false)}
                  >
                    <span>{link.label}</span>
                    <span aria-hidden="true">0{arenaLinks.indexOf(link) + 1}</span>
                  </NavLink>
                ))}
          </nav>
          <div className="mobile-nav__footer">
            {isLanding ? (
              <Link to="/arena" className="button button--gold button--full" onClick={() => setOpen(false)}>
                <span>Enter Arena</span>
                <ArrowUpRightIcon />
              </Link>
            ) : (
              <ModeBadge />
            )}
          </div>
        </div>
      )}
    </header>
  );
}
