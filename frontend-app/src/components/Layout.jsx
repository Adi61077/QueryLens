import { useState } from 'react';
import { Bell, Menu, X, Shield } from 'lucide-react';
import Sidebar from './Sidebar';
import './Layout.css';

const PAGE_TITLES = {
  dashboard:    { title: 'Security Dashboard',    sub: 'Real-time threat monitoring & analysis' },
  investigation:{ title: 'SOC Investigation',     sub: 'NLP → SPL → Splunk → AI Risk → Next Step' },
  analyzer:     { title: 'SQL Query Analyzer',    sub: 'AI-powered query security analysis' },
  scanner:      { title: 'Security Scanner',      sub: 'Detect SQL injection and attack patterns' },
  database:     { title: 'Database',              sub: 'PostgreSQL connection & schema explorer' },
  history:      { title: 'Query History',         sub: 'Past queries and analysis results' },
  reports:      { title: 'Security Reports',      sub: 'Comprehensive security statistics' },
  settings:     { title: 'Settings',              sub: 'Configure your QueryLens workspace' },
};

export default function Layout({ children, activePage, onNavigate, onLogout, userEmail, demoMode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { title, sub } = PAGE_TITLES[activePage] || PAGE_TITLES.dashboard;

  return (
    <div className="layout">
      {/* Mobile overlay */}
      {mobileOpen && (
        <div
          className="mobile-overlay"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <Sidebar
        activePage={activePage}
        onNavigate={(page) => { onNavigate(page); setMobileOpen(false); }}
        onLogout={onLogout}
        userEmail={userEmail}
        className={mobileOpen ? 'mobile-open' : ''}
      />

      <div className="layout-main">
        {/* Top bar */}
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu-btn"
              onClick={() => setMobileOpen(!mobileOpen)}
              aria-label="Toggle menu"
            >
              {mobileOpen ? <X size={20} /> : <Menu size={20} />}
            </button>
            <div className="page-title-block">
              <h1 className="page-title">{title}</h1>
              <p className="page-sub">{sub}</p>
            </div>
          </div>

          <div className="topbar-right">
            {demoMode && (
              <span className="demo-mode-pill" title="Demo/Offline mode active">
                🔵 DEMO
              </span>
            )}
            <div className="threat-level">
              <Shield size={14} />
              <span>Threat Level:</span>
              <span className="level-badge low">LOW</span>
            </div>
            <button className="icon-btn" aria-label="Notifications">
              <Bell size={18} />
              <span className="notif-dot" />
            </button>
            <div className="topbar-avatar">
              {userEmail ? userEmail.charAt(0).toUpperCase() : 'A'}
            </div>
          </div>
        </header>

        {/* Page content */}
        <main className="page-content">
          {children}
        </main>
      </div>
    </div>
  );
}
