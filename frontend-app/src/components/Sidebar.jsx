import { useState } from 'react';
import {
  LayoutDashboard, Search, ShieldAlert, Database,
  History, BarChart3, Settings, LogOut,
  ChevronLeft, ChevronRight, Zap, FileSearch
} from 'lucide-react';
import './Sidebar.css';

const NAV_ITEMS = [
  { id: 'dashboard',    label: 'Dashboard',         icon: LayoutDashboard },
  { id: 'investigation',label: 'Investigation',      icon: FileSearch },
  { id: 'analyzer',     label: 'SQL Analyzer',       icon: Search },
  { id: 'scanner',      label: 'Security Scanner',   icon: ShieldAlert },
  { id: 'database',     label: 'Database',           icon: Database },
  { id: 'history',      label: 'Query History',      icon: History },
  { id: 'reports',      label: 'Reports',            icon: BarChart3 },
  { id: 'settings',     label: 'Settings',           icon: Settings },
];

export default function Sidebar({ activePage, onNavigate, onLogout, userEmail }) {
  const [collapsed, setCollapsed] = useState(false);

  return (
    <aside className={`sidebar ${collapsed ? 'collapsed' : ''}`}>
      {/* Logo */}
      <div className="sidebar-logo">
        <div className="logo-icon">
          <Zap size={18} />
        </div>
        {!collapsed && (
          <div className="logo-text">
            <span className="logo-name">QueryLens</span>
            <span className="logo-sub">SOC Platform</span>
          </div>
        )}
        <button
          className="collapse-btn"
          onClick={() => setCollapsed(!collapsed)}
          aria-label="Toggle sidebar"
        >
          {collapsed ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
        </button>
      </div>

      {/* Status indicator */}
      {!collapsed && (
        <div className="ai-status-bar">
          <span className="status-dot"></span>
          <span>AI Engine Online</span>
          <span className="status-badge">LIVE</span>
        </div>
      )}

      {/* Nav */}
      <nav className="sidebar-nav">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            className={`nav-item ${activePage === id ? 'active' : ''}`}
            onClick={() => onNavigate(id)}
            title={collapsed ? label : ''}
          >
            <Icon size={18} className="nav-icon" />
            {!collapsed && <span className="nav-label">{label}</span>}
            {activePage === id && !collapsed && <span className="nav-active-bar" />}
          </button>
        ))}
      </nav>

      {/* Bottom */}
      <div className="sidebar-footer">
        {!collapsed && (
          <div className="user-chip">
            <div className="user-avatar">
              {userEmail ? userEmail.charAt(0).toUpperCase() : 'U'}
            </div>
            <div className="user-info">
              <span className="user-name">{userEmail ? userEmail.split('@')[0] : 'Analyst'}</span>
              <span className="user-role">SOC Analyst</span>
            </div>
          </div>
        )}
        <button
          className="logout-btn"
          onClick={onLogout}
          title={collapsed ? 'Logout' : ''}
        >
          <LogOut size={16} />
          {!collapsed && <span>Logout</span>}
        </button>
      </div>
    </aside>
  );
}
