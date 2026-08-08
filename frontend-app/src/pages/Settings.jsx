import { useState, useEffect } from 'react';
import { User, Bell, Shield, Database, Palette, Save, CheckCircle2, Zap, Info } from 'lucide-react';
import './Settings.css';

const TABS = [
  { id: 'profile',       label: 'Profile',       icon: User },
  { id: 'security',      label: 'Security',       icon: Shield },
  { id: 'notifications', label: 'Notifications',  icon: Bell },
  { id: 'database',      label: 'Database',       icon: Database },
  { id: 'appearance',    label: 'Appearance',     icon: Palette },
  { id: 'demo',          label: 'Demo Mode',      icon: Zap },
];

export default function Settings({ demoMode, onDemoModeChange }) {
  const [tab,     setTab]   = useState('profile');
  const [saved,   setSaved] = useState(false);

  const [profile, setProfile] = useState({
    name:  'SOC Analyst',
    email: localStorage.getItem('ql_email') || 'analyst@querylens.ai',
    role:  'Security Engineer',
    org:   'QueryLens SOC',
  });

  const [notifs, setNotifs] = useState({
    threats: true, reports: true, dbAlerts: false, weekly: true,
  });

  const [appearance, setAppearance] = useState({
    theme: 'dark', density: 'comfortable', animations: true, monoFont: true,
  });

  // Splunk simulator settings
  const [splunkMode, setSplunkMode] = useState('simulator');
  const [splunkHost, setSplunkHost] = useState(localStorage.getItem('ql_splunk_host') || 'localhost:8089');
  const [splunkToken, setSplunkToken] = useState('');

  const handleSave = () => {
    if (splunkHost) localStorage.setItem('ql_splunk_host', splunkHost);
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const handleDemoToggle = () => {
    const next = !demoMode;
    localStorage.setItem('ql_demo', String(next));
    onDemoModeChange(next);
  };

  return (
    <div className="settings-page">
      <div className="settings-layout">
        <nav className="settings-nav">
          {TABS.map(({ id, label, icon: Icon }) => (
            <button key={id} className={`settings-tab ${tab === id ? 'active' : ''}`} onClick={() => setTab(id)}>
              <Icon size={15} /><span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="settings-content">
          {/* ── Profile ── */}
          {tab === 'profile' && (
            <div className="settings-section">
              <h3>Profile Settings</h3>
              <p>Manage your account information</p>
              <div className="settings-form">
                {[
                  { label: 'Full Name',     key: 'name',  type: 'text' },
                  { label: 'Email Address', key: 'email', type: 'email' },
                  { label: 'Job Role',      key: 'role',  type: 'text' },
                  { label: 'Organization',  key: 'org',   type: 'text' },
                ].map(({ label, key, type }) => (
                  <div key={key} className="form-field">
                    <label>{label}</label>
                    <input type={type} value={profile[key]} onChange={e => setProfile(p => ({ ...p, [key]: e.target.value }))} />
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── Security ── */}
          {tab === 'security' && (
            <div className="settings-section">
              <h3>Security Settings</h3>
              <p>Manage authentication and access controls</p>
              <div className="security-options">
                {[
                  { label: 'Two-Factor Authentication', sub: 'Add an extra layer of security to your account', on: false },
                  { label: 'Session Timeout',           sub: 'Auto log out after 30 minutes of inactivity',   on: true },
                  { label: 'Audit Logging',             sub: 'Log all user actions for compliance review',     on: true },
                ].map(item => (
                  <div key={item.label} className="security-option">
                    <div><strong>{item.label}</strong><span>{item.sub}</span></div>
                    <div className={`toggle ${item.on ? 'on' : 'off'}`}><div className="toggle-thumb" /></div>
                  </div>
                ))}
              </div>
              <div className="form-field" style={{ marginTop: 20 }}>
                <label>Change Password</label>
                <input type="password" placeholder="Current password" className="mb-8" />
                <input type="password" placeholder="New password" className="mb-8" />
                <input type="password" placeholder="Confirm new password" />
              </div>
            </div>
          )}

          {/* ── Notifications ── */}
          {tab === 'notifications' && (
            <div className="settings-section">
              <h3>Notification Preferences</h3>
              <p>Choose what alerts you want to receive</p>
              <div className="notif-list">
                {[
                  { key: 'threats',  label: 'Threat Alerts',  sub: 'Get notified when a threat is detected' },
                  { key: 'reports',  label: 'Weekly Reports', sub: 'Receive weekly security summary emails' },
                  { key: 'dbAlerts', label: 'Database Alerts',sub: 'Alerts for database connectivity issues' },
                  { key: 'weekly',   label: 'Digest Emails',  sub: 'Summary of all activity each Monday' },
                ].map(({ key, label, sub }) => (
                  <div key={key} className="notif-row">
                    <div><strong>{label}</strong><span>{sub}</span></div>
                    <button className={`toggle ${notifs[key] ? 'on' : 'off'}`} onClick={() => setNotifs(n => ({ ...n, [key]: !n[key] }))}>
                      <div className="toggle-thumb" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── Database ── */}
          {tab === 'database' && (
            <div className="settings-section">
              <h3>Database Configuration</h3>
              <p>PostgreSQL connection settings (read-only — edit .env to change)</p>
              <div className="settings-form">
                {[
                  { label: 'Host',     value: 'localhost', mono: true },
                  { label: 'Port',     value: '5432',      mono: true },
                  { label: 'Database', value: 'querylens', mono: true },
                  { label: 'Username', value: 'postgres',  mono: true },
                ].map(({ label, value, mono }) => (
                  <div key={label} className="form-field">
                    <label>{label}</label>
                    <input type="text" defaultValue={value} readOnly className={mono ? 'mono-input readonly' : 'readonly'} />
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── Appearance ── */}
          {tab === 'appearance' && (
            <div className="settings-section">
              <h3>Appearance</h3>
              <p>Customize your workspace look and feel</p>
              <div className="appearance-options">
                <div className="form-field">
                  <label>Theme</label>
                  <div className="theme-options">
                    {['dark', 'darker', 'midnight'].map(t => (
                      <button key={t} className={`theme-btn ${appearance.theme === t ? 'active' : ''}`} onClick={() => setAppearance(a => ({ ...a, theme: t }))}>
                        <div className={`theme-preview theme-preview--${t}`} />
                        <span>{t.charAt(0).toUpperCase() + t.slice(1)}</span>
                      </button>
                    ))}
                  </div>
                </div>
                <div className="form-field">
                  <label>Density</label>
                  <div className="radio-group">
                    {['compact', 'comfortable', 'spacious'].map(d => (
                      <button key={d} className={`radio-btn ${appearance.density === d ? 'active' : ''}`} onClick={() => setAppearance(a => ({ ...a, density: d }))}>
                        {d.charAt(0).toUpperCase() + d.slice(1)}
                      </button>
                    ))}
                  </div>
                </div>
                {[
                  { key: 'animations', label: 'Enable Animations', sub: 'Smooth transitions and micro-interactions' },
                  { key: 'monoFont',   label: 'Monospace for Code', sub: 'Use JetBrains Mono for SQL/SPL editors' },
                ].map(({ key, label, sub }) => (
                  <div key={key} className="notif-row">
                    <div><strong>{label}</strong><span>{sub}</span></div>
                    <button className={`toggle ${appearance[key] ? 'on' : 'off'}`} onClick={() => setAppearance(a => ({ ...a, [key]: !a[key] }))}>
                      <div className="toggle-thumb" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── Demo Mode ── */}
          {tab === 'demo' && (
            <div className="settings-section">
              <h3>Demo / Offline Mode</h3>
              <p>Control how QueryLens handles AI and Splunk integration</p>

              <div className="demo-mode-panel">
                {/* Master toggle */}
                <div className="demo-toggle-row">
                  <div className="demo-toggle-info">
                    <div className={`demo-status-dot ${demoMode ? 'demo' : 'live'}`} />
                    <div>
                      <strong>{demoMode ? 'Demo Mode ACTIVE' : 'Live Mode ACTIVE'}</strong>
                      <span>{demoMode
                        ? 'Using Splunk Simulator + AI demo fallbacks. No external calls.'
                        : 'Using real Gemini AI + Splunk (if configured).'}</span>
                    </div>
                  </div>
                  <button className={`demo-master-toggle ${demoMode ? 'on' : 'off'}`} onClick={handleDemoToggle}>
                    <div className="toggle-thumb" />
                  </button>
                </div>

                {/* Mode cards */}
                <div className="mode-cards">
                  <div className={`mode-card ${!demoMode ? 'mode-card--active' : ''}`}>
                    <div className="mode-card-header">
                      <span className="mode-dot live-dot" />
                      <strong>Live Mode</strong>
                    </div>
                    <ul>
                      <li>✓ Real Gemini AI generates SPL</li>
                      <li>✓ Real Gemini AI analyzes results</li>
                      <li>✓ Splunk REST API (requires instance)</li>
                      <li>✓ All data persisted to PostgreSQL</li>
                    </ul>
                  </div>
                  <div className={`mode-card ${demoMode ? 'mode-card--active' : ''}`}>
                    <div className="mode-card-header">
                      <span className="mode-dot demo-dot" />
                      <strong>Demo / Offline Mode</strong>
                    </div>
                    <ul>
                      <li>✓ AI demo fallbacks (no API call)</li>
                      <li>✓ Splunk Simulator (realistic events)</li>
                      <li>✓ 18 attack patterns simulated</li>
                      <li>✓ Full pipeline shown — no internet needed</li>
                    </ul>
                  </div>
                </div>

                {/* Splunk config */}
                <div className="splunk-config-block">
                  <div className="splunk-config-header">
                    <Database size={13} /> Splunk Configuration
                    <span className="splunk-mode-badge">{splunkMode === 'simulator' ? '🔵 Simulator' : '🟢 Live'}</span>
                  </div>
                  <div className="settings-form" style={{ gap: 10 }}>
                    <div className="form-field">
                      <label>Splunk Mode</label>
                      <div className="radio-group">
                        {['simulator', 'live'].map(m => (
                          <button key={m} className={`radio-btn ${splunkMode === m ? 'active' : ''}`} onClick={() => setSplunkMode(m)}>
                            {m.charAt(0).toUpperCase() + m.slice(1)}
                          </button>
                        ))}
                      </div>
                    </div>
                    {splunkMode === 'live' && (
                      <>
                        <div className="form-field">
                          <label>Splunk Host:Port</label>
                          <input type="text" value={splunkHost} onChange={e => setSplunkHost(e.target.value)} className="mono-input" placeholder="localhost:8089" />
                        </div>
                        <div className="form-field">
                          <label>Splunk API Token</label>
                          <input type="password" value={splunkToken} onChange={e => setSplunkToken(e.target.value)} className="mono-input" placeholder="Splunk bearer token" />
                        </div>
                        <div className="demo-notice">
                          <Info size={12} />
                          Set SPLUNK_HOST, SPLUNK_PORT, SPLUNK_TOKEN in backend/.env and restart the backend for changes to take effect.
                        </div>
                      </>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="settings-footer">
            <button className={`save-btn ${saved ? 'saved' : ''}`} onClick={handleSave}>
              {saved ? <><CheckCircle2 size={14} /> Saved!</> : <><Save size={14} /> Save Changes</>}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
