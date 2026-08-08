import { useState, useEffect } from 'react';
import {
  ShieldCheck, Search, AlertTriangle, Database,
  TrendingUp, TrendingDown, Activity, Clock,
  CheckCircle2, AlertCircle, XCircle, ArrowRight,
  Cpu, Globe, Terminal, RefreshCw, Bell
} from 'lucide-react';
import * as api from '../api';
import './Dashboard.css';

const FALLBACK_STATS = {
  investigations: { total: 0, open: 0, high_risk: 0 },
  queries:        { total: 0, blocked: 0, last_24h: 0 },
  alerts:         { total: 0, open_count: 0, high_count: 0 },
  avgRiskScore:   0,
};

const PROTECTION_STATS = [
  { label: 'SQL Injection',    pct: 98, color: 'var(--cyan)' },
  { label: 'Authentication',   pct: 92, color: 'var(--blue)' },
  { label: 'Database Access',  pct: 94, color: 'var(--purple)' },
  { label: 'Input Validation', pct: 87, color: 'var(--green)' },
];

const riskColor = { low: 'green', medium: 'orange', high: 'red', critical: 'red', unknown: 'cyan', warning: 'orange', safe: 'green', blocked: 'red' };

export default function Dashboard({ onNavigate }) {
  const [stats,    setStats]    = useState(null);
  const [activity, setActivity] = useState([]);
  const [alerts,   setAlerts]   = useState([]);
  const [loading,  setLoading]  = useState(true);
  const [query,    setQuery]    = useState('index=security EventCode=4625 | stats count by user, src_ip | sort -count');

  const load = async () => {
    setLoading(true);
    try {
      const [s, h, a] = await Promise.all([
        api.getDashboardStats(),
        api.getHistory(8),
        api.getAlerts(5),
      ]);
      if (s.success)  setStats(s.data);
      if (h.success)  setActivity(h.data);
      if (a.success)  setAlerts(a.data);
    } catch (_) {}
    setLoading(false);
  };

  useEffect(() => { load(); }, []);

  const st = stats || FALLBACK_STATS;

  const securityScore = st.avgRiskScore > 0
    ? Math.max(0, 100 - st.avgRiskScore)
    : 94;

  const STAT_CARDS = [
    {
      id: 'score', label: 'Security Score',
      value: securityScore, unit: '/100',
      icon: ShieldCheck, color: 'cyan',
      trend: securityScore >= 80 ? '↑ Good' : '↓ Review',
      trendUp: securityScore >= 80, sub: 'last 7 days avg',
    },
    {
      id: 'queries', label: 'Queries Analyzed',
      value: st.queries.total.toLocaleString(),
      icon: Search, color: 'blue',
      trend: `+${st.queries.last_24h} today`, trendUp: true,
      sub: 'all time',
    },
    {
      id: 'threats', label: 'Threats Detected',
      value: String(st.alerts.high_count).padStart(2, '0'),
      icon: AlertTriangle, color: 'orange',
      trend: `${st.alerts.open_count} open`, trendUp: false,
      sub: 'high/critical alerts',
    },
    {
      id: 'db', label: 'Investigations',
      value: st.investigations.total,
      icon: Database, color: 'green',
      trend: `${st.investigations.open} open`, trendUp: true,
      sub: 'active cases',
    },
  ];

  return (
    <div className="dashboard">
      {/* Stat cards */}
      <div className="stats-grid">
        {STAT_CARDS.map(({ id, label, value, unit, icon: Icon, color, trend, trendUp, sub, live }) => (
          <div key={id} className={`stat-card stat-card--${color}`}>
            <div className="stat-top">
              <div className={`stat-icon-wrap stat-icon-wrap--${color}`}><Icon size={20} /></div>
              {loading
                ? <span className="stat-skeleton" />
                : <span className={`trend-badge ${trendUp ? 'up' : 'down'}`}>
                    {trendUp ? <TrendingUp size={11} /> : <TrendingDown size={11} />} {trend}
                  </span>}
            </div>
            <div className="stat-value">
              {loading ? <span className="stat-skeleton wide" /> : <>{value}{unit && <span className="stat-unit">{unit}</span>}</>}
            </div>
            <div className="stat-meta">
              <span className="stat-label">{label}</span>
              <span className="stat-sub">{sub}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Middle row */}
      <div className="mid-grid">
        {/* Quick Investigation launcher */}
        <div className="panel panel--analyzer">
          <div className="panel-head">
            <div>
              <h3>Quick SPL Launcher</h3>
              <p>Run a Splunk query or start an investigation</p>
            </div>
            <span className="ai-tag"><Cpu size={12} /> AI POWERED</span>
          </div>
          <div className="sql-editor-wrap">
            <div className="editor-chrome">
              <span /><span /><span /><code>query.spl</code>
            </div>
            <textarea
              className="sql-editor"
              value={query}
              onChange={e => setQuery(e.target.value)}
              rows={4}
              spellCheck={false}
            />
          </div>
          <div className="analyzer-actions">
            <button className="btn-primary" onClick={() => onNavigate('investigation')}>
              <Search size={14} /> Open Investigation
            </button>
            <button className="btn-ghost" onClick={() => setQuery('')}>Clear</button>
            <button className="btn-ghost" onClick={() => onNavigate('analyzer')}>
              SQL Analyzer <ArrowRight size={13} />
            </button>
          </div>
        </div>

        {/* Security health */}
        <div className="panel panel--health">
          <div className="panel-head">
            <div><h3>Security Health</h3><p>Protection coverage</p></div>
            <button className="btn-refresh" onClick={load} title="Refresh">
              <RefreshCw size={13} className={loading ? 'spin' : ''} />
            </button>
          </div>
          <div className="score-ring-wrap">
            <div className="score-ring">
              <svg viewBox="0 0 80 80">
                <circle cx="40" cy="40" r="34" fill="none" stroke="rgba(56,189,248,0.1)" strokeWidth="7" />
                <circle cx="40" cy="40" r="34" fill="none" stroke="url(#scoreGrad)" strokeWidth="7"
                  strokeLinecap="round"
                  strokeDasharray={`${2*Math.PI*34*(securityScore/100)} ${2*Math.PI*34*(1-securityScore/100)}`}
                  strokeDashoffset={2*Math.PI*34*0.25}
                  transform="rotate(-90 40 40)" />
                <defs>
                  <linearGradient id="scoreGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="var(--cyan)" />
                    <stop offset="100%" stopColor="var(--blue)" />
                  </linearGradient>
                </defs>
              </svg>
              <div className="score-inner">
                <strong>{securityScore}</strong><span>/100</span>
              </div>
            </div>
            <div className="score-status">
              <CheckCircle2 size={14} className="status-icon-green" /> System Protected
            </div>
          </div>
          <div className="protection-bars">
            {PROTECTION_STATS.map(({ label, pct, color }) => (
              <div key={label} className="prot-row">
                <div className="prot-meta"><span>{label}</span><b>{pct}%</b></div>
                <div className="prot-track">
                  <div className="prot-fill" style={{ width: `${pct}%`, background: color }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom row */}
      <div className="bottom-grid">
        {/* Activity feed — real data */}
        <div className="panel">
          <div className="panel-head">
            <div><h3>Recent Query Activity</h3><p>Latest investigated queries</p></div>
            <button className="btn-link" onClick={() => onNavigate('history')}>
              View All <ArrowRight size={13} />
            </button>
          </div>
          <div className="activity-list">
            {loading
              ? Array.from({ length: 4 }).map((_, i) => (
                  <div key={i} className="activity-row skeleton-row">
                    <div className="act-skeleton-icon" />
                    <div className="act-skeleton-body" />
                  </div>
                ))
              : activity.length === 0
                ? <div className="activity-empty">
                    <Activity size={22} />
                    <p>No activity yet — <button className="link-btn" onClick={() => onNavigate('investigation')}>start an investigation</button></p>
                  </div>
                : activity.map((item, i) => {
                    const rc = riskColor[item.risk_level] || 'cyan';
                    const sc = riskColor[item.status]    || 'cyan';
                    const Icon = item.status === 'blocked' ? XCircle : item.status === 'warning' ? AlertCircle : CheckCircle2;
                    return (
                      <div key={item.id || i} className="activity-row">
                        <div className={`act-icon act-icon--${sc}`}><Icon size={14} /></div>
                        <div className="act-body">
                          <span className="act-label">{item.natural_language || item.spl_query?.slice(0, 60) || 'Query'}</span>
                          <code className="act-detail">{item.spl_query?.slice(0, 70)}</code>
                        </div>
                        <div className="act-right">
                          <span className={`risk-badge risk--${rc}`}>{(item.risk_level || 'low').toUpperCase()}</span>
                          <span className="act-time"><Clock size={10} /> {new Date(item.created_at).toLocaleTimeString()}</span>
                        </div>
                      </div>
                    );
                  })}
          </div>
        </div>

        {/* Quick actions */}
        <div className="panel panel--actions">
          <div className="panel-head">
            <div><h3>Quick Actions</h3><p>Security tools</p></div>
          </div>

          {/* Open alerts */}
          {alerts.length > 0 && (
            <div className="alerts-mini">
              <div className="alerts-mini-header">
                <Bell size={12} /> {alerts.filter(a => a.status === 'open').length} Open Alert{alerts.filter(a => a.status === 'open').length !== 1 ? 's' : ''}
              </div>
              {alerts.slice(0, 3).map(a => (
                <div key={a.id} className={`alert-mini-row alert-mini--${a.severity}`}>
                  <span>{a.title?.slice(0, 55)}</span>
                  <span className={`sev-dot sev-dot--${riskColor[a.severity] || 'orange'}`} />
                </div>
              ))}
            </div>
          )}

          <div className="quick-list">
            {[
              { icon: Terminal,    color: 'blue',   label: 'New Investigation',  sub: 'Ask a security question',    page: 'investigation' },
              { icon: ShieldCheck, color: 'red',    label: 'Security Scanner',   sub: 'Detect injection patterns',  page: 'scanner' },
              { icon: Database,    color: 'green',  label: 'Check Database',     sub: 'PostgreSQL status',          page: 'database' },
              { icon: Globe,       color: 'purple', label: 'View Reports',       sub: 'Security statistics',        page: 'reports' },
              { icon: Activity,    color: 'cyan',   label: 'Query History',      sub: 'Past analysis records',      page: 'history' },
            ].map(({ icon: Icon, color, label, sub, page }) => (
              <button key={page} className="quick-item" onClick={() => onNavigate(page)}>
                <div className={`quick-icon quick-icon--${color}`}><Icon size={16} /></div>
                <div className="quick-text"><strong>{label}</strong><small>{sub}</small></div>
                <ArrowRight size={15} className="quick-arrow" />
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
