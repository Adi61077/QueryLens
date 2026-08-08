import { useState, useEffect } from 'react';
import { BarChart3, TrendingUp, ShieldCheck, AlertTriangle, Download, RefreshCw } from 'lucide-react';
import * as api from '../api';
import './Reports.css';

const FALLBACK_MONTHLY = [
  { month: 'Mar', queries: 0, threats: 0, score: 0 },
  { month: 'Apr', queries: 0, threats: 0, score: 0 },
  { month: 'May', queries: 0, threats: 0, score: 0 },
  { month: 'Jun', queries: 0, threats: 0, score: 0 },
  { month: 'Jul', queries: 0, threats: 0, score: 0 },
  { month: 'Aug', queries: 0, threats: 0, score: 0 },
];

export default function Reports() {
  const [monthly,   setMonthly]   = useState(FALLBACK_MONTHLY);
  const [vulnTypes, setVulnTypes] = useState([]);
  const [loading,   setLoading]   = useState(true);
  const [stats,     setStats]     = useState(null);

  const load = async () => {
    setLoading(true);
    try {
      const [r, s] = await Promise.all([api.getReports(), api.getDashboardStats()]);
      if (r.success) {
        if (r.data.monthly?.length)   setMonthly(r.data.monthly);
        if (r.data.vulnTypes?.length) setVulnTypes(r.data.vulnTypes);
      }
      if (s.success) setStats(s.data);
    } catch (_) {}
    setLoading(false);
  };

  useEffect(() => { load(); }, []);

  const maxQ = Math.max(...monthly.map(m => m.queries), 1);
  const maxT = Math.max(...monthly.map(m => m.threats), 1);

  const totalQueries = stats?.queries?.total  ?? monthly.reduce((s, m) => s + m.queries, 0);
  const totalThreats = stats?.alerts?.total   ?? monthly.reduce((s, m) => s + m.threats, 0);
  const avgScore     = monthly.length ? Math.round(monthly.reduce((s, m) => s + (m.score || 0), 0) / monthly.length) : 0;

  const vulnColors = ['var(--red)', 'var(--orange)', 'var(--purple)', 'var(--cyan)', 'var(--blue)'];

  return (
    <div className="reports-page">
      {/* Summary */}
      <div className="report-summary">
        {[
          { icon: BarChart3,    label: 'Total Queries',     value: loading ? '…' : totalQueries.toLocaleString(), sub: 'all time',          color: 'blue' },
          { icon: ShieldCheck, label: 'Avg Security Score', value: loading ? '…' : `${avgScore}/100`,             sub: 'last 6 months',     color: 'green' },
          { icon: AlertTriangle,label: 'Total Alerts',      value: loading ? '…' : totalThreats,                  sub: 'detected & blocked', color: 'orange' },
          { icon: TrendingUp,  label: 'Open Cases',         value: loading ? '…' : (stats?.investigations?.open ?? 0), sub: 'active investigations', color: 'cyan' },
        ].map(({ icon: Icon, label, value, sub, color }) => (
          <div key={label} className={`report-stat report-stat--${color}`}>
            <div className={`report-stat-icon report-stat-icon--${color}`}><Icon size={18} /></div>
            <div>
              <strong>{value}</strong>
              <span>{label}</span>
              <small>{sub}</small>
            </div>
          </div>
        ))}
      </div>

      {/* Charts row */}
      <div className="charts-row">
        <div className="panel chart-panel">
          <div className="chart-head">
            <div><h3>Query Volume</h3><p>Monthly analyzed queries</p></div>
            <button className="export-btn" onClick={load}><RefreshCw size={12} className={loading ? 'spin' : ''} /></button>
          </div>
          <div className="bar-chart">
            {monthly.map(m => (
              <div key={m.month} className="bar-col">
                <div className="bar-pct">{m.queries}</div>
                <div className="bar-track">
                  <div className="bar-fill bar-fill--blue" style={{ height: `${(m.queries / maxQ) * 100}%` }} />
                </div>
                <span className="bar-label">{m.month}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="panel chart-panel">
          <div className="chart-head">
            <div><h3>Threats / Alerts</h3><p>Monthly count</p></div>
            <button className="export-btn"><Download size={13} /> Export</button>
          </div>
          <div className="bar-chart">
            {monthly.map(m => (
              <div key={m.month} className="bar-col">
                <div className="bar-pct">{m.threats}</div>
                <div className="bar-track">
                  <div className="bar-fill bar-fill--red" style={{ height: `${(m.threats / maxT) * 100}%` }} />
                </div>
                <span className="bar-label">{m.month}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Score + Vuln breakdown */}
      <div className="bottom-charts">
        <div className="panel score-trend-panel">
          <div className="chart-head"><div><h3>Security Score Trend</h3><p>Monthly health score</p></div></div>
          <div className="score-trend">
            {monthly.map(m => (
              <div key={m.month} className="score-col">
                <div className="score-val">{m.score || 0}</div>
                <div className="score-bar-wrap">
                  <div className="score-bar-fill" style={{ height: `${m.score || 0}%` }} />
                </div>
                <span className="bar-label">{m.month}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="panel vuln-panel">
          <div className="chart-head"><div><h3>Alert Severity Breakdown</h3><p>From real alert data</p></div></div>
          {vulnTypes.length === 0
            ? <p className="no-data">No alert data yet — run investigations to generate data.</p>
            : (
              <div className="vuln-list">
                {vulnTypes.map((v, i) => {
                  const total = vulnTypes.reduce((s, x) => s + x.count, 0);
                  const pct   = total ? Math.round((v.count / total) * 100) : 0;
                  return (
                    <div key={v.severity} className="vuln-row">
                      <div className="vuln-meta">
                        <span>{(v.severity || 'unknown').charAt(0).toUpperCase() + (v.severity || 'unknown').slice(1)}</span>
                        <div><b>{v.count}</b><span className="vuln-pct">{pct}%</span></div>
                      </div>
                      <div className="vuln-track">
                        <div className="vuln-fill" style={{ width: `${pct}%`, background: vulnColors[i % vulnColors.length] }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
        </div>
      </div>

      {/* Monthly table */}
      <div className="panel monthly-table-panel">
        <div className="chart-head">
          <div><h3>Monthly Summary</h3><p>Detailed statistics</p></div>
          <button className="export-btn"><Download size={13} /> Export CSV</button>
        </div>
        <div className="monthly-table">
          <div className="mt-header">
            <span>Month</span><span>Queries</span><span>Alerts</span>
            <span>Score</span><span>Status</span>
          </div>
          {[...monthly].reverse().map(m => (
            <div key={m.month} className="mt-row">
              <span className="mt-month">{m.month} 2026</span>
              <span className="mt-val">{m.queries}</span>
              <span className={`mt-threat ${m.threats > 10 ? 'high' : m.threats > 5 ? 'med' : 'low'}`}>{m.threats}</span>
              <span><span className={`score-pill ${m.score >= 80 ? 'excellent' : m.score >= 60 ? 'good' : 'fair'}`}>{m.score}</span></span>
              <span className={`status-text ${m.score >= 70 ? 'safe' : 'warning'}`}>
                {m.score >= 70 ? '✓ Healthy' : m.score > 0 ? '⚠ Review' : '— No data'}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
