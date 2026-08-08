import { useState, useEffect, useCallback } from 'react';
import { Clock, Search, Filter, CheckCircle2, AlertTriangle, XCircle, Copy, RefreshCw } from 'lucide-react';
import * as api from '../api';
import './QueryHistory.css';

const riskMeta = {
  low:      { label: 'LOW',      color: 'green' },
  medium:   { label: 'MEDIUM',   color: 'orange' },
  high:     { label: 'HIGH',     color: 'red' },
  critical: { label: 'CRITICAL', color: 'red' },
};
const statusMeta = {
  safe:    { label: 'SAFE',    color: 'green' },
  warning: { label: 'WARNING', color: 'orange' },
  blocked: { label: 'BLOCKED', color: 'red' },
};

export default function QueryHistory() {
  const [history,  setHistory]  = useState([]);
  const [loading,  setLoading]  = useState(true);
  const [error,    setError]    = useState('');
  const [search,   setSearch]   = useState('');
  const [filter,   setFilter]   = useState('all');
  const [copied,   setCopied]   = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const d = await api.getHistory(100);
      if (d.success) setHistory(d.data);
      else setError(d.message || 'Failed to load history');
    } catch (e) { setError('Backend unreachable'); }
    setLoading(false);
  }, []);

  useEffect(() => { load(); }, [load]);

  const filtered = history.filter(h => {
    const q = (h.spl_query || '') + ' ' + (h.natural_language || '');
    const matchSearch = q.toLowerCase().includes(search.toLowerCase());
    const matchFilter = filter === 'all' || h.status === filter;
    return matchSearch && matchFilter;
  });

  const handleCopy = (id, text) => {
    navigator.clipboard.writeText(text);
    setCopied(id); setTimeout(() => setCopied(null), 1200);
  };

  const counts = {
    total:   history.length,
    safe:    history.filter(h => h.status === 'safe').length,
    warning: history.filter(h => h.status === 'warning').length,
    blocked: history.filter(h => h.status === 'blocked').length,
  };

  return (
    <div className="history-page">
      <div className="history-summary">
        {[
          { label: 'Total Queries', value: counts.total,   color: 'cyan' },
          { label: 'Safe',          value: counts.safe,    color: 'green' },
          { label: 'Warnings',      value: counts.warning, color: 'orange' },
          { label: 'Blocked',       value: counts.blocked, color: 'red' },
        ].map(({ label, value, color }) => (
          <div key={label} className={`history-stat history-stat--${color}`}>
            <strong>{loading ? '—' : value}</strong>
            <span>{label}</span>
          </div>
        ))}
      </div>

      <div className="panel">
        <div className="history-controls">
          <div className="search-wrap">
            <Search size={14} className="search-icon" />
            <input
              type="text" placeholder="Search queries…"
              value={search} onChange={e => setSearch(e.target.value)}
            />
          </div>
          <div className="filter-wrap">
            <Filter size={13} />
            {['all', 'safe', 'warning', 'blocked'].map(f => (
              <button key={f} className={`filter-btn ${filter === f ? 'active' : ''}`} onClick={() => setFilter(f)}>
                {f.charAt(0).toUpperCase() + f.slice(1)}
              </button>
            ))}
            <button className="filter-btn refresh-btn" onClick={load} title="Refresh">
              <RefreshCw size={12} className={loading ? 'spin' : ''} />
            </button>
          </div>
        </div>

        {error && <div className="hist-error">{error}</div>}

        <div className="history-table">
          <div className="hist-header">
            <span>Question / Query</span>
            <span>Timestamp</span>
            <span>Duration</span>
            <span>Risk</span>
            <span>Status</span>
            <span>Actions</span>
          </div>

          {loading
            ? Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="hist-row hist-skeleton">
                  <div className="skel-line" style={{ width: '70%' }} />
                  <div className="skel-line" style={{ width: '50%' }} />
                  <div className="skel-line" style={{ width: '30%' }} />
                  <div className="skel-line" style={{ width: '40%' }} />
                  <div className="skel-line" style={{ width: '40%' }} />
                  <div className="skel-line" style={{ width: '20%' }} />
                </div>
              ))
            : filtered.length === 0
              ? <div className="hist-empty"><Clock size={28} /><p>{search || filter !== 'all' ? 'No queries match your filter.' : 'No query history yet.'}</p></div>
              : filtered.map((h, i) => {
                  const rl = h.risk_level || 'low';
                  const st = h.status     || 'safe';
                  const { label: rLabel, color: rColor } = riskMeta[rl]   || riskMeta.low;
                  const { label: sLabel, color: sColor } = statusMeta[st] || statusMeta.safe;
                  const displayText = h.natural_language || h.spl_query || '';
                  return (
                    <div key={h.id || i} className="hist-row" style={{ animationDelay: `${i * 0.04}s` }}>
                      <div className="hist-query-cell">
                        {h.natural_language && <span className="hist-nl">{h.natural_language.slice(0, 60)}</span>}
                        <code className="hist-query">{h.spl_query?.slice(0, 80)}</code>
                      </div>
                      <span className="hist-ts"><Clock size={10} /> {new Date(h.created_at).toLocaleString()}</span>
                      <span className="hist-dur">{h.duration_ms ? `${h.duration_ms}ms` : '—'}</span>
                      <span className={`risk-chip risk-chip--${rColor}`}>{rLabel}</span>
                      <span className={`status-chip status-chip--${sColor}`}>{sLabel}</span>
                      <div className="hist-actions">
                        <button className="act-btn" onClick={() => handleCopy(h.id, displayText)} title="Copy">
                          {copied === h.id ? <CheckCircle2 size={13} /> : <Copy size={13} />}
                        </button>
                      </div>
                    </div>
                  );
                })}
        </div>
      </div>
    </div>
  );
}
