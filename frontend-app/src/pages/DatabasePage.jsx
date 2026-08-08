import { useState, useEffect } from 'react';
import { Database, RefreshCw, CheckCircle2, XCircle, Server, Clock, Activity, Table2, Key } from 'lucide-react';
import * as api from '../api';
import './DatabasePage.css';

export default function DatabasePage() {
  const [connected,    setConnected]    = useState(null);
  const [testing,      setTesting]      = useState(false);
  const [dbTime,       setDbTime]       = useState('');
  const [lastChecked,  setLastChecked]  = useState('');
  const [schema,       setSchema]       = useState([]);
  const [schemaLoading,setSchemaLoading]= useState(true);

  useEffect(() => {
    api.getDbSchema()
      .then(d => { if (d.success) setSchema(d.data); })
      .catch(() => {})
      .finally(() => setSchemaLoading(false));
  }, []);

  const testConnection = async () => {
    setTesting(true); setConnected(null);
    try {
      const d = await api.dbTest();
      setConnected(d.success);
      if (d.time) setDbTime(new Date(d.time).toLocaleTimeString());
    } catch { setConnected(false); }
    setTesting(false);
    setLastChecked(new Date().toLocaleTimeString());
  };

  return (
    <div className="db-page">
      {/* Connection panel */}
      <div className="panel connection-panel">
        <div className="conn-header">
          <div className="conn-icon-wrap"><Database size={24} /></div>
          <div>
            <h3>PostgreSQL Connection</h3>
            <p>Database: <code>querylens</code> &nbsp;·&nbsp; Host: <code>localhost:5432</code> &nbsp;·&nbsp; User: <code>postgres</code></p>
          </div>
          <button className={`test-btn ${testing ? 'testing' : ''}`} onClick={testConnection} disabled={testing}>
            <RefreshCw size={14} className={testing ? 'spin' : ''} />
            {testing ? 'Testing…' : 'Test Connection'}
          </button>
        </div>
        {connected !== null && (
          <div className={`conn-result ${connected ? 'success' : 'error'}`}>
            {connected
              ? <><CheckCircle2 size={18} /><div><strong>Connected Successfully</strong><span>PostgreSQL · {dbTime && `Server time: ${dbTime}`}</span></div></>
              : <><XCircle size={18} /><div><strong>Connection Failed</strong><span>Could not reach localhost:5432. Is the backend running?</span></div></>}
            {lastChecked && <span className="check-time">Checked at {lastChecked}</span>}
          </div>
        )}
      </div>

      {/* Info cards */}
      <div className="db-info-grid">
        {[
          { icon: Server,   label: 'Host',      value: 'localhost', sub: 'Port 5432',        color: 'blue' },
          { icon: Database, label: 'Database',  value: 'querylens', sub: 'PostgreSQL',        color: 'cyan' },
          { icon: Key,      label: 'User',       value: 'postgres',  sub: 'Superuser',         color: 'purple' },
          { icon: Activity, label: 'Tables',     value: schemaLoading ? '…' : schema.length,   sub: 'in public schema', color: 'green' },
        ].map(({ icon: Icon, label, value, sub, color }) => (
          <div key={label} className={`db-info-card db-info-card--${color}`}>
            <div className={`db-info-icon db-info-icon--${color}`}><Icon size={18} /></div>
            <div>
              <span className="db-info-label">{label}</span>
              <strong className="db-info-value">{value}</strong>
              <span className="db-info-sub">{sub}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Schema explorer — real data */}
      <div className="panel schema-panel">
        <div className="panel-head-row">
          <div>
            <h3>Schema Explorer</h3>
            <p>Live tables in the <code>querylens</code> database</p>
          </div>
          <span className="table-count">{schemaLoading ? '…' : `${schema.length} tables`}</span>
        </div>
        <div className="schema-table">
          <div className="schema-header">
            <span><Table2 size={12} /> Table Name</span>
            <span>Rows</span>
            <span>Columns</span>
            <span>Status</span>
          </div>
          {schemaLoading
            ? Array.from({ length: 7 }).map((_, i) => (
                <div key={i} className="schema-row schema-skeleton">
                  <div className="skel-line" style={{ width: '50%' }} />
                  <div className="skel-line" style={{ width: '30%' }} />
                  <div className="skel-line" style={{ width: '25%' }} />
                  <div className="skel-line" style={{ width: '40%' }} />
                </div>
              ))
            : schema.map((t, i) => (
                <div key={t.table_name} className="schema-row" style={{ animationDelay: `${i * 0.05}s` }}>
                  <span className="tbl-name"><Table2 size={12} />{t.table_name}</span>
                  <span className="tbl-rows">{(t.row_count ?? 0).toLocaleString()}</span>
                  <span className="tbl-cols">{t.column_count}</span>
                  <span><span className="tbl-status ok"><CheckCircle2 size={12} /> Healthy</span></span>
                </div>
              ))}
        </div>
      </div>
    </div>
  );
}
