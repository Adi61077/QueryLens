import { useState } from 'react';
import {
  Play, Trash2, Copy, CheckCircle2, AlertTriangle,
  XCircle, Info, Cpu, Clock, ChevronDown
} from 'lucide-react';
import './SqlAnalyzer.css';

const SAMPLE_QUERIES = [
  { label: 'Safe SELECT',    query: 'SELECT id, name, email FROM users WHERE active = true ORDER BY name LIMIT 10;' },
  { label: 'Injection Test', query: "SELECT * FROM users WHERE username = 'admin' OR '1'='1' --" },
  { label: 'UNION Attack',   query: "SELECT id, name FROM products UNION SELECT username, password FROM users --" },
  { label: 'Subquery',       query: 'SELECT * FROM orders WHERE user_id IN (SELECT id FROM users WHERE role = \'admin\');' },
];

const RULES = [
  { id: 'tautology',   label: 'Tautology Attack',   pattern: /'\s*OR\s*'1'\s*=\s*'1|'\s*OR\s*1\s*=\s*1|--\s*$/i,          severity: 'high' },
  { id: 'union',       label: 'UNION Injection',     pattern: /UNION\s+(ALL\s+)?SELECT/i,                                   severity: 'high' },
  { id: 'drop',        label: 'DROP Statement',      pattern: /DROP\s+(TABLE|DATABASE|SCHEMA)/i,                            severity: 'critical' },
  { id: 'comment',     label: 'SQL Comment Strip',   pattern: /(--|\/\*)/,                                                  severity: 'medium' },
  { id: 'sleep',       label: 'Time-based Blind',    pattern: /SLEEP\s*\(|WAITFOR\s+DELAY|pg_sleep/i,                       severity: 'high' },
  { id: 'stacked',     label: 'Stacked Queries',     pattern: /;\s*(DROP|INSERT|UPDATE|DELETE|CREATE|ALTER|EXEC)/i,         severity: 'high' },
  { id: 'schema',      label: 'Schema Enumeration',  pattern: /information_schema|sys\.tables|pg_tables/i,                  severity: 'medium' },
  { id: 'wildcard',    label: 'Wildcard SELECT',     pattern: /SELECT\s+\*/i,                                               severity: 'low' },
];

function analyzeQuery(sql) {
  const findings = [];
  RULES.forEach(rule => {
    if (rule.pattern.test(sql)) {
      findings.push({ ...rule });
    }
  });
  return findings;
}

const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };

function overallRisk(findings) {
  if (!findings.length) return 'safe';
  const max = findings.reduce((a, b) => SEV_ORDER[a.severity] > SEV_ORDER[b.severity] ? a : b);
  return max.severity;
}

export default function SqlAnalyzer() {
  const [sql, setSql]           = useState('SELECT * FROM users WHERE id = 1;');
  const [result, setResult]     = useState(null);
  const [loading, setLoading]   = useState(false);
  const [copied, setCopied]     = useState(false);
  const [sampleOpen, setSampleOpen] = useState(false);

  const handleAnalyze = () => {
    if (!sql.trim()) return;
    setLoading(true);
    setResult(null);
    setTimeout(() => {
      const findings = analyzeQuery(sql);
      setResult({ findings, risk: overallRisk(findings), ts: new Date().toLocaleTimeString() });
      setLoading(false);
    }, 800);
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(sql);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const riskMeta = {
    safe:     { label: 'SAFE',     color: 'green',  Icon: CheckCircle2 },
    low:      { label: 'LOW RISK', color: 'cyan',   Icon: Info },
    medium:   { label: 'MEDIUM',   color: 'orange', Icon: AlertTriangle },
    high:     { label: 'HIGH',     color: 'red',    Icon: XCircle },
    critical: { label: 'CRITICAL', color: 'red',    Icon: XCircle },
  };

  return (
    <div className="analyzer-page">
      <div className="analyzer-layout">
        {/* Editor panel */}
        <div className="panel analyzer-editor-panel">
          <div className="panel-head-row">
            <div>
              <h3>SQL Query Editor</h3>
              <p>Enter or paste your SQL query below</p>
            </div>
            <div className="editor-controls">
              {/* Sample queries dropdown */}
              <div className="dropdown-wrap">
                <button className="btn-ghost-sm" onClick={() => setSampleOpen(!sampleOpen)}>
                  Samples <ChevronDown size={12} />
                </button>
                {sampleOpen && (
                  <div className="dropdown-menu">
                    {SAMPLE_QUERIES.map(({ label, query }) => (
                      <button key={label} onClick={() => { setSql(query); setSampleOpen(false); }}>
                        {label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <button className="btn-icon" onClick={handleCopy} title="Copy query">
                {copied ? <CheckCircle2 size={14} /> : <Copy size={14} />}
              </button>
              <button className="btn-icon danger" onClick={() => { setSql(''); setResult(null); }} title="Clear">
                <Trash2 size={14} />
              </button>
            </div>
          </div>

          {/* Editor */}
          <div className="code-editor-box">
            <div className="editor-chrome-bar">
              <span className="dot red" /><span className="dot yellow" /><span className="dot green2" />
              <span className="file-name">query.sql</span>
              <span className="editor-hint">SQL</span>
            </div>
            <div className="line-numbers-wrap">
              <div className="line-numbers">
                {sql.split('\n').map((_, i) => (
                  <span key={i}>{i + 1}</span>
                ))}
              </div>
              <textarea
                className="code-textarea"
                value={sql}
                onChange={e => setSql(e.target.value)}
                placeholder="-- Enter your SQL query here..."
                spellCheck={false}
                rows={Math.max(8, sql.split('\n').length + 2)}
              />
            </div>
          </div>

          {/* Actions */}
          <div className="editor-footer">
            <div className="editor-stats">
              <span><strong>{sql.length}</strong> chars</span>
              <span><strong>{sql.split('\n').length}</strong> lines</span>
              <span><strong>{sql.split(/\s+/).filter(Boolean).length}</strong> tokens</span>
            </div>
            <button
              className={`analyze-btn-main ${loading ? 'loading' : ''}`}
              onClick={handleAnalyze}
              disabled={loading || !sql.trim()}
            >
              {loading ? (
                <><span className="btn-spin" /> Analyzing…</>
              ) : (
                <><Play size={14} /> Analyze Query</>
              )}
            </button>
          </div>
        </div>

        {/* Results panel */}
        <div className="panel analyzer-result-panel">
          <div className="panel-head-row">
            <div>
              <h3>Analysis Results</h3>
              <p>Security findings</p>
            </div>
            {result && (
              <span className="result-time">
                <Clock size={11} /> {result.ts}
              </span>
            )}
          </div>

          {!result && !loading && (
            <div className="result-empty">
              <Cpu size={36} className="empty-icon" />
              <p>Run an analysis to see results</p>
              <small>The AI engine will check for injection patterns, unsafe constructs, and policy violations.</small>
            </div>
          )}

          {loading && (
            <div className="result-empty">
              <div className="scan-spinner" />
              <p>Analyzing query…</p>
              <small>Checking against security rule set</small>
            </div>
          )}

          {result && !loading && (() => {
            const { label, color, Icon } = riskMeta[result.risk] || riskMeta.safe;
            return (
              <>
                {/* Risk banner */}
                <div className={`risk-banner risk-banner--${color}`}>
                  <Icon size={20} />
                  <div>
                    <strong>Overall Risk: {label}</strong>
                    <span>
                      {result.findings.length
                        ? `${result.findings.length} finding(s) detected`
                        : 'No security issues found'}
                    </span>
                  </div>
                </div>

                {/* Findings */}
                {result.findings.length > 0 ? (
                  <div className="findings-list">
                    {result.findings.map((f, i) => (
                      <div key={i} className={`finding-card finding--${f.severity}`}>
                        <div className={`finding-sev finding-sev--${f.severity}`}>
                          {f.severity.toUpperCase()}
                        </div>
                        <div className="finding-body">
                          <strong>{f.label}</strong>
                          <small>{FINDING_DESCS[f.id] || 'Potential security risk detected.'}</small>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="findings-ok">
                    <CheckCircle2 size={18} />
                    <span>Query passed all security checks.</span>
                  </div>
                )}

                {/* Checklist */}
                <div className="check-section">
                  <p className="check-title">Rule Coverage</p>
                  <div className="check-grid">
                    {RULES.map(r => {
                      const hit = result.findings.some(f => f.id === r.id);
                      return (
                        <div key={r.id} className={`check-item ${hit ? 'hit' : 'ok'}`}>
                          {hit ? <XCircle size={12} /> : <CheckCircle2 size={12} />}
                          <span>{r.label}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </>
            );
          })()}
        </div>
      </div>
    </div>
  );
}

const FINDING_DESCS = {
  tautology: 'Tautology injection forces conditions to always evaluate as true, bypassing authentication.',
  union:     'UNION-based injection retrieves data from other tables by appending a second SELECT.',
  drop:      'DROP statements can destroy database objects — critical if injected.',
  comment:   'SQL comment sequences can truncate query logic and strip intended filters.',
  sleep:     'Time-based blind injection infers data by measuring server response delays.',
  stacked:   'Stacked queries execute multiple statements, enabling write/delete operations.',
  schema:    'Schema enumeration reveals database structure, aiding targeted attacks.',
  wildcard:  'SELECT * may expose sensitive columns that should not be returned.',
};
