import { useState, useRef, useEffect } from 'react';
import {
  Send, Zap, ShieldCheck, ShieldAlert, AlertTriangle,
  CheckCircle2, XCircle, ChevronDown, ChevronRight,
  Clock, Cpu, Database, ArrowRight, Copy, RotateCcw,
  FileSearch, Layers, Target, Info, TrendingUp, Sparkles,
  BookOpen, Play
} from 'lucide-react';
import './Investigation.css';

const API = 'http://localhost:5000';

const EXAMPLE_QUESTIONS = [
  'Show failed logins for admin in the last 24 hours',
  'Detect brute force attacks on any account',
  'Find suspicious PowerShell executions',
  'Identify lateral movement via SMB',
  'Check for data exfiltration over the last hour',
  'Show privilege escalation events',
  'Detect DNS tunnelling activity',
  'Find port scans from external IPs',
];

const RISK_META = {
  low:      { color: 'green',  label: 'LOW',      bg: 'rgba(16,185,129,0.10)',  border: 'rgba(16,185,129,0.25)' },
  medium:   { color: 'orange', label: 'MEDIUM',   bg: 'rgba(245,158,11,0.10)', border: 'rgba(245,158,11,0.25)' },
  high:     { color: 'red',    label: 'HIGH',      bg: 'rgba(239,68,68,0.10)',  border: 'rgba(239,68,68,0.25)' },
  critical: { color: 'red',    label: 'CRITICAL', bg: 'rgba(239,68,68,0.14)',  border: 'rgba(239,68,68,0.40)' },
  unknown:  { color: 'cyan',   label: 'UNKNOWN',  bg: 'rgba(56,189,248,0.08)', border: 'rgba(56,189,248,0.20)' },
};

const PRIORITY_META = {
  immediate: { color: 'red',    label: '🚨 IMMEDIATE' },
  high:      { color: 'orange', label: '⚡ HIGH' },
  medium:    { color: 'cyan',   label: '📋 MEDIUM' },
  low:       { color: 'green',  label: '✓ LOW' },
};

// Pipeline step labels shown in the stepper
const PIPELINE_STEPS = [
  { id: 'nlp',      label: 'NLP → SPL',  icon: Cpu },
  { id: 'validate', label: 'Validate',   icon: ShieldCheck },
  { id: 'splunk',   label: 'Splunk',     icon: Database },
  { id: 'analyze',  label: 'AI Analysis',icon: Sparkles },
  { id: 'next',     label: 'Next Step',  icon: ArrowRight },
];

function PipelineStepper({ phase }) {
  const order = ['nlp', 'validate', 'splunk', 'analyze', 'next'];
  const current = order.indexOf(phase);
  return (
    <div className="pipeline-stepper">
      {PIPELINE_STEPS.map((s, i) => {
        const Icon = s.icon;
        const done    = i < current;
        const active  = i === current;
        const pending = i > current;
        return (
          <div key={s.id} className="stepper-item">
            <div className={`stepper-icon ${done ? 'done' : active ? 'active' : 'pending'}`}>
              {done ? <CheckCircle2 size={14} /> : <Icon size={14} />}
            </div>
            <span className={`stepper-label ${active ? 'active' : ''}`}>{s.label}</span>
            {i < PIPELINE_STEPS.length - 1 && (
              <div className={`stepper-line ${done ? 'done' : ''}`} />
            )}
          </div>
        );
      })}
    </div>
  );
}

function RiskBadge({ level }) {
  const m = RISK_META[level] || RISK_META.unknown;
  return (
    <span className="risk-badge-pill" style={{ color: `var(--${m.color})`, background: m.bg, border: `1px solid ${m.border}` }}>
      {m.label}
    </span>
  );
}

function SPLBlock({ spl, explanation, confidence, warnings = [] }) {
  const [copied, setCopied] = useState(false);
  const copy = () => { navigator.clipboard.writeText(spl); setCopied(true); setTimeout(() => setCopied(false), 1500); };
  return (
    <div className="spl-block">
      <div className="spl-block-header">
        <span className="spl-tag">SPL</span>
        <span className="spl-explanation">{explanation}</span>
        <span className="conf-badge">⚡ {Math.round((confidence || 0.8) * 100)}%</span>
        <button className="copy-btn" onClick={copy}>{copied ? <CheckCircle2 size={12} /> : <Copy size={12} />}</button>
      </div>
      <pre className="spl-code">{spl}</pre>
      {warnings.length > 0 && (
        <div className="spl-warnings">
          {warnings.map((w, i) => (
            <div key={i} className="spl-warn-row"><AlertTriangle size={11} /> {w}</div>
          ))}
        </div>
      )}
    </div>
  );
}

function ValidationPanel({ validation }) {
  if (validation.passed) {
    return (
      <div className="validation-ok">
        <CheckCircle2 size={14} />
        <span>SPL validation passed</span>
        {validation.warnings?.length > 0 && (
          <span className="warn-count">{validation.warnings.length} warning{validation.warnings.length > 1 ? 's' : ''}</span>
        )}
      </div>
    );
  }
  return (
    <div className="validation-fail">
      <XCircle size={14} />
      <span>Validation failed</span>
      <ul>{validation.errors.map((e, i) => <li key={i}>{e}</li>)}</ul>
    </div>
  );
}

function SplunkResults({ splunk }) {
  const [expanded, setExpanded] = useState(false);
  return (
    <div className="splunk-results">
      <div className="splunk-header" onClick={() => setExpanded(!expanded)}>
        <Database size={14} />
        <span className="splunk-mode">{splunk.mode === 'simulator' ? '🔵 Simulated Splunk' : '🟢 Live Splunk'}</span>
        <span className="splunk-count">{splunk.count} events</span>
        <span className="splunk-summary">{splunk.summary}</span>
        <span className="splunk-dur">{splunk.durationMs}ms</span>
        {expanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
      </div>
      {expanded && splunk.events?.length > 0 && (
        <div className="events-table">
          <div className="events-header">
            {Object.keys(splunk.events[0]).filter(k => k !== '_raw').slice(0, 6).map(k => (
              <span key={k}>{k}</span>
            ))}
          </div>
          {splunk.events.map((ev, i) => (
            <div key={i} className="event-row">
              {Object.entries(ev).filter(([k]) => k !== '_raw').slice(0, 6).map(([k, v]) => (
                <span key={k} title={String(v)}>{String(v).slice(0, 40)}</span>
              ))}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function AnalysisCard({ analysis }) {
  const m = RISK_META[analysis.riskLevel] || RISK_META.unknown;
  return (
    <div className="analysis-card" style={{ borderColor: m.border }}>
      <div className="analysis-header">
        <div className="analysis-score" style={{ color: `var(--${m.color})` }}>
          <strong>{analysis.riskScore}</strong><span>/100</span>
        </div>
        <div className="analysis-meta">
          <RiskBadge level={analysis.riskLevel} />
          <p className="analysis-summary">{analysis.summary}</p>
        </div>
      </div>

      {analysis.findings?.length > 0 && (
        <div className="findings-grid">
          {analysis.findings.map((f, i) => (
            <div key={i} className={`finding-pill finding-pill--${f.severity}`}>
              <strong>{f.title}</strong>
              <span>{f.detail}</span>
            </div>
          ))}
        </div>
      )}

      {analysis.mitre?.length > 0 && (
        <div className="mitre-row">
          <Target size={11} />
          <span>MITRE ATT&CK:</span>
          {analysis.mitre.map(m => (
            <a key={m.id} className="mitre-tag"
              href={`https://attack.mitre.org/techniques/${m.id.replace('.', '/')}`}
              target="_blank" rel="noreferrer">
              {m.id} · {m.name}
            </a>
          ))}
        </div>
      )}
    </div>
  );
}

function NextStepCard({ nextStep, onContinue }) {
  const pm = PRIORITY_META[nextStep.priority] || PRIORITY_META.medium;
  return (
    <div className="next-step-card">
      <div className="next-step-header">
        <ArrowRight size={14} />
        <span>Recommended Next Step</span>
        <span className={`priority-badge priority--${pm.color}`}>{pm.label}</span>
      </div>
      <p className="next-reasoning">{nextStep.reasoning}</p>
      <div className="next-question-row">
        <Sparkles size={13} />
        <strong>"{nextStep.question}"</strong>
      </div>
      <SPLBlock spl={nextStep.spl} explanation="Pre-generated query for next step" confidence={0.9} />
      <button className="continue-btn" onClick={() => onContinue(nextStep.question, nextStep.spl)}>
        <Play size={14} /> Continue Investigation
      </button>
    </div>
  );
}

function StepCard({ step, index, onContinue }) {
  const [open, setOpen] = useState(true);
  const rm = RISK_META[step.analysis?.riskLevel] || RISK_META.unknown;
  return (
    <div className={`step-card step-card--${rm.color}`}>
      <div className="step-card-header" onClick={() => setOpen(!open)}>
        <div className="step-num">Step {index + 1}</div>
        <div className="step-question">
          <FileSearch size={13} />
          <span>{step.question}</span>
        </div>
        {step.analysis && <RiskBadge level={step.analysis.riskLevel} />}
        {step.meta?.demoMode && <span className="demo-tag">DEMO</span>}
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
      </div>

      {open && (
        <div className="step-card-body">
          {/* Pipeline stepper */}
          <PipelineStepper phase={step.phase === 'complete' ? 'next' : step.phase || 'nlp'} />

          {/* Validation error state */}
          {step.phase === 'validation' && (
            <div className="phase-section">
              <SPLBlock spl={step.generatedSPL} explanation={step.splExplanation} confidence={step.splConfidence} />
              <ValidationPanel validation={step.validation} />
            </div>
          )}

          {/* Full result */}
          {step.phase === 'complete' && (
            <>
              <div className="phase-section">
                <div className="phase-label"><Cpu size={12} /> Generated SPL</div>
                <SPLBlock
                  spl={step.generatedSPL}
                  explanation={step.splExplanation}
                  confidence={step.splConfidence}
                  warnings={step.validation?.warnings}
                />
              </div>

              <div className="phase-section">
                <div className="phase-label"><Database size={12} /> Splunk Results</div>
                <SplunkResults splunk={step.splunk} />
              </div>

              <div className="phase-section">
                <div className="phase-label"><Sparkles size={12} /> AI Analysis</div>
                <AnalysisCard analysis={step.analysis} />
              </div>

              {step.nextStep && (
                <div className="phase-section">
                  <NextStepCard nextStep={step.nextStep} onContinue={onContinue} />
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

// ── Main page component ───────────────────────────────────────────────────────

export default function Investigation({ demoMode = false }) {
  const [question, setQuestion]   = useState('');
  const [steps, setSteps]         = useState([]);
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState('');
  const [investigationId, setInvestigationId] = useState(null);
  const [showExamples, setShowExamples]       = useState(false);
  const [splTemplates, setSplTemplates]       = useState([]);
  const [showTemplates, setShowTemplates]     = useState(false);

  const inputRef    = useRef(null);
  const bottomRef   = useRef(null);

  useEffect(() => {
    fetch(`${API}/api/spl/templates`)
      .then(r => r.json())
      .then(d => d.success && setSplTemplates(d.data))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (bottomRef.current) bottomRef.current.scrollIntoView({ behavior: 'smooth' });
  }, [steps]);

  const previousSPLs = steps
    .filter(s => s.generatedSPL)
    .map(s => s.generatedSPL);

  const runInvestigation = async (q, prefillSpl = null) => {
    const trimmed = (q || question).trim();
    if (!trimmed) return;
    setError('');
    setLoading(true);
    setQuestion('');

    // Optimistic placeholder
    const placeholder = {
      id:       Date.now(),
      question: trimmed,
      phase:    'loading',
    };
    setSteps(prev => [...prev, placeholder]);

    try {
      const token = localStorage.getItem('ql_token');
      const res = await fetch(`${API}/api/investigate`, {
        method:  'POST',
        headers: {
          'Content-Type':  'application/json',
          'Authorization': token ? `Bearer ${token}` : '',
          'x-demo-mode':   demoMode ? 'true' : 'false',
        },
        body: JSON.stringify({
          question: trimmed,
          investigationId,
          previousSPLs,
          demoMode,
        }),
      });

      const data = await res.json();
      if (!data.success && data.phase !== 'validation') throw new Error(data.message || 'Investigation failed');

      if (!investigationId && data.investigationId) setInvestigationId(data.investigationId);

      setSteps(prev => prev.map(s =>
        s.id === placeholder.id ? { ...data, id: placeholder.id } : s
      ));
    } catch (err) {
      setError(err.message);
      setSteps(prev => prev.filter(s => s.id !== placeholder.id));
    } finally {
      setLoading(false);
      setTimeout(() => inputRef.current?.focus(), 100);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    runInvestigation(question);
  };

  const handleExample = (q) => {
    setQuestion(q);
    setShowExamples(false);
    inputRef.current?.focus();
  };

  const handleReset = () => {
    setSteps([]);
    setInvestigationId(null);
    setError('');
    setQuestion('');
  };

  return (
    <div className="investigation-page">
      {/* Header */}
      <div className="inv-header">
        <div className="inv-title-row">
          <div className="inv-title">
            <Zap size={18} className="inv-title-icon" />
            <div>
              <h2>SOC Investigation</h2>
              <p>Ask a security question in plain English — QueryLens generates SPL, queries Splunk, and recommends next steps</p>
            </div>
          </div>
          <div className="inv-header-controls">
            {investigationId && (
              <span className="inv-id-badge">
                Case #{investigationId}
              </span>
            )}
            {demoMode && <span className="demo-mode-badge">DEMO MODE</span>}
            {steps.length > 0 && (
              <button className="reset-btn" onClick={handleReset}>
                <RotateCcw size={13} /> New Case
              </button>
            )}
          </div>
        </div>

        {/* Pipeline diagram */}
        <div className="pipeline-diagram">
          {['Natural Language', 'NLP → SPL', 'SPL Validator', 'Splunk Search', 'AI Analysis', 'Risk + Next Step'].map((label, i, arr) => (
            <div key={label} className="pipe-step">
              <div className="pipe-node">{label}</div>
              {i < arr.length - 1 && <div className="pipe-arrow">→</div>}
            </div>
          ))}
        </div>
      </div>

      {/* Thread */}
      <div className="investigation-thread">
        {steps.length === 0 && (
          <div className="inv-empty">
            <div className="empty-icon-wrap"><FileSearch size={36} /></div>
            <h3>Start Your Investigation</h3>
            <p>Type a security question below to begin. QueryLens will automatically generate a Splunk SPL query, validate it, simulate the search, analyze the results with Gemini AI, and recommend your next step.</p>
            <div className="example-grid">
              {EXAMPLE_QUESTIONS.slice(0, 6).map(q => (
                <button key={q} className="example-btn" onClick={() => handleExample(q)}>
                  <Sparkles size={11} /> {q}
                </button>
              ))}
            </div>
          </div>
        )}

        {steps.map((step, i) => (
          step.phase === 'loading'
            ? <div key={step.id} className="step-loading">
                <div className="loading-pipeline">
                  <span className="loading-dot" /><span className="loading-dot" /><span className="loading-dot" />
                </div>
                <div>
                  <p className="loading-question">"{step.question}"</p>
                  <small>Running pipeline: NLP → SPL → Validate → Splunk → Analyze…</small>
                </div>
              </div>
            : <StepCard
                key={step.id}
                step={step}
                index={i}
                onContinue={(q) => runInvestigation(q)}
              />
        ))}

        {error && (
          <div className="inv-error">
            <XCircle size={15} />
            <span>{error}</span>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Input area */}
      <div className="inv-input-area">
        {/* Templates drawer */}
        {showTemplates && (
          <div className="templates-drawer">
            <div className="templates-header">
              <BookOpen size={13} /> SPL Templates
              <button onClick={() => setShowTemplates(false)}><XCircle size={13} /></button>
            </div>
            <div className="templates-grid">
              {splTemplates.map(t => (
                <button key={t.id} className="template-card" onClick={() => {
                  setQuestion(t.description || t.name);
                  setShowTemplates(false);
                }}>
                  <span className="template-cat">{t.category}</span>
                  <strong>{t.name}</strong>
                  <small>{t.description}</small>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Examples drawer */}
        {showExamples && (
          <div className="examples-drawer">
            {EXAMPLE_QUESTIONS.map(q => (
              <button key={q} className="example-item" onClick={() => handleExample(q)}>
                <ArrowRight size={11} /> {q}
              </button>
            ))}
          </div>
        )}

        <form className="inv-form" onSubmit={handleSubmit}>
          <div className="inv-form-tools">
            <button type="button" className="tool-btn" onClick={() => { setShowExamples(!showExamples); setShowTemplates(false); }}>
              <Layers size={13} /> Examples
            </button>
            <button type="button" className="tool-btn" onClick={() => { setShowTemplates(!showTemplates); setShowExamples(false); }}>
              <BookOpen size={13} /> Templates
            </button>
            {investigationId && (
              <span className="thread-info">
                <TrendingUp size={11} /> {steps.filter(s => s.phase === 'complete').length} step{steps.filter(s => s.phase === 'complete').length !== 1 ? 's' : ''} completed
              </span>
            )}
          </div>
          <div className="inv-input-row">
            <input
              ref={inputRef}
              className="inv-input"
              type="text"
              value={question}
              onChange={e => setQuestion(e.target.value)}
              placeholder={steps.length === 0
                ? 'Ask a security question, e.g. "Show failed logins for Admin in the last hour"'
                : 'Continue the investigation or ask a new question…'}
              disabled={loading}
              autoFocus
            />
            <button
              type="submit"
              className={`inv-submit ${loading ? 'loading' : ''}`}
              disabled={loading || !question.trim()}
            >
              {loading ? <span className="btn-spinner" /> : <Send size={15} />}
              {loading ? 'Investigating…' : 'Investigate'}
            </button>
          </div>
          <div className="inv-form-hint">
            <Info size={11} />
            <span>Gemini AI generates the SPL · SPL Validator checks safety · Splunk {demoMode ? 'Simulator' : 'Search'} returns events · AI analyzes risk</span>
          </div>
        </form>
      </div>
    </div>
  );
}
