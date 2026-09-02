import { useState } from 'react';
import { Eye, EyeOff, Zap, Shield, Lock, Mail, AlertCircle, CheckCircle2, Clock } from 'lucide-react';
import * as api from '../api';
import './Login.css';

export default function Login({ onLogin }) {
  const [email, setEmail]           = useState('');
  const [password, setPassword]     = useState('');
  const [showPass, setShowPass]      = useState(false);
  const [error, setError]            = useState('');
  const [loading, setLoading]        = useState(false);
  const [demoMsg, setDemoMsg]        = useState('');
  const [locked, setLocked]          = useState(false);     // account lockout flag
  const [attemptsLeft, setAttemptsLeft] = useState(null);
  const [forgotLoading, setForgotLoading] = useState(false);
  const handleForgotPassword = async () => {
    setError('');
    setDemoMsg('');

    if (!email.trim()) {
      setError('Please enter your email address first.');
      return;
    }

    setForgotLoading(true);

    // Use the same base URL that every other API call in this app uses.
    // VITE_API_BASE_URL is set in frontend-app/.env — defaults to the
    // production Render URL only when the env var is truly absent.
    const BASE =
      import.meta.env.VITE_API_BASE_URL ||
      'https://querylens-backend-fncw.onrender.com';

    try {
      const response = await fetch(`${BASE}/api/auth/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim().toLowerCase() }),
      });

      const data = await response.json();

      if (data.success) {
        setDemoMsg(
          data.message || 'Password reset instructions have been sent to your email.'
        );
      } else {
        setError(data.message || 'Unable to process password reset request.');
      }
    } catch {
      setError('Unable to connect to the server. Please try again.');
    } finally {
      setForgotLoading(false);
    }
  };  // null = not yet shown

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(''); setDemoMsg(''); setLocked(false); setAttemptsLeft(null);

    if (!email.trim()) { setError('Email address is required.'); return; }
    if (!password)     { setError('Password is required.'); return; }

    setLoading(true);
    try {
      const data = await api.login(email.trim().toLowerCase(), password);

      if (data.success) {
        localStorage.setItem('ql_token', data.token);
        localStorage.setItem('ql_email', data.user?.email || email);
        setDemoMsg('Authenticated successfully — loading dashboard…');
        setTimeout(() => onLogin(data.user?.email || email), 600);
        // don't setLoading(false) — we're navigating away
        return;
      }

      // 423 — account locked
      if (data.lockedUntil || data.remainingSeconds) {
        setLocked(true);
        const mins = data.remainingSeconds ? Math.ceil(data.remainingSeconds / 60) : '?';
        setError(data.message || `Account locked. Try again in ${mins} minute(s).`);
        setLoading(false);
        return;
      }

      // 429 — rate limited
      if (data.message?.includes('Too many')) {
        setError(data.message);
        setLoading(false);
        return;
      }

      // Remaining attempts hint from backend
      if (typeof data.attemptsLeft === 'number') {
        setAttemptsLeft(data.attemptsLeft);
      }

      setError(data.message || 'Invalid credentials');

    } catch {
      // Backend unreachable — fall back to demo mode silently
      setDemoMsg('Backend offline — entering demo mode');
      localStorage.setItem('ql_demo', 'true');
      setTimeout(() => onLogin(email), 700);
    }
    setLoading(false);
  };

  return (
    <div className="login-root grid-bg">
      {/* Ambient glows */}
      <div className="glow glow-1" />
      <div className="glow glow-2" />
      <div className="glow glow-3" />

      {/* Floating particles */}
      <div className="particles">
        {Array.from({ length: 20 }).map((_, i) => (
          <span key={i} className="particle" style={{
            left: `${Math.random() * 100}%`,
            top:  `${Math.random() * 100}%`,
            animationDelay: `${Math.random() * 5}s`,
            animationDuration: `${3 + Math.random() * 4}s`,
          }} />
        ))}
      </div>

      <div className="login-container">
        {/* Header brand */}
        <div className="login-brand">
          <div className="brand-icon">
            <Zap size={24} />
          </div>
          <div>
            <h1 className="brand-name">QueryLens</h1>
            <p className="brand-sub">AI-Powered SOC Investigation Assistant</p>
          </div>
        </div>

        {/* Card */}
        <div className="login-card">
          {/* Scan line animation */}
          <div className="scan-line" />

          <div className="card-header">
            <h2>Secure Access</h2>
            <p>Sign in to your SOC workspace</p>
          </div>

          {/* Security badges */}
          <div className="security-badges">
            <span className="sec-badge">
              <Shield size={11} /> TLS 1.3
            </span>
            <span className="sec-badge">
              <Lock size={11} /> AES-256
            </span>
            <span className="sec-badge green">
              <span className="pulse-dot" /> System Online
            </span>
          </div>

          <form onSubmit={handleSubmit} noValidate>
            {/* Email */}
            <div className="field">
              <label htmlFor="email">Email Address</label>
              <div className="input-wrap">
                <Mail size={15} className="input-icon" />
                <input
                  id="email"
                  type="email"
                  placeholder="analyst@soc.org"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email"
                  disabled={loading}
                />
              </div>
            </div>

            {/* Password */}
            <div className="field">
              <label htmlFor="password">

  Password
  <button
  type="button"
  className="forgot-link"
  onClick={handleForgotPassword}
  disabled={forgotLoading || loading}
>
  {forgotLoading ? 'Sending...' : 'Forgot password?'}
</button>
</label>
              
              <div className="input-wrap">
                <Lock size={15} className="input-icon" />
                <input
                  id="password"
                  type={showPass ? 'text' : 'password'}
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  disabled={loading}
                />
                <button
                  type="button"
                  className="toggle-pass"
                  onClick={() => setShowPass(!showPass)}
                  aria-label={showPass ? 'Hide password' : 'Show password'}
                  tabIndex={0}
                >
                  {showPass ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>

            {/* Error */}
            {error && (
              <div className={`form-error ${locked ? 'form-error--locked' : ''}`}>
                {locked ? <Clock size={14} /> : <AlertCircle size={14} />}
                <span>{error}</span>
              </div>
            )}

            {/* Attempts remaining hint */}
            {attemptsLeft !== null && !locked && (
              <div className="form-warn">
                <AlertCircle size={13} />
                <span>
                  {attemptsLeft === 0
                    ? 'Account will be locked on next failure.'
                    : `${attemptsLeft} attempt${attemptsLeft !== 1 ? 's' : ''} remaining before lockout.`}
                </span>
              </div>
            )}

            {/* Demo success */}
            {demoMsg && (
              <div className="form-success">
                <CheckCircle2 size={14} />
                <span>{demoMsg}</span>
              </div>
            )}

            {/* Submit */}
            <button
              type="submit"
              className={`login-btn ${loading ? 'loading' : ''}`}
              disabled={loading}
            >
              {loading ? (
                <>
                  <span className="btn-spinner" />
                  Authenticating…
                </>
              ) : (
                <>
                  <Shield size={16} />
                  Sign In to QueryLens
                </>
              )}
            </button>
          </form>

          {/* Divider */}
          <div className="divider"><span>or</span></div>

          {/* Demo quick login */}
          <button
            className="demo-btn"
            onClick={() => { setEmail('demo@querylens.ai'); setPassword('demo1234'); }}
            disabled={loading}
          >
            Fill Demo Credentials
          </button>

          <p className="signup-link">
            Don't have an account?{' '}
            <a href="#" onClick={(e) => e.preventDefault()}>Create Account</a>
          </p>
        </div>

        {/* Footer */}
        <p className="login-footer">
          QueryLens © 2026 &nbsp;·&nbsp; AI-Powered SOC Platform &nbsp;·&nbsp; v2.0
        </p>
      </div>
    </div>
  );
}
