import { useState } from 'react';
import { Eye, EyeOff, Zap, Shield, Lock, AlertCircle, CheckCircle2 } from 'lucide-react';
import './ResetPassword.css';

/**
 * ResetPassword page
 *
 * Reads the reset token from the URL query parameter ?token=...
 * using window.location.search so we have no router dependency here.
 *
 * The token is NEVER placed in localStorage, console.log, UI text,
 * or error messages — it is only held in memory and sent to the backend.
 */
export default function ResetPassword() {
  const [newPassword,     setNewPassword]     = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showNew,         setShowNew]         = useState(false);
  const [showConfirm,     setShowConfirm]     = useState(false);
  const [loading,         setLoading]         = useState(false);
  const [error,           setError]           = useState('');
  const [success,         setSuccess]         = useState(false);

  // ── Extract token from URL once, at render time ──────────────────────────
  const token = new URLSearchParams(window.location.search).get('token') || '';
  const tokenMissing = !token;

  // ── Navigate back to login (works with or without react-router) ──────────
  const goToLogin = () => {
    window.location.href = '/';
  };

  // ── Submit ───────────────────────────────────────────────────────────────
  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (tokenMissing) {
      setError('This reset link is invalid or has expired. Please request a new one.');
      return;
    }

    if (!newPassword) {
      setError('Please enter a new password.');
      return;
    }

    if (newPassword.length < 8) {
      setError('Password must be at least 8 characters.');
      return;
    }

    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setLoading(true);

    try {
      // Respect VITE_API_BASE_URL from frontend-app/.env.
      // The production Render URL is only used when the variable is genuinely
      // absent (e.g. a production build where it was never set).
      const BASE =
        import.meta.env.VITE_API_BASE_URL ||
        'https://querylens-backend-fncw.onrender.com';

      const res = await fetch(`${BASE}/api/auth/reset-password`, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        // token sent in body only — never echoed back to UI or stored
        body: JSON.stringify({ token, password: newPassword }),
      });

      const data = await res.json();

      if (data.success) {
        setSuccess(true);
      } else {
        setError(data.message || 'Unable to reset password. The link may have expired.');
      }
    } catch {
      setError('Unable to connect to the server. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  // ── Render ────────────────────────────────────────────────────────────────
  return (
    <div className="login-root grid-bg">
      {/* Ambient glows — reused from Login */}
      <div className="glow glow-1" />
      <div className="glow glow-2" />
      <div className="glow glow-3" />

      {/* Floating particles */}
      <div className="particles">
        {Array.from({ length: 20 }).map((_, i) => (
          <span
            key={i}
            className="particle"
            style={{
              left:              `${(i * 17 + 7) % 100}%`,
              top:               `${(i * 13 + 11) % 100}%`,
              animationDelay:    `${(i * 0.31) % 5}s`,
              animationDuration: `${3 + (i % 4)}s`,
            }}
          />
        ))}
      </div>

      <div className="login-container">
        {/* Brand header */}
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
          <div className="scan-line" />

          <div className="card-header">
            <h2>Reset Password</h2>
            <p>Create a new password for your account</p>
          </div>

          {/* ── Missing / invalid token state ── */}
          {tokenMissing ? (
            <div className="rp-invalid-token">
              <div className="form-error rp-token-error">
                <AlertCircle size={14} />
                <span>This reset link is invalid or missing a token. Please request a new password reset.</span>
              </div>
              <button className="login-btn" onClick={goToLogin} style={{ marginTop: 8 }}>
                <Shield size={16} />
                Back to Login
              </button>
            </div>
          ) : success ? (
            /* ── Success state ── */
            <div className="rp-success-block">
              <div className="form-success">
                <CheckCircle2 size={14} />
                <span>Your password has been reset successfully.</span>
              </div>
              <p className="rp-success-hint">You can now sign in with your new password.</p>
              <button className="login-btn" onClick={goToLogin} style={{ marginTop: 16 }}>
                <Shield size={16} />
                Sign In to QueryLens
              </button>
            </div>
          ) : (
            /* ── Reset form ── */
            <form onSubmit={handleSubmit} noValidate>
              {/* New Password */}
              <div className="field">
                <label htmlFor="rp-new">New Password</label>
                <div className="input-wrap">
                  <Lock size={15} className="input-icon" />
                  <input
                    id="rp-new"
                    type={showNew ? 'text' : 'password'}
                    placeholder="Min. 8 characters"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    autoComplete="new-password"
                    disabled={loading}
                  />
                  <button
                    type="button"
                    className="toggle-pass"
                    onClick={() => setShowNew(!showNew)}
                    aria-label={showNew ? 'Hide password' : 'Show password'}
                    tabIndex={0}
                  >
                    {showNew ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>

              {/* Confirm Password */}
              <div className="field">
                <label htmlFor="rp-confirm">Confirm Password</label>
                <div className="input-wrap">
                  <Lock size={15} className="input-icon" />
                  <input
                    id="rp-confirm"
                    type={showConfirm ? 'text' : 'password'}
                    placeholder="Repeat your new password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                    disabled={loading}
                  />
                  <button
                    type="button"
                    className="toggle-pass"
                    onClick={() => setShowConfirm(!showConfirm)}
                    aria-label={showConfirm ? 'Hide password' : 'Show password'}
                    tabIndex={0}
                  >
                    {showConfirm ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>

              {/* Password strength hint */}
              {newPassword.length > 0 && newPassword.length < 8 && (
                <div className="form-warn rp-strength-hint">
                  <AlertCircle size={13} />
                  <span>Password must be at least 8 characters.</span>
                </div>
              )}

              {/* Error */}
              {error && (
                <div className="form-error">
                  <AlertCircle size={14} />
                  <span>{error}</span>
                </div>
              )}

              {/* Submit */}
              <button
                type="submit"
                className={`login-btn${loading ? ' loading' : ''}`}
                disabled={loading}
                style={{ marginTop: 4 }}
              >
                {loading ? (
                  <>
                    <span className="btn-spinner" />
                    Resetting password…
                  </>
                ) : (
                  <>
                    <Shield size={16} />
                    Reset Password
                  </>
                )}
              </button>
            </form>
          )}

          {/* Back to login link — always visible */}
          {!success && !tokenMissing && (
            <>
              <div className="divider"><span>or</span></div>
              <p className="signup-link">
                Remembered your password?{' '}
                <a
                  href="/"
                  onClick={(e) => { e.preventDefault(); goToLogin(); }}
                >
                  Back to Login
                </a>
              </p>
            </>
          )}
        </div>

        <p className="login-footer">
          QueryLens © 2026 &nbsp;·&nbsp; AI-Powered SOC Platform &nbsp;·&nbsp; v2.0
        </p>
      </div>
    </div>
  );
}
