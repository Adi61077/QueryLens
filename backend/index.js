'use strict';

const express  = require('express');
const cors     = require('cors');
const dotenv   = require('dotenv');
const path = require('path');
const bcrypt   = require('bcrypt');
const jwt      = require('jsonwebtoken');
const crypto = require('crypto');
const { Resend } = require('resend');

dotenv.config({
  path: path.join(__dirname, '.env')
});
const resend = new Resend(process.env.RESEND_API_KEY);

const db             = require('./modules/db');
const { validate }   = require('./modules/splValidator');
const { search }     = require('./modules/splunkSimulator');
const { AIEngine }   = require('./modules/aiEngine');

const app  = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'querylens-dev-secret-2026';

app.use(cors());
app.use(express.json({ limit: '2mb' }));

// ── Auth middleware ──────────────────────────────────────────────────────────
function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    // Allow unauthenticated in dev — attach null user
    req.user = null;
    return next();
  }
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
  } catch {
    req.user = null;
  }
  next();
}

app.use(authMiddleware);

// Helper: determine if demo mode is requested
function isDemoMode(req) {
  return (
    req.headers['x-demo-mode'] === 'true' ||
    req.query.demo === 'true' ||
    !process.env.GEMINI_API_KEY ||
    process.env.NODE_ENV === 'development'
  );
}

const { rateLimit } = require('express-rate-limit');

// ── Per-IP login rate limiter: max 10 attempts per 15 min window ─────────────
const loginRateLimiter = rateLimit({
  windowMs:         15 * 60 * 1000,  // 15 minutes
  max:              10,               // requests per window per IP
  standardHeaders:  'draft-7',
  legacyHeaders:    false,
  skipSuccessfulRequests: false,      // count ALL attempts (including auto-create) toward the cap
  message: {
    success: false,
    message: 'Too many login attempts from this IP. Please try again in 15 minutes.',
  },
  handler: (req, res, next, options) => {
    db.logAudit(null, 'rate_limit_hit', 'auth', null, { ip: req.ip }, req.ip).catch(() => {});
    res.status(429).json(options.message);
  },
});
app.get('/', (req, res) => {
  res.json({ message: 'QueryLens Backend is running 🚀', version: '2.0' });
});

// ── DB test ──────────────────────────────────────────────────────────────────
app.get('/api/db-test', async (req, res) => {
  try {
    const result = await db.query('SELECT NOW()');
    res.json({ success: true, message: 'PostgreSQL connected successfully!', time: result.rows[0].now });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Database connection failed', error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// AUTH
// ════════════════════════════════════════════════════════════

// POST /api/auth/login  ── hardened ─────────────────────────────────────────
app.post('/api/auth/login', loginRateLimiter, async (req, res) => {
  // ── 1. Input validation ─────────────────────────────────────────────────
  const { email, password } = req.body;

  if (!email || typeof email !== 'string' || !email.trim()) {
    return res.status(400).json({ success: false, message: 'Email and password required' });
  }
  if (!password || typeof password !== 'string') {
    return res.status(400).json({ success: false, message: 'Email and password required' });
  }

  const normalizedEmail = email.trim().toLowerCase();

  // Single generic message used for EVERY authentication failure so callers
  // cannot distinguish "email not found" from "wrong password".
  const GENERIC_FAIL = 'Invalid credentials';

  try {
    // ── 2. Look up the user ───────────────────────────────────────────────
    const user = await db.getUserByEmail(normalizedEmail);

    // ── 3. If no user: auto-create on first login (demo/onboarding flow) ──
    //       We do this BEFORE any timing leak — bcrypt hash is still computed.
    if (!user) {
      const hash    = await bcrypt.hash(password, 12);
      const newUser = await db.createUser(
        normalizedEmail,
        hash,
        normalizedEmail.split('@')[0],
        'analyst',
        'QueryLens SOC'
      );
      const token = jwt.sign(
        { id: newUser.id, email: newUser.email, role: newUser.role },
        JWT_SECRET,
        { expiresIn: '12h' }
      );
      await db.updateLastLogin(newUser.id);
      await db.logAudit(newUser.id, 'login', 'auth', newUser.id, { method: 'auto-create' }, req.ip);
      return res.json({
        success: true,
        token,
        user: { id: newUser.id, email: newUser.email, fullName: newUser.full_name, role: newUser.role },
      });
    }

    // ── 4. Check account lockout BEFORE touching the password ─────────────
    const lockStatus = await db.getAccountLockStatus(user.id);
    if (lockStatus.locked) {
      const mins = Math.ceil(lockStatus.remainingSeconds / 60);
      await db.logAudit(user.id, 'login_blocked_locked', 'auth', user.id, { remainingSeconds: lockStatus.remainingSeconds }, req.ip);
      // Return same generic shape — don't confirm the email exists via a
      // different message, but DO tell them how long to wait (UX requirement).
      return res.status(423).json({
        success: false,
        message: `Account temporarily locked due to too many failed attempts. Try again in ${mins} minute${mins !== 1 ? 's' : ''}.`,
        lockedUntil:      lockStatus.lockedUntil,
        remainingSeconds: lockStatus.remainingSeconds,
      });
    }

    // ── 5. Verify password (bcrypt — already hashed in DB) ─────────────────
    const match = await bcrypt.compare(password, user.password_hash);

    if (!match) {
      // Increment counter; this also sets locked_until if threshold reached
      const updated = await db.incrementFailedAttempts(user.id);
      const attemptsLeft = Math.max(0, db.MAX_ATTEMPTS - updated.failed_attempts);

      await db.logAudit(
        user.id, 'login_failed', 'auth', user.id,
        { failedAttempts: updated.failed_attempts, attemptsLeft },
        req.ip
      );

      // If now locked, return the lock message
      if (updated.failed_attempts >= db.MAX_ATTEMPTS) {
        const mins = db.LOCKOUT_MINUTES;
        return res.status(423).json({
          success:  false,
          message:  `Account locked after ${db.MAX_ATTEMPTS} failed attempts. Try again in ${mins} minutes.`,
          lockedUntil: updated.locked_until,
        });
      }

      // Not yet locked — return generic error + attempts remaining (UX hint)
      return res.status(401).json({
        success:      false,
        message:      GENERIC_FAIL,
        attemptsLeft,
      });
    }

    // ── 6. Successful login ────────────────────────────────────────────────
    await db.resetFailedAttempts(user.id);
    await db.updateLastLogin(user.id);

    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '12h' }
    );

    await db.logAudit(user.id, 'login', 'auth', user.id, {}, req.ip);

    return res.json({
      success: true,
      token,
      user: { id: user.id, email: user.email, fullName: user.full_name, role: user.role },
    });

  } catch (err) {
    console.error('Login error:', err.message);
    // Never leak internal error details to the client
    return res.status(500).json({ success: false, message: 'An error occurred. Please try again.' });
  }
});
// 👇 PASTE FORGOT PASSWORD CODE HERE 👇
// ── Forgot Password ─────────────────────────────────────────────────────────

app.post('/api/auth/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;

    if (!email || !email.trim()) {
      return res.status(400).json({
        success: false,
        message: 'Email address is required.'
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    // Find user
    const result = await db.query(
      'SELECT id, email FROM users WHERE LOWER(email) = $1 LIMIT 1',
      [normalizedEmail]
    );

    // Do not reveal whether an account exists
    if (result.rows.length === 0) {
      return res.json({
        success: true,
        message: 'If an account exists for this email, a password reset link has been sent.'
      });
    }

    const user = result.rows[0];

    // Generate secure random token
    const resetToken = crypto.randomBytes(32).toString('hex');

    // Store only the hash in database
    const tokenHash = crypto
      .createHash('sha256')
      .update(resetToken)
      .digest('hex');

    // Token expires in 30 minutes
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000);

    // Remove old unused tokens for this user
    await db.query(
      `DELETE FROM password_reset_tokens
       WHERE user_id = $1
       AND used_at IS NULL`,
      [user.id]
    );

    // Save new token
    await db.query(
      `INSERT INTO password_reset_tokens
       (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, tokenHash, expiresAt]
    );

    // Frontend reset page.
    // FRONTEND_URL must be set in the environment:
    //   Production:  https://querylens-4ue2.onrender.com
    //   Local dev:   http://localhost:5174  (or whichever port Vite uses)
    // Falling back to localhost here would break every production reset email,
    // so we require the variable and fail loudly if it is absent.
    const frontendUrl = process.env.FRONTEND_URL;
    if (!frontendUrl) {
      console.error('FRONTEND_URL environment variable is not set — cannot build reset link');
      return res.status(500).json({
        success: false,
        message: 'Server configuration error. Please contact support.',
      });
    }

    const resetLink =
      `${frontendUrl}/reset-password?token=${resetToken}`;

    // Build a timestamp string for the subject so each reset email forms its
    // own Gmail thread, making the latest email immediately visible.
    const subjectTimestamp = new Date().toLocaleString('en-GB', {
      day:      '2-digit',
      month:    'short',
      year:     'numeric',
      hour:     '2-digit',
      minute:   '2-digit',
      timeZone: 'Asia/Kolkata',
      hour12:   false,
    }).replace(',', '') + ' IST';

    // Send email using Resend
    const { data: emailData, error: emailError } = await resend.emails.send({
      from: 'QueryLens <onboarding@resend.dev>',
      to: [normalizedEmail],
      subject: `Reset your QueryLens password — ${subjectTimestamp}`,
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto;">
          <h2>QueryLens Password Reset</h2>

          <p>You requested to reset your QueryLens password.</p>

          <p>
            Click the button below to create a new password.
          </p>

          <p>
            <a
              href="${resetLink}"
              style="
                display:inline-block;
                padding:12px 20px;
                background:#2563eb;
                color:white;
                text-decoration:none;
                border-radius:6px;
              "
            >
              Reset Password
            </a>
          </p>

          <p>This link will expire in 30 minutes.</p>

          <p>
            If you did not request this password reset, you can safely ignore
            this email.
          </p>

          <p>— QueryLens Security Team</p>
        </div>
      `
    });

    if (emailError) {
      console.error('Resend email error:', emailError);
      return res.status(500).json({
        success: false,
        message: 'Unable to send password reset email. Please try again later.',
      });
    }

    console.log('Password reset email sent, id:', emailData?.id);

    return res.json({
      success: true,
      message: 'If an account exists for this email, a password reset link has been sent.'
    });

  } catch (error) {
    console.error('Forgot password error:', error);

    return res.status(500).json({
      success: false,
      message: 'Unable to process password reset request.'
    });
  }
});

// ── Reset Password ──────────────────────────────────────────────────────────
// Accepts the raw reset token (from the email link) and the new password.
// Hashes the token to look up the stored hash, validates it, then updates
// the user's password and marks the token as used.

app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { token, password } = req.body;

    // ── 1. Input validation ────────────────────────────────────────────────
    if (!token || typeof token !== 'string' || !token.trim()) {
      return res.status(400).json({
        success: false,
        message: 'Reset token is required.',
      });
    }

    if (!password || typeof password !== 'string') {
      return res.status(400).json({
        success: false,
        message: 'New password is required.',
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        success: false,
        message: 'Password must be at least 8 characters.',
      });
    }

    // ── 2. Hash the raw token — the DB stores only the hash ────────────────
    const tokenHash = crypto
      .createHash('sha256')
      .update(token.trim())
      .digest('hex');

    // ── 3. Look up a valid (unexpired, unused) token record ────────────────
    // getValidPasswordResetToken checks: used_at IS NULL AND expires_at > NOW()
    const record = await db.getValidPasswordResetToken(tokenHash);

    if (!record) {
      // Token not found, already used, or expired — same message for all cases
      // so we do not reveal which condition applies.
      return res.status(400).json({
        success: false,
        message: 'This reset link is invalid or has expired. Please request a new one.',
      });
    }

    // ── 4. Hash the new password using bcrypt (same cost factor as login) ──
    const passwordHash = await bcrypt.hash(password, 12);

    // ── 5. Update the user's password (also resets failed_attempts + lockout)
    await db.updateUserPassword(record.user_id, passwordHash);

    // ── 6. Mark the token as used so it cannot be replayed ─────────────────
    await db.markPasswordResetTokenUsed(record.id);

    // ── 7. Audit log ────────────────────────────────────────────────────────
    await db.logAudit(
      record.user_id,
      'password_reset',
      'auth',
      record.user_id,
      {},           // no sensitive detail in the audit record
      req.ip
    ).catch(() => {}); // non-fatal — don't fail the reset if audit write fails

    return res.json({
      success: true,
      message: 'Password updated successfully. You can now sign in with your new password.',
    });

  } catch (err) {
    console.error('Reset password error:', err.message);
    return res.status(500).json({
      success: false,
      message: 'An error occurred. Please try again.',
    });
  }
});

// POST /api/auth/logout
app.post('/api/auth/logout', (req, res) => {
  if (req.user) db.logAudit(req.user.id, 'logout', 'auth', req.user.id, {}, req.ip).catch(() => {});
  res.json({ success: true });
});

// ════════════════════════════════════════════════════════════
// CORE PIPELINE  POST /api/investigate
// ════════════════════════════════════════════════════════════

app.post('/api/investigate', async (req, res) => {
  const start = Date.now();
  const {
    question,
    investigationId,    // optional — if continuing an existing case
    previousSPLs = [],  // SPL history for follow-up context
    demoMode,
  } = req.body;

  if (!question || !question.trim())
    return res.status(400).json({ success: false, message: 'question is required' });

  const useDemo = demoMode === true || isDemoMode(req);
  const ai = new AIEngine(useDemo);
  const userId = req.user?.id || null;

  try {
    // ── Step 1: Create / load investigation ──────────────────────────────────
    let invId = investigationId;
    let stepNumber = 1;

    if (!invId) {
      const inv = await db.createInvestigation(userId, question.slice(0, 250));
      invId = inv.id;
    } else {
      const existing = await db.getInvestigationById(invId);
      if (existing) stepNumber = (existing.steps?.length || 0) + 1;
    }

    // ── Step 2: Generate SPL ─────────────────────────────────────────────────
    const splResult = await ai.generateSPL(question, previousSPLs);
    const { spl, explanation, confidence } = splResult;

    // ── Step 3: Validate SPL ─────────────────────────────────────────────────
    const validation = validate(spl);

    if (!validation.valid) {
      // Return validation errors — don't execute
      return res.json({
        success:          false,
        phase:            'validation',
        investigationId:  invId,
        stepNumber,
        question,
        generatedSPL:     spl,
        splExplanation:   explanation,
        splConfidence:    confidence,
        validation: {
          passed:   false,
          errors:   validation.errors,
          warnings: validation.warnings,
        },
        message: 'SPL validation failed — query not executed',
      });
    }

    // ── Step 4: Execute in Splunk (simulator or live) ────────────────────────
    const splunkResult = await search(validation.sanitized);

    // ── Step 5: AI risk analysis ─────────────────────────────────────────────
    const analysis = await ai.analyzeResults(
      question,
      validation.sanitized,
      splunkResult.events,
      splunkResult.summary
    );

    // ── Step 6: Recommend next step ──────────────────────────────────────────
    const historyForAI = previousSPLs.map((s, i) => ({ question: `step ${i + 1}`, spl: s, riskLevel: 'unknown' }));
    const nextStep = await ai.recommendNextStep(question, analysis, historyForAI);

    const totalMs = Date.now() - start;

    // ── Step 7: Persist ──────────────────────────────────────────────────────
    const riskLevel = analysis.riskLevel || 'low';
    await db.updateInvestigationRisk(invId, riskLevel);

    const step = await db.saveStep(invId, {
      stepNumber,
      naturalLanguage:    question,
      generatedSpl:       spl,
      splModel:           useDemo ? 'demo' : 'gemini',
      validationPassed:   validation.valid,
      validationErrors:   validation.errors,
      validationWarnings: validation.warnings,
      splunkJobId:        splunkResult.jobId,
      splunkMode:         splunkResult.mode,
      resultCount:        splunkResult.count,
      resultEvents:       splunkResult.events.slice(0, 50),  // persist max 50
      splunkDurationMs:   splunkResult.durationMs,
      riskScore:          analysis.riskScore,
      riskLevel,
      findings:           analysis.findings,
      summary:            analysis.summary,
      nextQuestion:       nextStep.nextQuestion,
      nextSpl:            nextStep.nextSPL,
      nextReasoning:      nextStep.reasoning,
      totalDurationMs:    totalMs,
    });

    // Persist to query_history
    await db.addQueryHistory(userId, invId, {
      naturalLanguage: question,
      splQuery:        spl,
      riskLevel,
      status:          analysis.isSuspicious ? 'warning' : 'safe',
      resultCount:     splunkResult.count,
      durationMs:      totalMs,
    });

    // Auto-create alert for high/critical findings
    if (riskLevel === 'high' || riskLevel === 'critical') {
      await db.createAlert({
        investigationId: invId,
        stepId:          step.id,
        title:           `${riskLevel.toUpperCase()} risk: ${question.slice(0, 100)}`,
        description:     analysis.summary,
        severity:        riskLevel,
        source:          'querylens-ai',
      });
    }

    await db.logAudit(userId, 'investigate', 'investigation', invId, { question, riskLevel }, req.ip);

    // ── Response ─────────────────────────────────────────────────────────────
    res.json({
      success:         true,
      phase:           'complete',
      investigationId: invId,
      stepId:          step.id,
      stepNumber,
      question,

      // SPL generation
      generatedSPL:    spl,
      splExplanation:  explanation,
      splConfidence:   confidence,

      // Validation
      validation: {
        passed:   validation.valid,
        errors:   validation.errors,
        warnings: validation.warnings,
      },

      // Splunk results
      splunk: {
        jobId:      splunkResult.jobId,
        mode:       splunkResult.mode,
        intent:     splunkResult.intent,
        count:      splunkResult.count,
        summary:    splunkResult.summary,
        events:     splunkResult.events.slice(0, 20),  // return max 20 to frontend
        durationMs: splunkResult.durationMs,
      },

      // AI analysis
      analysis: {
        riskScore:    analysis.riskScore,
        riskLevel:    analysis.riskLevel,
        findings:     analysis.findings,
        summary:      analysis.summary,
        mitre:        analysis.mitre || [],
        isSuspicious: analysis.isSuspicious,
      },

      // Next step
      nextStep: {
        question:  nextStep.nextQuestion,
        spl:       nextStep.nextSPL,
        reasoning: nextStep.reasoning,
        priority:  nextStep.priority,
      },

      meta: {
        demoMode:    useDemo,
        totalMs,
      },
    });
  } catch (err) {
    console.error('Investigation error:', err);
    res.status(500).json({ success: false, message: 'Investigation failed', error: err.message });
  }
});

// ── SPL only: generate without executing ─────────────────────────────────────
app.post('/api/spl/generate', async (req, res) => {
  const { question, previousSPLs = [], demoMode } = req.body;
  if (!question) return res.status(400).json({ success: false, message: 'question required' });
  try {
    const ai = new AIEngine(demoMode === true || isDemoMode(req));
    const result = await ai.generateSPL(question, previousSPLs);
    const validation = validate(result.spl);
    res.json({ success: true, ...result, validation });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ── SPL validate only ─────────────────────────────────────────────────────────
app.post('/api/spl/validate', (req, res) => {
  const { spl } = req.body;
  if (!spl) return res.status(400).json({ success: false, message: 'spl required' });
  res.json({ success: true, ...validate(spl) });
});

// ════════════════════════════════════════════════════════════
// INVESTIGATIONS CRUD
// ════════════════════════════════════════════════════════════

app.get('/api/investigations', async (req, res) => {
  try {
    const userId = req.user?.id || null;
    const data = await db.getInvestigations(userId);
    res.json({ success: true, data });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.get('/api/investigations/:id', async (req, res) => {
  try {
    const data = await db.getInvestigationById(req.params.id);
    if (!data) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.patch('/api/investigations/:id/close', async (req, res) => {
  try {
    await db.closeInvestigation(req.params.id, req.body.status || 'closed');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// QUERY HISTORY
// ════════════════════════════════════════════════════════════

app.get('/api/history', async (req, res) => {
  try {
    const userId = req.user?.id || null;
    const limit  = parseInt(req.query.limit) || 50;
    const data   = await db.getQueryHistory(userId, limit);
    res.json({ success: true, data });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// ALERTS
// ════════════════════════════════════════════════════════════

app.get('/api/alerts', async (req, res) => {
  try {
    const data = await db.getAlerts(parseInt(req.query.limit) || 50);
    res.json({ success: true, data });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.patch('/api/alerts/:id/acknowledge', async (req, res) => {
  try {
    await db.acknowledgeAlert(req.params.id);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.patch('/api/alerts/:id/resolve', async (req, res) => {
  try {
    await db.resolveAlert(req.params.id);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// DASHBOARD STATS
// ════════════════════════════════════════════════════════════

app.get('/api/dashboard/stats', async (req, res) => {
  try {
    const data = await db.getDashboardStats();
    res.json({ success: true, data });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// SPL TEMPLATES
// ════════════════════════════════════════════════════════════

app.get('/api/spl/templates', async (req, res) => {
  try {
    const data = await db.getSplTemplates(req.query.category || null);
    res.json({ success: true, data });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// DATABASE SCHEMA EXPLORER
// ════════════════════════════════════════════════════════════

app.get('/api/db/schema', async (req, res) => {
  try {
    const data = await db.getSchemaInfo();
    res.json({ success: true, data });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// REPORTS SUMMARY
// ════════════════════════════════════════════════════════════

app.get('/api/reports/summary', async (req, res) => {
  try {
    const [monthly, vulnTypes] = await Promise.all([
      db.query(`
        SELECT
          TO_CHAR(DATE_TRUNC('month', created_at), 'Mon') AS month,
          COUNT(*)::int                                    AS queries,
          COUNT(*) FILTER (WHERE status='blocked')::int   AS threats,
          COALESCE(AVG(CASE WHEN risk_level='low' THEN 20 WHEN risk_level='medium' THEN 50 WHEN risk_level='high' THEN 75 WHEN risk_level='critical' THEN 90 END), 50)::int AS avg_risk
        FROM query_history
        WHERE created_at > NOW() - INTERVAL '6 months'
        GROUP BY DATE_TRUNC('month', created_at)
        ORDER BY DATE_TRUNC('month', created_at)
      `),
      db.query(`
        SELECT severity, COUNT(*)::int AS count
        FROM alerts
        GROUP BY severity
        ORDER BY count DESC
      `),
    ]);

    // Compute security score as inverse of risk (100 - avg_risk)
    const monthlyData = monthly.rows.map(r => ({
      ...r,
      score: Math.max(0, 100 - r.avg_risk),
    }));

    res.json({
      success: true,
      data: {
        monthly:   monthlyData,
        vulnTypes: vulnTypes.rows,
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// START
// ════════════════════════════════════════════════════════════

app.listen(PORT, () => {
  console.log(`QueryLens backend running on http://localhost:${PORT}`);
  console.log(`Gemini AI: ${process.env.GEMINI_API_KEY ? '✓ configured' : '✗ missing — demo mode active'}`);
  console.log(`PostgreSQL: querylens @ localhost:5432`);
});
