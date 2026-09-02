'use strict';

const { Pool } = require('pg');

// ── Database connection ──────────────────────────────────────────────────────
// On Render (and any other hosted environment), DATABASE_URL is set as a
// single connection string, e.g.:
//   postgresql://user:password@host:5432/dbname
//
// Locally, DATABASE_URL is NOT set, so the pool falls back to the individual
// fields which are read from backend/.env via dotenv in index.js.
//
// SSL note: Render's managed Postgres requires SSL. We enable it only when
// DATABASE_URL is present (i.e. we are on a hosted environment) and we
// disable certificate verification with rejectUnauthorized:false because
// Render uses a self-signed / internal CA that pg cannot verify by default.

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString:    process.env.DATABASE_URL,
      max:                 10,
      idleTimeoutMillis:   30000,
      connectionTimeoutMillis: 5000,
      ssl: { rejectUnauthorized: false },
    })
  : new Pool({
      user:     'postgres',
      host:     'localhost',
      database: 'querylens',
      password: process.env.POSTGRES_PASSWORD,
      port:     5432,
      max:      10,
      idleTimeoutMillis:   30000,
      connectionTimeoutMillis: 5000,
    });

pool.on('error', (err) => {
  console.error('PostgreSQL pool error:', err.message);
});

// ── Generic helpers ──────────────────────────────────────────────────────────

async function query(sql, params = []) {
  const client = await pool.connect();
  try {
    const result = await client.query(sql, params);
    return result;
  } finally {
    client.release();
  }
}

// ── Users ────────────────────────────────────────────────────────────────────

async function getUserByEmail(email) {
  const r = await query('SELECT * FROM users WHERE email = $1', [email]);
  return r.rows[0] || null;
}

async function createUser(email, passwordHash, fullName, role = 'analyst', org = '') {
  const r = await query(
    `INSERT INTO users (email, password_hash, full_name, role, org)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING id, email, full_name, role, org, created_at`,
    [email, passwordHash, fullName, role, org]
  );
  return r.rows[0];
}

async function updateLastLogin(userId) {
  await query(
    'UPDATE users SET last_login = NOW() WHERE id = $1',
    [userId]
  );
}

// ── Auth security helpers ────────────────────────────────────────────────────

const MAX_ATTEMPTS = 3;
const LOCKOUT_MINUTES = 15;

/**
 * Increment failed_attempts.
 * If the new count reaches MAX_ATTEMPTS,
 * set locked_until to NOW() + LOCKOUT_MINUTES.
 */
async function incrementFailedAttempts(userId) {
  const r = await query(
    `UPDATE users
     SET failed_attempts = failed_attempts + 1,
         locked_until = CASE
           WHEN (failed_attempts + 1) >= $1
           THEN NOW() + ($2 || ' minutes')::INTERVAL
           ELSE locked_until
         END
     WHERE id = $3
     RETURNING failed_attempts, locked_until`,
    [MAX_ATTEMPTS, LOCKOUT_MINUTES, userId]
  );

  return r.rows[0];
}

/**
 * Reset failed_attempts to 0 and clear lockout.
 */
async function resetFailedAttempts(userId) {
  await query(
    `UPDATE users
     SET failed_attempts = 0,
         locked_until = NULL
     WHERE id = $1`,
    [userId]
  );
}

/**
 * Check whether an account is currently locked.
 */
async function getAccountLockStatus(userId) {
  const r = await query(
    `SELECT failed_attempts, locked_until
     FROM users
     WHERE id = $1`,
    [userId]
  );

  const row = r.rows[0];

  if (!row) {
    return {
      locked: false,
      remainingSeconds: 0,
      lockedUntil: null
    };
  }

  if (!row.locked_until) {
    return {
      locked: false,
      remainingSeconds: 0,
      lockedUntil: null
    };
  }

  const now = Date.now();
  const until = new Date(row.locked_until).getTime();
  const remaining = Math.ceil((until - now) / 1000);

  if (remaining <= 0) {
    await resetFailedAttempts(userId);

    return {
      locked: false,
      remainingSeconds: 0,
      lockedUntil: null
    };
  }

  return {
    locked: true,
    remainingSeconds: remaining,
    lockedUntil: new Date(row.locked_until)
  };
}

// ── Password Reset ───────────────────────────────────────────────────────────

/**
 * Create a password reset token.
 *
 * tokenHash should be a SHA-256 hash of the random reset token.
 */
async function createPasswordResetToken(userId, tokenHash, expiresAt) {
  // Remove previous unused tokens for this user.
  await query(
    `DELETE FROM password_reset_tokens
     WHERE user_id = $1
       AND used_at IS NULL`,
    [userId]
  );

  const r = await query(
    `INSERT INTO password_reset_tokens
       (user_id, token_hash, expires_at)
     VALUES ($1, $2, $3)
     RETURNING id, user_id, token_hash, expires_at, used_at, created_at`,
    [userId, tokenHash, expiresAt]
  );

  return r.rows[0];
}

/**
 * Find a valid password reset token.
 */
async function getValidPasswordResetToken(tokenHash) {
  const r = await query(
    `SELECT
       prt.*,
       u.email,
       u.full_name
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = $1
       AND prt.used_at IS NULL
       AND prt.expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  return r.rows[0] || null;
}

/**
 * Mark password reset token as used.
 */
async function markPasswordResetTokenUsed(tokenId) {
  await query(
    `UPDATE password_reset_tokens
     SET used_at = NOW()
     WHERE id = $1
       AND used_at IS NULL`,
    [tokenId]
  );
}

/**
 * Update user's password.
 */
async function updateUserPassword(userId, passwordHash) {
  await query(
    `UPDATE users
     SET password_hash = $1,
         failed_attempts = 0,
         locked_until = NULL
     WHERE id = $2`,
    [passwordHash, userId]
  );
}

// ── Investigations ───────────────────────────────────────────────────────────

async function createInvestigation(userId, title) {
  const r = await query(
    `INSERT INTO investigations (user_id, title, status)
     VALUES ($1, $2, 'open')
     RETURNING *`,
    [userId, title]
  );

  return r.rows[0];
}

async function getInvestigations(userId, limit = 20) {
  const r = await query(
    `SELECT
       i.*,
       COUNT(s.id)::int AS step_count,
       MAX(s.risk_level) AS max_risk
     FROM investigations i
     LEFT JOIN investigation_steps s
       ON s.investigation_id = i.id
     WHERE i.user_id = $1 OR $1 IS NULL
     GROUP BY i.id
     ORDER BY i.updated_at DESC
     LIMIT $2`,
    [userId, limit]
  );

  return r.rows;
}

async function getInvestigationById(id) {
  const inv = await query(
    'SELECT * FROM investigations WHERE id = $1',
    [id]
  );

  if (!inv.rows[0]) {
    return null;
  }

  const steps = await query(
    `SELECT *
     FROM investigation_steps
     WHERE investigation_id = $1
     ORDER BY step_number ASC`,
    [id]
  );

  return {
    ...inv.rows[0],
    steps: steps.rows
  };
}

async function updateInvestigationRisk(id, riskLevel) {
  await query(
    `UPDATE investigations
     SET risk_level = $1,
         updated_at = NOW()
     WHERE id = $2`,
    [riskLevel, id]
  );
}

async function closeInvestigation(id, status = 'closed') {
  await query(
    `UPDATE investigations
     SET status = $1,
         updated_at = NOW()
     WHERE id = $2`,
    [status, id]
  );
}

// ── Investigation Steps ──────────────────────────────────────────────────────

async function saveStep(investigationId, stepData) {
  const {
    stepNumber,
    naturalLanguage,
    generatedSpl,
    splModel,
    validationPassed,
    validationErrors,
    validationWarnings,
    splunkJobId,
    splunkMode,
    resultCount,
    resultEvents,
    splunkDurationMs,
    riskScore,
    riskLevel,
    findings,
    summary,
    nextQuestion,
    nextSpl,
    nextReasoning,
    totalDurationMs,
  } = stepData;

  const r = await query(
    `INSERT INTO investigation_steps (
       investigation_id,
       step_number,
       natural_language,
       generated_spl,
       spl_model,
       validation_passed,
       validation_errors,
       validation_warnings,
       splunk_job_id,
       splunk_mode,
       result_count,
       result_events,
       splunk_duration_ms,
       risk_score,
       risk_level,
       findings,
       summary,
       next_question,
       next_spl,
       next_reasoning,
       total_duration_ms
     )
     VALUES (
       $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,
       $11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
     )
     RETURNING *`,
    [
      investigationId,
      stepNumber,
      naturalLanguage,
      generatedSpl,
      splModel || 'gemini',
      validationPassed,
      JSON.stringify(validationErrors || []),
      JSON.stringify(validationWarnings || []),
      splunkJobId,
      splunkMode || 'simulator',
      resultCount,
      JSON.stringify(resultEvents || []),
      splunkDurationMs,
      riskScore,
      riskLevel,
      JSON.stringify(findings || []),
      summary,
      nextQuestion,
      nextSpl,
      nextReasoning,
      totalDurationMs,
    ]
  );

  return r.rows[0];
}

// ── Query History ────────────────────────────────────────────────────────────

async function addQueryHistory(userId, investigationId, data) {
  const r = await query(
    `INSERT INTO query_history
       (
         user_id,
         investigation_id,
         natural_language,
         spl_query,
         risk_level,
         status,
         result_count,
         duration_ms
       )
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
     RETURNING *`,
    [
      userId,
      investigationId,
      data.naturalLanguage,
      data.splQuery,
      data.riskLevel || 'low',
      data.status || 'safe',
      data.resultCount || 0,
      data.durationMs || 0
    ]
  );

  return r.rows[0];
}

async function getQueryHistory(userId, limit = 50) {
  const r = await query(
    `SELECT *
     FROM query_history
     WHERE user_id = $1 OR $1 IS NULL
     ORDER BY created_at DESC
     LIMIT $2`,
    [userId, limit]
  );

  return r.rows;
}

// ── Alerts ───────────────────────────────────────────────────────────────────

async function createAlert(data) {
  const r = await query(
    `INSERT INTO alerts
       (
         investigation_id,
         step_id,
         title,
         description,
         severity,
         status,
         source
       )
     VALUES ($1,$2,$3,$4,$5,'open',$6)
     RETURNING *`,
    [
      data.investigationId,
      data.stepId,
      data.title,
      data.description,
      data.severity || 'medium',
      data.source || 'querylens'
    ]
  );

  return r.rows[0];
}

async function getAlerts(limit = 50) {
  const r = await query(
    `SELECT
       a.*,
       i.title AS investigation_title
     FROM alerts a
     LEFT JOIN investigations i
       ON i.id = a.investigation_id
     ORDER BY a.created_at DESC
     LIMIT $1`,
    [limit]
  );

  return r.rows;
}

async function acknowledgeAlert(id) {
  await query(
    `UPDATE alerts
     SET status = 'acknowledged',
         acknowledged_at = NOW()
     WHERE id = $1`,
    [id]
  );
}

async function resolveAlert(id) {
  await query(
    `UPDATE alerts
     SET status = 'resolved',
         resolved_at = NOW()
     WHERE id = $1`,
    [id]
  );
}

// ── Dashboard Stats ──────────────────────────────────────────────────────────

async function getDashboardStats() {
  const [inv, queries, alerts, score] = await Promise.all([
    query(
      `SELECT
         COUNT(*)::int AS total,
         COUNT(*) FILTER (
           WHERE status = 'open'
         )::int AS open,
         COUNT(*) FILTER (
           WHERE risk_level IN ('high','critical')
         )::int AS high_risk
       FROM investigations`
    ),

    query(
      `SELECT
         COUNT(*)::int AS total,
         COUNT(*) FILTER (
           WHERE status = 'blocked'
         )::int AS blocked,
         COUNT(*) FILTER (
           WHERE created_at > NOW() - INTERVAL '24h'
         )::int AS last_24h
       FROM query_history`
    ),

    query(
      `SELECT
         COUNT(*)::int AS total,
         COUNT(*) FILTER (
           WHERE status = 'open'
         )::int AS open_count,
         COUNT(*) FILTER (
           WHERE severity IN ('high','critical')
         )::int AS high_count
       FROM alerts`
    ),

    query(
      `SELECT
         COALESCE(AVG(risk_score), 0)::int AS avg_score
       FROM investigation_steps
       WHERE created_at > NOW() - INTERVAL '7d'`
    ),
  ]);

  return {
    investigations: inv.rows[0],
    queries: queries.rows[0],
    alerts: alerts.rows[0],
    avgRiskScore: score.rows[0].avg_score,
  };
}

// ── SPL Templates ────────────────────────────────────────────────────────────

async function getSplTemplates(category = null) {
  const r = category
    ? await query(
        `SELECT *
         FROM spl_templates
         WHERE category = $1
         ORDER BY use_count DESC`,
        [category]
      )
    : await query(
        `SELECT *
         FROM spl_templates
         ORDER BY category, use_count DESC`
      );

  return r.rows;
}

// ── Schema Explorer ──────────────────────────────────────────────────────────

async function getSchemaInfo() {
  const r = await query(`
    SELECT
      t.table_name,
      COUNT(c.column_name)::int AS column_count,
      obj_description(pc.oid, 'pg_class') AS description
    FROM information_schema.tables t
    JOIN information_schema.columns c
      ON c.table_name = t.table_name
     AND c.table_schema = 'public'
    LEFT JOIN pg_class pc
      ON pc.relname = t.table_name
    WHERE t.table_schema = 'public'
      AND t.table_type = 'BASE TABLE'
    GROUP BY t.table_name, pc.oid
    ORDER BY t.table_name
  `);

  // Add row counts
  const tables = [];

  for (const row of r.rows) {
    const cnt = await query(
      `SELECT COUNT(*)::int AS rows
       FROM "${row.table_name}"`
    );

    tables.push({
      ...row,
      row_count: cnt.rows[0].rows
    });
  }

  return tables;
}

// ── Audit log ────────────────────────────────────────────────────────────────

async function logAudit(
  userId,
  action,
  resource,
  resourceId,
  detail,
  ip
) {
  await query(
    `INSERT INTO audit_logs
       (
         user_id,
         action,
         resource,
         resource_id,
         detail,
         ip_address
       )
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [
      userId,
      action,
      resource,
      resourceId ? String(resourceId) : null,
      JSON.stringify(detail || {}),
      ip || null
    ]
  );
}

// ── Exports ──────────────────────────────────────────────────────────────────

module.exports = {
  pool,
  query,

  MAX_ATTEMPTS,
  LOCKOUT_MINUTES,

  // Users
  getUserByEmail,
  createUser,
  updateLastLogin,

  // Auth security
  incrementFailedAttempts,
  resetFailedAttempts,
  getAccountLockStatus,

  // Password reset
  createPasswordResetToken,
  getValidPasswordResetToken,
  markPasswordResetTokenUsed,
  updateUserPassword,

  // Investigations
  createInvestigation,
  getInvestigations,
  getInvestigationById,
  updateInvestigationRisk,
  closeInvestigation,

  // Investigation steps
  saveStep,

  // Query history
  addQueryHistory,
  getQueryHistory,

  // Alerts
  createAlert,
  getAlerts,
  acknowledgeAlert,
  resolveAlert,

  // Dashboard
  getDashboardStats,

  // SPL templates
  getSplTemplates,

  // Schema
  getSchemaInfo,

  // Audit
  logAudit,
};