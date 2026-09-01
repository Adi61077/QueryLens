// ── Forgot Password ─────────────────────────────────────────────────────────

app.post('/api/auth/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;

    // Validate email
    if (!email || typeof email !== 'string' || !email.trim()) {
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

    // Do not reveal whether the account exists
    if (result.rows.length === 0) {
      return res.json({
        success: true,
        message:
          'If an account exists for this email, a password reset link has been sent.'
      });
    }

    const user = result.rows[0];

    // Generate secure random token
    const resetToken = crypto.randomBytes(32).toString('hex');

    // Store only the SHA-256 hash in the database
    const tokenHash = crypto
      .createHash('sha256')
      .update(resetToken)
      .digest('hex');

    // Token expires in 30 minutes
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000);

    // Delete previous unused reset tokens
    await db.query(
      `DELETE FROM password_reset_tokens
       WHERE user_id = $1
       AND used_at IS NULL`,
      [user.id]
    );

    // Save new reset token
    await db.query(
      `INSERT INTO password_reset_tokens
       (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, tokenHash, expiresAt]
    );

    // Frontend URL
    const frontendUrl =
      process.env.FRONTEND_URL ||
      'http://localhost:5173';

    // Create password reset link
    const resetLink =
      `${frontendUrl}/reset-password?token=${resetToken}`;

    // Send password reset email using Resend
    const { data: emailData, error: emailError } =
      await resend.emails.send({
        from: 'QueryLens <onboarding@resend.dev>',
        to: [normalizedEmail],
        subject: 'Reset your QueryLens password',
        html: `
          <div style="
            font-family: Arial, sans-serif;
            max-width: 600px;
            margin: 0 auto;
            padding: 30px;
            background: #f8fafc;
          ">

            <h2 style="color: #1e293b;">
              QueryLens Password Reset
            </h2>

            <p>
              You requested to reset your QueryLens password.
            </p>

            <p>
              Click the button below to create a new password.
            </p>

            <p style="margin: 30px 0;">
              <a
                href="${resetLink}"
                style="
                  display: inline-block;
                  padding: 12px 20px;
                  background: #2563eb;
                  color: white;
                  text-decoration: none;
                  border-radius: 6px;
                  font-weight: bold;
                "
              >
                Reset Password
              </a>
            </p>

            <p>
              This link will expire in 30 minutes.
            </p>

            <p>
              If you did not request this password reset,
              you can safely ignore this email.
            </p>

            <p>
              — QueryLens Security Team
            </p>

          </div>
        `
      });

    // Resend returned an error
    if (emailError) {
      console.error('Resend email error:', emailError);

      return res.status(500).json({
        success: false,
        message: 'Failed to send password reset email.'
      });
    }

    console.log(
      'Password reset email sent:',
      emailData?.id || 'success'
    );

    // Success response
    return res.json({
      success: true,
      message:
        'If an account exists for this email, a password reset link has been sent.'
    });

  } catch (error) {
    console.error('Forgot password error:', error);

    return res.status(500).json({
      success: false,
      message: 'Unable to process password reset request.'
    });
  }
});