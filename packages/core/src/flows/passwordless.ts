import {
  AuthError,
  MfaRequiredError,
  MissingConfigError,
  TokenExpiredError,
  TokenInvalidError,
  UserNotFoundError,
} from '../errors';
import { UpdateUserInput, User } from '../interfaces';
import { generateOtpCode, generateToken, sha256Hex } from '../utils/crypto';
import {
  buildUrlWithParams,
  cleanupExpiredMapEntries,
  createMfaPendingToken,
  EMAIL_OTP_TTL_MS,
  fireError,
  fireSuccess,
  FlowContext,
  MAGIC_LINK_TTL_MS,
  MAX_VERIFICATION_ATTEMPTS,
  normalizeEmail,
  requireAdapter,
  validateEmail,
  validateFlowRedirectUrl,
} from './shared';

async function resolveVerifiedPasswordlessUser(
  ctx: FlowContext,
  email: string
): Promise<User> {
  const db = requireAdapter(ctx.config);
  let user = await db.getUserByEmail(email);

  if (!user) {
    if (ctx.config.disableSignUp) {
      throw new UserNotFoundError('User not found and sign-up is disabled.');
    }
    user = await db.createUser({
      email,
      role: 'user',
      emailVerified: true,
    });
  } else if (!user.emailVerified && db.updateUser) {
    const updates: UpdateUserInput = { emailVerified: true };
    const hadUnverifiedPassword = Boolean(user.passwordHash);
    if (hadUnverifiedPassword) {
      // Defeat pre-squatting: clear unverified password hash when email ownership is proven
      updates.passwordHash = null;
    }
    user = await db.updateUser(user.id, updates);
    if (hadUnverifiedPassword) {
      await db.deleteSessionsByUserId?.(user.id);
    }
  }

  if (user.mfaEnabled && user.mfaSecret) {
    const tempToken = await createMfaPendingToken(ctx, user.email);
    throw new MfaRequiredError(tempToken);
  }

  return user;
}

export async function requestMagicLinkFlow(
  ctx: FlowContext,
  email: string,
  callbackUrl?: string
): Promise<void> {
  if (ctx.config.passwordless?.magicLink === false) {
    throw new AuthError('Magic link sign-in is disabled.', 'UNKNOWN', 404);
  }
  validateEmail(email);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config, 'createVerificationToken');
  if (!ctx.config.emailAdapter) throw new MissingConfigError('emailAdapter');

  const rawTargetUrl = callbackUrl ?? ctx.config.magicLinkUrl;
  if (!rawTargetUrl) {
    throw new MissingConfigError('magicLinkUrl');
  }
  const targetUrl = validateFlowRedirectUrl(ctx.config, rawTargetUrl, [ctx.config.magicLinkUrl]);

  // Validate callback URL format before creating token
  const rawToken = generateToken(32);
  const magicUrl = buildUrlWithParams(targetUrl, { token: rawToken, email });

  if (ctx.config.disableSignUp) {
    const existing = await db.getUserByEmail(email);
    if (!existing) return;
  }

  const tokenHash = await sha256Hex(rawToken);
  const expiresAt = new Date(Date.now() + MAGIC_LINK_TTL_MS);

  await db.createVerificationToken!({
    token: tokenHash,
    email,
    type: 'magic-link',
    expiresAt,
  });

  await ctx.config.emailAdapter.sendMagicLinkEmail(email, magicUrl);
}

export async function verifyMagicLinkFlow(
  ctx: FlowContext,
  token: string,
  email: string
): Promise<{ user: User; token: string; expiresAt: Date }> {
  if (ctx.config.passwordless?.magicLink === false) {
    throw new AuthError('Magic link sign-in is disabled.', 'UNKNOWN', 404);
  }
  validateEmail(email);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config, 'getVerificationToken');

  const tokenHash = await sha256Hex(token);
  const record = await db.getVerificationToken!(tokenHash, 'magic-link');

  if (!record || record.email !== email) {
    throw new TokenInvalidError('Invalid or expired magic link.');
  }
  if (record.expiresAt < new Date()) {
    await db.deleteVerificationToken?.(tokenHash, 'magic-link');
    throw new TokenExpiredError('Magic link has expired.');
  }

  await db.deleteVerificationToken?.(tokenHash, 'magic-link');

  const user = await resolveVerifiedPasswordlessUser(ctx, email);
  const { token: sessionToken, expiresAt } = await ctx.sessionManager.createSessionToken(user);
  await fireSuccess(ctx.config, { event: 'magic-link-verify', userId: user.id, email, timestamp: new Date() });
  return { user, token: sessionToken, expiresAt };
}

export async function requestOtpFlow(ctx: FlowContext, email: string): Promise<void> {
  if (ctx.config.passwordless?.otp === false) {
    throw new AuthError('Email OTP sign-in is disabled.', 'UNKNOWN', 404);
  }
  validateEmail(email);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config, 'createVerificationToken');
  if (!ctx.config.emailAdapter) throw new MissingConfigError('emailAdapter');
  if (!ctx.config.emailAdapter.sendOtpEmail) {
    throw new MissingConfigError('sendOtpEmail is not supported by the configured emailAdapter');
  }

  if (ctx.config.disableSignUp) {
    const existing = await db.getUserByEmail(email);
    if (!existing) return;
  }

  const code = generateOtpCode();
  const tokenHash = await sha256Hex(`${email}:${code}`);
  const expiresAt = new Date(Date.now() + EMAIL_OTP_TTL_MS);

  // Invalidate any previous active OTP for this email tracked in this instance
  const previous = ctx.otpAttempts.get(email);
  if (previous?.activeTokenHash && previous.activeTokenHash !== tokenHash) {
    await db.deleteVerificationToken?.(previous.activeTokenHash, 'email-otp');
  }

  await db.createVerificationToken!({
    token: tokenHash,
    email,
    type: 'email-otp',
    expiresAt,
  });

  cleanupExpiredMapEntries(ctx.otpAttempts);
  ctx.otpAttempts.set(email, {
    activeTokenHash: tokenHash,
    failures: 0,
    expiresAt: expiresAt.getTime(),
  });

  await ctx.config.emailAdapter.sendOtpEmail(email, code);
}

export async function verifyOtpFlow(
  ctx: FlowContext,
  email: string,
  code: string
): Promise<{ user: User; token: string; expiresAt: Date }> {
  if (ctx.config.passwordless?.otp === false) {
    throw new AuthError('Email OTP sign-in is disabled.', 'UNKNOWN', 404);
  }
  validateEmail(email);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config, 'getVerificationToken');

  const tokenHash = await sha256Hex(`${email}:${code}`);
  const now = Date.now();
  const attemptState = ctx.otpAttempts.get(email);

  if (ctx.config.rateLimiter) {
    const allowed = await ctx.config.rateLimiter.check(
      `otp-verify-flow:${email}`,
      MAX_VERIFICATION_ATTEMPTS,
      EMAIL_OTP_TTL_MS
    );
    if (!allowed) {
      if (attemptState?.activeTokenHash) {
        await db.deleteVerificationToken?.(attemptState.activeTokenHash, 'email-otp');
        attemptState.activeTokenHash = undefined;
      }
      await db.deleteVerificationToken?.(tokenHash, 'email-otp');
      const err = new TokenInvalidError('Too many failed OTP attempts. Please request a new code.');
      await fireError(ctx.config, { event: 'otp-verify', error: err, email, timestamp: new Date() });
      throw err;
    }
  }

  if (
    attemptState &&
    attemptState.expiresAt >= now &&
    attemptState.failures >= MAX_VERIFICATION_ATTEMPTS
  ) {
    if (attemptState.activeTokenHash) {
      await db.deleteVerificationToken?.(attemptState.activeTokenHash, 'email-otp');
      attemptState.activeTokenHash = undefined;
    }
    await db.deleteVerificationToken?.(tokenHash, 'email-otp');
    const err = new TokenInvalidError('Too many failed OTP attempts. Please request a new code.');
    await fireError(ctx.config, { event: 'otp-verify', error: err, email, timestamp: new Date() });
    throw err;
  }

  const record = await db.getVerificationToken!(tokenHash, 'email-otp');

  if (!record || record.email !== email) {
    cleanupExpiredMapEntries(ctx.otpAttempts, now);
    const current = attemptState && attemptState.expiresAt >= now
      ? attemptState
      : { failures: 0, expiresAt: now + EMAIL_OTP_TTL_MS };
    current.failures += 1;

    if (current.failures >= MAX_VERIFICATION_ATTEMPTS && current.activeTokenHash) {
      await db.deleteVerificationToken?.(current.activeTokenHash, 'email-otp');
      current.activeTokenHash = undefined;
    }

    ctx.otpAttempts.set(email, current);
    const err =
      current.failures >= MAX_VERIFICATION_ATTEMPTS
        ? new TokenInvalidError('Too many failed OTP attempts. Please request a new code.')
        : new TokenInvalidError('Invalid or expired OTP.');
    await fireError(ctx.config, { event: 'otp-verify', error: err, email, timestamp: new Date() });
    throw err;
  }

  if (record.expiresAt < new Date()) {
    await db.deleteVerificationToken?.(tokenHash, 'email-otp');
    ctx.otpAttempts.delete(email);
    const err = new TokenExpiredError('OTP has expired.');
    await fireError(ctx.config, { event: 'otp-verify', error: err, email, timestamp: new Date() });
    throw err;
  }

  ctx.otpAttempts.delete(email);
  await db.deleteVerificationToken?.(tokenHash, 'email-otp');

  const user = await resolveVerifiedPasswordlessUser(ctx, email);
  const { token: sessionToken, expiresAt } = await ctx.sessionManager.createSessionToken(user);
  await fireSuccess(ctx.config, { event: 'otp-verify', userId: user.id, email, timestamp: new Date() });
  return { user, token: sessionToken, expiresAt };
}
