import {
  AuthError,
  MfaInvalidError,
  TokenExpiredError,
  TokenInvalidError,
  UserNotFoundError,
} from '../errors';
import { User } from '../interfaces';
import { encryptSecret, sha256Hex } from '../utils/crypto';
import {
  cleanupExpiredMapEntries,
  fireError,
  fireSuccess,
  FlowContext,
  MAX_VERIFICATION_ATTEMPTS,
  MFA_PENDING_TTL_MS,
  requireAdapter,
  resolveMfaSecret,
} from './shared';

export async function setupMfaFlow(
  ctx: FlowContext,
  userId: string
): Promise<{ secret: string; qrCodeUrl: string; otpauthUrl: string }> {
  const db = requireAdapter(ctx.config, 'updateUser');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();
  if (user.mfaEnabled) {
    throw new AuthError(
      'MFA is already enabled for this account. Disable MFA before reconfiguring.',
      'MFA_INVALID',
      409
    );
  }

  const speakeasy = await import('speakeasy');
  const qrcode = await import('qrcode');

  const secret = speakeasy.default.generateSecret({ length: 20 });
  const issuer = ctx.config.webauthn?.rpName || 'CustomAuth';
  const encodedIssuer = encodeURIComponent(issuer.trim());
  const encodedAccount = encodeURIComponent(user.email.trim());
  const otpauthUrl = `otpauth://totp/${encodedIssuer}:${encodedAccount}?secret=${secret.base32}&issuer=${encodedIssuer}&algorithm=SHA1&digits=6&period=30`;

  // Encrypt TOTP secret at rest using encryptionSecret (or config.secret)
  const encryptionKey = ctx.config.encryptionSecret || ctx.config.secret;
  const encryptedSecret = await encryptSecret(secret.base32, encryptionKey);
  await db.updateUser!(userId, { mfaSecret: encryptedSecret });

  const qrCodeUrl = await qrcode.default.toDataURL(otpauthUrl);

  return {
    secret: secret.base32,
    qrCodeUrl,
    otpauthUrl,
  };
}

export async function enableMfaFlow(
  ctx: FlowContext,
  userId: string,
  codeOrSecret: string,
  maybeCode?: string
): Promise<void> {
  const totpCode = maybeCode !== undefined ? maybeCode : codeOrSecret;
  if (!totpCode) {
    throw new MfaInvalidError('TOTP code is required.');
  }

  const db = requireAdapter(ctx.config, 'updateUser');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();

  if (!user.mfaSecret) {
    throw new AuthError('MFA setup has not been initiated. Please call setupMfa first.', 'MFA_INVALID', 400);
  }

  const serverSecret = await resolveMfaSecret(
    user.mfaSecret,
    ctx.config.secret,
    ctx.config.encryptionSecret,
    ctx.config.fallbackSecrets
  );
  const speakeasy = await import('speakeasy');
  const isValid = speakeasy.default.totp.verify({
    secret: serverSecret,
    encoding: 'base32',
    token: totpCode,
    window: 1,
  });

  if (!isValid) {
    throw new MfaInvalidError('TOTP code does not match secret. Please try again.');
  }

  await db.updateUser!(userId, { mfaEnabled: true });
}

export async function disableMfaFlow(
  ctx: FlowContext,
  userId: string,
  totpCode: string
): Promise<void> {
  const db = requireAdapter(ctx.config, 'updateUser');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();
  if (!user.mfaEnabled || !user.mfaSecret) {
    throw new AuthError('MFA is not enabled for this account.', 'MFA_INVALID', 400);
  }

  const serverSecret = await resolveMfaSecret(
    user.mfaSecret,
    ctx.config.secret,
    ctx.config.encryptionSecret,
    ctx.config.fallbackSecrets
  );
  const speakeasy = await import('speakeasy');
  const isValid = speakeasy.default.totp.verify({
    secret: serverSecret,
    encoding: 'base32',
    token: totpCode,
    window: 1,
  });

  if (!isValid) throw new MfaInvalidError('Invalid TOTP code.');

  await db.updateUser!(userId, { mfaEnabled: false, mfaSecret: null });
}

export async function verifyMfaTokenFlow(
  ctx: FlowContext,
  tempToken: string,
  totpCode: string
): Promise<{ user: User; token: string; expiresAt: Date }> {
  const db = requireAdapter(ctx.config, 'getVerificationToken');
  const tokenHash = await sha256Hex(tempToken);

  if (ctx.config.rateLimiter) {
    const allowed = await ctx.config.rateLimiter.check(
      `mfa-verify-flow:${tokenHash}`,
      MAX_VERIFICATION_ATTEMPTS,
      MFA_PENDING_TTL_MS
    );
    if (!allowed) {
      ctx.mfaAttempts.delete(tokenHash);
      await db.deleteVerificationToken?.(tokenHash, 'mfa-pending');
      throw new TokenInvalidError('Too many invalid MFA attempts. Please log in again.');
    }
  }

  const record = await db.getVerificationToken!(tokenHash, 'mfa-pending');
  if (!record) {
    throw new TokenInvalidError('MFA session not found. Please log in again.');
  }
  if (record.expiresAt < new Date()) {
    await db.deleteVerificationToken?.(tokenHash, 'mfa-pending');
    ctx.mfaAttempts.delete(tokenHash);
    throw new TokenExpiredError('MFA session expired. Please log in again.');
  }

  const user = await db.getUserByEmail(record.email);
  if (!user || !user.mfaSecret) throw new UserNotFoundError();

  const serverSecret = await resolveMfaSecret(
    user.mfaSecret,
    ctx.config.secret,
    ctx.config.encryptionSecret,
    ctx.config.fallbackSecrets
  );
  const speakeasy = await import('speakeasy');
  const isValid = speakeasy.default.totp.verify({
    secret: serverSecret,
    encoding: 'base32',
    token: totpCode,
    window: 1,
  });

  if (!isValid) {
    cleanupExpiredMapEntries(ctx.mfaAttempts);
    const prev = ctx.mfaAttempts.get(tokenHash);
    const failures = (prev ? prev.failures : 0) + 1;

    if (failures >= MAX_VERIFICATION_ATTEMPTS) {
      ctx.mfaAttempts.delete(tokenHash);
      await db.deleteVerificationToken?.(tokenHash, 'mfa-pending');
      const err = new MfaInvalidError('Too many invalid MFA attempts. Please log in again.');
      await fireError(ctx.config, { event: 'mfa-verify', error: err, email: user.email, timestamp: new Date() });
      throw err;
    }

    ctx.mfaAttempts.set(tokenHash, {
      failures,
      expiresAt: record.expiresAt.getTime(),
    });
    const err = new MfaInvalidError();
    await fireError(ctx.config, { event: 'mfa-verify', error: err, email: user.email, timestamp: new Date() });
    throw err;
  }

  ctx.mfaAttempts.delete(tokenHash);
  await db.deleteVerificationToken?.(tokenHash, 'mfa-pending');

  const { token: sessionToken, expiresAt } = await ctx.sessionManager.createSessionToken(user);
  await fireSuccess(ctx.config, { event: 'mfa-verify', userId: user.id, email: user.email, timestamp: new Date() });
  return { user, token: sessionToken, expiresAt };
}
