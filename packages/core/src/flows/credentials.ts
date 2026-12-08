import {
  AuthError,
  EmailNotVerifiedError,
  InvalidCredentialsError,
  MissingConfigError,
  TokenExpiredError,
  TokenInvalidError,
  UserExistsError,
  UserNotFoundError,
} from '../errors';
import { SanitizedUser, UpdateUserInput, User } from '../interfaces';
import type { ApiKeyStore } from '../plugins/api-keys';
import {
  generateToken,
  hashPassword,
  sha256Hex,
  verifyPassword,
} from '../utils/crypto';
import {
  buildUrlWithParams,
  createMfaPendingToken,
  EMAIL_VERIFY_TTL_MS,
  fireError,
  fireSuccess,
  FlowContext,
  getBcryptRounds,
  normalizeEmail,
  PASSWORD_RESET_TTL_MS,
  requireAdapter,
  validateEmail,
  validateFlowRedirectUrl,
  validateName,
  validatePassword,
} from './shared';

const dummyHashCache = new Map<number, string>();

async function getDummyBcryptHash(rounds: number): Promise<string> {
  const existing = dummyHashCache.get(rounds);
  if (existing) return existing;
  const generated = await hashPassword('__custom_auth_timing_oracle_guard__', rounds);
  dummyHashCache.set(rounds, generated);
  return generated;
}

async function dispatchVerificationEmail(ctx: FlowContext, email: string): Promise<void> {
  const db = ctx.config.adapter;
  if (
    !(ctx.config.emailVerification || ctx.config.requireVerifiedEmail) ||
    !ctx.config.emailAdapter ||
    !db?.createVerificationToken
  ) {
    return;
  }

  const rawToken = generateToken(32);
  const tokenHash = await sha256Hex(rawToken);
  const expiresAt = new Date(Date.now() + EMAIL_VERIFY_TTL_MS);

  await db.createVerificationToken({
    token: tokenHash,
    email,
    type: 'email-verify',
    expiresAt,
  });

  if (ctx.config.verifyEmailUrl) {
    const verifyUrl = buildUrlWithParams(ctx.config.verifyEmailUrl, {
      token: rawToken,
      email,
    });
    await ctx.config.emailAdapter.sendVerificationEmail(email, verifyUrl);
  }
}

export interface UserDataExport {
  exportedAt: string;
  user: SanitizedUser;
  sessions: Array<{ id: string; expiresAt: string }>;
  authenticators: Array<{
    credentialID: string;
    credentialDeviceType: string;
    credentialBackedUp: boolean;
    transports?: string;
  }>;
  apiKeys: Array<{
    id: string;
    name: string;
    prefix: string;
    scopes: string[];
    createdAt: string;
    expiresAt?: string;
    lastUsedAt?: string;
  }>;
}

export interface RegisterResult {
  user: User;
  token?: string;
  expiresAt?: Date;
  requiresEmailVerification?: boolean;
}

export type LoginResult =
  | { user: User; token: string; expiresAt: Date }
  | { mfaRequired: true; tempToken: string };

export async function registerFlow(
  ctx: FlowContext,
  email: string,
  password?: string,
  name?: string
): Promise<RegisterResult> {
  validateEmail(email);
  validateName(name);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config);

  const existingUser = await db.getUserByEmail(email);
  if (existingUser) {
    const err = new UserExistsError();
    await fireError(ctx.config, { event: 'register', error: err, email, timestamp: new Date() });
    throw err;
  }

  let passwordHash: string | undefined;
  if (password !== undefined) {
    validatePassword(password);
    passwordHash = await hashPassword(password, getBcryptRounds(ctx.config));
  }

  const user = await db.createUser({
    email,
    name,
    passwordHash,
    role: 'user',
    emailVerified: false,
  });

  await dispatchVerificationEmail(ctx, email);

  if (ctx.config.requireVerifiedEmail) {
    await fireSuccess(ctx.config, { event: 'register', userId: user.id, email, timestamp: new Date() });
    return { user, requiresEmailVerification: true };
  }

  const { token, expiresAt } = await ctx.sessionManager.createSessionToken(user);
  await fireSuccess(ctx.config, { event: 'register', userId: user.id, email, timestamp: new Date() });
  return { user, token, expiresAt };
}

export async function loginFlow(
  ctx: FlowContext,
  email: string,
  password?: string
): Promise<LoginResult> {
  validateEmail(email);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config);

  const user = await db.getUserByEmail(email);
  if (!user || !user.passwordHash || !password) {
    const dummyHash = await getDummyBcryptHash(getBcryptRounds(ctx.config));
    await verifyPassword(password || '__dummy_password__', dummyHash);
    const err = new InvalidCredentialsError();
    await fireError(ctx.config, { event: 'login', error: err, email, timestamp: new Date() });
    throw err;
  }

  const isValid = await verifyPassword(password, user.passwordHash);
  if (!isValid) {
    const err = new InvalidCredentialsError();
    await fireError(ctx.config, { event: 'login', error: err, email, timestamp: new Date() });
    throw err;
  }

  if (ctx.config.requireVerifiedEmail && !user.emailVerified) {
    const err = new EmailNotVerifiedError();
    await fireError(ctx.config, { event: 'login', error: err, email, timestamp: new Date() });
    throw err;
  }

  if (user.mfaEnabled && user.mfaSecret) {
    const tempToken = await createMfaPendingToken(ctx, user.email);
    return { mfaRequired: true, tempToken };
  }

  const { token, expiresAt } = await ctx.sessionManager.createSessionToken(user);
  await fireSuccess(ctx.config, { event: 'login', userId: user.id, email, timestamp: new Date() });
  return { user, token, expiresAt };
}

export async function verifyEmailFlow(
  ctx: FlowContext,
  token: string,
  email: string
): Promise<{ user: User }> {
  validateEmail(email);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config, 'getVerificationToken');

  const tokenHash = await sha256Hex(token);
  const record = await db.getVerificationToken!(tokenHash, 'email-verify');
  if (!record || record.email !== email) {
    throw new TokenInvalidError('Invalid verification link.');
  }
  if (record.expiresAt < new Date()) {
    await db.deleteVerificationToken?.(tokenHash, 'email-verify');
    throw new TokenExpiredError('Verification link has expired.');
  }

  await db.deleteVerificationToken?.(tokenHash, 'email-verify');

  const updateDb = requireAdapter(ctx.config, 'updateUser');
  const user = await updateDb.updateUser!(email, { emailVerified: true });
  await fireSuccess(ctx.config, { event: 'email-verify', userId: user.id, email, timestamp: new Date() });
  return { user };
}

export async function requestPasswordResetFlow(
  ctx: FlowContext,
  email: string,
  resetUrl: string
): Promise<void> {
  validateEmail(email);
  email = normalizeEmail(email);
  const validatedResetUrl = validateFlowRedirectUrl(ctx.config, resetUrl, [
    ctx.config.resetPasswordUrl,
  ]);
  const db = requireAdapter(ctx.config, 'createVerificationToken');
  if (!ctx.config.emailAdapter) throw new MissingConfigError('emailAdapter');

  // Always return success — don't leak whether email exists
  const user = await db.getUserByEmail(email);
  if (!user) return;

  const rawToken = generateToken(32);
  const tokenHash = await sha256Hex(rawToken);
  const expiresAt = new Date(Date.now() + PASSWORD_RESET_TTL_MS);

  await db.createVerificationToken!({
    token: tokenHash,
    email,
    type: 'password-reset',
    expiresAt,
  });

  const url = buildUrlWithParams(validatedResetUrl, { token: rawToken, email });
  await ctx.config.emailAdapter.sendPasswordResetEmail(email, url);
}

export async function resetPasswordFlow(
  ctx: FlowContext,
  token: string,
  email: string,
  newPassword: string
): Promise<void> {
  validateEmail(email);
  email = normalizeEmail(email);
  const db = requireAdapter(ctx.config, 'getVerificationToken');

  const tokenHash = await sha256Hex(token);
  const record = await db.getVerificationToken!(tokenHash, 'password-reset');
  if (!record || record.email !== email) {
    throw new TokenInvalidError('Invalid or expired reset link.');
  }
  if (record.expiresAt < new Date()) {
    await db.deleteVerificationToken?.(tokenHash, 'password-reset');
    throw new TokenExpiredError('Password reset link has expired.');
  }

  validatePassword(newPassword);
  await db.deleteVerificationToken?.(tokenHash, 'password-reset');

  const passwordHash = await hashPassword(newPassword, getBcryptRounds(ctx.config));
  const updateDb = requireAdapter(ctx.config, 'updateUser');
  const user = await updateDb.updateUser!(email, { passwordHash });

  if (db.deleteSessionsByUserId) {
    await db.deleteSessionsByUserId(user.id);
  }

  await fireSuccess(ctx.config, { event: 'password-reset', userId: user.id, email, timestamp: new Date() });
}

export async function updatePasswordFlow(
  ctx: FlowContext,
  userId: string,
  currentPassword: string,
  newPassword: string
): Promise<void> {
  const db = requireAdapter(ctx.config, 'getUserById');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();

  if (!user.passwordHash) {
    throw new AuthError('Cannot update password for passwordless-only accounts.', 'INVALID_CREDENTIALS', 400);
  }

  const isCorrect = await verifyPassword(currentPassword, user.passwordHash);
  if (!isCorrect) {
    throw new InvalidCredentialsError('Incorrect current password.');
  }

  if (currentPassword === newPassword) {
    throw new AuthError('New password cannot be the same as current password.', 'INVALID_CREDENTIALS', 400);
  }

  validatePassword(newPassword);

  const newPasswordHash = await hashPassword(newPassword, getBcryptRounds(ctx.config));
  const updateDb = requireAdapter(ctx.config, 'updateUser');
  await updateDb.updateUser!(userId, { passwordHash: newPasswordHash });

  if (db.deleteSessionsByUserId) {
    await db.deleteSessionsByUserId(userId);
  }

  await fireSuccess(ctx.config, { event: 'password-update', userId, email: user.email, timestamp: new Date() });
}

export async function updateProfileFlow(
  ctx: FlowContext,
  userId: string,
  data: { name?: string; email?: string }
): Promise<User> {
  const db = requireAdapter(ctx.config, 'getUserById');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();

  const updateFields: UpdateUserInput = {};
  if (data.name !== undefined) {
    validateName(data.name);
    updateFields.name = data.name;
  }

  let emailChanged = false;
  if (data.email !== undefined) {
    validateEmail(data.email);
    const normalizedEmail = normalizeEmail(data.email);
    if (normalizedEmail !== normalizeEmail(user.email)) {
      const existing = await db.getUserByEmail(normalizedEmail);
      if (existing && existing.id !== userId) {
        throw new UserExistsError('Email already in use.');
      }
      updateFields.email = normalizedEmail;
      updateFields.emailVerified = false;
      emailChanged = true;
    }
  }

  if (Object.keys(updateFields).length === 0) return user;

  const updateDb = requireAdapter(ctx.config, 'updateUser');
  const updated = await updateDb.updateUser!(userId, updateFields);

  if (emailChanged) {
    await db.deleteSessionsByUserId?.(userId);
    await dispatchVerificationEmail(ctx, updated.email);
  }

  await fireSuccess(ctx.config, {
    event: 'profile-update',
    userId,
    email: updated.email,
    timestamp: new Date(),
  });
  return updated;
}

function getPluginApiKeyStores(ctx: FlowContext): ApiKeyStore[] {
  const stores: ApiKeyStore[] = [];
  for (const plugin of ctx.config.plugins) {
    const candidate = plugin as { store?: ApiKeyStore };
    if (candidate.store && typeof candidate.store.listKeysByUserId === 'function') {
      stores.push(candidate.store);
    }
  }
  return stores;
}

export async function exportUserDataFlow(
  ctx: FlowContext,
  userId: string
): Promise<UserDataExport> {
  const db = requireAdapter(ctx.config, 'getUserById');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();

  const { passwordHash: _pw, mfaSecret: _mfa, ...safeUser } = user;

  const rawSessions = db.listSessionsByUserId
    ? await db.listSessionsByUserId(userId, { limit: 100 })
    : [];
  const rawAuthenticators = db.listAuthenticatorsByUserId
    ? await db.listAuthenticatorsByUserId(userId, { limit: 100 })
    : [];

  const apiKeyStores = getPluginApiKeyStores(ctx);
  const apiKeys: UserDataExport['apiKeys'] = [];
  for (const store of apiKeyStores) {
    const records = await store.listKeysByUserId(userId);
    for (const k of records) {
      apiKeys.push({
        id: k.id,
        name: k.name,
        prefix: k.prefix,
        scopes: [...k.scopes],
        createdAt: k.createdAt instanceof Date ? k.createdAt.toISOString() : String(k.createdAt),
        ...(k.expiresAt
          ? { expiresAt: k.expiresAt instanceof Date ? k.expiresAt.toISOString() : String(k.expiresAt) }
          : {}),
        ...(k.lastUsedAt
          ? { lastUsedAt: k.lastUsedAt instanceof Date ? k.lastUsedAt.toISOString() : String(k.lastUsedAt) }
          : {}),
      });
    }
  }

  return {
    exportedAt: new Date().toISOString(),
    user: safeUser,
    sessions: rawSessions.map(s => ({
      id: s.id,
      expiresAt: s.expiresAt instanceof Date ? s.expiresAt.toISOString() : String(s.expiresAt),
    })),
    authenticators: rawAuthenticators.map(a => ({
      credentialID: a.credentialID,
      credentialDeviceType: a.credentialDeviceType,
      credentialBackedUp: a.credentialBackedUp,
      ...(a.transports !== undefined ? { transports: a.transports } : {}),
    })),
    apiKeys,
  };
}

export async function deleteUserFlow(ctx: FlowContext, userId: string): Promise<void> {
  const db = requireAdapter(ctx.config, 'deleteUser');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();

  const apiKeyStores = getPluginApiKeyStores(ctx);
  for (const store of apiKeyStores) {
    if (typeof store.deleteKeysByUserId === 'function') {
      await store.deleteKeysByUserId(userId);
    } else {
      const keys = await store.listKeysByUserId(userId);
      for (const k of keys) {
        await store.deleteKey(k.id, userId);
      }
    }
  }

  await db.deleteSessionsByUserId?.(userId);
  await db.deleteUser!(userId);

  await fireSuccess(ctx.config, {
    event: 'account-delete',
    userId,
    email: user.email,
    timestamp: new Date(),
  });
}
