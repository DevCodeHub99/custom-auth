import {
  AuthError,
  MissingAdapterError,
  PasswordTooShortError,
} from '../errors';
import {
  AuthErrorEvent,
  AuthEvent,
  DatabaseAdapter,
  Provider,
  ResolvedAuthConfig,
} from '../interfaces';
import { SessionManager } from '../session';
import { decryptSecret, generateToken, isEncryptedSecret, sha256Hex } from '../utils/crypto';

// TTLs
export const MAGIC_LINK_TTL_MS         = 15 * 60 * 1000;       // 15 min
export const EMAIL_VERIFY_TTL_MS       = 24 * 60 * 60 * 1000;  // 24 h
export const PASSWORD_RESET_TTL_MS     = 60 * 60 * 1000;       // 1 h
export const MFA_PENDING_TTL_MS        = 5 * 60 * 1000;        // 5 min
export const EMAIL_OTP_TTL_MS          = 5 * 60 * 1000;        // 5 min
export const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60 * 1000;        // 5 min

export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 72;
export const MAX_NAME_LENGTH = 120;
export const MAX_VERIFICATION_ATTEMPTS = 5;
const MAX_ATTEMPT_MAP_ENTRIES = 10_000;

export interface OtpAttemptState {
  activeTokenHash?: string;
  failures: number;
  expiresAt: number;
}

export interface MfaAttemptState {
  failures: number;
  expiresAt: number;
}

export interface FlowContext {
  config: ResolvedAuthConfig;
  sessionManager: SessionManager;
  providers: Provider[];
  otpAttempts: Map<string, OtpAttemptState>;
  mfaAttempts: Map<string, MfaAttemptState>;
}

export function getBcryptRounds(config: ResolvedAuthConfig): number {
  return config.bcrypt?.rounds ?? 10;
}

/**
 * Ensures `config.adapter` (and optionally a specific adapter method) exists.
 */
export function requireAdapter(
  config: ResolvedAuthConfig,
  method?: keyof DatabaseAdapter
): DatabaseAdapter {
  const db = config.adapter;
  if (!db) throw new MissingAdapterError(method);
  if (method && typeof db[method] !== 'function') {
    throw new MissingAdapterError(method);
  }
  return db;
}

export function validatePassword(password: string | undefined): asserts password is string {
  if (!password || password.length < MIN_PASSWORD_LENGTH) {
    throw new PasswordTooShortError(MIN_PASSWORD_LENGTH);
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    throw new AuthError(`Password must not exceed ${MAX_PASSWORD_LENGTH} characters.`, 'INVALID_CREDENTIALS', 400);
  }
}

export function validateEmail(email: string | undefined): asserts email is string {
  if (!email || typeof email !== 'string') {
    throw new AuthError('Email is required.', 'INVALID_CREDENTIALS', 400);
  }
  const trimmed = email.trim();
  if (trimmed.length > 254 || /[\r\n\x00-\x1f\x7f<>"'&]/.test(trimmed)) {
    throw new AuthError('Invalid email format.', 'INVALID_CREDENTIALS', 400);
  }
  const emailRegex = /^[^\s@<>"'&]+@[^\s@<>"'&]+\.[^\s@<>"'&]+$/;
  if (!emailRegex.test(trimmed)) {
    throw new AuthError('Invalid email format.', 'INVALID_CREDENTIALS', 400);
  }
}

export function validateName(name: string | undefined): void {
  if (name === undefined) return;
  if (typeof name !== 'string') {
    throw new AuthError('Name must be a string.', 'INVALID_CREDENTIALS', 400);
  }
  if (/[\r\n\x00-\x1f\x7f]/.test(name)) {
    throw new AuthError('Name contains invalid control characters.', 'INVALID_CREDENTIALS', 400);
  }
  if (name.length > MAX_NAME_LENGTH) {
    throw new AuthError(
      `Name must not exceed ${MAX_NAME_LENGTH} characters.`,
      'INVALID_CREDENTIALS',
      400
    );
  }
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function fireSuccess(config: ResolvedAuthConfig, event: AuthEvent): Promise<void> {
  try {
    await config.hooks?.onSuccess?.(event);
  } catch (err) {
    if (typeof config.hooks?.onHookError === 'function') {
      try {
        config.hooks.onHookError(err, { hook: 'onSuccess', event: event.event });
        return;
      } catch {
        // Ignore errors from onHookError
      }
    }
    console.error(`[custom-auth] Hook "onSuccess" failed for event "${event.event}":`, err);
  }
}

export async function fireError(config: ResolvedAuthConfig, event: AuthErrorEvent): Promise<void> {
  try {
    await config.hooks?.onError?.(event);
  } catch (err) {
    if (typeof config.hooks?.onHookError === 'function') {
      try {
        config.hooks.onHookError(err, { hook: 'onError', event: event.event });
        return;
      } catch {
        // Ignore errors from onHookError
      }
    }
    console.error(`[custom-auth] Hook "onError" failed for event "${event.event}":`, err);
  }
}

/**
 * Validates callback/reset URLs inside `AuthFlows` against `http:`/`https:`,
 * rejecting userinfo credentials, protocol-relative URLs, and disallowed origins
 * when `appUrl` or `csrf.allowedOrigins` is configured.
 */
export function validateFlowRedirectUrl(
  config: ResolvedAuthConfig,
  rawUrl: string,
  extraAllowedUrls: Array<string | undefined> = []
): string {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new AuthError('Invalid callback URL.', 'UNKNOWN', 400);
  }

  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    throw new AuthError('Invalid callback URL: protocol-relative URLs are not allowed.', 'UNKNOWN', 400);
  }

  if (trimmed.startsWith('/')) {
    if (config.appUrl) {
      try {
        const appOrigin = new URL(config.appUrl).origin;
        const resolved = new URL(trimmed, appOrigin);
        if (resolved.origin !== appOrigin) {
          throw new AuthError('Invalid callback URL: origin mismatch.', 'UNKNOWN', 400);
        }
        return resolved.toString();
      } catch (err) {
        if (err instanceof AuthError) throw err;
        throw new AuthError('Invalid callback URL.', 'UNKNOWN', 400);
      }
    }
    return trimmed;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AuthError('Invalid callback URL.', 'UNKNOWN', 400);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AuthError('Callback URL must use http or https protocol.', 'UNKNOWN', 400);
  }
  if (parsed.username || parsed.password) {
    throw new AuthError('Invalid callback URL: credentials are not allowed.', 'UNKNOWN', 400);
  }

  const hasConfiguredOrigins = Boolean(
    config.appUrl || (config.csrf?.allowedOrigins && config.csrf.allowedOrigins.length > 0)
  );
  if (hasConfiguredOrigins) {
    const allowed = new Set<string>();
    const addOrigin = (candidate?: string) => {
      if (!candidate) return;
      try {
        allowed.add(new URL(candidate).origin);
      } catch {
        // Ignore invalid entries
      }
    };
    addOrigin(config.appUrl);
    if (typeof config.webauthn === 'object' && config.webauthn !== null) {
      addOrigin(config.webauthn.origin);
    }
    if (config.csrf?.allowedOrigins) {
      for (const o of config.csrf.allowedOrigins) {
        addOrigin(o);
      }
    }
    for (const extra of extraAllowedUrls) {
      addOrigin(extra);
    }
    if (!allowed.has(parsed.origin)) {
      throw new AuthError('Invalid callback URL: origin is not allowed.', 'UNKNOWN', 400);
    }
  }

  return parsed.toString();
}

export function buildUrlWithParams(baseUrl: string, params: Record<string, string>): string {
  if (baseUrl.startsWith('/') && !baseUrl.startsWith('//')) {
    const query = new URLSearchParams(params).toString();
    const separator = baseUrl.includes('?') ? '&' : '?';
    return `${baseUrl}${separator}${query}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new AuthError('Invalid callback URL.', 'UNKNOWN', 400);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AuthError('Callback URL must use http or https protocol.', 'UNKNOWN', 400);
  }

  for (const [key, value] of Object.entries(params)) {
    parsed.searchParams.set(key, value);
  }
  return parsed.toString();
}

/**
 * Decrypts AES-GCM encrypted MFA secrets while remaining backwards-compatible
 * with legacy plaintext base32 secrets and supporting secret rotation via `fallbackSecrets`.
 */
export async function resolveMfaSecret(
  storedSecret: string,
  appSecret: string,
  encryptionSecret?: string,
  fallbackSecrets?: string[]
): Promise<string> {
  if (!isEncryptedSecret(storedSecret)) {
    return storedSecret;
  }

  const candidates = Array.from(
    new Set(
      [encryptionSecret, appSecret, ...(fallbackSecrets ?? [])].filter(
        (s): s is string => typeof s === 'string' && s.length > 0
      )
    )
  );

  let lastErr: unknown;
  for (const key of candidates) {
    try {
      return await decryptSecret(storedSecret, key);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('Failed to decrypt MFA secret.');
}

export async function createMfaPendingToken(ctx: FlowContext, email: string): Promise<string> {
  const tokenDb = requireAdapter(ctx.config, 'createVerificationToken');
  const tempToken = generateToken(32);
  const tokenHash = await sha256Hex(tempToken);
  await tokenDb.createVerificationToken!({
    token: tokenHash,
    email: normalizeEmail(email),
    type: 'mfa-pending',
    expiresAt: new Date(Date.now() + MFA_PENDING_TTL_MS),
  });
  return tempToken;
}

export function cleanupExpiredMapEntries<T extends { expiresAt: number }>(
  map: Map<string, T>,
  now = Date.now()
): void {
  if (map.size > 100) {
    for (const [key, entry] of map.entries()) {
      if (entry.expiresAt <= now) {
        map.delete(key);
      }
    }
  }
  while (map.size >= MAX_ATTEMPT_MAP_ENTRIES) {
    const oldestKey = map.keys().next().value;
    if (oldestKey === undefined) break;
    map.delete(oldestKey);
  }
}
