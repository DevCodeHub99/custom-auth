import { AuthError, MfaRequiredError } from '../errors';
import { AuthFlows } from '../flows';
import {
  AuthConfig,
  CookieOptions,
  Provider,
  ResolvedAuthConfig,
  SanitizedUser,
  User,
} from '../interfaces';
import { parseExpiresInSeconds, SessionManager } from '../session';

export const JSON_HEADERS = { 'Content-Type': 'application/json' };

export interface HandlerContext {
  config: ResolvedAuthConfig;
  flows: AuthFlows;
  sessionManager: SessionManager;
  providers: Provider[];
}

export function json(data: unknown, status: number, headers?: HeadersInit): Response {
  const merged = new Headers(headers);
  if (!merged.has('Content-Type')) {
    merged.set('Content-Type', 'application/json');
  }
  return new Response(JSON.stringify(data), {
    status,
    headers: merged,
  });
}

export function errorResponse(e: unknown): Response {
  if (e instanceof MfaRequiredError) {
    return json({ mfaRequired: true, tempToken: e.tempToken }, 200);
  }
  if (e instanceof AuthError) {
    return json({ error: e.message, code: e.code }, e.statusCode);
  }
  return json({ error: 'Internal server error.' }, 500);
}

export function sanitizeUser(user: User): SanitizedUser {
  const { passwordHash: _passwordHash, mfaSecret: _mfaSecret, ...safeUser } = user;
  return safeUser;
}

export async function parseJsonBody<T extends Record<string, unknown> = Record<string, unknown>>(
  req: Request
): Promise<T> {
  let parsed: unknown;
  try {
    parsed = await req.json();
  } catch {
    throw new AuthError('Invalid JSON request body.', 'UNKNOWN', 400);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AuthError('Request body must be a JSON object.', 'UNKNOWN', 400);
  }
  return parsed as T;
}

function isHttpsAppUrl(config?: AuthConfig): boolean {
  return Boolean(config?.appUrl?.trim().toLowerCase().startsWith('https://'));
}

export function buildSetCookieHeader(
  token: string,
  opts: CookieOptions = {},
  sessionExpiresIn?: string | number,
  config?: AuthConfig
): string {
  const isProduction = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
  const {
    httpOnly = true,
    sameSite = 'Lax',
    path = '/',
    maxAge = parseExpiresInSeconds(sessionExpiresIn),
  } = opts;
  const isSameSiteNone = sameSite.toLowerCase() === 'none';
  const secure = isSameSiteNone || (opts.secure ?? (isProduction || isHttpsAppUrl(config)));

  let cookie = `auth-token=${encodeURIComponent(token)}; Path=${path}; Max-Age=${maxAge}`;
  if (httpOnly) cookie += '; HttpOnly';
  if (secure) cookie += '; Secure';
  cookie += `; SameSite=${sameSite}`;
  return cookie;
}

export function clearCookieHeader(opts: CookieOptions = {}, config?: AuthConfig): string {
  const isProduction = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
  const { httpOnly = true, path = '/', sameSite = 'Lax' } = opts;
  const isSameSiteNone = sameSite.toLowerCase() === 'none';
  const secure = isSameSiteNone || (opts.secure ?? (isProduction || isHttpsAppUrl(config)));
  let cookie = `auth-token=; Path=${path}; Max-Age=0`;
  if (httpOnly) cookie += '; HttpOnly';
  if (secure) cookie += '; Secure';
  cookie += `; SameSite=${sameSite}`;
  return cookie;
}

export function buildGenericCookie(
  name: string,
  value: string,
  maxAge: number,
  secure: boolean
): string {
  let cookie = `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax`;
  if (secure) cookie += '; Secure';
  return cookie;
}

export function isSecureContext(config: AuthConfig): boolean {
  if (config.cookies?.secure !== undefined) return config.cookies.secure;
  const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
  return isProd || isHttpsAppUrl(config);
}

export function parseCookie(cookieHeader: string, name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(?:^|;\\s*)${escaped}=([^;]*)`);
  const match = cookieHeader.match(re);
  if (!match) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

export function extractToken(req: Request): string | null {
  const auth = req.headers.get('authorization') || '';
  if (/^bearer\s+/i.test(auth)) {
    const bearer = auth.slice(7).trim();
    if (bearer) return bearer;
  }

  const cookieHeader = req.headers.get('cookie') || '';
  const cookieToken = parseCookie(cookieHeader, 'auth-token');
  if (cookieToken) return cookieToken;

  return null;
}

export async function resolveUserFromPayload(
  adapter: AuthConfig['adapter'],
  payload: Record<string, unknown>
): Promise<User | null> {
  const sub = typeof payload['sub'] === 'string' ? payload['sub'] : '';
  if (!sub) return null;
  if (adapter) {
    return adapter.getUserById(sub);
  }
  return {
    id: sub,
    email: String(payload['email'] ?? ''),
    role: String(payload['role'] ?? 'user'),
    ...(typeof payload['name'] === 'string' ? { name: payload['name'] } : {}),
  };
}

export function buildSessionPayload(
  config: AuthConfig,
  user: User | null,
  token: string,
  expiresAt: Date
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    expiresAt: expiresAt.toISOString(),
  };
  if (user) {
    body.user = sanitizeUser(user);
  }
  if (!config.cookies?.omitTokenInResponse) {
    body.token = token;
  }
  return body;
}

function getTrustedBaseOrigin(config: AuthConfig, requestUrl: URL): string {
  if (config.appUrl) {
    try {
      return new URL(config.appUrl).origin;
    } catch {
      // Fall back to requestUrl.origin if appUrl is unparseable
    }
  }
  return requestUrl.origin;
}

export function getAllowedOrigins(
  config: AuthConfig,
  requestUrl: URL,
  extraUrls: Array<string | undefined> = []
): Set<string> {
  const allowed = new Set<string>();
  const hasConfiguredOrigins = Boolean(
    config.appUrl || (config.csrf?.allowedOrigins && config.csrf.allowedOrigins.length > 0)
  );
  if (!hasConfiguredOrigins) {
    allowed.add(requestUrl.origin);
  }

  const addOrigin = (candidate?: string) => {
    if (!candidate) return;
    try {
      allowed.add(new URL(candidate).origin);
    } catch {
      // Ignore unparseable entries here; explicit URL validation handles strict parsing
    }
  };

  if (typeof config.webauthn === 'object' && config.webauthn !== null) {
    addOrigin(config.webauthn.origin);
  }
  if (config.appUrl) {
    addOrigin(config.appUrl);
  }
  if (config.csrf?.allowedOrigins) {
    for (const origin of config.csrf.allowedOrigins) {
      addOrigin(origin);
    }
  }
  for (const extra of extraUrls) {
    addOrigin(extra);
  }

  return allowed;
}

/**
 * Validates a client-supplied callbackUrl or redirectTo URL against
 * configured origins (`appUrl`, `csrf.allowedOrigins`, `webauthn.origin`),
 * falling back to `requestUrl.origin` only when no explicit origins are configured.
 * Relative paths starting with a single `/` are resolved against `appUrl` (or `requestUrl.origin`).
 */
export function validateAllowedUrl(
  rawUrl: string,
  config: AuthConfig,
  requestUrl: URL,
  fieldName = 'url',
  extraAllowedUrls: Array<string | undefined> = []
): string {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new AuthError(`Invalid ${fieldName}.`, 'UNKNOWN', 400);
  }

  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    throw new AuthError(`Invalid ${fieldName}: protocol-relative URLs are not allowed.`, 'UNKNOWN', 400);
  }

  if (trimmed.startsWith('/')) {
    const baseOrigin = getTrustedBaseOrigin(config, requestUrl);
    try {
      const resolved = new URL(trimmed, baseOrigin);
      if (resolved.origin !== baseOrigin) {
        throw new AuthError(`Invalid ${fieldName}: origin mismatch.`, 'UNKNOWN', 400);
      }
      return resolved.toString();
    } catch (err) {
      if (err instanceof AuthError) throw err;
      throw new AuthError(`Invalid ${fieldName}.`, 'UNKNOWN', 400);
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AuthError(`Invalid ${fieldName}.`, 'UNKNOWN', 400);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AuthError(`Invalid ${fieldName}: unsupported protocol.`, 'UNKNOWN', 400);
  }
  if (parsed.username || parsed.password) {
    throw new AuthError(`Invalid ${fieldName}: credentials are not allowed.`, 'UNKNOWN', 400);
  }

  const allowedOrigins = getAllowedOrigins(config, requestUrl, extraAllowedUrls);
  if (!allowedOrigins.has(parsed.origin)) {
    throw new AuthError(`Invalid ${fieldName}: origin is not allowed.`, 'UNKNOWN', 400);
  }

  return parsed.toString();
}

export function resolveOAuthRedirectUri(
  requestUrl: URL,
  mode: 'oauth' | 'callback',
  providerId: string,
  config?: AuthConfig
): string {
  const origin = config ? getTrustedBaseOrigin(config, requestUrl) : requestUrl.origin;
  if (mode === 'callback') {
    return `${origin}${requestUrl.pathname}`;
  }
  const callbackPath = requestUrl.pathname.replace(/\/oauth\/[^/]+$/, `/callback/${providerId}`);
  return `${origin}${callbackPath}`;
}

export function verifyCsrf(config: AuthConfig, req: Request): boolean {
  if (config.csrf?.disabled) {
    return true;
  }

  // 1. Authorization: Bearer header present => safe from browser cookie CSRF
  const auth = req.headers.get('authorization') || '';
  if (/^bearer\s+\S+/i.test(auth)) {
    return true;
  }

  const origin = req.headers.get('origin');
  const referer = req.headers.get('referer');
  const requestUrl = new URL(req.url);
  const allowed = getAllowedOrigins(config, requestUrl);

  // 2. Reject explicit disallowed Origin before short-circuiting on custom CSRF headers
  if (origin && allowed.size > 0 && !allowed.has(origin)) {
    return false;
  }

  // 3. Custom header present => safe from CSRF
  if (
    req.headers.has('x-csrf-protection') ||
    req.headers.has('x-csrf-token') ||
    req.headers.has('x-requested-with')
  ) {
    return true;
  }

  // 4. Origin / Referer check
  if (origin) {
    return allowed.has(origin);
  }

  if (referer) {
    try {
      const refOrigin = new URL(referer).origin;
      return allowed.has(refOrigin);
    } catch {
      return false;
    }
  }

  return false;
}
