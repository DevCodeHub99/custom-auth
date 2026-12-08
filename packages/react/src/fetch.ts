import type {
  AuthContextType,
  AuthSessionResponse,
  CustomFetchOptions,
  JwtPayload,
  TokenStorageMode,
} from './types.js';

export const TOKEN_STORAGE_KEY = 'auth-token';

/**
 * Maximum 32-bit signed integer timeout delay in milliseconds (~24.8 days).
 * Delays above this overflow `setTimeout` in browsers and Node.js and fire immediately.
 */
export const MAX_TIMEOUT_MS = 2_147_483_647;

const TIME_BEFORE_REFRESH_MS = 60_000;
const MIN_SHORT_LIFETIME_MS = 5_000;

/**
 * @deprecated Module-level token storage has been removed to prevent cross-request
 * state leaks during SSR and conflicts between multiple `AuthProvider` instances.
 * Pass `tokenStorage` directly to `<AuthProvider tokenStorage="...">` or `customFetch`.
 */
export function setTokenStorage(_storage: TokenStorageMode): void {
  // Intentionally a no-op so legacy imports do not mutate global state.
}

function getSafeLocalStorage(): Storage | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage ?? null;
  } catch {
    return null;
  }
}

export function getStoredToken(
  storage: TokenStorageMode = 'cookie',
  tokenKey = TOKEN_STORAGE_KEY
): string | null {
  if (storage === 'cookie') return null;
  const ls = getSafeLocalStorage();
  if (!ls) return null;
  try {
    return ls.getItem(tokenKey);
  } catch {
    return null;
  }
}

export function storeToken(
  storage: TokenStorageMode,
  token: string,
  tokenKey = TOKEN_STORAGE_KEY
): void {
  if (storage === 'cookie' || !token) return;
  const ls = getSafeLocalStorage();
  if (!ls) return;
  try {
    ls.setItem(tokenKey, token);
  } catch {
    // Ignore storage quota or restricted-context errors
  }
}

export function removeStoredToken(
  storage: TokenStorageMode,
  tokenKey = TOKEN_STORAGE_KEY
): void {
  if (storage === 'cookie') return;
  const ls = getSafeLocalStorage();
  if (!ls) return;
  try {
    ls.removeItem(tokenKey);
  } catch {
    // Ignore restricted-context errors
  }
}

function decodeBase64(base64: string): string {
  if (typeof globalThis.atob === 'function') {
    return globalThis.atob(base64);
  }
  const bufferCtor = (
    globalThis as {
      Buffer?: { from(input: string, encoding: string): { toString(encoding: string): string } };
    }
  ).Buffer;
  if (bufferCtor) {
    return bufferCtor.from(base64, 'base64').toString('binary');
  }
  throw new Error('Base64 decoding is unavailable in this environment');
}

export function parseJwt(token: string): JwtPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length < 2 || !parts[1]) return null;
    const base64Url = parts[1];
    const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
    const binary = decodeBase64(padded);
    const jsonPayload = decodeURIComponent(
      binary
        .split('')
        .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
    const parsed: unknown = JSON.parse(jsonPayload);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as JwtPayload;
    }
    return null;
  } catch {
    return null;
  }
}

export function parseExpiresAt(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value < 1e12 ? value * 1000 : value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const asNumber = Number(value);
    if (Number.isFinite(asNumber)) {
      return asNumber < 1e12 ? asNumber * 1000 : asNumber;
    }
    const timestamp = Date.parse(value);
    return Number.isFinite(timestamp) ? timestamp : null;
  }
  return null;
}

export function parseJwtExpiryMs(token: string | null | undefined): number | null {
  if (!token) return null;
  const payload = parseJwt(token);
  if (payload && typeof payload.exp === 'number' && Number.isFinite(payload.exp)) {
    return payload.exp * 1000;
  }
  return null;
}

export function resolveExpiresAtMs(
  expiresAt: unknown,
  token?: string | null
): number | null {
  return parseExpiresAt(expiresAt) ?? parseJwtExpiryMs(token);
}

export function computeRefreshDelayMs(
  expiresAtMs: number,
  nowMs = Date.now()
): number | null {
  const remaining = expiresAtMs - nowMs;
  if (remaining <= 0) {
    return null;
  }

  let rawDelay: number;
  if (remaining > TIME_BEFORE_REFRESH_MS) {
    rawDelay = remaining - TIME_BEFORE_REFRESH_MS;
  } else if (remaining > MIN_SHORT_LIFETIME_MS) {
    rawDelay = Math.floor(remaining / 2);
  } else {
    return null;
  }

  return Math.min(Math.max(rawDelay, 0), MAX_TIMEOUT_MS);
}

export async function parseJsonSafe<T extends object>(res: Response): Promise<Partial<T>> {
  try {
    const data: unknown = await res.json();
    if (data && typeof data === 'object') {
      return data as Partial<T>;
    }
    return {};
  } catch {
    return {};
  }
}

export function parseRetryAfterSeconds(res: Response): number | null {
  const raw = res.headers?.get?.('Retry-After');
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (/^\d+$/.test(trimmed)) {
    const seconds = Number.parseInt(trimmed, 10);
    return Number.isFinite(seconds) && seconds > 0 ? seconds : null;
  }

  const timestamp = Date.parse(trimmed);
  if (Number.isFinite(timestamp)) {
    const diffSeconds = Math.ceil((timestamp - Date.now()) / 1000);
    return diffSeconds > 0 ? diffSeconds : null;
  }

  return null;
}

export function formatHttpErrorMessage(
  res: Response,
  serverError: string | undefined,
  fallbackError: string
): string {
  const baseMessage = serverError || fallbackError;
  if (res.status === 429) {
    const retrySeconds = parseRetryAfterSeconds(res);
    if (retrySeconds !== null && !/\b\d+\s*(?:seconds?|secs?)\b/i.test(baseMessage)) {
      return `${baseMessage} Please wait ${retrySeconds} ${retrySeconds === 1 ? 'second' : 'seconds'} before trying again.`;
    }
  }
  return baseMessage;
}

export async function requestAuthJson<T extends object>(
  url: string,
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  tokenStorage: TokenStorageMode,
  fallbackError: string,
  body?: unknown
): Promise<Partial<T>> {
  const res = await customFetch(url, {
    method,
    tokenStorage,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await parseJsonSafe<T & { error?: string }>(res);
  if (!res.ok) {
    throw new Error(formatHttpErrorMessage(res, data.error, fallbackError));
  }
  return data;
}

export async function postAuthJson<T extends object>(
  url: string,
  body: unknown,
  tokenStorage: TokenStorageMode,
  fallbackError: string
): Promise<Partial<T>> {
  return requestAuthJson<T>(url, 'POST', tokenStorage, fallbackError, body);
}

export function syncSessionFromResponse(
  authContext: AuthContextType | undefined,
  tokenStorage: TokenStorageMode,
  data: Partial<AuthSessionResponse>
): void {
  if (authContext) {
    if (data.user || data.token || data.expiresAt !== undefined) {
      authContext.setSession(
        data.user ?? null,
        data.token ?? null,
        data.expiresAt ?? null
      );
    }
    return;
  }
  if (data.token) {
    storeToken(tokenStorage, data.token);
  }
}

export async function customFetch(
  url: string,
  options: CustomFetchOptions = {}
): Promise<Response> {
  const {
    tokenStorage = 'cookie',
    tokenKey = TOKEN_STORAGE_KEY,
    token: explicitToken,
    credentials,
    headers: rawHeaders,
    ...fetchInit
  } = options;

  const headers = new Headers(rawHeaders || {});
  if (fetchInit.body && typeof fetchInit.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  // Custom CSRF Mitigation Header
  headers.set('X-CSRF-Protection', '1');

  const bearerToken =
    explicitToken ??
    (tokenStorage === 'localStorage' ? getStoredToken('localStorage', tokenKey) : null);

  if (bearerToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${bearerToken}`);
  }

  return fetch(url, {
    ...fetchInit,
    credentials: credentials ?? 'include',
    headers,
  });
}
