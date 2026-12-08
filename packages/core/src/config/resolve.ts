import {
  AuthConfig,
  AuthErrorEvent,
  AuthEvent,
  AuthEventName,
  AuthLifecycleHooks,
  AuthPlugin,
  ResolvedAuthConfig,
  ResolvedWebAuthnConfig,
} from '../interfaces';

const DEFAULT_BASE_PATH = '/api/auth';
const resolvedConfigs = new WeakSet<AuthConfig>();

function normalizeBasePath(basePath?: string): string {
  const raw = (basePath ?? DEFAULT_BASE_PATH).trim();
  if (!raw || raw === '/') return DEFAULT_BASE_PATH;
  const withLeading = raw.startsWith('/') ? raw : `/${raw}`;
  return withLeading.replace(/\/+$/, '');
}

function normalizeAppUrl(appUrl?: string): { base: string; parsed: URL } | null {
  if (!appUrl?.trim()) return null;
  const trimmed = appUrl.trim().replace(/\/+$/, '');
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return { base: trimmed, parsed };
  } catch {
    return null;
  }
}

function resolveEnvSecret(): string {
  if (typeof process !== 'undefined' && process.env?.AUTH_SECRET) {
    return process.env.AUTH_SECRET;
  }
  return '';
}

function reportHookError(
  onHookError: AuthLifecycleHooks['onHookError'] | undefined,
  hook: 'onSuccess' | 'onError',
  event: AuthEventName,
  err: unknown
): void {
  if (typeof onHookError === 'function') {
    try {
      onHookError(err, { hook, event });
      return;
    } catch {
      // Ignore errors thrown by custom hook error handler
    }
  }
  console.error(`[custom-auth] Hook "${hook}" failed for event "${event}":`, err);
}

function composeHooks(
  baseHooks: AuthLifecycleHooks | undefined,
  plugins: AuthPlugin[]
): AuthLifecycleHooks | undefined {
  const successHandlers = [
    baseHooks?.onSuccess,
    ...plugins.map(p => p.hooks?.onSuccess),
  ].filter((fn): fn is (event: AuthEvent) => void | Promise<void> => typeof fn === 'function');

  const errorHandlers = [
    baseHooks?.onError,
    ...plugins.map(p => p.hooks?.onError),
  ].filter((fn): fn is (event: AuthErrorEvent) => void | Promise<void> => typeof fn === 'function');

  const onHookError = baseHooks?.onHookError;

  if (successHandlers.length === 0 && errorHandlers.length === 0 && !onHookError) {
    return undefined;
  }

  return {
    ...(onHookError && { onHookError }),
    ...(successHandlers.length > 0 && {
      onSuccess: async (event: AuthEvent) => {
        for (const handler of successHandlers) {
          try {
            await handler(event);
          } catch (err) {
            reportHookError(onHookError, 'onSuccess', event.event, err);
          }
        }
      },
    }),
    ...(errorHandlers.length > 0 && {
      onError: async (event: AuthErrorEvent) => {
        for (const handler of errorHandlers) {
          try {
            await handler(event);
          } catch (err) {
            reportHookError(onHookError, 'onError', event.event, err);
          }
        }
      },
    }),
  };
}

function resolveWebAuthn(
  webauthn: AuthConfig['webauthn'],
  appUrlInfo: { base: string; parsed: URL } | null
): ResolvedWebAuthnConfig | undefined {
  if (!webauthn) return undefined;

  if (webauthn === true) {
    if (!appUrlInfo) {
      return { rpName: '', rpID: '', origin: '' };
    }
    return {
      rpName: appUrlInfo.parsed.hostname,
      rpID: appUrlInfo.parsed.hostname,
      origin: appUrlInfo.parsed.origin,
    };
  }

  return {
    rpName: webauthn.rpName ?? appUrlInfo?.parsed.hostname ?? '',
    rpID: webauthn.rpID ?? appUrlInfo?.parsed.hostname ?? '',
    origin: webauthn.origin ?? appUrlInfo?.parsed.origin ?? '',
  };
}

/**
 * Resolves developer-friendly defaults (`appUrl`, `basePath`, `AUTH_SECRET` env fallback,
 * `webauthn: true`, CSRF allowedOrigins, and composed plugin lifecycle hooks) into a
 * normalized `ResolvedAuthConfig` without mutating the caller's object.
 */
export function resolveAuthConfig(config: AuthConfig): ResolvedAuthConfig {
  if (config && typeof config === 'object' && resolvedConfigs.has(config)) {
    return config as ResolvedAuthConfig;
  }

  const plugins = config.plugins ? [...config.plugins] : [];
  const basePath = normalizeBasePath(config.basePath);
  const appUrlInfo = normalizeAppUrl(config.appUrl);

  const secret = config.secret !== undefined ? config.secret : resolveEnvSecret();

  const verifyEmailUrl =
    config.verifyEmailUrl ?? (appUrlInfo ? `${appUrlInfo.base}/verify-email` : undefined);
  const resetPasswordUrl =
    config.resetPasswordUrl ?? (appUrlInfo ? `${appUrlInfo.base}/reset-password` : undefined);
  const magicLinkUrl =
    config.magicLinkUrl ?? (appUrlInfo ? `${appUrlInfo.base}${basePath}/magic-link/verify` : undefined);

  const allowedOrigins = new Set<string>(config.csrf?.allowedOrigins ?? []);
  if (appUrlInfo) {
    allowedOrigins.add(appUrlInfo.parsed.origin);
  }

  const csrf =
    config.csrf || allowedOrigins.size > 0
      ? {
          ...config.csrf,
          ...(allowedOrigins.size > 0 && { allowedOrigins: Array.from(allowedOrigins) }),
        }
      : undefined;

  const resolved: ResolvedAuthConfig = {
    ...config,
    secret,
    basePath,
    plugins,
    verifyEmailUrl,
    resetPasswordUrl,
    magicLinkUrl,
    webauthn: resolveWebAuthn(config.webauthn, appUrlInfo),
    csrf,
    hooks: composeHooks(config.hooks, plugins),
  };

  resolvedConfigs.add(resolved);
  return resolved;
}
