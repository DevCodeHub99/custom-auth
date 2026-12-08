import { resolveAuthConfig } from '../config';
import { AuthError, MissingConfigError } from '../errors';
import { AuthConfig, ResolvedAuthConfig } from '../interfaces';

export type AuthDiagnosticSeverity = 'error' | 'warning' | 'info';

export interface AuthDiagnosticIssue {
  code: string;
  severity: AuthDiagnosticSeverity;
  field: string;
  message: string;
}

export interface AuthDiagnosticReport {
  ok: boolean;
  valid: boolean;
  errors: AuthDiagnosticIssue[];
  warnings: AuthDiagnosticIssue[];
  info: AuthDiagnosticIssue[];
  issues: AuthDiagnosticIssue[];
}

export const KNOWN_WEAK_SECRETS = new Set([
  'secret',
  'changeme',
  'change-me',
  'super-secret',
  'super-secret-express',
  'dev-secret',
  'test-secret',
  'your-secret-key',
  'dev-only-insecure-secret-change-in-production',
]);

function isValidHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Validates `AuthConfig` and returns a structured diagnostic report of errors,
 * security warnings, and informational recommendations (used by `auth.doctor()`).
 */
export function validateAuthConfig(rawConfig: AuthConfig): AuthDiagnosticReport {
  const config: ResolvedAuthConfig = resolveAuthConfig(rawConfig);
  const issues: AuthDiagnosticIssue[] = [];
  const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';

  if (rawConfig?.appUrl && !isValidHttpUrl(rawConfig.appUrl)) {
    issues.push({
      code: 'INVALID_APP_URL',
      severity: 'error',
      field: 'appUrl',
      message: '`appUrl` must be a valid http:// or https:// URL.',
    });
  }

  if (!config || !config.secret) {
    issues.push({
      code: 'MISSING_SECRET',
      severity: 'error',
      field: 'secret',
      message: 'Missing `secret`. Provide a high-entropy secret string of at least 32 characters.',
    });
  } else {
    if (config.secret.length < 32) {
      issues.push({
        code: isProd ? 'WEAK_SECRET_PRODUCTION' : 'WEAK_SECRET',
        severity: isProd ? 'error' : 'warning',
        field: 'secret',
        message: 'Secret must be at least 32 characters in production.',
      });
    }
    if (KNOWN_WEAK_SECRETS.has(config.secret.toLowerCase())) {
      issues.push({
        code: 'PLACEHOLDER_SECRET',
        severity: isProd ? 'error' : 'warning',
        field: 'secret',
        message: 'Secret matches a common placeholder value; generate a unique random secret.',
      });
    }
  }

  if (!config?.adapter) {
    issues.push({
      code: 'MISSING_ADAPTER',
      severity: 'warning',
      field: 'adapter',
      message:
        'No `adapter` configured. Database-backed auth flows will fail; use `MemoryAdapter` for dev or Prisma/Drizzle/Mongoose for production.',
    });
  } else {
    const missingOptional: string[] = [];
    if (!config.adapter.createVerificationToken) missingOptional.push('createVerificationToken');
    if (!config.adapter.createSession) missingOptional.push('createSession');
    if (!config.adapter.deleteSession) missingOptional.push('deleteSession');
    if (missingOptional.length > 0) {
      issues.push({
        code: 'PARTIAL_ADAPTER',
        severity: 'info',
        field: 'adapter',
        message: `Adapter omits optional methods (${missingOptional.join(', ')}); related features or revocation will be limited.`,
      });
    }
  }

  if ((config?.emailVerification || (config?.requireVerifiedEmail && config?.emailAdapter)) && !config.verifyEmailUrl) {
    issues.push({
      code: 'MISSING_VERIFY_EMAIL_URL',
      severity: 'error',
      field: 'verifyEmailUrl',
      message: '`verifyEmailUrl` is required when `emailVerification` or `requireVerifiedEmail` with `emailAdapter` is enabled.',
    });
  }

  if (config?.requireVerifiedEmail && !config.emailVerification) {
    issues.push({
      code: 'REQUIRE_VERIFIED_WITHOUT_VERIFICATION_FLOW',
      severity: 'warning',
      field: 'requireVerifiedEmail',
      message:
        '`requireVerifiedEmail` is true while `emailVerification` is disabled; users will not receive verification emails on signup.',
    });
  }

  if ((config?.emailVerification || config?.requireVerifiedEmail) && !config.emailAdapter) {
    issues.push({
      code: 'MISSING_EMAIL_ADAPTER',
      severity: 'warning',
      field: 'emailAdapter',
      message:
        'Email verification is enabled without an `emailAdapter`. Use `ConsoleEmailAdapter` for local dev.',
    });
  } else if (!config?.emailAdapter) {
    issues.push({
      code: 'NO_EMAIL_ADAPTER',
      severity: 'info',
      field: 'emailAdapter',
      message:
        'No `emailAdapter` configured; verification, magic-link, OTP, and password-reset emails cannot be sent.',
    });
  }

  if (config?.verifyEmailUrl && !isValidHttpUrl(config.verifyEmailUrl)) {
    issues.push({
      code: 'INVALID_VERIFY_EMAIL_URL',
      severity: 'error',
      field: 'verifyEmailUrl',
      message: '`verifyEmailUrl` must be a valid http:// or https:// URL.',
    });
  }

  if (config?.resetPasswordUrl && !isValidHttpUrl(config.resetPasswordUrl)) {
    issues.push({
      code: 'INVALID_RESET_PASSWORD_URL',
      severity: 'error',
      field: 'resetPasswordUrl',
      message: '`resetPasswordUrl` must be a valid http:// or https:// URL.',
    });
  }

  if (config?.magicLinkUrl && !isValidHttpUrl(config.magicLinkUrl)) {
    issues.push({
      code: 'INVALID_MAGIC_LINK_URL',
      severity: 'error',
      field: 'magicLinkUrl',
      message: '`magicLinkUrl` must be a valid http:// or https:// URL.',
    });
  }

  if (config?.cookies?.sameSite?.toLowerCase() === 'none' && config.cookies.secure === false) {
    issues.push({
      code: 'SAMESITE_NONE_WITHOUT_SECURE',
      severity: 'error',
      field: 'cookies',
      message: '`cookies.sameSite: "None"` requires `cookies.secure: true`.',
    });
  }

  if (isProd && config?.cookies?.secure === false) {
    issues.push({
      code: 'INSECURE_COOKIE_IN_PRODUCTION',
      severity: 'warning',
      field: 'cookies.secure',
      message: '`cookies.secure` is explicitly false in production.',
    });
  }

  if (!config?.cookies?.omitTokenInResponse) {
    issues.push({
      code: 'TOKEN_EXPOSED_IN_JSON',
      severity: 'info',
      field: 'cookies.omitTokenInResponse',
      message:
        'Set `cookies.omitTokenInResponse: true` when using cookie-only clients to keep raw JWTs out of JSON response bodies.',
    });
  }

  if (config?.csrf?.disabled) {
    issues.push({
      code: 'CSRF_DISABLED',
      severity: 'warning',
      field: 'csrf.disabled',
      message: 'CSRF protection is disabled; not recommended for browser cookie authentication.',
    });
  }

  if (!config?.rateLimiter) {
    issues.push({
      code: 'NO_RATE_LIMITER',
      severity: 'warning',
      field: 'rateLimiter',
      message: 'No `rateLimiter` configured; authentication endpoints are unprotected against brute-force attacks.',
    });
  } else if (config.rateLimit?.trustProxy === false && !config.rateLimit?.getClientIp) {
    issues.push({
      code: 'RATE_LIMIT_NO_IP_EXTRACTOR',
      severity: 'warning',
      field: 'rateLimit',
      message:
        '`rateLimiter` is active with `rateLimit.trustProxy: false` and no custom `getClientIp`; on Edge/Next.js runtimes without a socket IP, requests fall back to a shared "unknown" bucket.',
    });
  } else if (!config.rateLimit?.trustProxy && !config.rateLimit?.getClientIp) {
    issues.push({
      code: 'RATE_LIMIT_DEFAULT_IP_EXTRACTOR',
      severity: 'info',
      field: 'rateLimit',
      message:
        '`rateLimiter` uses socket remote IP when available (`toNodeHandler`/`toExpressHandler`); configure `rateLimit.trustProxy` or `getClientIp` behind a reverse proxy or on Edge runtimes.',
    });
  }

  if (config?.providers?.length) {
    const seenIds = new Set<string>();
    for (const provider of config.providers) {
      if (seenIds.has(provider.id)) {
        issues.push({
          code: 'DUPLICATE_PROVIDER_ID',
          severity: 'warning',
          field: 'providers',
          message: `Duplicate provider id "${provider.id}" configured.`,
        });
      }
      seenIds.add(provider.id);

      const isOAuthLike = provider.type === 'oauth' || provider.id === 'google' || provider.id === 'github';
      const supportsPkce = Boolean((provider as { supportsPkce?: boolean }).supportsPkce);
      const requiresSecret = !supportsPkce;
      if (isOAuthLike && (!provider.clientId || (requiresSecret && !provider.clientSecret))) {
        issues.push({
          code: 'INVALID_OAUTH_PROVIDER',
          severity: 'error',
          field: `providers.${provider.id}`,
          message: requiresSecret
            ? `OAuth provider "${provider.id}" requires both \`clientId\` and \`clientSecret\`.`
            : `OAuth provider "${provider.id}" requires \`clientId\`.`,
        });
      }
    }
  }

  if (config?.webauthn) {
    if (!config.webauthn.rpName || !config.webauthn.rpID || !config.webauthn.origin) {
      issues.push({
        code: 'INVALID_WEBAUTHN_CONFIG',
        severity: 'error',
        field: 'webauthn',
        message: '`webauthn` requires `rpName`, `rpID`, and `origin`.',
      });
    } else if (!isValidHttpUrl(config.webauthn.origin)) {
      issues.push({
        code: 'INVALID_WEBAUTHN_ORIGIN',
        severity: 'error',
        field: 'webauthn.origin',
        message: '`webauthn.origin` must be a valid http:// or https:// URL.',
      });
    } else if (isProd && !config.webauthn.origin.startsWith('https://')) {
      issues.push({
        code: 'WEBAUTHN_NON_HTTPS_ORIGIN',
        severity: 'warning',
        field: 'webauthn.origin',
        message: '`webauthn.origin` should use https:// in production.',
      });
    }
  }

  if (config.plugins.length > 0) {
    for (const plugin of config.plugins) {
      if (typeof plugin.doctor === 'function') {
        const pluginIssues = plugin.doctor(config);
        if (Array.isArray(pluginIssues)) {
          issues.push(...pluginIssues);
        }
      }
    }
  }

  const errors = issues.filter(i => i.severity === 'error');
  const warnings = issues.filter(i => i.severity === 'warning');
  const info = issues.filter(i => i.severity === 'info');
  const ok = errors.length === 0;

  return {
    ok,
    valid: ok,
    errors,
    warnings,
    info,
    issues,
  };
}

/**
 * Enforces mandatory startup configuration invariants for `CustomAuth`.
 * Throws `MissingConfigError` on fatal configuration issues.
 */
export function assertValidAuthConfig(rawConfig: AuthConfig): ResolvedAuthConfig {
  const config = resolveAuthConfig(rawConfig);
  if (!config.secret) {
    throw new MissingConfigError('secret');
  }
  const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
  if (isProd && config.secret.length < 32) {
    throw new MissingConfigError('secret (must be at least 32 characters in production)');
  }
  if (isProd && KNOWN_WEAK_SECRETS.has(config.secret.toLowerCase())) {
    throw new MissingConfigError('secret (placeholder secret cannot be used in production)');
  }
  if (config.cookies?.sameSite?.toLowerCase() === 'none' && config.cookies.secure === false) {
    throw new AuthError('`cookies.sameSite: "None"` requires `cookies.secure: true`.', 'MISSING_CONFIG', 500);
  }
  if ((config.emailVerification || (config.requireVerifiedEmail && config.emailAdapter)) && !config.verifyEmailUrl) {
    throw new MissingConfigError(
      'verifyEmailUrl (required when emailVerification or requireVerifiedEmail with emailAdapter is enabled)'
    );
  }
  return config;
}
