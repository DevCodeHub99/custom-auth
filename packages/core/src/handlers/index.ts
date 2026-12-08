import { ConsoleEmailAdapter, MemoryAdapter } from '../adapters';
import {
  assertValidAuthConfig,
  AuthDiagnosticReport,
  KNOWN_WEAK_SECRETS,
  validateAuthConfig,
} from '../diagnostics';
import { AuthError, MissingConfigError } from '../errors';
import { AuthFlows } from '../flows';
import {
  AuthConfig,
  AuthenticatedSession,
  AuthPluginContext,
  AuthPluginRouteHandler,
  ResolvedAuthConfig,
} from '../interfaces';
import { normalizeProviders } from '../providers';
import { RateLimiter } from '../security/rate-limit';
import { SessionManager } from '../session';
import {
  errorResponse,
  extractToken,
  HandlerContext,
  json,
  resolveUserFromPayload,
  sanitizeUser,
  verifyCsrf,
} from './http';
import {
  handleDeleteAccount,
  handleExportAccount,
  handleForgotPassword,
  handleLogin,
  handleLogout,
  handlePasswordUpdate,
  handleProfileUpdate,
  handleRefresh,
  handleRegister,
  handleResetPassword,
  handleSession,
  handleVerifyEmail,
} from './routes-credentials';
import {
  handleMfaDisable,
  handleMfaEnable,
  handleMfaSetup,
  handleMfaVerify,
  handleWebAuthnLoginOptions,
  handleWebAuthnLoginVerify,
  handleWebAuthnRegisterOptions,
  handleWebAuthnRegisterVerify,
} from './routes-mfa-webauthn';
import {
  handleMagicLink,
  handleMagicLinkVerify,
  handleOAuthCallback,
  handleOAuthRedirect,
  handleOtpRequest,
  handleOtpVerify,
} from './routes-passwordless';

export { toExpressHandler, toNodeHandler } from './node';
export type {
  AuthRequestHandler,
  ExpressNextFunction,
  NodeIncomingMessageLike,
  NodeServerResponseLike,
} from './node';

type BuiltinRouteHandler = (ctx: HandlerContext, req: Request) => Promise<Response>;

interface DynamicRouteEntry {
  method: string;
  regex: RegExp;
  paramNames: string[];
  handler: AuthPluginRouteHandler;
}

const CSRF_PROTECTED_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const BUILTIN_STATIC_ROUTES: Record<string, BuiltinRouteHandler> = {
  'POST /register': handleRegister,
  'POST /login': handleLogin,
  'POST /logout': handleLogout,
  'POST /refresh': handleRefresh,
  'POST /magic-link': handleMagicLink,
  'POST /mfa/verify': handleMfaVerify,
  'POST /mfa/setup': handleMfaSetup,
  'POST /mfa/enable': handleMfaEnable,
  'POST /mfa/disable': handleMfaDisable,
  'POST /forgot-password': handleForgotPassword,
  'POST /reset-password': handleResetPassword,
  'POST /password/update': handlePasswordUpdate,
  'POST /profile/update': handleProfileUpdate,
  'POST /otp': handleOtpRequest,
  'POST /otp/verify': handleOtpVerify,
  'POST /webauthn/register/options': handleWebAuthnRegisterOptions,
  'POST /webauthn/register/verify': handleWebAuthnRegisterVerify,
  'POST /webauthn/login/options': handleWebAuthnLoginOptions,
  'POST /webauthn/login/verify': handleWebAuthnLoginVerify,
  'GET /session': handleSession,
  'GET /magic-link/verify': handleMagicLinkVerify,
  'GET /verify-email': handleVerifyEmail,
  'GET /account/export': handleExportAccount,
  'DELETE /account': handleDeleteAccount,
};

function decodePathParam(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new AuthError('Malformed URL path parameter.', 'UNKNOWN', 400);
  }
}

function normalizeRouteKey(rawKey: string): { method: string; path: string } {
  const spaceIdx = rawKey.trim().indexOf(' ');
  if (spaceIdx === -1) {
    throw new Error(`Invalid plugin route key "${rawKey}". Expected "METHOD /path".`);
  }
  const method = rawKey.slice(0, spaceIdx).trim().toUpperCase();
  const rawPath = rawKey.slice(spaceIdx + 1).trim();
  const path = (rawPath.startsWith('/') ? rawPath : `/${rawPath}`).replace(/\/+$/, '') || '/';
  return { method, path };
}

function compileDynamicRoute(method: string, pathPattern: string, handler: AuthPluginRouteHandler): DynamicRouteEntry {
  const paramNames: string[] = [];
  const regexBody = pathPattern
    .split('/')
    .map(segment => {
      if (segment.startsWith(':') && segment.length > 1) {
        paramNames.push(segment.slice(1));
        return '([^/]+)';
      }
      return segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    })
    .join('/');

  return {
    method,
    regex: new RegExp(`^${regexBody}$`),
    paramNames,
    handler,
  };
}

function extractRelativePath(pathname: string, basePath: string): string {
  const cleanPath = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (cleanPath === basePath) return '/';
  if (cleanPath.startsWith(`${basePath}/`)) {
    return cleanPath.slice(basePath.length);
  }
  return cleanPath;
}

export class CustomAuth {
  private resolvedConfig: ResolvedAuthConfig;
  private flows: AuthFlows;
  private sessionManager: SessionManager;
  private ctx: HandlerContext;
  private pluginCtx: AuthPluginContext;
  private pluginStaticRoutes = new Map<string, AuthPluginRouteHandler>();
  private pluginDynamicRoutes: DynamicRouteEntry[] = [];
  private initPromise: Promise<void> | null = null;

  constructor(config: AuthConfig) {
    this.resolvedConfig = assertValidAuthConfig(config);
    this.sessionManager = new SessionManager(this.resolvedConfig);
    const providers = normalizeProviders(this.resolvedConfig.providers) ?? [];
    this.flows = new AuthFlows(this.resolvedConfig, {
      sessionManager: this.sessionManager,
      providers,
    });
    this.ctx = {
      config: this.resolvedConfig,
      flows: this.flows,
      sessionManager: this.sessionManager,
      providers,
    };
    this.pluginCtx = this.buildPluginContext();
    this.registerPlugins();
  }

  private buildPluginContext(): AuthPluginContext {
    const getAuthenticatedSession = async (req: Request): Promise<AuthenticatedSession | null> => {
      const token = extractToken(req);
      if (!token) return null;

      const payload = await this.sessionManager.verifyToken(token);
      if (!payload || !payload.sub) return null;

      const user = await resolveUserFromPayload(
        this.resolvedConfig.adapter,
        payload as Record<string, unknown>
      );
      if (!user) return null;

      return {
        userId: user.id,
        user: sanitizeUser(user),
        jti: typeof payload.jti === 'string' ? payload.jti : undefined,
        payload: payload as Record<string, unknown>,
      };
    };

    const requireAuth = async (req: Request): Promise<AuthenticatedSession> => {
      const session = await getAuthenticatedSession(req);
      if (!session) {
        throw new AuthError('Authentication required.', 'TOKEN_INVALID', 401);
      }
      return session;
    };

    return {
      config: this.resolvedConfig,
      providers: this.ctx.providers,
      createSessionToken: user => this.sessionManager.createSessionToken(user),
      verifyToken: token => this.sessionManager.verifyToken(token),
      getAuthenticatedSession,
      requireAuth,
    };
  }

  private registerPlugins(): void {
    for (const plugin of this.resolvedConfig.plugins) {
      if (!plugin.routes) continue;
      for (const [rawKey, handler] of Object.entries(plugin.routes)) {
        const { method, path } = normalizeRouteKey(rawKey);
        if (path.includes('/:')) {
          this.pluginDynamicRoutes.push(compileDynamicRoute(method, path, handler));
        } else {
          this.pluginStaticRoutes.set(`${method} ${path}`, handler);
        }
      }
    }
  }

  private async ensureInitialized(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = (async () => {
        for (const plugin of this.resolvedConfig.plugins) {
          if (typeof plugin.onInit === 'function') {
            await plugin.onInit(this.pluginCtx);
          }
        }
      })().catch(err => {
        this.initPromise = null;
        throw err;
      });
    }
    return this.initPromise;
  }

  /**
   * Inspects the current `AuthConfig` (and registered plugins) and returns a
   * structured diagnostic report of configuration errors, security warnings, and recommendations.
   */
  doctor(): AuthDiagnosticReport {
    return validateAuthConfig(this.resolvedConfig);
  }

  async handleRequest(req: Request): Promise<Response> {
    try {
      await this.ensureInitialized();

      const url = new URL(req.url);
      const method = req.method.toUpperCase();

      if (CSRF_PROTECTED_METHODS.has(method)) {
        const csrfValid = verifyCsrf(this.resolvedConfig, req);
        if (!csrfValid) {
          return json(
            { error: 'CSRF validation failed. Missing or mismatched origin / custom headers.' },
            403
          );
        }
      }

      const relativePath = extractRelativePath(url.pathname, this.resolvedConfig.basePath);

      // 1. Plugin exact routes (checked under basePath-stripped path first)
      const pluginStatic = this.pluginStaticRoutes.get(`${method} ${relativePath}`);
      if (pluginStatic) {
        return await pluginStatic(this.pluginCtx, req, {});
      }

      // 2. Plugin dynamic routes (e.g. DELETE /sessions/:id)
      for (const route of this.pluginDynamicRoutes) {
        if (route.method !== method) continue;
        const match = relativePath.match(route.regex);
        if (match) {
          const params: Record<string, string> = {};
          route.paramNames.forEach((name, idx) => {
            params[name] = decodePathParam(match[idx + 1] ?? '');
          });
          return await route.handler(this.pluginCtx, req, params);
        }
      }

      // 3. Built-in static routes (supports both basePath-relative and arbitrary mount suffixes)
      const exactKey = `${method} ${relativePath}`;
      const directBuiltin = BUILTIN_STATIC_ROUTES[exactKey];
      if (directBuiltin) {
        return await directBuiltin(this.ctx, req);
      }

      for (const [key, handler] of Object.entries(BUILTIN_STATIC_ROUTES)) {
        const [routeMethod, routePath] = key.split(' ');
        if (method === routeMethod && url.pathname.endsWith(routePath)) {
          return await handler(this.ctx, req);
        }
      }

      // 4. Built-in OAuth dynamic routes
      if (method === 'GET') {
        const oauthMatch = url.pathname.match(/\/oauth\/([^/]+)$/);
        if (oauthMatch) return await handleOAuthRedirect(this.ctx, req, decodePathParam(oauthMatch[1]));

        const callbackMatch = url.pathname.match(/\/callback\/([^/]+)$/);
        if (callbackMatch) {
          return await handleOAuthCallback(this.ctx, req, decodePathParam(callbackMatch[1]));
        }
      }

      return json({ error: 'Not found' }, 404);
    } catch (err) {
      return errorResponse(err);
    }
  }
}

export function createAuth(config: AuthConfig): CustomAuth {
  return new CustomAuth(config);
}

/**
 * Zero-config local development factory using `MemoryAdapter` and `ConsoleEmailAdapter`.
 */
export function createDevAuth(overrides: Partial<AuthConfig> = {}): CustomAuth {
  const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
  if (isProd) {
    throw new MissingConfigError(
      'createDevAuth() cannot be used in production (NODE_ENV=production). Use createProductionAuth() instead.'
    );
  }
  const envSecret = typeof process !== 'undefined' ? process.env?.AUTH_SECRET : undefined;
  const cleanOverrides = Object.fromEntries(
    Object.entries(overrides).filter(([, value]) => value !== undefined)
  ) as Partial<AuthConfig>;

  return new CustomAuth({
    secret: envSecret || 'dev-only-insecure-secret-change-in-production',
    appUrl: 'http://localhost:3000',
    adapter: new MemoryAdapter(),
    emailAdapter: new ConsoleEmailAdapter(),
    ...cleanOverrides,
  });
}

/**
 * Production-hardened factory enforcing a 32+ character `secret`, a persistent `adapter`,
 * `requireVerifiedEmail: true`, `omitTokenInResponse: true`, and rate limiting by default.
 */
export function createProductionAuth(config: AuthConfig): CustomAuth {
  const resolvedSecret =
    config.secret !== undefined
      ? config.secret
      : typeof process !== 'undefined'
        ? process.env?.AUTH_SECRET ?? ''
        : '';

  if (!resolvedSecret || resolvedSecret.length < 32) {
    throw new MissingConfigError('secret (must be at least 32 characters in production)');
  }
  if (KNOWN_WEAK_SECRETS.has(resolvedSecret.toLowerCase())) {
    throw new MissingConfigError('secret (placeholder secret cannot be used in production)');
  }
  if (!config.adapter || (config.adapter instanceof MemoryAdapter && !config.adapter.allowInProduction)) {
    throw new MissingConfigError('adapter (a persistent DatabaseAdapter is required in production)');
  }
  if (config.emailAdapter instanceof ConsoleEmailAdapter && !config.emailAdapter.allowInProduction) {
    throw new MissingConfigError(
      'emailAdapter (ConsoleEmailAdapter cannot be used in production unless allowInProduction: true is set)'
    );
  }

  return new CustomAuth({
    requireVerifiedEmail: true,
    rateLimiter: config.rateLimiter ?? new RateLimiter(),
    ...config,
    secret: resolvedSecret,
    cookies: {
      httpOnly: true,
      sameSite: 'Lax',
      omitTokenInResponse: true,
      ...config.cookies,
    },
  });
}
