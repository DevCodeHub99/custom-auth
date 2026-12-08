/**
 * @custom-auth/nextjs
 *
 * Edge-compatible helpers for Next.js App Router and Pages Router.
 * Zero Node.js dependencies — uses only Web APIs (fetch, crypto, Headers).
 *
 * Usage:
 *
 *   // app/api/auth/[...auth]/route.ts
 *   import { auth } from '@/lib/auth';
 *   export const GET  = (req: Request) => auth.handleRequest(req);
 *   export const POST = (req: Request) => auth.handleRequest(req);
 *
 *   // Middleware (middleware.ts)
 *   import { withAuth } from '@custom-auth/nextjs';
 *   export default withAuth({ apiBaseUrl: '/api/auth' });
 *
 *   // Server Component / Route Handler
 *   import { getServerSession } from '@custom-auth/nextjs';
 *   const session = await getServerSession(request);
 */

import { jwtVerify, type JWTPayload } from 'jose';

// ── Types ─────────────────────────────────────────────────────────────────

export interface NextAuthUser {
  id: string;
  email: string;
  role: string;
  name?: string;
}

export interface NextAuthSession {
  user: NextAuthUser;
  jti?: string;
  iat?: number;
  exp?: number;
}

export interface GetServerSessionOptions {
  /** JWT secret — must match the one passed to createAuth(). */
  secret: string;
  /** Cookie name. Default: 'auth-token'. */
  cookieName?: string;
  /**
   * Optional callback to verify session validity (e.g. check `jti` in DB/Redis
   * for immediate revocation on Edge/Server routes). Return `false` to reject.
   */
  verifySession?: (session: NextAuthSession, request: Request) => Promise<boolean>;
}

export interface WithAuthOptions {
  /** API base URL — used to redirect unauthenticated requests. */
  loginUrl?: string;
  /** Return 401 JSON instead of redirecting. Useful for API routes. */
  returnUnauthorized?: boolean;
  /** Paths to protect (supports exact prefixes, trailing `/*`, and `:path*` patterns). Default: all non-public paths. */
  matcher?: string[];
  /** Paths to always allow (e.g. /api/auth, /login). */
  publicPaths?: string[];
  /** JWT secret for verifying the token in middleware (edge-compatible). */
  secret: string;
  /** Cookie name. Default: 'auth-token'. */
  cookieName?: string;
  /**
   * Optional callback to verify session validity (e.g. check `jti` in DB/Redis
   * for immediate revocation on Edge middleware). Return `false` to reject.
   */
  verifySession?: (session: NextAuthSession, request: Request) => Promise<boolean>;
}

// ── getServerSession ──────────────────────────────────────────────────────

/**
 * Extract and verify the auth session from an incoming Request.
 * Works in Server Components, Route Handlers, and Middleware.
 *
 * @example
 * // Route Handler
 * export async function GET(request: Request) {
 *   const session = await getServerSession(request, { secret: process.env.AUTH_SECRET! });
 *   if (!session) return new Response('Unauthorized', { status: 401 });
 *   return Response.json({ user: session.user });
 * }
 */
export async function getServerSession(
  request: Request,
  options: GetServerSessionOptions
): Promise<NextAuthSession | null> {
  return verifyRequestSession(request, options);
}

// ── withAuth middleware ───────────────────────────────────────────────────

/**
 * Next.js middleware that protects routes by verifying the auth token.
 *
 * @example
 * // middleware.ts
 * import { withAuth } from '@custom-auth/nextjs';
 *
 * export default withAuth({
 *   secret: process.env.AUTH_SECRET!,
 *   loginUrl: '/login',
 *   publicPaths: ['/login', '/register', '/api/auth'],
 * });
 *
 * export const config = {
 *   matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
 * };
 */
export function withAuth(options: WithAuthOptions) {
  const {
    secret,
    loginUrl = '/login',
    returnUnauthorized = false,
    matcher,
    publicPaths = ['/login', '/register', '/api/auth'],
    cookieName = 'auth-token',
    verifySession,
  } = options;

  return async function middleware(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // If matcher is provided and non-empty, skip auth checks for unmatched paths
    if (matcher && matcher.length > 0 && !isMatchedPath(url.pathname, matcher)) {
      return nextResponse();
    }

    // Allow public paths (exact or segment-prefix match)
    if (isPublicPath(url.pathname, publicPaths)) {
      return nextResponse();
    }

    const session = await verifyRequestSession(request, {
      secret,
      cookieName,
      verifySession,
    });
    if (!session) {
      return unauthorized(url, loginUrl, returnUnauthorized);
    }

    return nextResponse();
  };
}

// ── requireSession helper ─────────────────────────────────────────────────

/**
 * Use in Route Handlers or Server Actions.
 * Throws a Response (401) if the session is invalid — catch in your handler.
 *
 * @example
 * export async function GET(request: Request) {
 *   const session = await requireSession(request, { secret: process.env.AUTH_SECRET! });
 *   // session is guaranteed to be non-null here
 * }
 */
export async function requireSession(
  request: Request,
  options: GetServerSessionOptions
): Promise<NextAuthSession> {
  const session = await getServerSession(request, options);
  if (!session) {
    throw new Response(JSON.stringify({ error: 'Unauthorized' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });
  }
  return session;
}

// ── withRole helper ───────────────────────────────────────────────────────

/**
 * Like requireSession but also checks the user's role.
 *
 * @example
 * const session = await withRole(request, 'admin', { secret: process.env.AUTH_SECRET! });
 */
export async function withRole(
  request: Request,
  role: string | string[],
  options: GetServerSessionOptions
): Promise<NextAuthSession> {
  const session = await requireSession(request, options);
  const roles = Array.isArray(role) ? role : [role];
  if (!roles.includes(session.user.role)) {
    throw new Response(JSON.stringify({ error: 'Forbidden' }), {
      status: 403,
      headers: { 'Content-Type': 'application/json' },
    });
  }
  return session;
}

// ── internal helpers ──────────────────────────────────────────────────────

async function verifyRequestSession(
  request: Request,
  options: GetServerSessionOptions
): Promise<NextAuthSession | null> {
  const { secret, cookieName = 'auth-token', verifySession } = options;
  if (!secret) return null;

  const token = extractTokenFromRequest(request, cookieName);
  if (!token) return null;

  try {
    const key = new TextEncoder().encode(secret);
    const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'] });
    const session = payloadToSession(payload);
    if (!session) return null;

    if (verifySession) {
      const isValid = await verifySession(session, request);
      if (!isValid) return null;
    }

    return session;
  } catch {
    return null;
  }
}

function splitPathSegments(pathname: string): string[] {
  const trimmed = pathname.replace(/^\/+|\/+$/g, '');
  return trimmed === '' ? [] : trimmed.split('/');
}

function matchesMatcherPattern(pathname: string, rawPattern: string): boolean {
  const pattern = rawPattern.trim();
  if (!pattern) return false;

  if (pattern === '/*' || /^\/:[A-Za-z0-9_]+\*$/.test(pattern)) {
    return true;
  }

  if (pattern.endsWith('/*')) {
    const base = pattern.slice(0, -2) || '/';
    if (base === '/') return true;
    return pathname === base || pathname.startsWith(`${base}/`);
  }

  const trailingParamWildcard = /\/:[A-Za-z0-9_]+\*$/.exec(pattern);
  if (trailingParamWildcard) {
    const base = pattern.slice(0, trailingParamWildcard.index) || '/';
    if (base === '/') return true;
    return pathname === base || pathname.startsWith(`${base}/`);
  }

  const hasDynamicSegments =
    pattern.includes('*') || /\/:[A-Za-z0-9_]+/.test(pattern);

  if (!hasDynamicSegments) {
    if (pathname === pattern) return true;
    const prefix = pattern.endsWith('/') ? pattern : `${pattern}/`;
    return pattern !== '/' && pathname.startsWith(prefix);
  }

  const patternSegments = splitPathSegments(pattern);
  const pathSegments = splitPathSegments(pathname);

  for (let i = 0; i < patternSegments.length; i += 1) {
    const segment = patternSegments[i];
    if (segment === '*' || /^:[A-Za-z0-9_]+\*$/.test(segment)) {
      if (i === patternSegments.length - 1) return true;
      if (i >= pathSegments.length || pathSegments[i] === '') return false;
      continue;
    }
    if (i >= pathSegments.length) return false;
    if (/^:[A-Za-z0-9_]+$/.test(segment)) {
      if (pathSegments[i] === '') return false;
      continue;
    }
    if (segment !== pathSegments[i]) return false;
  }

  return pathSegments.length === patternSegments.length;
}

function isMatchedPath(pathname: string, matcher: string[]): boolean {
  return matcher.some((pattern) => matchesMatcherPattern(pathname, pattern));
}

function isPublicPath(pathname: string, publicPaths: string[]): boolean {
  return publicPaths.some((p) => {
    if (pathname === p) return true;
    const prefix = p.endsWith('/') ? p : `${p}/`;
    return p !== '/' && pathname.startsWith(prefix);
  });
}

function extractTokenFromRequest(request: Request, cookieName: string): string | null {
  // 1. Cookie
  const cookieHeader = request.headers.get('cookie') || '';
  if (cookieHeader) {
    const escapedName = cookieName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(?:^|;\\s*)${escapedName}=([^;]+)`);
    const match = cookieHeader.match(re);
    if (match) {
      const rawValue = match[1].trim();
      try {
        return decodeURIComponent(rawValue);
      } catch {
        return rawValue;
      }
    }
  }

  // 2. Authorization: Bearer <token>
  const auth = request.headers.get('authorization') || '';
  if (auth.startsWith('Bearer ')) {
    const bearer = auth.slice(7).trim();
    return bearer || null;
  }

  return null;
}

function payloadToSession(payload: JWTPayload): NextAuthSession | null {
  if (typeof payload.sub !== 'string' || !payload.sub) {
    return null;
  }
  const email = typeof payload['email'] === 'string' ? payload['email'] : '';
  const role = typeof payload['role'] === 'string' ? payload['role'] : 'user';
  const name = typeof payload['name'] === 'string' ? payload['name'] : undefined;

  return {
    user: {
      id: payload.sub,
      email,
      role,
      ...(name !== undefined ? { name } : {}),
    },
    jti: payload.jti,
    iat: payload.iat,
    exp: payload.exp,
  };
}

/**
 * Pass-through: continue to next middleware / handler.
 * In Next.js edge middleware, returning NextResponse.next() means continue.
 * We return a special marker Response that Next.js treats as "continue".
 */
function nextResponse(): Response {
  // When used as Next.js middleware, the framework checks response.headers
  // for x-middleware-next. Setting it to '1' tells Next.js to proceed.
  return new Response(null, {
    status: 200,
    headers: {
      'x-middleware-next': '1',
    },
  });
}

const DEFAULT_LOGIN_PATH = '/login';
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;

function hasUnsafeRedirectChars(value: string): boolean {
  return !value || CONTROL_CHAR_RE.test(value) || value.includes('\\');
}

function isSafeSameOriginUrl(value: string, origin: string): URL | null {
  if (hasUnsafeRedirectChars(value) || value.startsWith('//')) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value) && !/^https?:\/\//i.test(value)) {
    return null;
  }

  try {
    const decoded = decodeURIComponent(value);
    if (hasUnsafeRedirectChars(decoded) || decoded.startsWith('//')) return null;
  } catch {
    return null;
  }

  try {
    const parsed = new URL(value, origin);
    if (
      parsed.origin === origin &&
      !parsed.username &&
      !parsed.password &&
      (parsed.protocol === 'http:' || parsed.protocol === 'https:')
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function isSafeRelativePath(value: string, origin: string): boolean {
  if (!value.startsWith('/')) return false;
  return isSafeSameOriginUrl(value, origin) !== null;
}

function resolveSafeLoginUrl(loginUrl: string, origin: string): URL {
  const trimmed = loginUrl.trim();
  return isSafeSameOriginUrl(trimmed, origin) ?? new URL(DEFAULT_LOGIN_PATH, origin);
}

function sanitizeCallbackUrl(url: URL): string {
  const candidate = url.pathname;
  return isSafeRelativePath(candidate, url.origin) ? candidate : '/';
}

function unauthorized(
  url: URL,
  loginUrl: string,
  returnUnauthorized: boolean
): Response {
  if (returnUnauthorized || url.pathname === '/api' || url.pathname.startsWith('/api/')) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });
  }
  const redirectUrl = resolveSafeLoginUrl(loginUrl, url.origin);
  redirectUrl.searchParams.set('callbackUrl', sanitizeCallbackUrl(url));
  return Response.redirect(redirectUrl.toString(), 302);
}
