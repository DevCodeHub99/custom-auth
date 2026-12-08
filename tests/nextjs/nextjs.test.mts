import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { SignJWT } from 'jose';
import {
  getServerSession,
  requireSession,
  withRole,
  withAuth,
  type NextAuthSession,
} from '@custom-auth/nextjs';

const SECRET = 'super-secret-nextjs-test-key-minimum-32-chars';

async function signTestJwt(
  payload: Record<string, unknown>,
  options: { alg?: string; secret?: string; expiresIn?: string } = {}
): Promise<string> {
  const alg = options.alg ?? 'HS256';
  const key = new TextEncoder().encode(options.secret ?? SECRET);
  return new SignJWT(payload)
    .setProtectedHeader({ alg })
    .setIssuedAt()
    .setExpirationTime(options.expiresIn ?? '1h')
    .sign(key);
}

describe('@custom-auth/nextjs', () => {
  test('is Edge-safe with zero Node.js builtin imports in built bundle', async () => {
    const bundleUrl = new URL('../../packages/nextjs/dist/index.mjs', import.meta.url);
    const code = await readFile(bundleUrl, 'utf8');
    const forbidden = [
      /from\s+['"]node:/,
      /from\s+['"](?:fs|path|crypto|http|https|os|stream|buffer|child_process)['"]/,
      /require\(['"](?:node:|fs|path|crypto|http|https|os|stream|buffer|child_process)/,
    ];
    for (const pattern of forbidden) {
      assert.equal(pattern.test(code), false, `Unexpected Node builtin match: ${pattern}`);
    }
  });

  test('getServerSession extracts from cookie or Bearer token and handles invalid tokens', async () => {
    const token = await signTestJwt({
      sub: 'user-1',
      email: 'alice@example.com',
      role: 'member',
      name: 'Alice',
      jti: 'sess-1',
    });

    const cookieReq = new Request('https://app.example.com/dashboard', {
      headers: { Cookie: `auth-token=${encodeURIComponent(token)}` },
    });
    const cookieSession = await getServerSession(cookieReq, { secret: SECRET });
    assert.ok(cookieSession);
    assert.equal(cookieSession.user.id, 'user-1');
    assert.equal(cookieSession.user.email, 'alice@example.com');
    assert.equal(cookieSession.user.role, 'member');
    assert.equal(cookieSession.user.name, 'Alice');
    assert.equal(cookieSession.jti, 'sess-1');

    const bearerReq = new Request('https://app.example.com/api/me', {
      headers: { Authorization: `Bearer ${token}` },
    });
    const bearerSession = await getServerSession(bearerReq, { secret: SECRET });
    assert.equal(bearerSession?.user.id, 'user-1');

    const customCookieReq = new Request('https://app.example.com/dashboard', {
      headers: { Cookie: `custom_cookie=${token}` },
    });
    const customSession = await getServerSession(customCookieReq, {
      secret: SECRET,
      cookieName: 'custom_cookie',
    });
    assert.equal(customSession?.user.id, 'user-1');

    const wrongSecretSession = await getServerSession(cookieReq, {
      secret: 'different-secret-key-at-least-32-characters',
    });
    assert.equal(wrongSecretSession, null);

    const missingReq = new Request('https://app.example.com/dashboard');
    assert.equal(await getServerSession(missingReq, { secret: SECRET }), null);
  });

  test('getServerSession and withAuth pin HS256 and reject HS384/HS512/alg=none', async () => {
    const hs384Token = await signTestJwt(
      { sub: 'u1', email: 'u1@example.com', role: 'user' },
      { alg: 'HS384' }
    );
    const hs512Token = await signTestJwt(
      { sub: 'u1', email: 'u1@example.com', role: 'user' },
      { alg: 'HS512' }
    );
    const algNoneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const algNonePayload = Buffer.from(
      JSON.stringify({ sub: 'u1', email: 'u1@example.com', role: 'admin', exp: Math.floor(Date.now() / 1000) + 3600 })
    ).toString('base64url');
    const algNoneToken = `${algNoneHeader}.${algNonePayload}.`;

    for (const badToken of [hs384Token, hs512Token, algNoneToken]) {
      const req = new Request('https://app.example.com/protected', {
        headers: { Authorization: `Bearer ${badToken}` },
      });
      assert.equal(await getServerSession(req, { secret: SECRET }), null);

      const middleware = withAuth({ secret: SECRET, returnUnauthorized: true });
      const res = await middleware(req);
      assert.equal(res.status, 401);
    }
  });

  test('verifySession revocation hook rejects revoked sessions in getServerSession, requireSession, and withAuth', async () => {
    const token = await signTestJwt({
      sub: 'user-revoked',
      email: 'revoked@example.com',
      role: 'admin',
      jti: 'revoked-jti',
    });
    const req = new Request('https://app.example.com/admin', {
      headers: { Cookie: `auth-token=${token}` },
    });

    let capturedSession: NextAuthSession | undefined;
    let capturedUrl = '';
    const denySession = async (session: NextAuthSession, request: Request) => {
      capturedSession = session;
      capturedUrl = request.url;
      return session.jti !== 'revoked-jti';
    };

    const session = await getServerSession(req, {
      secret: SECRET,
      verifySession: denySession,
    });
    assert.equal(session, null);
    assert.equal((capturedSession as NextAuthSession | undefined)?.jti, 'revoked-jti');
    assert.equal(capturedUrl, 'https://app.example.com/admin');

    await assert.rejects(
      () => requireSession(req, { secret: SECRET, verifySession: denySession }),
      (err: unknown) => err instanceof Response && err.status === 401
    );

    const middleware = withAuth({
      secret: SECRET,
      returnUnauthorized: true,
      verifySession: denySession,
    });
    const res = await middleware(req);
    assert.equal(res.status, 401);

    const allowedMiddleware = withAuth({
      secret: SECRET,
      verifySession: async () => true,
    });
    const okRes = await allowedMiddleware(req);
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('x-middleware-next'), '1');
  });

  test('requireSession and withRole enforce authentication and RBAC roles', async () => {
    const userToken = await signTestJwt({
      sub: 'u-2',
      email: 'user@example.com',
      role: 'user',
    });
    const adminToken = await signTestJwt({
      sub: 'u-3',
      email: 'admin@example.com',
      role: 'admin',
    });

    const anonReq = new Request('https://app.example.com/api/private');
    await assert.rejects(
      () => requireSession(anonReq, { secret: SECRET }),
      (err: unknown) => err instanceof Response && err.status === 401
    );

    const userReq = new Request('https://app.example.com/api/admin', {
      headers: { Authorization: `Bearer ${userToken}` },
    });
    const session = await requireSession(userReq, { secret: SECRET });
    assert.equal(session.user.id, 'u-2');

    await assert.rejects(
      () => withRole(userReq, 'admin', { secret: SECRET }),
      (err: unknown) => err instanceof Response && err.status === 403
    );

    const adminReq = new Request('https://app.example.com/api/admin', {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    const adminSession = await withRole(adminReq, ['editor', 'admin'], { secret: SECRET });
    assert.equal(adminSession.user.role, 'admin');
  });

  test('withAuth allows publicPaths accurately and prevents open redirects on loginUrl and callbackUrl', async () => {
    const middleware = withAuth({
      secret: SECRET,
      loginUrl: '/login',
      publicPaths: ['/login', '/api/auth'],
    });

    // Exact public path and sub-path allowed
    const pub1 = await middleware(new Request('https://app.example.com/login'));
    assert.equal(pub1.headers.get('x-middleware-next'), '1');
    const pub2 = await middleware(new Request('https://app.example.com/api/auth/session'));
    assert.equal(pub2.headers.get('x-middleware-next'), '1');

    // Prefix lookalike must NOT bypass auth
    const lookalike = await middleware(new Request('https://app.example.com/login-bypass'));
    assert.equal(lookalike.status, 302);

    // API path returns 401 JSON instead of redirect
    const apiRes = await middleware(new Request('https://app.example.com/api/orders'));
    assert.equal(apiRes.status, 401);

    // Safe relative callbackUrl preserved
    const safeRedirect = await middleware(new Request('https://app.example.com/dashboard?tab=1'));
    assert.equal(safeRedirect.status, 302);
    const safeLoc = new URL(safeRedirect.headers.get('location')!);
    assert.equal(safeLoc.origin, 'https://app.example.com');
    assert.equal(safeLoc.pathname, '/login');
    assert.ok(safeLoc.searchParams.get('callbackUrl')?.startsWith('/dashboard'));

    // Malicious callbackUrl paths must not redirect off-origin
    const maliciousPaths = [
      'https://app.example.com//evil.com',
      'https://app.example.com/\\evil.com',
      'https://app.example.com/%2fevil.com',
      'https://app.example.com/%5cevil.com',
    ];
    for (const rawUrl of maliciousPaths) {
      const res = await middleware(new Request(rawUrl));
      assert.equal(res.status, 302);
      const loc = new URL(res.headers.get('location')!);
      assert.equal(loc.origin, 'https://app.example.com');
      const cb = loc.searchParams.get('callbackUrl') ?? '';
      assert.equal(cb.startsWith('//'), false, `Unsafe callbackUrl: ${cb}`);
      assert.equal(cb.startsWith('/\\'), false, `Unsafe backslash callbackUrl: ${cb}`);
      assert.equal(cb.toLowerCase().includes('evil.com') && cb.startsWith('/%2f'), false);
    }

    // Unsafe external loginUrl must be neutralized
    const evilLoginMiddleware = withAuth({
      secret: SECRET,
      loginUrl: 'https://evil.example/phish',
    });
    const evilLoginRes = await evilLoginMiddleware(new Request('https://app.example.com/account'));
    assert.equal(evilLoginRes.status, 302);
    const evilLoc = new URL(evilLoginRes.headers.get('location')!);
    assert.equal(evilLoc.origin, 'https://app.example.com');
  });

  test('withAuth respects WithAuthOptions.matcher filtering', async () => {
    const middleware = withAuth({
      secret: SECRET,
      returnUnauthorized: true,
      matcher: ['/admin/:path*', '/api/private/*'],
    });

    // Unmatched paths pass through without auth
    const publicPage = await middleware(new Request('https://app.example.com/about'));
    assert.equal(publicPage.status, 200);
    const unmatchedApi = await middleware(new Request('https://app.example.com/api/public/health'));
    assert.equal(unmatchedApi.status, 200);

    // Matched paths require auth
    const matchedAdmin = await middleware(new Request('https://app.example.com/admin/users'));
    assert.equal(matchedAdmin.status, 401);
    const matchedPrivate = await middleware(new Request('https://app.example.com/api/private/billing'));
    assert.equal(matchedPrivate.status, 401);

    // Matched path with valid token passes
    const token = await signTestJwt({ sub: 'u1', email: 'a@example.com', role: 'admin' });
    const authedAdmin = await middleware(
      new Request('https://app.example.com/admin/users', {
        headers: { Authorization: `Bearer ${token}` },
      })
    );
    assert.equal(authedAdmin.status, 200);
  });
});
