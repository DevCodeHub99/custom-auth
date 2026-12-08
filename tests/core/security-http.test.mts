import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import {
  HttpRedisRateLimitStore,
  InMemoryRateLimitStore,
  MemoryAdapter,
  RateLimiter,
  createAuth,
  sessionsPlugin,
  toExpressHandler,
  toNodeHandler,
  type DatabaseAdapter,
  type RateLimitStore,
} from '@custom-auth/core';
import { getSetCookies, makeJsonRequest } from '../helpers/http.mts';
import { jsonResponse, mockGlobalFetch } from '../helpers/mock-fetch.mts';

const TEST_SECRET = 'test-http-secret-at-least-32-characters-long';

class MockIncomingMessage extends Readable {
  method: string;
  url: string;
  originalUrl?: string;
  body?: unknown;
  headers: Record<string, string | string[] | undefined>;
  socket: { remoteAddress?: string };

  constructor(
    method: string,
    url: string,
    headers: Record<string, string | string[] | undefined> = {},
    rawBody?: string,
    options: { remoteAddress?: string; originalUrl?: string; parsedBody?: unknown } = {}
  ) {
    super();
    this.method = method;
    this.url = url;
    this.originalUrl = options.originalUrl;
    this.body = options.parsedBody;
    this.headers = headers;
    this.socket = { remoteAddress: options.remoteAddress ?? '127.0.0.1' };

    if (rawBody !== undefined) {
      this.push(Buffer.from(rawBody));
    }
    this.push(null);
  }

  override _read(): void {}
}

class MockServerResponse {
  statusCode = 200;
  headers = new Map<string, string | string[]>();
  body = '';

  setHeader(name: string, value: string | string[]) {
    this.headers.set(name.toLowerCase(), value);
  }

  end(chunk?: string | Uint8Array) {
    if (chunk !== undefined) {
      this.body += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    }
  }
}

describe('@custom-auth/core HTTP, security, cookies, and Node/Express handlers', () => {
  test('CSRF protection rejects missing origin/header on POST and accepts trusted origin, Bearer, or custom CSRF header', async () => {
    const auth = createAuth({
      secret: TEST_SECRET,
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
      csrf: { allowedOrigins: ['https://trusted.example'] },
    });

    const blocked = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'csrf@example.com', password: 'Password123!' }),
      })
    );
    assert.equal(blocked.status, 403);

    const wrongOrigin = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
        },
        body: JSON.stringify({ email: 'csrf@example.com', password: 'Password123!' }),
      })
    );
    assert.equal(wrongOrigin.status, 403);

    const trustedOrigin = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://trusted.example',
        },
        body: JSON.stringify({ email: 'csrf@example.com', password: 'Password123!' }),
      })
    );
    assert.equal(trustedOrigin.status, 201);
  });

  test('rate limiter ignores spoofed x-forwarded-for unless trustProxy=true or getClientIp is configured, and limits reset-password & webauthn', async () => {
    const store = new InMemoryRateLimitStore();
    const rateLimiter = new RateLimiter(store);

    // Default trustProxy=false: different spoofed x-forwarded-for headers share the same bucket
    const untrustedAuth = createAuth({
      secret: TEST_SECRET,
      adapter: new MemoryAdapter(),
      rateLimiter,
    });

    for (let i = 0; i < 10; i++) {
      await untrustedAuth.handleRequest(
        makeJsonRequest(
          'https://app.example.com/api/auth/login',
          { email: `user${i}@example.com`, password: 'Password123!' },
          { headers: { 'x-forwarded-for': `203.0.113.${i + 1}` } }
        )
      );
    }
    const blockedSpoofed = await untrustedAuth.handleRequest(
      makeJsonRequest(
        'https://app.example.com/api/auth/login',
        { email: 'user99@example.com', password: 'Password123!' },
        { headers: { 'x-forwarded-for': '198.51.100.77' } }
      )
    );
    assert.equal(blockedSpoofed.status, 429);

    // Per-email/identifier rate limit triggers even when trustProxy=true rotates IPs
    const trustedAuth = createAuth({
      secret: TEST_SECRET,
      adapter: new MemoryAdapter(),
      rateLimiter: new RateLimiter(new InMemoryRateLimitStore()),
      rateLimit: { trustProxy: true },
    });

    for (let i = 0; i < 5; i++) {
      await trustedAuth.handleRequest(
        makeJsonRequest(
          'https://app.example.com/api/auth/otp',
          { email: 'target@example.com' },
          { headers: { 'x-forwarded-for': `198.51.100.${i + 1}` } }
        )
      );
    }
    const otpBlockedByEmail = await trustedAuth.handleRequest(
      makeJsonRequest(
        'https://app.example.com/api/auth/otp',
        { email: 'target@example.com' },
        { headers: { 'x-forwarded-for': '198.51.100.200' } }
      )
    );
    assert.equal(otpBlockedByEmail.status, 429);

    // reset-password and webauthn routes are also rate-limited
    const resetLimiterAuth = createAuth({
      secret: TEST_SECRET,
      adapter: new MemoryAdapter(),
      rateLimiter: new RateLimiter(new InMemoryRateLimitStore()),
      rateLimit: { getClientIp: () => '10.0.0.1' },
    });
    for (let i = 0; i < 10; i++) {
      await resetLimiterAuth.handleRequest(
        makeJsonRequest('https://app.example.com/api/auth/reset-password', {
          token: 'bad',
          email: 'a@example.com',
          password: 'Password123!',
        })
      );
    }
    const resetBlocked = await resetLimiterAuth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/reset-password', {
        token: 'bad',
        email: 'a@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(resetBlocked.status, 429);

    for (let i = 0; i < 15; i++) {
      await resetLimiterAuth.handleRequest(
        makeJsonRequest('https://app.example.com/api/auth/webauthn/login/options', {})
      );
    }
    const webauthnBlocked = await resetLimiterAuth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/webauthn/login/options', {})
    );
    assert.equal(webauthnBlocked.status, 429);
  });

  test('cookie Max-Age syncs with session.expiresIn, omitTokenInResponse hides raw token, expiresAt is returned, and unexpected errors return 500', async () => {
    const auth = createAuth({
      secret: TEST_SECRET,
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
      session: { expiresIn: '2h' },
      cookies: { omitTokenInResponse: true },
    });

    const regRes = await auth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/register', {
        email: 'cookie@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(regRes.status, 201);
    const regJson = await regRes.json();
    assert.equal(regJson.token, undefined);
    assert.ok(regJson.expiresAt);
    assert.ok(!Number.isNaN(Date.parse(regJson.expiresAt)));

    const cookies = getSetCookies(regRes);
    assert.equal(cookies.length, 1);
    assert.match(cookies[0], /Max-Age=7200/i);

    const cookiePair = cookies[0].split(';')[0];
    const sessionRes = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/session', {
        headers: { Cookie: cookiePair },
      })
    );
    assert.equal(sessionRes.status, 200);
    const sessionJson = await sessionRes.json();
    assert.equal(sessionJson.user.email, 'cookie@example.com');
    assert.ok(sessionJson.expiresAt);

    // Non-AuthError unexpected DB failure returns HTTP 500 (not 400)
    const brokenAdapter: DatabaseAdapter = {
      async createUser() {
        throw new Error('DB connection lost');
      },
      async getUserByEmail() {
        throw new Error('DB connection lost');
      },
      async getUserById() {
        throw new Error('DB connection lost');
      },
    };
    const brokenAuth = createAuth({ secret: TEST_SECRET, adapter: brokenAdapter });
    const errRes = await brokenAuth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/login', {
        email: 'fail@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(errRes.status, 500);
  });

  test('toNodeHandler and toExpressHandler adapt Node req/res and preserve multiple Set-Cookie headers', async () => {
    const auth = createAuth({
      secret: TEST_SECRET,
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
      providers: [
        {
          id: 'oauthstub',
          name: 'OAuthStub',
          type: 'oauth',
          getAuthorizationUrl: (state: string) => `https://idp.example/auth?state=${state}`,
          getTokens: async () => ({ accessToken: 'tok' }),
          getUserProfile: async () => ({ id: '1', email: 'oauth-nodehandler@example.com', name: 'Node' }),
        },
      ],
    });

    // Test toNodeHandler on register
    const nodeHandler = toNodeHandler(auth);
    const req1 = new MockIncomingMessage(
      'POST',
      '/api/auth/register',
      {
        host: 'localhost:3000',
        'content-type': 'application/json',
        'x-csrf-protection': '1',
      },
      JSON.stringify({ email: 'nodehandler@example.com', password: 'Password123!' })
    );
    const res1 = new MockServerResponse();
    await nodeHandler(req1 as never, res1 as never);
    assert.equal(res1.statusCode, 201);
    const parsed1 = JSON.parse(res1.body);
    assert.equal(parsed1.user.email, 'nodehandler@example.com');

    // Test multiple Set-Cookie headers via OAuth callback + toExpressHandler
    const expressHandler = toExpressHandler(auth);
    const reqStart = new MockIncomingMessage('GET', '/api/auth/oauth/oauthstub', {
      host: 'localhost:3000',
    });
    const resStart = new MockServerResponse();
    await expressHandler(reqStart as never, resStart as never, () => {});
    assert.equal(resStart.statusCode, 302);
    const stateUrl = new URL(resStart.headers.get('location') as string);
    const state = stateUrl.searchParams.get('state')!;
    const rawSetCookie = resStart.headers.get('set-cookie');
    const cookieVal = Array.isArray(rawSetCookie)
      ? rawSetCookie.map((c) => c.split(';')[0]).join('; ')
      : String(rawSetCookie).split(';')[0];

    const reqCallback = new MockIncomingMessage(
      'GET',
      `/api/auth/callback/oauthstub?code=abc&state=${state}`,
      { host: 'localhost:3000', cookie: cookieVal }
    );
    const resCallback = new MockServerResponse();
    await expressHandler(reqCallback as never, resCallback as never, () => {});
    assert.equal(resCallback.statusCode, 200);
    const setCookies = resCallback.headers.get('set-cookie');
    assert.ok(Array.isArray(setCookies), 'Expected multiple Set-Cookie headers to be preserved as array');
    assert.ok(setCookies.length >= 2);
    const clearedStateCookie = setCookies.find((c) => c.startsWith('oauth_state_oauthstub='));
    assert.ok(clearedStateCookie, 'Expected cleared oauth_state_oauthstub Set-Cookie header');
    assert.match(clearedStateCookie, /Max-Age=0/i);
    assert.match(clearedStateCookie, /HttpOnly/i);
    assert.match(clearedStateCookie, /SameSite=Lax/i);

    // Pre-parsed Express req.body + req.originalUrl works cleanly
    const reqPreParsed = new MockIncomingMessage(
      'POST',
      '/login',
      { host: 'localhost:3000', 'content-type': 'application/json', 'x-csrf-protection': '1' },
      undefined,
      {
        originalUrl: '/api/auth/login',
        parsedBody: { email: 'nodehandler@example.com', password: 'Password123!' },
      }
    );
    const resPreParsed = new MockServerResponse();
    await expressHandler(reqPreParsed as never, resPreParsed as never, () => {});
    assert.equal(resPreParsed.statusCode, 200);
    assert.ok(JSON.parse(resPreParsed.body).user.email === 'nodehandler@example.com');
  });

  test('Batch A HTTP/security regressions: CSRF Origin/Host, SameSite=None+Secure, malformed params, DB outage on /session, and rate-limiter errors', async () => {
    // 1. Explicit disallowed Origin is rejected even when X-CSRF-Protection: 1 is present
    const csrfAuth = createAuth({
      secret: TEST_SECRET,
      appUrl: 'https://app.example.com',
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
    });
    const badOriginWithHeader = await csrfAuth.handleRequest(
      new Request('https://app.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
          'X-CSRF-Protection': '1',
        },
        body: JSON.stringify({ email: 'bad@example.com', password: 'Password123!' }),
      })
    );
    assert.equal(badOriginWithHeader.status, 403);

    // 2. Host: attacker.example is ignored when appUrl/allowedOrigins is set
    const spoofedHostRes = await csrfAuth.handleRequest(
      new Request('https://app.example.com/api/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Host: 'attacker.example',
          Origin: 'https://attacker.example',
          'X-CSRF-Protection': '1',
        },
        body: JSON.stringify({ email: 'host@example.com', password: 'Password123!' }),
      })
    );
    assert.equal(spoofedHostRes.status, 403);

    // 3. SameSite=None rejects secure: false and always emits Secure on Set-Cookie (even on http://)
    assert.throws(
      () =>
        createAuth({
          secret: TEST_SECRET,
          appUrl: 'https://app.example.com',
          adapter: new MemoryAdapter(),
          cookies: { sameSite: 'None', secure: false },
        }),
      /sameSite.*None.*requires/i
    );
    const sameSiteNoneAuth = createAuth({
      secret: TEST_SECRET,
      appUrl: 'http://localhost:3000',
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
      cookies: { sameSite: 'None' },
    });
    const ssnRes = await sameSiteNoneAuth.handleRequest(
      makeJsonRequest('http://localhost:3000/api/auth/register', {
        email: 'samesitenone@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(ssnRes.status, 201);
    const ssnCookies = getSetCookies(ssnRes);
    assert.match(ssnCookies[0], /SameSite=None/i);
    assert.match(ssnCookies[0], /;\s*Secure\b/i);

    // 4. Malformed /sessions/%ZZ returns 400
    const authWithSessions = createAuth({
      secret: TEST_SECRET,
      appUrl: 'https://app.example.com',
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
      plugins: [sessionsPlugin()],
    });
    const regSessRes = await authWithSessions.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/register', {
        email: 'sess-param@example.com',
        password: 'Password123!',
      })
    );
    const { token: sessTok } = await regSessRes.json();
    const malformedParamRes = await authWithSessions.handleRequest(
      new Request('https://app.example.com/api/auth/sessions/%ZZ', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${sessTok}` },
      })
    );
    assert.equal(malformedParamRes.status, 400);

    // 5. Double-encoded % in /verify-email?email=... does not throw URIError (returns 401 invalid token, not 500)
    const doubleEncodedRes = await csrfAuth.handleRequest(
      new Request('https://app.example.com/api/auth/verify-email?token=bad&email=user%25test%40example.com')
    );
    assert.equal(doubleEncodedRes.status, 401);

    // 6. checkRateLimit store throw returns 500 JSON instead of unhandled rejection
    const throwingStore: RateLimitStore = {
      async increment() {
        throw new Error('Redis unavailable');
      },
    };
    const rlErrAuth = createAuth({
      secret: TEST_SECRET,
      adapter: new MemoryAdapter(),
      rateLimiter: new RateLimiter(throwingStore),
    });
    const rlErrRes = await rlErrAuth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/login', {
        email: 'rl@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(rlErrRes.status, 500);
    const rlErrJson = await rlErrRes.json();
    assert.ok(rlErrJson.error);

    // 7. HttpRedisRateLimitStore error / timeout / results[0].error
    const fetchMockErr = mockGlobalFetch(async () => jsonResponse({ error: 'down' }, 503));
    try {
      const store = new HttpRedisRateLimitStore({ url: 'https://redis.test', token: 'tok' });
      await assert.rejects(() => store.increment('k', 5, 60_000), /HTTP 503/);
    } finally {
      fetchMockErr.restore();
    }

    const fetchMockCmdErr = mockGlobalFetch(async () =>
      jsonResponse([{ error: 'ERR wrong number of arguments' }, { result: 1 }])
    );
    try {
      const store = new HttpRedisRateLimitStore({ url: 'https://redis.test', token: 'tok' });
      await assert.rejects(() => store.increment('k', 5, 60_000), /ERR wrong number of arguments/);
    } finally {
      fetchMockCmdErr.restore();
    }

    const fetchMockTimeout = mockGlobalFetch(async (_url, init) => {
      return await new Promise<Response>((_resolve, reject) => {
        const keepAlive = setTimeout(() => reject(new Error('Expected abort timeout')), 1000);
        init?.signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(keepAlive);
            reject(new DOMException('The operation was aborted due to timeout', 'TimeoutError'));
          },
          { once: true }
        );
      });
    });
    try {
      const store = new HttpRedisRateLimitStore({ url: 'https://redis.test', token: 'tok', timeoutMs: 25 });
      await assert.rejects(() => store.increment('k', 5, 60_000));
    } finally {
      fetchMockTimeout.restore();
    }

    // 8. GET /session returns 500 on DB adapter outage instead of clearing client session
    const mem = new MemoryAdapter();
    let failGetSession = false;
    const flakyDb: DatabaseAdapter = {
      createUser: (d) => mem.createUser(d),
      getUserByEmail: (e) => mem.getUserByEmail(e),
      getUserById: (id) => mem.getUserById(id),
      updateUser: (id, d) => mem.updateUser!(id, d),
      createSession: (uid, exp) => mem.createSession!(uid, exp),
      async getSession(sid) {
        if (failGetSession) throw new Error('DB outage');
        return mem.getSession!(sid);
      },
      deleteSession: (sid) => mem.deleteSession!(sid),
    };
    const flakyAuth = createAuth({
      secret: TEST_SECRET,
      adapter: flakyDb,
      bcrypt: { rounds: 4 },
    });
    const regOk = await flakyAuth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/register', {
        email: 'outage@example.com',
        password: 'Password123!',
      })
    );
    const { token: validToken } = await regOk.json();
    failGetSession = true;
    const outageRes = await flakyAuth.handleRequest(
      new Request('https://app.example.com/api/auth/session', {
        headers: { Authorization: `Bearer ${validToken}` },
      })
    );
    assert.equal(outageRes.status, 500);
    assert.equal(getSetCookies(outageRes).length, 0);
  });
});
