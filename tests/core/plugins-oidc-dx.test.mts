import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  HttpRedisRateLimitStore,
  MemoryAdapter,
  MemoryApiKeyStore,
  MissingConfigError,
  OidcProvider,
  RateLimiter,
  RedisClientRateLimitStore,
  apiKeysPlugin,
  auditLogPlugin,
  authenticateApiKey,
  createAuth,
  createDevAuth,
  createProductionAuth,
  oidc,
  resolveAuthConfig,
  sessionsPlugin,
  sha256Hex,
  verifyApiKey,
  type AuditLogEntry,
  type AuthPlugin,
} from '@custom-auth/core';
import { extractCookieValue, getSetCookies, makeJsonRequest } from '../helpers/http.mts';
import { jsonResponse, mockGlobalFetch } from '../helpers/mock-fetch.mts';

const TEST_SECRET = 'plugin-test-secret-at-least-32-characters-long';

describe('@custom-auth/core plugins, OIDC + PKCE, Redis rate limiting, and config simplification', () => {
  test('appUrl + basePath auto-derive URLs, WebAuthn, CSRF origins, and AUTH_SECRET env fallback works', () => {
    const prevEnvSecret = process.env.AUTH_SECRET;
    process.env.AUTH_SECRET = TEST_SECRET;

    try {
      const resolved = resolveAuthConfig({
        appUrl: 'https://auth.myapp.com/',
        basePath: 'auth',
        emailVerification: true,
        webauthn: true,
      });

      assert.equal(resolved.secret, TEST_SECRET);
      assert.equal(resolved.basePath, '/auth');
      assert.equal(resolved.verifyEmailUrl, 'https://auth.myapp.com/verify-email');
      assert.equal(resolved.resetPasswordUrl, 'https://auth.myapp.com/reset-password');
      assert.equal(resolved.magicLinkUrl, 'https://auth.myapp.com/auth/magic-link/verify');
      assert.deepEqual(resolved.webauthn, {
        rpName: 'auth.myapp.com',
        rpID: 'auth.myapp.com',
        origin: 'https://auth.myapp.com',
      });
      assert.ok(resolved.csrf?.allowedOrigins?.includes('https://auth.myapp.com'));

      // createAuth succeeds with emailVerification + appUrl + AUTH_SECRET without boilerplate
      const auth = createAuth({
        appUrl: 'https://auth.myapp.com',
        adapter: new MemoryAdapter(),
        emailVerification: true,
        webauthn: { rpName: 'My App' },
      });
      const report = auth.doctor();
      assert.equal(report.ok, true);
    } finally {
      if (prevEnvSecret === undefined) {
        delete process.env.AUTH_SECRET;
      } else {
        process.env.AUTH_SECRET = prevEnvSecret;
      }
    }
  });

  test('createDevAuth works with zero args and createProductionAuth enforces strict production defaults', async () => {
    const devAuth = createDevAuth();
    assert.equal(devAuth.doctor().ok, true);

    const regRes = await devAuth.handleRequest(
      makeJsonRequest('http://localhost:3000/api/auth/register', {
        email: 'devuser@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(regRes.status, 201);

    assert.throws(
      () => createProductionAuth({ secret: 'short', adapter: new MemoryAdapter() }),
      MissingConfigError
    );
    assert.throws(
      () => createProductionAuth({ secret: TEST_SECRET, adapter: new MemoryAdapter() }),
      MissingConfigError
    );

    const prodAdapter = new MemoryAdapter();
    // Create a minimal non-MemoryAdapter wrapper to simulate persistent DB
    const persistentAdapter = {
      createUser: prodAdapter.createUser.bind(prodAdapter),
      getUserByEmail: prodAdapter.getUserByEmail.bind(prodAdapter),
      getUserById: prodAdapter.getUserById.bind(prodAdapter),
      updateUser: prodAdapter.updateUser.bind(prodAdapter),
      createSession: prodAdapter.createSession.bind(prodAdapter),
      getSession: prodAdapter.getSession.bind(prodAdapter),
      deleteSession: prodAdapter.deleteSession.bind(prodAdapter),
      createVerificationToken: prodAdapter.createVerificationToken.bind(prodAdapter),
      getVerificationToken: prodAdapter.getVerificationToken.bind(prodAdapter),
      deleteVerificationToken: prodAdapter.deleteVerificationToken.bind(prodAdapter),
    };

    const prodAuth = createProductionAuth({
      secret: TEST_SECRET,
      appUrl: 'https://prod.example.com',
      adapter: persistentAdapter,
    });
    const prodReg = await prodAuth.handleRequest(
      makeJsonRequest('https://prod.example.com/api/auth/register', {
        email: 'produser@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(prodReg.status, 201);
    const prodJson = await prodReg.json();
    // requireVerifiedEmail: true + omitTokenInResponse: true enforced by default
    assert.equal(prodJson.token, undefined);
    assert.equal(prodJson.requiresEmailVerification, true);
  });

  test('AuthPlugin supports custom static/dynamic routes, onInit, extendSessionClaims, composed hooks, and doctor checks', async () => {
    let initialized = false;
    const events: string[] = [];

    const customPlugin: AuthPlugin = {
      id: 'custom-tenant',
      onInit: () => {
        initialized = true;
      },
      extendSessionClaims: user => ({
        tenant: `org_${user.id}`,
      }),
      hooks: {
        onSuccess: evt => {
          events.push(`plugin:${evt.event}`);
        },
      },
      doctor: () => [
        {
          code: 'CUSTOM_PLUGIN_INFO',
          severity: 'info',
          field: 'plugins.custom-tenant',
          message: 'Custom tenant plugin active.',
        },
      ],
      routes: {
        'GET /ping/:name': async (ctx, _req, params) => {
          return new Response(JSON.stringify({ pong: params.name, basePath: ctx.config.basePath }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        },
        'GET /whoami': async (ctx, req) => {
          const authSession = await ctx.requireAuth(req);
          return new Response(JSON.stringify({ userId: authSession.userId, tenant: authSession.payload.tenant }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        },
      },
    };

    const auth = createAuth({
      secret: TEST_SECRET,
      appUrl: 'https://app.example.com',
      basePath: '/auth',
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
      hooks: {
        onSuccess: evt => {
          events.push(`root:${evt.event}`);
        },
      },
      plugins: [customPlugin],
    });

    const diag = auth.doctor();
    assert.ok(diag.info.some(i => i.code === 'CUSTOM_PLUGIN_INFO'));

    const pingRes = await auth.handleRequest(new Request('https://app.example.com/auth/ping/world'));
    assert.equal(pingRes.status, 200);
    assert.equal(initialized, true);
    assert.deepEqual(await pingRes.json(), { pong: 'world', basePath: '/auth' });

    const regRes = await auth.handleRequest(
      makeJsonRequest('https://app.example.com/auth/register', {
        email: 'tenant@example.com',
        password: 'Password123!',
      })
    );
    assert.equal(regRes.status, 201);
    const { token } = await regRes.json();

    assert.equal(events.filter(e => e === 'root:register').length, 1);
    assert.equal(events.filter(e => e === 'plugin:register').length, 1);

    const whoRes = await auth.handleRequest(
      new Request('https://app.example.com/auth/whoami', {
        headers: { Authorization: `Bearer ${token}` },
      })
    );
    assert.equal(whoRes.status, 200);
    const whoJson = await whoRes.json();
    assert.ok(String(whoJson.tenant).startsWith('org_'));
  });

  test('sessionsPlugin, auditLogPlugin, and apiKeysPlugin work end-to-end with CSRF + hashed keys', async () => {
    const auditEntries: AuditLogEntry[] = [];
    const keyStore = new MemoryApiKeyStore();

    const auth = createAuth({
      secret: TEST_SECRET,
      appUrl: 'https://app.example.com',
      adapter: new MemoryAdapter(),
      bcrypt: { rounds: 4 },
      plugins: [
        sessionsPlugin(),
        auditLogPlugin({ onEvent: entry => void auditEntries.push(entry) }),
        apiKeysPlugin({ store: keyStore }),
      ],
    });

    await auth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/register', {
        email: 'sessions@example.com',
        password: 'Password123!',
      })
    );
    const login1 = await auth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/login', {
        email: 'sessions@example.com',
        password: 'Password123!',
      })
    );
    const { token: token1 } = await login1.json();

    const login2 = await auth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/login', {
        email: 'sessions@example.com',
        password: 'Password123!',
      })
    );
    const { token: token2 } = await login2.json();

    // List active sessions
    const listRes = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/sessions', {
        headers: { Authorization: `Bearer ${token1}` },
      })
    );
    assert.equal(listRes.status, 200);
    const { sessions } = await listRes.json();
    assert.equal(sessions.length, 3); // register + login1 + login2
    assert.equal(sessions.filter((s: { current: boolean }) => s.current).length, 1);

    // Revoke non-current session (CSRF check enforced on DELETE too!)
    const otherSession = sessions.find((s: { current: boolean }) => !s.current);
    const csrfBlocked = await auth.handleRequest(
      new Request(`https://app.example.com/api/auth/sessions/${otherSession.id}`, {
        method: 'DELETE',
        headers: { Cookie: `auth-token=${token1}` },
      })
    );
    assert.equal(csrfBlocked.status, 403);

    const revokeRes = await auth.handleRequest(
      new Request(`https://app.example.com/api/auth/sessions/${otherSession.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token1}` },
      })
    );
    assert.equal(revokeRes.status, 200);

    // Revoke all other sessions while keeping current token1 active
    const revokeOthersRes = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/sessions', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token1}` },
      })
    );
    assert.equal(revokeOthersRes.status, 200);

    const token2Check = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/session', {
        headers: { Authorization: `Bearer ${token2}` },
      })
    );
    assert.equal((await token2Check.json()).user, null);

    // API keys CRUD + hashed verification
    const createKeyRes = await auth.handleRequest(
      makeJsonRequest(
        'https://app.example.com/api/auth/api-keys',
        { name: 'CI Runner', scopes: ['read:users', 'write:builds'], expiresInDays: 30 },
        { headers: { Authorization: `Bearer ${token1}` } }
      )
    );
    assert.equal(createKeyRes.status, 201);
    const { key: rawApiKey, apiKey } = await createKeyRes.json();
    assert.ok(rawApiKey.startsWith('ca_live_'));

    const storedRecord = await keyStore.findKeyByHash(await sha256Hex(rawApiKey));
    assert.ok(storedRecord);
    assert.notEqual(storedRecord.keyHash, rawApiKey);

    const verifiedKey = await verifyApiKey(keyStore, rawApiKey, ['read:users']);
    assert.equal(verifiedKey?.id, apiKey.id);
    assert.equal(await verifyApiKey(keyStore, rawApiKey, ['admin:all']), null);

    const bearerReq = new Request('https://example.com/resource', {
      headers: { Authorization: `Bearer ${rawApiKey}` },
    });
    assert.equal((await authenticateApiKey(bearerReq, keyStore))?.name, 'CI Runner');

    const delKeyRes = await auth.handleRequest(
      new Request(`https://app.example.com/api/auth/api-keys/${apiKey.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token1}` },
      })
    );
    assert.equal(delKeyRes.status, 200);
    assert.equal(await verifyApiKey(keyStore, rawApiKey), null);

    assert.ok(auditEntries.some(e => e.outcome === 'success' && e.event === 'login'));
  });

  test('OidcProvider + PKCE S256 discovers endpoints, sets/verifies pkce cookie, and creates session', async () => {
    let capturedTokenParams = new URLSearchParams();
    const fetchMock = mockGlobalFetch(async (url, init) => {
      if (url === 'https://idp.example.com/.well-known/openid-configuration') {
        return jsonResponse({
          authorization_endpoint: 'https://idp.example.com/authorize',
          token_endpoint: 'https://idp.example.com/token',
          userinfo_endpoint: 'https://idp.example.com/userinfo',
        });
      }
      if (url === 'https://idp.example.com/token') {
        capturedTokenParams = new URLSearchParams(init?.body ? String(init.body) : '');
        return jsonResponse({ access_token: 'oidc-access-tok', id_token: 'oidc-id-tok' });
      }
      if (url === 'https://idp.example.com/userinfo') {
        return jsonResponse({
          sub: 'oidc-sub-1',
          email: 'oidc.user@example.com',
          email_verified: true,
          name: 'OIDC User',
        });
      }
      return jsonResponse({}, 404);
    });

    try {
      const provider = oidc({
        id: 'corp-sso',
        name: 'Corp SSO',
        clientId: 'oidc-client',
        issuer: 'https://idp.example.com',
      });
      assert.ok(provider instanceof OidcProvider);
      assert.equal(provider.supportsPkce, true);

      const auth = createAuth({
        secret: TEST_SECRET,
        appUrl: 'https://app.example.com',
        adapter: new MemoryAdapter(),
        providers: [provider],
      });

      const startRes = await auth.handleRequest(
        new Request('https://app.example.com/api/auth/oauth/corp-sso?redirectTo=/dashboard')
      );
      assert.equal(startRes.status, 302);
      const location = new URL(startRes.headers.get('location')!);
      assert.equal(location.origin, 'https://idp.example.com');
      assert.equal(location.searchParams.get('code_challenge_method'), 'S256');
      const challenge = location.searchParams.get('code_challenge');
      const state = location.searchParams.get('state')!;
      assert.ok(challenge && challenge.length > 20);

      const setCookies = getSetCookies(startRes);
      const stateCookie = extractCookieValue(setCookies, 'oauth_state_corp-sso')!;
      const pkceVerifier = extractCookieValue(setCookies, 'oauth_pkce_corp-sso')!;
      const redirectCookie = extractCookieValue(setCookies, 'oauth_redirect_corp-sso')!;
      assert.ok(stateCookie && pkceVerifier && redirectCookie);
      const expectedChallenge = createHash('sha256').update(pkceVerifier).digest('base64url');
      assert.equal(challenge, expectedChallenge);

      const callbackRes = await auth.handleRequest(
        new Request(`https://app.example.com/api/auth/callback/corp-sso?code=auth-code-1&state=${state}`, {
          headers: {
            Cookie: `oauth_state_corp-sso=${stateCookie}; oauth_pkce_corp-sso=${pkceVerifier}; oauth_redirect_corp-sso=${encodeURIComponent(redirectCookie)}`,
          },
        })
      );
      assert.equal(callbackRes.status, 302);
      assert.equal(callbackRes.headers.get('location'), 'https://app.example.com/dashboard');
      assert.equal(capturedTokenParams.get('code_verifier'), pkceVerifier);
      assert.equal(capturedTokenParams.get('client_secret'), null); // public PKCE client
      const cbCookies = getSetCookies(callbackRes);
      const clearedState = cbCookies.find((c) => c.startsWith('oauth_state_corp-sso='));
      const clearedPkce = cbCookies.find((c) => c.startsWith('oauth_pkce_corp-sso='));
      assert.ok(clearedState && /Max-Age=0/i.test(clearedState) && /HttpOnly/i.test(clearedState) && /SameSite=Lax/i.test(clearedState));
      assert.ok(clearedPkce && /Max-Age=0/i.test(clearedPkce) && /HttpOnly/i.test(clearedPkce) && /SameSite=Lax/i.test(clearedPkce));
    } finally {
      fetchMock.restore();
    }
  });

  test('HttpRedisRateLimitStore and RedisClientRateLimitStore enforce distributed limits', async () => {
    let pipelineHits = 0;
    const fetchMock = mockGlobalFetch(async (url) => {
      if (url === 'https://redis.upstash.example/pipeline') {
        pipelineHits += 1;
        return jsonResponse([{ result: pipelineHits }, { result: 1 }]);
      }
      return jsonResponse({}, 404);
    });

    try {
      const httpStore = new HttpRedisRateLimitStore({
        url: 'https://redis.upstash.example',
        token: 'upstash-token',
      });
      const httpLimiter = new RateLimiter(httpStore);
      assert.equal(await httpLimiter.check('login:1.2.3.4', 2, 60_000), true);
      assert.equal(await httpLimiter.check('login:1.2.3.4', 2, 60_000), true);
      assert.equal(await httpLimiter.check('login:1.2.3.4', 2, 60_000), false);
    } finally {
      fetchMock.restore();
    }

    const counts = new Map<string, number>();
    const clientStore = new RedisClientRateLimitStore({
      client: {
        async incr(key: string) {
          const next = (counts.get(key) ?? 0) + 1;
          counts.set(key, next);
          return next;
        },
        async pexpire() {
          return 1;
        },
        async eval(_script: string, _numKeys: number, key: string) {
          const next = (counts.get(key) ?? 0) + 1;
          counts.set(key, next);
          return next;
        },
      },
    });
    const clientLimiter = new RateLimiter(clientStore);
    assert.equal(await clientLimiter.check('otp:user@example.com', 1, 60_000), true);
    assert.equal(await clientLimiter.check('otp:user@example.com', 1, 60_000), false);
  });

  test('Batch A plugin, OIDC, lifecycle, and GDPR regressions', async () => {
    // 1. createDevAuth() throws in NODE_ENV=production
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      assert.throws(() => createDevAuth(), /production/i);
    } finally {
      process.env.NODE_ENV = prevEnv;
    }

    // 2. ensureInitialized retries after transient onInit failure
    let initAttempts = 0;
    const retryAuth = createAuth({
      secret: TEST_SECRET,
      appUrl: 'https://app.example.com',
      adapter: new MemoryAdapter(),
      plugins: [
        {
          id: 'flaky-init',
          onInit: async () => {
            initAttempts++;
            if (initAttempts === 1) throw new Error('Transient init error');
          },
          routes: {
            'GET /health': async () => new Response('ok', { status: 200 }),
          },
        },
      ],
    });
    const firstInitRes = await retryAuth.handleRequest(new Request('https://app.example.com/api/auth/health'));
    assert.equal(firstInitRes.status, 500);
    const secondInitRes = await retryAuth.handleRequest(new Request('https://app.example.com/api/auth/health'));
    assert.equal(secondInitRes.status, 200);
    assert.equal(initAttempts, 2);

    // 3. OIDC SSRF, mismatched issuer, email_verified enforcement, and missing PKCE verifier cookie
    const fetchMockOidc = mockGlobalFetch(async (url) => {
      if (url === 'https://mismatch.example.com/.well-known/openid-configuration') {
        return jsonResponse({
          issuer: 'https://other-issuer.example.com',
          authorization_endpoint: 'https://mismatch.example.com/authorize',
          token_endpoint: 'https://mismatch.example.com/token',
          userinfo_endpoint: 'https://mismatch.example.com/userinfo',
        });
      }
      if (url === 'https://unverified.example.com/.well-known/openid-configuration') {
        return jsonResponse({
          issuer: 'https://unverified.example.com',
          authorization_endpoint: 'https://unverified.example.com/authorize',
          token_endpoint: 'https://unverified.example.com/token',
          userinfo_endpoint: 'https://unverified.example.com/userinfo',
        });
      }
      if (url === 'https://unverified.example.com/token') {
        return jsonResponse({ access_token: 'tok-unv' });
      }
      if (url === 'https://unverified.example.com/userinfo') {
        return jsonResponse({ sub: 'sub-1', email: 'unv@example.com', email_verified: 'false' });
      }
      return jsonResponse({}, 404);
    });

    try {
      assert.throws(
        () => oidc({ id: 'ssrf1', clientId: 'c', issuer: 'https://169.254.169.254/latest' }),
        /private|loopback|metadata|blocked|not allowed/i
      );

      assert.throws(
        () => oidc({ id: 'ssrf2', clientId: 'c', issuer: 'https://127.0.0.1:8080' }),
        /private|loopback|metadata|blocked|not allowed/i
      );

      const mismatchProvider = oidc({ id: 'mismatch', clientId: 'c', issuer: 'https://mismatch.example.com' });
      await assert.rejects(() => mismatchProvider.prepareAuthorizationUrl('state-1'), /issuer/i);

      const unverifiedProvider = oidc({ id: 'unv', clientId: 'c', issuer: 'https://unverified.example.com' });
      await assert.rejects(() => unverifiedProvider.getUserProfile('tok-unv'), /verified/i);

      // Missing PKCE verifier cookie on callback rejected
      const oidcAuth = createAuth({
        secret: TEST_SECRET,
        appUrl: 'https://app.example.com',
        adapter: new MemoryAdapter(),
        providers: [unverifiedProvider],
      });
      const startRes = await oidcAuth.handleRequest(new Request('https://app.example.com/api/auth/oauth/unv'));
      const startLoc = new URL(startRes.headers.get('location')!);
      const stateVal = startLoc.searchParams.get('state')!;
      const stateCookie = extractCookieValue(getSetCookies(startRes), 'oauth_state_unv')!;
      const missingPkceRes = await oidcAuth.handleRequest(
        new Request(`https://app.example.com/api/auth/callback/unv?code=c1&state=${stateVal}`, {
          headers: { Cookie: `oauth_state_unv=${stateCookie}` },
        })
      );
      assert.ok(missingPkceRes.status >= 400);
    } finally {
      fetchMockOidc.restore();
    }

    // 4. apiKeysPlugin (expiresInDays, allowedScopes, maxKeysPerUser), auditLogPlugin (piiMode: 'masked'), and GDPR (/account/export, DELETE /account)
    const auditEntries: AuditLogEntry[] = [];
    const defaultAuditLogs: string[] = [];
    const origInfo = console.info;
    console.info = (...args: unknown[]) => defaultAuditLogs.push(args.map(String).join(' '));
    const keyStore = new MemoryApiKeyStore();
    const adapter = new MemoryAdapter();
    try {
      const gdprAuth = createAuth({
        secret: TEST_SECRET,
        appUrl: 'https://app.example.com',
        adapter,
        bcrypt: { rounds: 4 },
        plugins: [
          sessionsPlugin(),
          auditLogPlugin(),
          auditLogPlugin({ onEvent: (e) => void auditEntries.push(e), piiMode: 'masked' }),
          apiKeysPlugin({ store: keyStore, allowedScopes: ['read:data'], maxKeysPerUser: 1 }),
        ],
      });

      const regRes = await gdprAuth.handleRequest(
        makeJsonRequest('https://app.example.com/api/auth/register', {
          email: 'gdpr-user@example.com',
          password: 'Password123!',
          name: 'GDPR User',
        })
      );
      const { token, user } = await regRes.json();

      // Default auditLogPlugin() and explicit piiMode: 'masked' both mask PII
      assert.ok(defaultAuditLogs.some((line) => line.includes('[custom-auth:audit]') && line.includes('***') && !line.includes('gdpr-user@example.com')));
      const regAudit = auditEntries.find((e) => e.event === 'register');
      assert.ok(regAudit);
      assert.notEqual(regAudit.email, 'gdpr-user@example.com');
      assert.ok(regAudit.email?.includes('***'));

      // apiKeysPlugin rejects invalid/excessive expiresInDays (400) and disallowed scopes
      const badExpRes = await gdprAuth.handleRequest(
        makeJsonRequest(
          'https://app.example.com/api/auth/api-keys',
          { name: 'bad-exp', scopes: ['read:data'], expiresInDays: 99999 },
          { headers: { Authorization: `Bearer ${token}` } }
        )
      );
      assert.equal(badExpRes.status, 400);

      const badScopeRes = await gdprAuth.handleRequest(
        makeJsonRequest(
          'https://app.example.com/api/auth/api-keys',
          { name: 'bad-scope', scopes: ['admin:write'], expiresInDays: 7 },
          { headers: { Authorization: `Bearer ${token}` } }
        )
      );
      assert.equal(badScopeRes.status, 403);

      const okKeyRes = await gdprAuth.handleRequest(
        makeJsonRequest(
          'https://app.example.com/api/auth/api-keys',
          { name: 'ok-key', scopes: ['read:data'], expiresInDays: 7 },
          { headers: { Authorization: `Bearer ${token}` } }
        )
      );
      assert.equal(okKeyRes.status, 201);

      // maxKeysPerUser: 1 enforced
      const overLimitKeyRes = await gdprAuth.handleRequest(
        makeJsonRequest(
          'https://app.example.com/api/auth/api-keys',
          { name: 'second-key', scopes: ['read:data'], expiresInDays: 7 },
          { headers: { Authorization: `Bearer ${token}` } }
        )
      );
      assert.equal(overLimitKeyRes.status, 400);

      // GET /account/export returns user data
      const exportRes = await gdprAuth.handleRequest(
        new Request('https://app.example.com/api/auth/account/export', {
          headers: { Authorization: `Bearer ${token}` },
        })
      );
      assert.equal(exportRes.status, 200);
      const exportJson = await exportRes.json();
      assert.equal(exportJson.user.email, 'gdpr-user@example.com');
      assert.ok(Array.isArray(exportJson.sessions));

      // DELETE /account requires CSRF on cookie auth and deletes user + sessions + keys
      const delCsrfBlocked = await gdprAuth.handleRequest(
        new Request('https://app.example.com/api/auth/account', {
          method: 'DELETE',
          headers: { Cookie: `auth-token=${token}` },
        })
      );
      assert.equal(delCsrfBlocked.status, 403);

      const delOk = await gdprAuth.handleRequest(
        new Request('https://app.example.com/api/auth/account', {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` },
        })
      );
      assert.equal(delOk.status, 200);
      assert.equal(await adapter.getUserById(user.id), null);
      assert.deepEqual(await adapter.listSessionsByUserId(user.id), []);
      assert.deepEqual(await keyStore.listKeysByUserId(user.id), []);
    } finally {
      console.info = origInfo;
    }
  });
});
