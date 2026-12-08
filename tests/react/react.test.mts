import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import React, { act } from 'react';
import {
  AuthProvider,
  customFetch,
  setTokenStorage,
  useAuth,
  useAuthClient,
  useSession,
  useSessions,
  useMfa,
  usePasskeys,
  useMagicLink,
  useForgotPassword,
  useResetPassword,
  useUpdatePassword,
  useUpdateProfile,
  useOtp,
  MAX_TIMEOUT_MS,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  computeRefreshDelayMs,
  parseExpiresAt,
} from '@custom-auth/react';
import { installDomEnvironment } from '../helpers/dom-shim.mts';
import { mockGlobalFetch, jsonResponse } from '../helpers/mock-fetch.mts';
import { mockGlobalTimers } from '../helpers/timers.mts';

describe('@custom-auth/react', () => {
  test('customFetch defaults credentials=include, sets X-CSRF-Protection, and avoids global storage leak', async () => {
    const dom = installDomEnvironment();
    dom.storage.setItem('auth-token', 'leaked-local-storage-token');
    const fetchMock = mockGlobalFetch(async () => jsonResponse({ ok: true }));

    try {
      // Deprecated setTokenStorage must not hijack default cookie behavior
      setTokenStorage('localStorage');

      await customFetch('/api/auth/update', {
        method: 'POST',
        body: JSON.stringify({ name: 'Ada' }),
      });

      assert.equal(fetchMock.calls.length, 1);
      const call1 = fetchMock.calls[0];
      assert.equal(call1.init.credentials, 'include');
      assert.equal(call1.headers.get('x-csrf-protection'), '1');
      assert.equal(call1.headers.get('content-type'), 'application/json');
      assert.equal(call1.headers.get('authorization'), null);

      // Explicit per-call localStorage mode reads token and allows credential override
      await customFetch('/api/auth/profile', {
        method: 'GET',
        credentials: 'same-origin',
        tokenStorage: 'localStorage',
      });

      const call2 = fetchMock.calls[1];
      assert.equal(call2.init.credentials, 'same-origin');
      assert.equal(call2.headers.get('authorization'), 'Bearer leaked-local-storage-token');
    } finally {
      try {
        fetchMock.restore();
      } finally {
        try {
          await dom.unmount();
        } finally {
          dom.restore();
        }
      }
    }
  });

  test('AuthProvider defaults to cookie storage, supports multiple isolated providers, and clamps silent refresh delay', async () => {
    const dom = installDomEnvironment();
    const timers = mockGlobalTimers();
    const farFutureIso = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000).toISOString(); // 60 days > 2^31-1 ms

    const fetchMock = mockGlobalFetch(async (url) => {
      if (url.endsWith('/session')) {
        return jsonResponse({
          user: { id: 'u1', email: 'cookie@example.com', role: 'user' },
          expiresAt: farFutureIso,
        });
      }
      if (url.endsWith('/login')) {
        return jsonResponse({
          user: { id: 'u1', email: 'cookie@example.com', role: 'user' },
          expiresAt: farFutureIso,
        });
      }
      return jsonResponse({ ok: true });
    });

    try {
      // Utility check
      assert.equal(MAX_TIMEOUT_MS, 2_147_483_647);
      const parsedMs = parseExpiresAt(farFutureIso);
      assert.ok(parsedMs && parsedMs > Date.now());
      const clampedDelay = computeRefreshDelayMs(parsedMs);
      assert.ok(clampedDelay !== null && clampedDelay > 0 && clampedDelay <= MAX_TIMEOUT_MS);

      let cookieAuth!: ReturnType<typeof useAuth>;
      let localAuth!: ReturnType<typeof useAuth>;
      let sessionState!: ReturnType<typeof useSession>;

      function CookieProbe() {
        cookieAuth = useAuth();
        sessionState = useSession();
        return React.createElement('div', null, cookieAuth.user?.email ?? 'anon');
      }

      function LocalProbe() {
        localAuth = useAuth();
        return React.createElement('div', null, localAuth.user?.email ?? 'anon');
      }

      const ProviderComp = AuthProvider as unknown as React.ComponentType<{
        apiBaseUrl?: string;
        tokenStorage?: 'cookie' | 'localStorage';
        children?: React.ReactNode;
      }>;

      await dom.render(
        React.createElement(
          React.Fragment,
          null,
          React.createElement(ProviderComp, { apiBaseUrl: '/api/cookie' }, React.createElement(CookieProbe)),
          React.createElement(
            ProviderComp,
            { apiBaseUrl: '/api/local', tokenStorage: 'localStorage' },
            React.createElement(LocalProbe)
          )
        )
      );

      assert.equal(sessionState.isAuthenticated, true);
      assert.equal(sessionState.user?.email, 'cookie@example.com');

      // Cookie provider never writes localStorage even on signIn
      let signInRes!: Awaited<ReturnType<typeof cookieAuth.signIn>>;
      await act(async () => {
        signInRes = await cookieAuth.signIn('cookie@example.com', 'Password123!');
      });
      assert.equal(signInRes.ok, true);
      assert.equal(
        dom.storage.calls.some((c) => c.op === 'set'),
        false,
        'Cookie-mode AuthProvider must not write to localStorage'
      );

      // Silent refresh timer was scheduled in cookie mode (via expiresAt) and clamped <= MAX_TIMEOUT_MS
      const positiveTimers = timers.scheduled.filter((t) => !t.cleared && t.delay > 0);
      assert.ok(positiveTimers.length >= 1, 'Expected silent refresh timer in cookie mode');
      for (const timer of positiveTimers) {
        assert.ok(
          timer.delay <= 2_147_483_647,
          `Timer delay ${timer.delay} exceeded 32-bit signed int max`
        );
      }
    } finally {
      try {
        await dom.unmount();
      } finally {
        timers.restore();
        fetchMock.restore();
        dom.restore();
      }
    }
  });

  test('Hooks send credentials=include + X-CSRF-Protection and support updated ergonomic signatures', async () => {
    const dom = installDomEnvironment();
    const fetchMock = mockGlobalFetch(async (url) => {
      if (url.endsWith('/session')) {
        return jsonResponse({ user: { id: 'u-99', email: 'hooks@example.com', role: 'user' } });
      }
      if (url.endsWith('/mfa/enable')) return jsonResponse({ success: true });
      if (url.endsWith('/magic-link')) return jsonResponse({ success: true });
      if (url.endsWith('/forgot-password')) return jsonResponse({ success: true });
      if (url.endsWith('/reset-password')) return jsonResponse({ success: true });
      if (url.endsWith('/password/update')) return jsonResponse({ success: true });
      if (url.endsWith('/profile/update')) {
        return jsonResponse({ user: { id: 'u-99', email: 'hooks@example.com', name: 'Updated', role: 'user' } });
      }
      if (url.endsWith('/otp')) return jsonResponse({ success: true });
      if (url.endsWith('/otp/verify')) {
        return jsonResponse({ user: { id: 'u-99', email: 'hooks@example.com', role: 'user' } });
      }
      if (url.endsWith('/register')) {
        // Simulates requireVerifiedEmail: true (user returned without token/expiresAt)
        return jsonResponse({ user: { id: 'u-pending', email: 'pending@example.com', role: 'user' } }, 201);
      }
      return jsonResponse({ ok: true });
    });

    try {
      let auth!: ReturnType<typeof useAuth>;
      let mfa!: ReturnType<typeof useMfa>;
      let magic!: ReturnType<typeof useMagicLink>;
      let forgot!: ReturnType<typeof useForgotPassword>;
      let reset!: ReturnType<typeof useResetPassword>;
      let updatePw!: ReturnType<typeof useUpdatePassword>;
      let updateProf!: ReturnType<typeof useUpdateProfile>;
      let otp!: ReturnType<typeof useOtp>;
      let passkeys!: ReturnType<typeof usePasskeys>;

      function HooksHarness() {
        auth = useAuth();
        mfa = useMfa('/api/auth');
        magic = useMagicLink('/api/auth');
        forgot = useForgotPassword('/api/auth');
        reset = useResetPassword('/api/auth');
        updatePw = useUpdatePassword('/api/auth');
        updateProf = useUpdateProfile('/api/auth');
        otp = useOtp('/api/auth');
        passkeys = usePasskeys('/api/auth');
        return React.createElement('div', null, 'harness');
      }

      const ProviderComp = AuthProvider as unknown as React.ComponentType<{
        apiBaseUrl?: string;
        tokenStorage?: 'cookie' | 'localStorage';
        children?: React.ReactNode;
      }>;

      await dom.render(
        React.createElement(ProviderComp, { apiBaseUrl: '/api/auth' }, React.createElement(HooksHarness))
      );

      await act(async () => {
        // 1-arg and 2-arg enableMfa
        await mfa.enableMfa('123456');
        await mfa.enableMfa('BASE32SECRET', '654321');

        // Optional callbackUrl in useMagicLink
        await magic.requestMagicLink('hooks@example.com');
        await forgot.requestReset('hooks@example.com');
        await reset.resetPassword('tok', 'hooks@example.com', 'NewPass123!');
        await updatePw.updatePassword('OldPass123!', 'NewPass123!');
        await updateProf.updateProfile({ name: 'Updated' });
        await otp.requestOtp('hooks@example.com');
        await otp.verifyOtp('hooks@example.com', '111222');
      });

      assert.equal(typeof passkeys.registerPasskey, 'function');

      const postCalls = fetchMock.calls.filter((c) => c.init.method === 'POST');
      assert.equal(postCalls.length, 9);
      for (const call of postCalls) {
        assert.equal(call.init.credentials, 'include', `Missing credentials: include on ${call.url}`);
        assert.equal(call.headers.get('x-csrf-protection'), '1', `Missing X-CSRF-Protection on ${call.url}`);
      }

      const enable1Body = JSON.parse(postCalls[0].bodyText!);
      assert.deepEqual(enable1Body, { code: '123456' });
      const enable2Body = JSON.parse(postCalls[1].bodyText!);
      assert.deepEqual(enable2Body, { secret: 'BASE32SECRET', code: '654321' });

      // signUp without token/expiresAt falls back to refresh() rather than authenticating unverified user
      const sessionCallsBefore = fetchMock.calls.filter((c) => c.url.endsWith('/session')).length;
      await act(async () => {
        await auth.signUp('pending@example.com', 'Password123!');
      });
      const sessionCallsAfter = fetchMock.calls.filter((c) => c.url.endsWith('/session')).length;
      assert.equal(sessionCallsAfter, sessionCallsBefore + 1);
    } finally {
      try {
        await dom.unmount();
      } finally {
        fetchMock.restore();
        dom.restore();
      }
    }
  });

  test('useAuthClient exposes unified namespaces, typed generic user, and session management hooks', async () => {
    const dom = installDomEnvironment();
    const fetchMock = mockGlobalFetch(async (url, init) => {
      if (url.endsWith('/session')) {
        return jsonResponse({
          user: { id: 'u-client', email: 'client@example.com', role: 'admin', plan: 'pro' },
        });
      }
      if (url.endsWith('/sessions') && init?.method === 'GET') {
        return jsonResponse({
          sessions: [{ id: 's-1', userId: 'u-client', expiresAt: '2027-01-01T00:00:00.000Z', current: true }],
        });
      }
      if (url.includes('/sessions/') && init?.method === 'DELETE') {
        return jsonResponse({ success: true });
      }
      if (url.endsWith('/otp')) {
        return jsonResponse({ success: true });
      }
      return jsonResponse({ ok: true });
    });

    interface AppUser {
      id: string;
      email: string;
      role: string;
      name?: string;
      plan: 'pro' | 'free';
    }

    try {
      let client!: ReturnType<typeof useAuthClient<AppUser>>;
      let typedSession!: ReturnType<typeof useSession<AppUser>>;
      let sessionsHook!: ReturnType<typeof useSessions>;

      function ClientHarness() {
        client = useAuthClient<AppUser>('/api/auth');
        typedSession = useSession<AppUser>();
        sessionsHook = useSessions('/api/auth');
        return React.createElement('div', null, client.user?.plan ?? 'none');
      }

      const ProviderComp = AuthProvider as unknown as React.ComponentType<{
        apiBaseUrl?: string;
        children?: React.ReactNode;
      }>;

      await dom.render(
        React.createElement(ProviderComp, { apiBaseUrl: '/api/auth' }, React.createElement(ClientHarness))
      );

      assert.equal(client.isAuthenticated, true);
      assert.equal(typedSession.user?.plan, 'pro');

      let listed!: Awaited<ReturnType<typeof client.sessions.list>>;
      await act(async () => {
        await client.otp.request('client@example.com');
        listed = await client.sessions.list();
      });
      assert.equal(listed.length, 1);
      assert.equal(listed[0].current, true);

      await act(async () => {
        await sessionsHook.revokeSession('s-1');
      });
      const deleteCalls = fetchMock.calls.filter((c) => c.init.method === 'DELETE');
      assert.equal(deleteCalls.length, 1);
      assert.equal(deleteCalls[0].init.credentials, 'include');
      assert.equal(deleteCalls[0].headers.get('x-csrf-protection'), '1');
    } finally {
      try {
        await dom.unmount();
      } finally {
        fetchMock.restore();
        dom.restore();
      }
    }
  });

  test('Batch A React regressions: use client directive, password constants, 429 Retry-After, refresh preserves session on 500, useUpdateProfile preserves expiresAt, and usePasskeys cancellation copy', async () => {
    // 1. Built dist bundles start with 'use client';
    const mjsCode = await readFile(new URL('../../packages/react/dist/index.mjs', import.meta.url), 'utf8');
    const cjsCode = await readFile(new URL('../../packages/react/dist/index.js', import.meta.url), 'utf8');
    assert.ok(mjsCode.startsWith("'use client';") || mjsCode.startsWith('"use client";'));
    assert.ok(cjsCode.startsWith("'use client';") || cjsCode.startsWith('"use client";'));

    // 2. Password length constants
    assert.equal(MIN_PASSWORD_LENGTH, 8);
    assert.equal(MAX_PASSWORD_LENGTH, 72);

    const dom = installDomEnvironment();
    const timers = mockGlobalTimers();
    let failSession500 = false;
    const initialExpiresAt = new Date(Date.now() + 3600_000).toISOString();

    const fetchMock = mockGlobalFetch(async (url) => {
      if (url.endsWith('/session')) {
        if (failSession500) {
          return jsonResponse({ error: 'Internal Server Error' }, 500);
        }
        return jsonResponse({
          user: { id: 'u-1', email: 'react@example.com', role: 'user' },
          expiresAt: initialExpiresAt,
        });
      }
      if (url.endsWith('/login')) {
        return new Response(JSON.stringify({ error: 'Too many requests' }), {
          status: 429,
          headers: { 'Content-Type': 'application/json', 'Retry-After': '42' },
        });
      }
      if (url.endsWith('/profile/update')) {
        return jsonResponse({ user: { id: 'u-1', email: 'react@example.com', name: 'New Name', role: 'user' } });
      }
      if (url.endsWith('/webauthn/register/options')) {
        return jsonResponse({
          challenge: 'Y2hhbGxlbmdl',
          rp: { name: 'App', id: 'localhost' },
          user: { id: 'dS0x', name: 'react@example.com', displayName: 'React' },
          pubKeyCredParams: [{ alg: -7, type: 'public-key' }],
        });
      }
      return jsonResponse({ ok: true });
    });

    const g = globalThis as Record<string, unknown>;
    const prevNavigator = Object.getOwnPropertyDescriptor(g, 'navigator');
    const prevPublicKeyCredential = Object.getOwnPropertyDescriptor(g, 'PublicKeyCredential');

    try {
      let auth!: ReturnType<typeof useAuth>;
      let sessionState!: ReturnType<typeof useSession>;
      let updateProf!: ReturnType<typeof useUpdateProfile>;
      let passkeys!: ReturnType<typeof usePasskeys>;

      function RegressionHarness() {
        auth = useAuth();
        sessionState = useSession();
        updateProf = useUpdateProfile('/api/auth');
        passkeys = usePasskeys('/api/auth');
        return React.createElement('div', null, auth.user?.name ?? 'none');
      }

      const ProviderComp = AuthProvider as unknown as React.ComponentType<{
        apiBaseUrl?: string;
        children?: React.ReactNode;
      }>;

      await dom.render(
        React.createElement(ProviderComp, { apiBaseUrl: '/api/auth' }, React.createElement(RegressionHarness))
      );

      assert.equal(sessionState.isAuthenticated, true);
      assert.ok(timers.scheduled.some((t) => !t.cleared && t.delay > 0));

      // 3. useUpdateProfile preserves expiresAt (silent refresh timer remains active) when response omits it
      await act(async () => {
        await updateProf.updateProfile({ name: 'New Name' });
      });
      assert.equal(auth.user?.name, 'New Name');
      assert.ok(timers.scheduled.some((t) => !t.cleared && t.delay > 0));

      // 4. refresh() preserves session on 500 error
      failSession500 = true;
      await act(async () => {
        await auth.refresh();
      });
      assert.equal(sessionState.isAuthenticated, true);
      assert.equal(auth.user?.email, 'react@example.com');

      // 5. 429 Retry-After surfaced message on signIn
      let rateLimitedRes!: Awaited<ReturnType<typeof auth.signIn>>;
      await act(async () => {
        rateLimitedRes = await auth.signIn('react@example.com', 'Password123!');
      });
      assert.equal(rateLimitedRes.ok, false);
      assert.ok('error' in rateLimitedRes);
      assert.match(rateLimitedRes.error, /42/);

      // 6. usePasskeys cancellation copy on NotAllowedError
      Object.defineProperty(g, 'PublicKeyCredential', {
        value: function PublicKeyCredential() {},
        configurable: true,
        writable: true,
      });
      Object.defineProperty(g, 'navigator', {
        value: {
          credentials: {
            create: async () => {
              throw new DOMException('User cancelled', 'NotAllowedError');
            },
          },
        },
        configurable: true,
        writable: true,
      });

      await act(async () => {
        await assert.rejects(
          () => passkeys.registerPasskey(),
          /cancelled or timed out/i
        );
      });
    } finally {
      if (prevNavigator) Object.defineProperty(g, 'navigator', prevNavigator);
      else delete g.navigator;
      if (prevPublicKeyCredential) Object.defineProperty(g, 'PublicKeyCredential', prevPublicKeyCredential);
      else delete g.PublicKeyCredential;

      try {
        await dom.unmount();
      } finally {
        timers.restore();
        fetchMock.restore();
        dom.restore();
      }
    }
  });
});
