import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthError,
  AuthFlows,
  EmailNotVerifiedError,
  GitHubProvider,
  InvalidCredentialsError,
  MemoryAdapter,
  MfaInvalidError,
  MfaRequiredError,
  OAuthError,
  PasswordTooShortError,
  TokenInvalidError,
  UserExistsError,
  UserNotFoundError,
  createAuth,
  decryptSecret,
  isEncryptedSecret,
  sha256Hex,
  type DatabaseAdapter,
  type EmailAdapter,
  type Provider,
  type VerificationToken,
} from '@custom-auth/core';
import { generateTotp } from '../helpers/totp.mts';
import { mockGlobalFetch, jsonResponse } from '../helpers/mock-fetch.mts';
import { extractCookieValue, getSetCookies, makeJsonRequest } from '../helpers/http.mts';

const TEST_SECRET = 'test-auth-secret-at-least-32-characters-long';

interface CapturedEmails {
  verification: Array<{ email: string; url: string }>;
  reset: Array<{ email: string; url: string }>;
  magic: Array<{ email: string; url: string }>;
  otp: Array<{ email: string; code: string }>;
}

function createSpyEmailAdapter(): { adapter: EmailAdapter; sent: CapturedEmails } {
  const sent: CapturedEmails = { verification: [], reset: [], magic: [], otp: [] };
  return {
    sent,
    adapter: {
      async sendVerificationEmail(email, url) {
        sent.verification.push({ email, url });
      },
      async sendPasswordResetEmail(email, url) {
        sent.reset.push({ email, url });
      },
      async sendMagicLinkEmail(email, url) {
        sent.magic.push({ email, url });
      },
      async sendOtpEmail(email, code) {
        sent.otp.push({ email, code });
      },
    },
  };
}

function createSpyDbAdapter() {
  const inner = new MemoryAdapter();
  const storedTokens: VerificationToken[] = [];

  const adapter: DatabaseAdapter = {
    createUser: (d) => inner.createUser(d),
    getUserByEmail: (e) => inner.getUserByEmail(e),
    getUserById: (id) => inner.getUserById(id),
    updateUser: (idOrEmail, d) => inner.updateUser!(idOrEmail, d),
    createSession: (uid, exp) => inner.createSession!(uid, exp),
    getSession: (sid) => inner.getSession!(sid),
    deleteSession: (sid) => inner.deleteSession!(sid),
    deleteSessionsByUserId: (uid) => inner.deleteSessionsByUserId!(uid),
    async createVerificationToken(data) {
      storedTokens.push({ ...data });
      return inner.createVerificationToken!(data);
    },
    getVerificationToken: (t, type) => inner.getVerificationToken!(t, type),
    deleteVerificationToken: (t, type) => inner.deleteVerificationToken!(t, type),
    createAuthenticator: (a) => inner.createAuthenticator!(a),
    getAuthenticatorById: (id) => inner.getAuthenticatorById!(id),
    listAuthenticatorsByUserId: (uid) => inner.listAuthenticatorsByUserId!(uid),
    updateAuthenticatorCounter: (id, c) => inner.updateAuthenticatorCounter!(id, c),
  };

  return { adapter, storedTokens };
}

describe('@custom-auth/core flows', () => {
  test('register, email verification enforcement (requireVerifiedEmail), hashed tokens at rest, and uniform login errors', async () => {
    const { adapter, storedTokens } = createSpyDbAdapter();
    const { adapter: emailAdapter, sent } = createSpyEmailAdapter();

    const flows = new AuthFlows({
      secret: TEST_SECRET,
      adapter,
      emailAdapter,
      bcrypt: { rounds: 4 },
      emailVerification: true,
      requireVerifiedEmail: true,
      verifyEmailUrl: 'https://app.example.com/verify-email',
    });

    await assert.rejects(() => flows.register('bad@example.com', 'short'), PasswordTooShortError);

    const reg = await flows.register('Alice@Example.com', 'Password123!', 'Alice');
    assert.equal(reg.user.email, 'alice@example.com');
    assert.equal(reg.user.emailVerified, false);
    assert.equal(reg.token, undefined); // requireVerifiedEmail prevents pre-verification session token
    assert.equal(reg.requiresEmailVerification, true);

    await assert.rejects(() => flows.register('alice@example.com', 'Password123!'), UserExistsError);

    // Verification token stored in DB must be hashed (never raw)
    assert.equal(sent.verification.length, 1);
    const verifyUrl = new URL(sent.verification[0].url);
    const rawVerifyToken = verifyUrl.searchParams.get('token')!;
    assert.ok(rawVerifyToken);
    const storedVerify = storedTokens.find((t) => t.type === 'email-verify');
    assert.ok(storedVerify);
    assert.notEqual(storedVerify.token, rawVerifyToken);
    assert.equal(storedVerify.token, await sha256Hex(rawVerifyToken));

    // Login blocked with EmailNotVerifiedError (403) before verification
    await assert.rejects(
      () => flows.login('alice@example.com', 'Password123!'),
      (err: unknown) => err instanceof EmailNotVerifiedError && err.statusCode === 403
    );

    // Verify email, then login succeeds
    await flows.verifyEmail(rawVerifyToken, 'alice@example.com');
    const loginRes = await flows.login('alice@example.com', 'Password123!');
    assert.ok('token' in loginRes && loginRes.token.length > 0);

    // Uniform invalid-credential error for unknown user, wrong password, and passwordless user
    await adapter.createUser({ email: 'nopass@example.com', role: 'user', emailVerified: true });
    let msgUnknown = '';
    let msgWrongPw = '';
    let msgPasswordless = '';
    try {
      await flows.login('nobody@example.com', 'Password123!');
    } catch (e) {
      assert.ok(e instanceof InvalidCredentialsError);
      msgUnknown = e.message;
    }
    try {
      await flows.login('alice@example.com', 'WrongPassword1!');
    } catch (e) {
      assert.ok(e instanceof InvalidCredentialsError);
      msgWrongPw = e.message;
    }
    try {
      await flows.login('nopass@example.com', 'Password123!');
    } catch (e) {
      assert.ok(e instanceof InvalidCredentialsError);
      msgPasswordless = e.message;
    }
    assert.equal(msgUnknown, msgWrongPw);
    assert.equal(msgPasswordless, msgWrongPw);
  });

  test('password reset hashes token at rest and invalidates all existing sessions', async () => {
    const { adapter, storedTokens } = createSpyDbAdapter();
    const { adapter: emailAdapter, sent } = createSpyEmailAdapter();

    const auth = createAuth({
      secret: TEST_SECRET,
      adapter,
      emailAdapter,
      bcrypt: { rounds: 4 },
      resetPasswordUrl: 'https://app.example.com/reset-password',
    });

    const flows = new AuthFlows({
      secret: TEST_SECRET,
      adapter,
      emailAdapter,
      bcrypt: { rounds: 4 },
      resetPasswordUrl: 'https://app.example.com/reset-password',
    });

    await flows.register('reset@example.com', 'OldPassword123!');
    const sessionLogin = await flows.login('reset@example.com', 'OldPassword123!');
    assert.ok('token' in sessionLogin);

    // Confirm session is active via /session
    const activeRes = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/session', {
        headers: { Authorization: `Bearer ${sessionLogin.token}` },
      })
    );
    const activeJson = await activeRes.json();
    assert.equal(activeJson.user?.email, 'reset@example.com');

    await flows.requestPasswordReset('reset@example.com', 'https://app.example.com/reset-password');
    const resetUrl = new URL(sent.reset[0].url);
    const rawResetToken = resetUrl.searchParams.get('token')!;
    const storedReset = storedTokens.find((t) => t.type === 'password-reset');
    assert.ok(storedReset);
    assert.notEqual(storedReset.token, rawResetToken);
    assert.equal(storedReset.token, await sha256Hex(rawResetToken));

    await flows.resetPassword(rawResetToken, 'reset@example.com', 'NewPassword456!');

    // Old session JWT must now be rejected because DB sessions were invalidated
    const afterResetRes = await auth.handleRequest(
      new Request('https://app.example.com/api/auth/session', {
        headers: { Authorization: `Bearer ${sessionLogin.token}` },
      })
    );
    const afterResetJson = await afterResetRes.json();
    assert.equal(afterResetJson.user, null);

    // Old password fails, new password succeeds
    await assert.rejects(() => flows.login('reset@example.com', 'OldPassword123!'), InvalidCredentialsError);
    const relogin = await flows.login('reset@example.com', 'NewPassword456!');
    assert.ok('token' in relogin && relogin.token.length > 0);
  });

  test('magic link validates callbackUrl, hashes tokens, defers user creation until verification, and honors disableSignUp', async () => {
    const { adapter, storedTokens } = createSpyDbAdapter();
    const { adapter: emailAdapter, sent } = createSpyEmailAdapter();

    const auth = createAuth({
      secret: TEST_SECRET,
      adapter,
      emailAdapter,
      magicLinkUrl: 'https://app.example.com/api/auth/magic-link/verify',
      csrf: { allowedOrigins: ['https://portal.example.com'] },
    });

    // External callbackUrl rejected with 400
    const badRes = await auth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/magic-link', {
        email: 'magic@example.com',
        callbackUrl: 'https://evil.example/steal',
      })
    );
    assert.equal(badRes.status, 400);

    // Allowed origin or omitted callbackUrl (using config.magicLinkUrl) succeeds
    const goodRes = await auth.handleRequest(
      makeJsonRequest('https://app.example.com/api/auth/magic-link', {
        email: 'magic@example.com',
      })
    );
    assert.equal(goodRes.status, 200);

    // User is NOT auto-created before verification
    assert.equal(await adapter.getUserByEmail('magic@example.com'), null);

    // Token is hashed at rest
    const magicUrl = new URL(sent.magic[0].url);
    const rawMagicToken = magicUrl.searchParams.get('token')!;
    const storedMagic = storedTokens.find((t) => t.type === 'magic-link');
    assert.ok(storedMagic);
    assert.equal(storedMagic.token, await sha256Hex(rawMagicToken));

    // Verify magic link creates verified user & returns session
    const verifyRes = await auth.handleRequest(
      new Request(
        `https://app.example.com/api/auth/magic-link/verify?token=${rawMagicToken}&email=${encodeURIComponent('magic@example.com')}`
      )
    );
    assert.equal(verifyRes.status, 200);
    const verifyJson = await verifyRes.json();
    assert.equal(verifyJson.user.email, 'magic@example.com');
    assert.equal(verifyJson.user.emailVerified, true);
    assert.ok(verifyJson.expiresAt);

    // disableSignUp suppresses magic-link email dispatch without leaking user existence and blocks unknown verification
    const lockedFlows = new AuthFlows({
      secret: TEST_SECRET,
      adapter,
      emailAdapter,
      disableSignUp: true,
    });
    const sentCountBefore = sent.magic.length;
    await lockedFlows.requestMagicLink('newuser@example.com', 'https://app.example.com/cb');
    assert.equal(sent.magic.length, sentCountBefore);
    const seededToken = 'locked-magic-token';
    await adapter.createVerificationToken!({
      token: await sha256Hex(seededToken),
      email: 'newuser@example.com',
      type: 'magic-link',
      expiresAt: new Date(Date.now() + 60_000),
    });
    await assert.rejects(() => lockedFlows.verifyMagicLink(seededToken, 'newuser@example.com'));
  });

  test('OTP scopes tokens per-email (no collision on identical 6-digit codes), defers user creation, and locks out after 5 failed attempts', async () => {
    const adapter = new MemoryAdapter();
    const { adapter: emailAdapter, sent } = createSpyEmailAdapter();
    const flows = new AuthFlows({ secret: TEST_SECRET, adapter, emailAdapter });

    // Force two simultaneous OTP records with identical codes for two different emails
    const sharedCode = '123456';
    const hashA = await sha256Hex(`one@example.com:${sharedCode}`);
    const hashB = await sha256Hex(`two@example.com:${sharedCode}`);
    assert.notEqual(hashA, hashB);

    await adapter.createVerificationToken!({
      token: hashA,
      email: 'one@example.com',
      type: 'email-otp',
      expiresAt: new Date(Date.now() + 300_000),
    });
    await adapter.createVerificationToken!({
      token: hashB,
      email: 'two@example.com',
      type: 'email-otp',
      expiresAt: new Date(Date.now() + 300_000),
    });

    const verifiedA = await flows.verifyOtp('one@example.com', sharedCode);
    assert.equal(verifiedA.user.email, 'one@example.com');
    assert.equal(verifiedA.user.emailVerified, true);

    const verifiedB = await flows.verifyOtp('two@example.com', sharedCode);
    assert.equal(verifiedB.user.email, 'two@example.com');

    // requestOtp does not pre-create user and lockout invalidates after 5 wrong codes
    await flows.requestOtp('lockout@example.com');
    assert.equal(await adapter.getUserByEmail('lockout@example.com'), null);
    const realCode = sent.otp[0].code;
    const wrongCode = realCode === '000000' ? '111111' : '000000';

    for (let i = 0; i < 5; i++) {
      await assert.rejects(() => flows.verifyOtp('lockout@example.com', wrongCode), TokenInvalidError);
    }
    // Even the real code must now fail because 5 failures invalidated the OTP
    await assert.rejects(() => flows.verifyOtp('lockout@example.com', realCode), TokenInvalidError);
  });

  test('MFA encrypts secret at rest, supports optional secret in enableMfa, enforces 5-attempt lockout, and disables cleanly', async () => {
    const { adapter, storedTokens } = createSpyDbAdapter();
    const flows = new AuthFlows({
      secret: TEST_SECRET,
      adapter,
      bcrypt: { rounds: 4 },
    });

    await assert.rejects(() => flows.setupMfa('nonexistent-user-id'), UserNotFoundError);

    const { user } = await flows.register('mfa@example.com', 'Password123!');
    const setup = await flows.setupMfa(user.id);
    assert.ok(setup.secret);
    assert.ok(setup.otpauthUrl.startsWith('otpauth://totp/'));
    assert.ok(setup.qrCodeUrl.startsWith('data:image/png;base64,'));

    const storedUserAfterSetup = await adapter.getUserById(user.id);
    assert.ok(storedUserAfterSetup?.mfaSecret);
    assert.equal(isEncryptedSecret(storedUserAfterSetup.mfaSecret), true);
    assert.notEqual(storedUserAfterSetup.mfaSecret, setup.secret);
    assert.equal(await decryptSecret(storedUserAfterSetup.mfaSecret, TEST_SECRET), setup.secret);

    // 2-arg enableMfa(userId, code) works without passing secret
    const code = generateTotp(setup.secret);
    await flows.enableMfa(user.id, code);

    // Login yields MfaRequiredError / mfaRequired with hashed mfa-pending token
    const loginOut = await flows.login('mfa@example.com', 'Password123!');
    assert.ok('mfaRequired' in loginOut && loginOut.mfaRequired === true);
    const pendingStored = storedTokens.find((t) => t.type === 'mfa-pending');
    assert.ok(pendingStored);
    assert.equal(pendingStored.token, await sha256Hex(loginOut.tempToken));

    // 5 invalid TOTP attempts lock out the pending MFA token
    const badCode = code === '000000' ? '999999' : '000000';
    for (let i = 0; i < 5; i++) {
      await assert.rejects(() => flows.verifyMfaToken(loginOut.tempToken, badCode), MfaInvalidError);
    }
    await assert.rejects(() => flows.verifyMfaToken(loginOut.tempToken, code), TokenInvalidError);

    // Fresh MFA login + valid verification succeeds
    const loginOut2 = await flows.login('mfa@example.com', 'Password123!');
    assert.ok('tempToken' in loginOut2);
    const verified = await flows.verifyMfaToken(loginOut2.tempToken, generateTotp(setup.secret));
    assert.equal(verified.user.email, 'mfa@example.com');
    assert.ok(verified.token);

    // Disable clears mfaEnabled and mfaSecret
    await flows.disableMfa(user.id, generateTotp(setup.secret));
    const afterDisable = await adapter.getUserById(user.id);
    assert.equal(afterDisable?.mfaEnabled, false);
    assert.equal(afterDisable?.mfaSecret, undefined);

    // Legacy 3-arg enableMfa(userId, secret, code) + plaintext mfaSecret compatibility
    const setup2 = await flows.setupMfa(user.id);
    await adapter.updateUser!(user.id, { mfaSecret: setup2.secret }); // simulate legacy plaintext DB record
    await flows.enableMfa(user.id, setup2.secret, generateTotp(setup2.secret));
    assert.equal((await adapter.getUserById(user.id))?.mfaEnabled, true);
  });

  test('WebAuthn hashes challenge at rest and verifies challenge belongs to authenticated user email', async () => {
    const { adapter, storedTokens } = createSpyDbAdapter();
    const flows = new AuthFlows({
      secret: TEST_SECRET,
      adapter,
      bcrypt: { rounds: 4 },
      webauthn: {
        rpName: 'CustomAuthTest',
        rpID: 'example.com',
        origin: 'https://example.com',
      },
    });

    const { user: userA } = await flows.register('webauthn-a@example.com', 'Password123!');
    const { user: userB } = await flows.register('webauthn-b@example.com', 'Password123!');

    const regOpts = await flows.generateRegistrationOptions(userA.id);
    assert.ok(regOpts.challenge);
    const challengeRecord = storedTokens.find((t) => t.type === 'webauthn-challenge');
    assert.ok(challengeRecord);
    assert.equal(challengeRecord.token, await sha256Hex(regOpts.challenge));
    assert.equal(challengeRecord.email, userA.email);

    // User B trying to redeem User A's challenge must be rejected before WebAuthn verification
    await assert.rejects(
      () =>
        flows.verifyRegistration(
          userB.id,
          {
            id: 'cred',
            rawId: 'cred',
            type: 'public-key',
            response: { clientDataJSON: '', attestationObject: '' },
            clientExtensionResults: {},
          },
          regOpts.challenge
        ),
      (err: unknown) => err instanceof AuthError
    );
  });

  test('OAuth guards pre-hijack of unverified password accounts, uses timingSafeEqual state, supports plain provider config + redirectTo, and GitHub prefers primary verified email', async () => {
    const adapter = new MemoryAdapter();

    // Unverified local password account must NOT be silently hijacked by OAuth
    await adapter.createUser({
      email: 'victim@example.com',
      passwordHash: 'hashed-pw',
      role: 'user',
      emailVerified: false,
    });

    const fakeProvider: Provider = {
      id: 'fakeoauth',
      name: 'FakeOAuth',
      type: 'oauth',
      getAuthorizationUrl: (state: string) => `https://oauth.example.com/auth?state=${state}`,
      getTokens: async () => ({ accessToken: 'tok-123' }),
      getUserProfile: async () => ({
        id: 'p-1',
        email: 'victim@example.com',
        name: 'Victim',
      }),
    };

    const flows = new AuthFlows({
      secret: TEST_SECRET,
      adapter,
      providers: [fakeProvider],
    });

    // State mismatch rejected
    await assert.rejects(
      () => flows.handleOAuthCallback('fakeoauth', 'code-1', 'state-a', 'state-b'),
      OAuthError
    );

    // Pre-hijacking rejected with OAuthError
    await assert.rejects(
      () => flows.handleOAuthCallback('fakeoauth', 'code-1', 'valid-state', 'valid-state'),
      OAuthError
    );

    // Plain provider config + redirectTo cookie flow via HTTP handlers
    const fetchMock = mockGlobalFetch(async (url) => {
      if (url.includes('github.com/login/oauth/access_token')) {
        return jsonResponse({ access_token: 'gh-access-token' });
      }
      if (url === 'https://api.github.com/user') {
        return jsonResponse({ id: 42, login: 'octocat', name: 'Octo Cat' });
      }
      if (url === 'https://api.github.com/user/emails') {
        return jsonResponse([
          { email: 'secondary@example.com', verified: true, primary: false },
          { email: 'primary@example.com', verified: true, primary: true },
        ]);
      }
      return jsonResponse({}, 404);
    });

    try {
      const gh = new GitHubProvider({
        clientId: 'cid',
        clientSecret: 'csec',
        redirectUri: 'https://app.example.com/api/auth/callback/github',
      });
      const ghProfile = await gh.getUserProfile('gh-access-token');
      assert.equal(ghProfile.email, 'primary@example.com');

      const auth = createAuth({
        secret: TEST_SECRET,
        adapter,
        providers: [
          {
            id: 'github',
            clientId: 'cid',
            clientSecret: 'csec',
          },
        ],
      });

      // Invalid external redirectTo rejected with 400
      const badRedirectRes = await auth.handleRequest(
        new Request('https://app.example.com/api/auth/oauth/github?redirectTo=https://evil.example/pwn')
      );
      assert.equal(badRedirectRes.status, 400);

      // Valid same-origin redirectTo sets oauth_state_github + redirect cookie and 302 to GitHub
      const oauthStartRes = await auth.handleRequest(
        new Request('https://app.example.com/api/auth/oauth/github?redirectTo=%2Fdashboard')
      );
      assert.equal(oauthStartRes.status, 302);
      const startLocation = new URL(oauthStartRes.headers.get('location')!);
      assert.equal(startLocation.origin, 'https://github.com');
      assert.equal(
        startLocation.searchParams.get('redirect_uri'),
        'https://app.example.com/api/auth/callback/github'
      );
      const stateParam = startLocation.searchParams.get('state')!;
      const startCookies = getSetCookies(oauthStartRes);
      const cookieHeader = startCookies.map((c) => c.split(';')[0]).join('; ');

      const callbackRes = await auth.handleRequest(
        new Request(
          `https://app.example.com/api/auth/callback/github?code=gh-code&state=${stateParam}`,
          { headers: { Cookie: cookieHeader } }
        )
      );
      assert.equal(callbackRes.status, 302);
      assert.equal(callbackRes.headers.get('location'), 'https://app.example.com/dashboard');
      const cbCookies = getSetCookies(callbackRes);
      assert.ok(extractCookieValue(cbCookies, 'auth-token'));
    } finally {
      fetchMock.restore();
    }
  });

  test('Batch A AuthFlows regressions: updateProfile emailVerified reset, setupMfa overwrite guard, OTP/MagicLink MFA + unverified passwordHash clear, and WebAuthn response.id validation', async () => {
    const adapter = new MemoryAdapter();
    const { adapter: emailAdapter, sent } = createSpyEmailAdapter();
    const flows = new AuthFlows({
      secret: TEST_SECRET,
      adapter,
      emailAdapter,
      bcrypt: { rounds: 4 },
      magicLinkUrl: 'https://app.example.com/magic',
      webauthn: { rpName: 'Test', rpID: 'example.com', origin: 'https://example.com' },
    });

    // 1. updateProfile email change resets emailVerified: false
    const { user } = await flows.register('profile-orig@example.com', 'Password123!');
    await adapter.updateUser(user.id, { emailVerified: true });
    const updated = await flows.updateProfile(user.id, { email: 'profile-new@example.com' });
    assert.equal(updated.email, 'profile-new@example.com');
    assert.equal(updated.emailVerified, false);

    // 2. setupMfa refuses overwrite when mfaEnabled: true
    const mfaSetup = await flows.setupMfa(user.id);
    await flows.enableMfa(user.id, generateTotp(mfaSetup.secret));
    await assert.rejects(() => flows.setupMfa(user.id), /already enabled|disable/i);

    // 3. verifyOtp & verifyMagicLink enforce MfaRequiredError when mfaEnabled: true
    await flows.requestOtp('profile-new@example.com');
    const otpCode = sent.otp[sent.otp.length - 1].code;
    await assert.rejects(() => flows.verifyOtp('profile-new@example.com', otpCode), MfaRequiredError);

    await flows.requestMagicLink('profile-new@example.com', 'https://app.example.com/cb');
    const magicToken = new URL(sent.magic[sent.magic.length - 1].url).searchParams.get('token')!;
    await assert.rejects(() => flows.verifyMagicLink(magicToken, 'profile-new@example.com'), MfaRequiredError);

    // 4. verifyOtp & verifyMagicLink clear unverified passwordHash to prevent pre-hijack
    const unverifiedA = await adapter.createUser({
      email: 'unv-otp@example.com',
      passwordHash: 'attacker-hash',
      role: 'user',
      emailVerified: false,
    });
    await flows.requestOtp('unv-otp@example.com');
    const unvOtp = sent.otp[sent.otp.length - 1].code;
    await flows.verifyOtp('unv-otp@example.com', unvOtp);
    const afterOtp = await adapter.getUserById(unverifiedA.id);
    assert.equal(afterOtp?.emailVerified, true);
    assert.equal(afterOtp?.passwordHash, undefined);

    const unverifiedB = await adapter.createUser({
      email: 'unv-magic@example.com',
      passwordHash: 'attacker-hash',
      role: 'user',
      emailVerified: false,
    });
    await flows.requestMagicLink('unv-magic@example.com', 'https://app.example.com/cb');
    const unvMagicTok = new URL(sent.magic[sent.magic.length - 1].url).searchParams.get('token')!;
    await flows.verifyMagicLink(unvMagicTok, 'unv-magic@example.com');
    const afterMagic = await adapter.getUserById(unverifiedB.id);
    assert.equal(afterMagic?.emailVerified, true);
    assert.equal(afterMagic?.passwordHash, undefined);

    // 5. webauthn non-string response.id rejected
    const regOpts = await flows.generateRegistrationOptions(user.id);
    await assert.rejects(
      () =>
        flows.verifyRegistration(
          user.id,
          {
            id: 12345 as unknown as string,
            rawId: 'cred',
            type: 'public-key',
            response: { clientDataJSON: '', attestationObject: '' },
            clientExtensionResults: {},
          },
          regOpts.challenge
        ),
      AuthError
    );
  });
});
