import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  ConsoleEmailAdapter,
  GitHubProvider,
  GoogleProvider,
  MemoryAdapter,
  RBACManager,
  createAuth,
  decryptSecret,
  encryptSecret,
  github,
  google,
  isEncryptedSecret,
  sha256Hex,
  timingSafeEqual,
  validateAuthConfig,
} from '@custom-auth/core';

describe('@custom-auth/core utilities, zero-config adapters, RBAC, and diagnostics', () => {
  test('MemoryAdapter supports full CRUD for users, sessions, verification tokens, and authenticators, and warns in production', async () => {
    const warnings: string[] = [];
    const originalWarn = console.warn;
    const prevEnv = process.env.NODE_ENV;
    console.warn = (...args: unknown[]) => warnings.push(args.map(String).join(' '));
    process.env.NODE_ENV = 'production';

    try {
      const prodMem = new MemoryAdapter();
      assert.ok(prodMem);
      assert.ok(warnings.some((w) => w.toLowerCase().includes('memoryadapter') || w.toLowerCase().includes('production')));

      const silentWarnings: string[] = [];
      console.warn = (...args: unknown[]) => silentWarnings.push(args.map(String).join(' '));
      new MemoryAdapter({ warnInProduction: false });
      assert.equal(silentWarnings.length, 0);
    } finally {
      console.warn = originalWarn;
      process.env.NODE_ENV = prevEnv;
    }

    const db = new MemoryAdapter();
    const user = await db.createUser({ email: 'mem@example.com', name: 'Mem', role: 'user' });
    assert.equal((await db.getUserByEmail('mem@example.com'))?.id, user.id);
    assert.equal((await db.getUserById(user.id))?.email, 'mem@example.com');

    const updated = await db.updateUser(user.id, { emailVerified: true, name: 'Updated' });
    assert.equal(updated.emailVerified, true);
    assert.equal(updated.name, 'Updated');

    const sess = await db.createSession(user.id, new Date(Date.now() + 60_000));
    assert.equal((await db.getSession(sess.id))?.userId, user.id);
    await db.deleteSession(sess.id);
    assert.equal(await db.getSession(sess.id), null);

    await db.createSession(user.id, new Date(Date.now() + 60_000));
    await db.deleteSessionsByUserId(user.id);

    await db.createVerificationToken({
      token: 'tok-1',
      email: 'mem@example.com',
      type: 'email-verify',
      expiresAt: new Date(Date.now() + 60_000),
    });
    assert.equal((await db.getVerificationToken('tok-1', 'email-verify'))?.email, 'mem@example.com');
    await db.deleteVerificationToken('tok-1', 'email-verify');
    assert.equal(await db.getVerificationToken('tok-1', 'email-verify'), null);

    await db.createAuthenticator({
      credentialID: 'cred-1',
      credentialPublicKey: 'pk-1',
      counter: 1,
      userId: user.id,
      credentialDeviceType: 'singleDevice',
      credentialBackedUp: false,
    });
    assert.equal((await db.getAuthenticatorById('cred-1'))?.counter, 1);
    assert.equal((await db.listAuthenticatorsByUserId(user.id)).length, 1);
    await db.updateAuthenticatorCounter('cred-1', 5);
    assert.equal((await db.getAuthenticatorById('cred-1'))?.counter, 5);

    db.clear();
    assert.equal(await db.getUserByEmail('mem@example.com'), null);
  });

  test('ConsoleEmailAdapter logs verification, password reset, magic link, and OTP without external calls', async () => {
    const logs: string[] = [];
    const customLogs: string[] = [];
    const originalLog = console.log;
    console.log = (...args: unknown[]) => logs.push(args.map(String).join(' '));

    try {
      const emailAdapter = new ConsoleEmailAdapter();
      await emailAdapter.sendVerificationEmail('dev@example.com', 'https://local/verify?t=1');
      await emailAdapter.sendPasswordResetEmail('dev@example.com', 'https://local/reset?t=2');
      await emailAdapter.sendMagicLinkEmail('dev@example.com', 'https://local/magic?t=3');
      await emailAdapter.sendOtpEmail('dev@example.com', '987654');

      const output = logs.join('\n');
      assert.match(output, /https:\/\/local\/verify\?t=1/);
      assert.match(output, /https:\/\/local\/reset\?t=2/);
      assert.match(output, /https:\/\/local\/magic\?t=3/);
      assert.match(output, /987654/);

      const customAdapter = new ConsoleEmailAdapter({
        logger: (msg) => customLogs.push(msg),
        warnInProduction: false,
      });
      await customAdapter.sendOtpEmail('custom@example.com', '654321');
      assert.ok(customLogs.some((line) => line.includes('654321')));

      const prevEnv = process.env.NODE_ENV;
      process.env.NODE_ENV = 'production';
      try {
        const prodBlocked = new ConsoleEmailAdapter({ warnInProduction: false, allowInProduction: false });
        await assert.rejects(
          () => prodBlocked.sendVerificationEmail('p@example.com', 'https://app.test/v'),
          /cannot send emails in production/i
        );
        await assert.rejects(
          () => prodBlocked.sendOtpEmail('p@example.com', '123456'),
          /cannot send emails in production/i
        );

        const prodAllowedLogs: string[] = [];
        const prodAllowed = new ConsoleEmailAdapter({
          warnInProduction: false,
          allowInProduction: true,
          logger: (msg) => prodAllowedLogs.push(msg),
        });
        await prodAllowed.sendOtpEmail('p@example.com', '123456');
        assert.ok(prodAllowedLogs.some((line) => line.includes('123456')));
      } finally {
        process.env.NODE_ENV = prevEnv;
      }
    } finally {
      console.log = originalLog;
    }
  });

  test('RBACManager checks direct permissions, inherited roles, cycles, and missing roles safely', () => {
    const rbac = new RBACManager({
      roles: {
        viewer: { permissions: ['posts:read'] },
        editor: { permissions: ['posts:write'], inherits: ['viewer'] },
        admin: { permissions: ['users:manage'], inherits: ['editor'] },
        cycleA: { permissions: ['a:read'], inherits: ['cycleB'] },
        cycleB: { permissions: ['b:read'], inherits: ['cycleA'] },
      },
    });

    assert.equal(rbac.hasPermission({ id: '1', email: 'a@x.com', role: 'admin' }, 'posts:read'), true);
    assert.equal(rbac.hasPermission({ id: '1', email: 'a@x.com', role: 'admin' }, 'posts:write'), true);
    assert.equal(rbac.hasPermission({ id: '1', email: 'a@x.com', role: 'admin' }, 'users:manage'), true);
    assert.equal(rbac.hasPermission({ id: '2', email: 'v@x.com', role: 'viewer' }, 'posts:write'), false);
    assert.equal(rbac.hasPermission({ id: '3', email: 'c@x.com', role: 'cycleA' }, 'b:read'), true);
    assert.equal(rbac.hasPermission({ id: '3', email: 'c@x.com', role: 'cycleA' }, 'missing'), false);
    assert.equal(rbac.hasPermission({ id: '4', email: 'u@x.com', role: 'unknown' }, 'posts:read'), false);
  });

  test('crypto helpers (sha256Hex, encryptSecret/decryptSecret, timingSafeEqual) and diagnostics work accurately', async () => {
    const hash = await sha256Hex('hello-custom-auth');
    assert.equal(hash.length, 64);
    assert.equal(hash, await sha256Hex('hello-custom-auth'));
    assert.notEqual(hash, await sha256Hex('other'));

    const secretKey = 'encryption-secret-at-least-32-chars-long';
    const encrypted = await encryptSecret('JBSWY3DPEHPK3PXP', secretKey);
    assert.equal(isEncryptedSecret(encrypted), true);
    assert.equal(isEncryptedSecret('JBSWY3DPEHPK3PXP'), false);
    assert.equal(await decryptSecret(encrypted, secretKey), 'JBSWY3DPEHPK3PXP');
    // Strict decrypt rejects unencrypted legacy strings (handled via isEncryptedSecret guard in flows)
    await assert.rejects(() => decryptSecret('JBSWY3DPEHPK3PXP', secretKey), /Invalid encrypted secret format/);

    assert.equal(timingSafeEqual('abc123', 'abc123'), true);
    assert.equal(timingSafeEqual('abc123', 'abc124'), false);
    assert.equal(timingSafeEqual('abc', 'abcd'), false);

    const report = validateAuthConfig({ secret: 'short' });
    assert.equal(report.ok, true);
    assert.equal(report.valid, true);
    assert.ok(report.warnings.some((w) => w.code === 'WEAK_SECRET'));

    const invalidReport = validateAuthConfig({ secret: '' });
    assert.equal(invalidReport.ok, false);
    assert.equal(invalidReport.valid, false);
    assert.ok(invalidReport.errors.some((e) => e.code === 'MISSING_SECRET'));

    const gProvider = google({ clientId: 'g-id', clientSecret: 'g-sec', redirectUri: 'https://app/cb/g' });
    assert.ok(gProvider instanceof GoogleProvider);
    const ghProvider = github({ clientId: 'gh-id', clientSecret: 'gh-sec', redirectUri: 'https://app/cb/gh' });
    assert.ok(ghProvider instanceof GitHubProvider);

    const auth = createAuth({
      secret: 'valid-secret-key-at-least-32-characters',
      adapter: new MemoryAdapter(),
      emailAdapter: new ConsoleEmailAdapter(),
      providers: [gProvider, ghProvider],
    });
    const doctorReport = auth.doctor();
    assert.equal(doctorReport.ok, true);
    assert.equal(doctorReport.valid, true);
    assert.equal(doctorReport.errors.length, 0);
    assert.ok(doctorReport.warnings.some((w) => w.code === 'NO_RATE_LIMITER'));
    assert.ok(doctorReport.issues.some((i) => i.code === 'TOKEN_EXPOSED_IN_JSON'));
    assert.ok(Array.isArray(doctorReport.issues));
  });
});
