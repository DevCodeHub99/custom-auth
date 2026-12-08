import express from 'express';
import {
  createAuth,
  MemoryAdapter,
  ConsoleEmailAdapter,
  toExpressHandler,
  sessionsPlugin,
  auditLogPlugin,
  google,
  github,
} from '@custom-auth/core';
// For production database persistence, swap MemoryAdapter for PrismaAdapter:
// import { PrismaAdapter } from '@custom-auth/prisma';
// import { PrismaClient } from '@prisma/client';

const app = express();
const port = Number(process.env.PORT ?? 3001);
const appUrl = process.env.APP_URL ?? `http://localhost:${port}`;
const isProduction = process.env.NODE_ENV === 'production';
const isDev =
  process.env.NODE_ENV === 'development' || process.env.NODE_ENV === 'test';

function generateEphemeralDevSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function resolveSecret(): string {
  const envSecret = process.env.AUTH_SECRET?.trim();
  if (envSecret) {
    return envSecret;
  }
  if (!isDev) {
    throw new Error(
      'AUTH_SECRET environment variable must be set (32+ characters). Set AUTH_SECRET or run with NODE_ENV=development for local ephemeral defaults.'
    );
  }
  console.warn(
    '[custom-auth] AUTH_SECRET is not set; using an ephemeral dev-only secret. Set AUTH_SECRET for persistent sessions.'
  );
  return generateEphemeralDevSecret();
}

function resolveEmailAdapter() {
  if (isProduction) {
    throw new Error(
      'ConsoleEmailAdapter is disabled in production. Configure ResendEmailAdapter or SmtpEmailAdapter before starting the server.'
    );
  }
  return new ConsoleEmailAdapter();
}

const providers = [
  ...(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
    ? [
        google({
          clientId: process.env.GOOGLE_CLIENT_ID,
          clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        }),
      ]
    : []),
  ...(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET
    ? [
        github({
          clientId: process.env.GITHUB_CLIENT_ID,
          clientSecret: process.env.GITHUB_CLIENT_SECRET,
        }),
      ]
    : []),
];

const auth = createAuth({
  secret: resolveSecret(),
  appUrl, // Automatically derives verifyEmailUrl, resetPasswordUrl, magicLinkUrl, and CSRF origin
  adapter: new MemoryAdapter(),
  emailAdapter: resolveEmailAdapter(),
  emailVerification: true,
  session: { expiresIn: '7d' },
  plugins: [sessionsPlugin(), auditLogPlugin()],
  ...(providers.length > 0 ? { providers } : {}),
});

const report = auth.doctor();
if (!report.ok) {
  console.warn('[auth.doctor]', report.issues);
}

// Mount all /api/auth/* routes using the built-in Express adapter
// (works in both Express 4 and Express 5 and preserves multiple Set-Cookie headers)
app.use('/api/auth', toExpressHandler(auth));

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.listen(port, () => {
  console.log(`Express auth server running on http://localhost:${port}`);
});
