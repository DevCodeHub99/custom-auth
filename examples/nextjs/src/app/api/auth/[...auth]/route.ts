import {
  createAuth,
  ConsoleEmailAdapter,
  google,
  github,
} from '@custom-auth/core';
import { PrismaAdapter } from '@custom-auth/prisma';
import { PrismaClient } from '@prisma/client';

const globalForAuth = globalThis as typeof globalThis & {
  __customAuthNextPrisma?: PrismaClient;
  __customAuthNextDevSecret?: string;
};

const prisma = globalForAuth.__customAuthNextPrisma ?? new PrismaClient();
if (process.env.NODE_ENV !== 'production') {
  globalForAuth.__customAuthNextPrisma = prisma;
}

function generateEphemeralDevSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function resolveAuthSecret(): string {
  const envSecret = process.env.AUTH_SECRET?.trim();
  if (envSecret) {
    return envSecret;
  }

  const isDev =
    process.env.NODE_ENV === 'development' || process.env.NODE_ENV === 'test';
  if (!isDev) {
    throw new Error(
      'AUTH_SECRET environment variable must be set (at least 32 characters) outside development.'
    );
  }

  if (!globalForAuth.__customAuthNextDevSecret) {
    console.warn(
      '[custom-auth] AUTH_SECRET is not set; using an ephemeral dev-only secret. Set AUTH_SECRET in .env.local.'
    );
    globalForAuth.__customAuthNextDevSecret = generateEphemeralDevSecret();
  }
  return globalForAuth.__customAuthNextDevSecret;
}

function resolveEmailAdapter() {
  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'ConsoleEmailAdapter is disabled in production. Configure ResendEmailAdapter or SmtpEmailAdapter in src/app/api/auth/[...auth]/route.ts.'
    );
  }
  return new ConsoleEmailAdapter();
}

let cachedAuth: ReturnType<typeof createAuth> | null = null;

function getAuth(): ReturnType<typeof createAuth> {
  if (cachedAuth) {
    return cachedAuth;
  }

  const appUrl = process.env.NEXT_PUBLIC_APP_URL ?? 'http://localhost:3000';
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

  cachedAuth = createAuth({
    secret: resolveAuthSecret(),
    appUrl,
    adapter: new PrismaAdapter(prisma),
    // Logs verification, password reset, magic-link, and OTP payloads to console in dev only.
    emailAdapter: resolveEmailAdapter(),
    emailVerification: true,
    verifyEmailUrl: `${appUrl}/verify-email`,
    resetPasswordUrl: `${appUrl}/reset-password`,
    magicLinkUrl: `${appUrl}/api/auth/magic-link/verify`,
    ...(providers.length > 0 ? { providers } : {}),
    session: { expiresIn: '7d' },
  });

  return cachedAuth;
}

export const GET = (req: Request) => getAuth().handleRequest(req);
export const POST = (req: Request) => getAuth().handleRequest(req);
export const dynamic = 'force-dynamic';
