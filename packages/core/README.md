# @custom-auth/core

---

### 📦 Ecosystem Packages
* 🔑 **[Core Engine (@custom-auth/core)](https://www.npmjs.com/package/@custom-auth/core)** — The core framework-agnostic auth engine.
* ⚛️ **[React SDK (@custom-auth/react)](https://www.npmjs.com/package/@custom-auth/react)** — React hooks and context provider.
* 🌐 **[Next.js SDK (@custom-auth/nextjs)](https://www.npmjs.com/package/@custom-auth/nextjs)** — Edge-compatible Next.js helpers and middleware.
* 🗄️ **Database Adapters:**
  * [Prisma (@custom-auth/prisma)](https://www.npmjs.com/package/@custom-auth/prisma)
  * [Drizzle (@custom-auth/drizzle)](https://www.npmjs.com/package/@custom-auth/drizzle)
  * [Mongoose (@custom-auth/mongoose)](https://www.npmjs.com/package/@custom-auth/mongoose)
* ✉️ **Email Adapters:**
  * [Nodemailer (@custom-auth/adapter-nodemailer)](https://www.npmjs.com/package/@custom-auth/adapter-nodemailer)
  * [Resend (@custom-auth/adapter-resend)](https://www.npmjs.com/package/@custom-auth/adapter-resend)

---


The framework-agnostic authentication engine that powers the entire `@custom-auth` ecosystem.

## Installation

`@custom-auth/core` includes built-in `MemoryAdapter` and `ConsoleEmailAdapter` so you can start locally with zero external dependencies, then swap in production database and email adapters when ready:

```bash
# Zero-config local quick start
npm install @custom-auth/core

# Production example 1: Prisma + Resend
npm install @custom-auth/core @custom-auth/prisma @custom-auth/adapter-resend

# Production example 2: Drizzle + Nodemailer
npm install @custom-auth/core @custom-auth/drizzle @custom-auth/adapter-nodemailer
```

*(See the Ecosystem Packages list above for all available adapters)*

## Quick Start (Zero-Config Local Dev)

Start immediately with `createDevAuth()` (zero boilerplate) or `createAuth({ appUrl })` with `MemoryAdapter` and `ConsoleEmailAdapter`:

```typescript
import { createServer } from 'node:http';
import { createDevAuth, toNodeHandler } from '@custom-auth/core';

export const auth = createDevAuth({
  // Optional: enable active session management & structured audit logs
  // plugins: [sessionsPlugin(), auditLogPlugin()],
});

// Check configuration health at startup
const report = auth.doctor();
if (!report.ok) console.warn('Auth config issues:', report.issues);

// Mount on Node.js http (or use toExpressHandler(auth) with Express)
createServer(toNodeHandler(auth)).listen(3001);
```

## Production Setup & Simplified `appUrl` Config

Pass `appUrl` to auto-derive `verifyEmailUrl`, `resetPasswordUrl`, `magicLinkUrl`, WebAuthn `origin`/`rpID`, and CSRF origins—or use `createProductionAuth()` for strict defaults (`requireVerifiedEmail: true`, `omitTokenInResponse: true`, rate limiting):

```typescript
import {
  createProductionAuth,
  google,
  github,
  oidc,
  RateLimiter,
  HttpRedisRateLimitStore,
  sessionsPlugin,
  auditLogPlugin,
  apiKeysPlugin,
} from '@custom-auth/core';
import { PrismaAdapter } from '@custom-auth/prisma';
import { ResendEmailAdapter } from '@custom-auth/adapter-resend';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

export const auth = createProductionAuth({
  secret: process.env.AUTH_SECRET!, // or omit when AUTH_SECRET is set in env
  appUrl: 'https://yourapp.com',    // derives verify/reset/magicLink URLs & WebAuthn
  adapter: new PrismaAdapter(prisma),
  emailAdapter: new ResendEmailAdapter({
    apiKey: process.env.RESEND_API_KEY!,
    from: 'Auth <no-reply@yourdomain.com>',
  }),
  rateLimiter: new RateLimiter(
    new HttpRedisRateLimitStore({
      url: process.env.UPSTASH_REDIS_REST_URL!,
      token: process.env.UPSTASH_REDIS_REST_TOKEN!,
    })
  ),
  rateLimit: { trustProxy: true },
  providers: [
    google({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
    }),
    github({
      clientId: process.env.GITHUB_CLIENT_ID!,
      clientSecret: process.env.GITHUB_CLIENT_SECRET!,
    }),
    oidc({
      id: 'okta',
      name: 'Okta SSO',
      clientId: process.env.OKTA_CLIENT_ID!,
      clientSecret: process.env.OKTA_CLIENT_SECRET,
      issuer: process.env.OKTA_ISSUER!, // auto-discovers OIDC endpoints + uses PKCE S256
    }),
  ],
  plugins: [
    sessionsPlugin(),
    auditLogPlugin({ piiMode: 'masked' }), // 'masked' | 'hashed' | 'raw'
    apiKeysPlugin({ allowedScopes: ['sessions:read'], maxExpiresInDays: 365, maxKeysPerUser: 25 }),
  ],
});
```

## Built-in Account Lifecycle Routes

In addition to credential, passwordless, MFA, WebAuthn, and OAuth/OIDC routes, `@custom-auth/core` exposes authenticated account data endpoints:

- `GET /account/export` — exports sanitized user profile, active sessions, and authenticator metadata (`AuthFlows.exportUserData(userId)`).
- `DELETE /account` — revokes sessions/API keys and deletes the user account (`AuthFlows.deleteUser(userId)`).

## Framework Handlers & Diagnostics

### Express (`toExpressHandler`)

```typescript
import express from 'express';
import { createAuth, toExpressHandler } from '@custom-auth/core';

const app = express();
const auth = createAuth({ /* ... */ });

// Works in both Express 4 and Express 5; preserves multi-value Set-Cookie headers
app.use('/api/auth', toExpressHandler(auth));
```

### Node.js `http` (`toNodeHandler`)

```typescript
import { createServer } from 'node:http';
import { toNodeHandler } from '@custom-auth/core';

createServer(toNodeHandler(auth)).listen(3001);
```

### Web Standard (`auth.handleRequest`)

For Next.js App Router, Hono, Cloudflare Workers, Bun, or Deno:

```typescript
export const GET = (req: Request) => auth.handleRequest(req);
export const POST = (req: Request) => auth.handleRequest(req);
```

### Startup Diagnostics (`auth.doctor()` / `validateAuthConfig`)

```typescript
const report = auth.doctor();
// report: { ok: boolean, valid: boolean, errors, warnings, info, issues }
```

## Programmatic Usage (`AuthFlows`)

If you need to trigger authentication logic programmatically (e.g., in a seed script, testing, or custom setup), you can instantiate `AuthFlows` directly:

```typescript
import { AuthFlows } from '@custom-auth/core';

const flows = new AuthFlows(authConfig);

// Register a new user
const { user, token } = await flows.register(email, password, name);

// Login a user
const result = await flows.login(email, password); // returns { user, token } or { mfaRequired: true, tempToken }

// Request password reset
await flows.requestPasswordReset(email, 'https://yourapp.com/reset-password');

// Reset password
await flows.resetPassword(token, email, newPassword);

// Send magic link
await flows.requestMagicLink(email, 'https://yourapp.com/api/auth/magic-link/verify');

// Verify magic link
const { user: magicUser, token: sessionToken } = await flows.verifyMagicLink(token, email);

// Request Email OTP (One-Time Password)
await flows.requestOtp(email);

// Verify Email OTP
const { user: otpUser, token: otpSessionToken } = await flows.verifyOtp(email, code);

// MFA (TOTP): setup -> enable -> verify
const { qrCodeUrl } = await flows.setupMfa(user.id);
await flows.enableMfa(user.id, totpCode); // secret is optional (3-arg legacy form also supported)
```




## Documentation

For full documentation, please visit the [Main Repository](https://github.com/DevCodeHub99/custom-auth).

