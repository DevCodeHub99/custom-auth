# @custom-auth — Authentication SDK

> Production-grade, framework-agnostic authentication for Node.js, edge runtimes, and browser apps.

[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-blue)](https://www.typescriptlang.org/)
[![NPM Version](https://img.shields.io/npm/v/@custom-auth/core?color=green&label=NPM)](https://www.npmjs.com/package/@custom-auth/core)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/DevCodeHub99/custom-auth?style=social)](https://github.com/DevCodeHub99/custom-auth)
[![CI Build](https://img.shields.io/github/actions/workflow/status/DevCodeHub99/custom-auth/ci.yml?branch=main)](https://github.com/DevCodeHub99/custom-auth/actions)
---

## Table of Contents

1. [Overview](#overview)
   - [Why `@custom-auth`?](#why-custom-auth)
2. [Packages](#packages)
3. [Installation](#installation)
4. [Quick Start](#quick-start)
   - [5-Minute Zero-Config Quick Start](#5-minute-zero-config-quick-start)
   - [Production Quick Start](#production-quick-start)
5. [Configuration Reference](#configuration-reference)
6. [Database Adapters](#database-adapters)
   - [Drizzle](#drizzle-orm-recommended)
   - [Prisma](#prisma)
   - [Mongoose](#mongoose)
   - [Custom Adapter](#custom-adapter)
7. [Email Adapters](#email-adapters)
   - [Console — Local Dev](#option-a--console-local-dev-zero-config)
   - [SMTP — Nodemailer](#option-b--smtp-nodemailer)
   - [Resend](#option-c--resend-edge-compatible)
   - [Custom Templates](#custom-email-templates)
8. [Framework Integration](#framework-integration)
   - [Next.js App Router](#nextjs-app-router)
   - [Next.js Pages Router](#nextjs-pages-router)
   - [Express](#express)
   - [Node.js http](#nodejs-http)
   - [Hono](#hono)
   - [Fastify](#fastify)
9. [React Frontend SDK](#react-frontend-sdk)
10. [Next.js Server Helpers](#nextjs-server-helpers)
11. [API Routes Reference](#api-routes-reference)
12. [Auth Features](#auth-features)
    - [Email / Password](#email--password)
    - [Magic Link (Passwordless)](#magic-link-passwordless)
    - [Email OTP (Passwordless)](#email-otp-passwordless)
    - [WebAuthn / Passkeys (Passwordless)](#webauthn--passkeys-passwordless)
    - [OAuth & OIDC (Google, GitHub, Okta, Keycloak)](#oauth--oidc-google-github-okta-keycloak)
    - [MFA (TOTP)](#mfa-totp)
    - [Session Management](#session-management)
    - [Password Reset](#password-reset)
    - [Email Verification](#email-verification)
13. [Plugins (`sessionsPlugin`, `auditLogPlugin`, `apiKeysPlugin`)](#plugins-sessionsplugin-auditlogplugin-apikeysplugin)
14. [RBAC — Role-Based Access Control](#rbac--role-based-access-control)
15. [Rate Limiting](#rate-limiting)
16. [Lifecycle Hooks & Startup Diagnostics (`auth.doctor()`)](#lifecycle-hooks--startup-diagnostics-authdoctor)
17. [Error Handling](#error-handling)
18. [Security](#security)
    - [Production Security Checklist](#production-security-checklist)
19. [Upgrading & Database Migrations](#upgrading--database-migrations)
20. [Environment Variables](#environment-variables)
21. [Development Setup](#development-setup)

---

## Overview

`@custom-auth` is a modular, framework-agnostic authentication SDK built on standard Web APIs (`Request` / `Response`). It runs identically on Node.js servers, Vercel Edge Functions, Cloudflare Workers, and Next.js App Router.

**Key principles:**
- **No magic** — every behaviour is explicit and configurable
- **Web-standard** — works wherever `fetch` works
- **Adapter pattern** — swap databases and email providers without touching auth logic
- **Typed errors** — every failure is a catchable, typed `AuthError` subclass
- **Fully typed** — 100% TypeScript, no `any` at the public API boundary

### Why `@custom-auth`?

| Capability | `@custom-auth` | Auth.js | Better Auth | Lucia |
|---|---|---|---|---|
| **Database schemas** | Zero-CLI — bring standard Drizzle, Prisma, or Mongoose models directly | Adapter-coupled schemas | CLI schema generation required | Manual DIY queries & tables |
| **Execution surface** | Framework-agnostic Web `Request`/`Response` (`createAuth`) + direct `AuthFlows` | Framework-specific wrappers | Framework handler plugins | Low-level session primitives only |
| **Zero-config local dev** | Built-in `createDevAuth()`, `MemoryAdapter`, and `ConsoleEmailAdapter` | Requires adapter/env setup | Requires DB adapter setup | Manual setup |
| **Session architecture** | Dual-layer `HS256` JWT + DB `jti` revocation (`sessionsPlugin` + `verifySession`) | JWT or DB (separate modes) | DB session + cookie cache | DB session primitives |
| **AI / machine access** | Built-in `apiKeysPlugin` (`ca_live_*`, SHA-256 hashed, scoped, expiring) | DIY | Plugin | DIY |
| **License & lock-in** | MIT open source, self-hosted, zero SaaS lock-in | ISC open source | MIT open source | MIT open source |

---

## Packages

| Package | Version | Description |
|---|---|---|
| [`@custom-auth/core`](./packages/core) | `1.1.0` | Core auth engine — flows, handlers, session, RBAC, MFA, plugins, `MemoryAdapter`, `ConsoleEmailAdapter` |
| [`@custom-auth/react`](./packages/react) | `1.1.0` | React hooks and context provider (cookie-first by default) |
| [`@custom-auth/nextjs`](./packages/nextjs) | `1.1.0` | Edge-compatible Next.js middleware + server helpers |
| [`@custom-auth/drizzle`](./packages/adapters/drizzle) | `1.1.0` | Drizzle ORM adapter + ready-to-use PostgreSQL schema |
| [`@custom-auth/prisma`](./packages/adapters/prisma) | `1.1.0` | Prisma ORM adapter (`PrismaClientLike`) |
| [`@custom-auth/mongoose`](./packages/adapters/mongoose) | `1.1.0` | Mongoose / MongoDB adapter |
| [`@custom-auth/adapter-nodemailer`](./packages/adapters/nodemailer) | `1.1.0` | SMTP email adapter (Gmail, Brevo, Zoho, SES, custom…) |
| [`@custom-auth/adapter-resend`](./packages/adapters/resend) | `1.1.0` | Resend API email adapter (edge-safe, fetch-only) |

---

## Installation

Start in seconds with `@custom-auth/core` alone (includes `MemoryAdapter` + `ConsoleEmailAdapter`), then add production adapters when ready:

```bash
# Core (includes MemoryAdapter + ConsoleEmailAdapter for instant local dev)
npm install @custom-auth/core

# Database adapter — pick one for production
npm install @custom-auth/drizzle          # Drizzle ORM + PostgreSQL
npm install @custom-auth/prisma           # Prisma
npm install @custom-auth/mongoose         # Mongoose / MongoDB

# Email adapter — pick one for production
npm install @custom-auth/adapter-nodemailer   # SMTP (Node.js only)
npm install @custom-auth/adapter-resend       # Resend API (edge-compatible)

# Frontend / Next.js
npm install @custom-auth/react     # React hooks
npm install @custom-auth/nextjs    # Next.js server helpers + middleware
```

---

## Quick Start

### 5-Minute Zero-Config Quick Start

Go from zero to a working auth server in under 5 minutes — no database or SMTP setup needed:

```ts
import { createServer } from 'node:http';
import { createDevAuth, toNodeHandler } from '@custom-auth/core';

export const auth = createDevAuth(); // zero-config dev server (MemoryAdapter + ConsoleEmailAdapter + appUrl)

// Optional startup diagnostics
const report = auth.doctor();
if (!report.ok) console.warn('Auth diagnostics:', report.issues);

createServer(toNodeHandler(auth)).listen(3001, () => {
  console.log('Auth server running on http://localhost:3001');
});
```

Test it right away with `curl`:

```bash
curl -i -X POST http://localhost:3001/api/auth/register \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Protection: 1" \
  -d '{"email":"alice@example.com","password":"password123","name":"Alice"}'
```

### Production Quick Start

When moving to production, swap `MemoryAdapter` + `ConsoleEmailAdapter` for a database and email adapter:

```ts
import express from 'express';
import { createAuth, toExpressHandler, google } from '@custom-auth/core';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import { SmtpEmailAdapter, smtpPresets } from '@custom-auth/adapter-nodemailer';
import {
  db,
  usersTable,
  sessionsTable,
  verificationTokensTable,
  authenticatorsTable,
} from './db/schema';

export const auth = createAuth({
  secret: process.env.AUTH_SECRET!, // >= 32 chars in production (also read from process.env.AUTH_SECRET automatically)
  appUrl: process.env.APP_URL,        // auto-derives verifyEmailUrl, resetPasswordUrl, magicLinkUrl, and CSRF origins

  adapter: new DrizzleAdapter({
    db,
    usersTable,
    sessionsTable,
    verificationTokensTable,
    authenticatorsTable,
  }),

  emailAdapter: new SmtpEmailAdapter({
    ...smtpPresets.brevo,
    auth: { user: process.env.SMTP_USER!, pass: process.env.SMTP_PASS! },
    from: 'My App <noreply@yourdomain.com>',
  }),

  emailVerification: true,
  requireVerifiedEmail: true,
  cookies: { omitTokenInResponse: true },
  rateLimit: { trustProxy: true },
  providers: [
    google({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
    }),
  ],
});

const app = express();
app.use('/api/auth', toExpressHandler(auth));
app.listen(3001);
```

---

## Configuration Reference

```ts
import {
  createAuth,
  createDevAuth,
  createProductionAuth,
  google,
  github,
  oidc,
  sessionsPlugin,
  auditLogPlugin,
  apiKeysPlugin,
  HttpRedisRateLimitStore,
  RateLimiter,
} from '@custom-auth/core';

createAuth({
  // ── Core & Auto-Derivation ───────────────────────────────────────────
  secret: string,             // optional if process.env.AUTH_SECRET is set (min 32 chars in prod)
  appUrl: string,             // e.g. 'https://yourapp.com' -> derives verify/reset/magicLink URLs, WebAuthn & CSRF
  basePath: '/api/auth',      // auth route mount prefix (default: '/api/auth')
  plugins: [sessionsPlugin(), auditLogPlugin(), apiKeysPlugin()],

  // ── Database ─────────────────────────────────────────────────────────
  adapter: DatabaseAdapter,   // MemoryAdapter | DrizzleAdapter | PrismaAdapter | MongooseAdapter | custom

  // ── Email ─────────────────────────────────────────────────────────────
  emailAdapter: EmailAdapter, // ConsoleEmailAdapter | SmtpEmailAdapter | ResendEmailAdapter | custom

  // ── Sessions ─────────────────────────────────────────────────────────
  session: {
    expiresIn: '7d',          // string (e.g. "1d", "2h") or number (seconds). Default: "7d"
  },

  // ── Cookies ──────────────────────────────────────────────────────────
  cookies: {
    httpOnly: true,           // default: true
    sameSite: 'Lax',          // 'Lax' | 'Strict' | 'None'. Default: 'Lax'
    // secure is auto-detected: true in production, false in development
    path: '/',
    // maxAge syncs with session.expiresIn unless overridden here
    omitTokenInResponse: false, // set true in production to keep tokens exclusively in HttpOnly cookies
  },

  // ── Password hashing ─────────────────────────────────────────────────
  bcrypt: {
    rounds: 12,               // default: 10. Range 10–12 recommended.
  },

  // ── Verification, Magic Link & Sign-up ───────────────────────────────
  emailVerification: true,    // send verification email after registration
  requireVerifiedEmail: true, // block unverified password login + omit session on register
  disableSignUp: false,       // set true to block auto-creating users via OTP / magic-link / OAuth
  verifyEmailUrl: 'https://yourapp.com/verify-email',
  resetPasswordUrl: 'https://yourapp.com/reset-password',
  magicLinkUrl: 'https://yourapp.com/api/auth/magic-link/verify', // default callbackUrl for /magic-link

  // ── OAuth providers ──────────────────────────────────────────────────
  // Supports google()/github() factories or plain { id, clientId, clientSecret, redirectUri? }
  providers: [
    google({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
      // redirectUri defaults automatically from request origin: <origin>/api/auth/callback/google
    }),
    github({
      clientId: process.env.GITHUB_CLIENT_ID!,
      clientSecret: process.env.GITHUB_CLIENT_SECRET!,
    }),
    oidc({
      id: 'okta',
      name: 'Okta',
      clientId: process.env.OKTA_CLIENT_ID!,
      clientSecret: process.env.OKTA_CLIENT_SECRET,
      issuer: process.env.OKTA_ISSUER!, // auto-discovers OIDC endpoints + uses PKCE S256
    }),
  ],

  // ── WebAuthn / Passkeys ──────────────────────────────────────────────
  webauthn: true, // or { rpName: 'My App', rpID: 'localhost', origin: 'http://localhost:3000' }

  // ── CSRF & Allowed Origins ───────────────────────────────────────────
  csrf: {
    disabled: false,          // NEVER disable in production
    allowedOrigins: ['https://app.yourdomain.com'], // validates POST origins, callbackUrl, redirectTo
  },

  // ── Rate limiting ────────────────────────────────────────────────────
  rateLimiter: new RateLimiter(
    new HttpRedisRateLimitStore({
      url: process.env.UPSTASH_REDIS_REST_URL!,
      token: process.env.UPSTASH_REDIS_REST_TOKEN!,
    })
  ), // or InMemoryRateLimitStore / RedisClientRateLimitStore
  rateLimit: {
    trustProxy: false,        // set true only behind a trusted proxy/CDN that sets x-forwarded-for
    // getClientIp: (req) => req.headers.get('cf-connecting-ip') ?? 'unknown',
  },

  // ── Lifecycle hooks ──────────────────────────────────────────────────
  hooks: {
    onSuccess: async ({ event, userId, email, timestamp }) => { /* audit log */ },
    onError:   async ({ event, error, email, timestamp })  => { /* metrics */ },
  },
});
```

---

## Database Adapters

### Drizzle ORM (recommended)

Best for new projects — ships with a ready-to-use PostgreSQL schema.

```bash
npm install @custom-auth/drizzle drizzle-orm postgres
```

**Step 1 — Use the built-in schema (or extend it)**

```ts
// db/schema.ts
export {
  usersTable,
  sessionsTable,
  verificationTokensTable,
  authenticatorsTable,
} from '@custom-auth/drizzle/schema';

// Or extend to add custom columns:
import { usersTable as base } from '@custom-auth/drizzle/schema';
import { pgTable, text } from 'drizzle-orm/pg-core';

export const usersTable = pgTable('auth_users', {
  ...base,  // id, email, name, passwordHash, role, emailVerified, mfaEnabled, mfaSecret, createdAt, updatedAt
  stripeCustomerId: text('stripe_customer_id'),
  plan: text('plan').notNull().default('free'),
});
```

**Step 2 — Create adapter**

```ts
// db/index.ts
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import {
  usersTable,
  sessionsTable,
  verificationTokensTable,
  authenticatorsTable,
} from './schema';

const client = postgres(process.env.DATABASE_URL!);
export const db = drizzle(client);

export const dbAdapter = new DrizzleAdapter({
  db,
  usersTable,
  sessionsTable,
  verificationTokensTable,
  authenticatorsTable,
});
```

**Step 3 — Push schema**

```bash
npx drizzle-kit push:pg
```

**Schema tables created:**

| Table | Columns |
|---|---|
| `auth_users` | `id` (uuid pk), `email`, `name`, `password_hash`, `role`, `email_verified`, `mfa_enabled`, `mfa_secret`, `created_at`, `updated_at` |
| `auth_sessions` | `id` (uuid pk), `user_id` (fk → users), `expires_at`, `created_at` |
| `auth_verification_tokens` | Composite pk `(token, type)`, `email`, `expires_at`, `created_at` (indexed on `(email, type)`) |
| `auth_authenticators` | `credential_id` (pk), `credential_public_key`, `counter`, `transports`, `user_id` (fk → users), `credential_device_type`, `credential_backed_up`, `created_at` |

`DrizzleAdapter` also provides `deleteExpiredSessions()` and `deleteExpiredVerificationTokens()` cleanup helpers.

---

### Prisma

```bash
npm install @custom-auth/prisma @prisma/client
npx prisma init
```

**Add to `prisma/schema.prisma`:**

```prisma
model User {
  id             String          @id @default(cuid())
  email          String          @unique
  name           String?
  passwordHash   String?
  role           String          @default("user")
  emailVerified  Boolean         @default(false)
  mfaEnabled     Boolean         @default(false)
  mfaSecret      String?
  createdAt      DateTime        @default(now())
  updatedAt      DateTime        @updatedAt
  sessions       Session[]
  authenticators Authenticator[]
}

model Session {
  id        String   @id @default(cuid())
  userId    String
  expiresAt DateTime
  createdAt DateTime @default(now())
  user      User     @relation(fields: [userId], references: [id], onDelete: Cascade)

  @@index([userId])
  @@index([expiresAt])
}

model VerificationToken {
  token     String
  email     String
  type      String
  expiresAt DateTime
  createdAt DateTime @default(now())

  @@id([token, type])
  @@index([email, type])
  @@index([expiresAt])
}

model Authenticator {
  credentialID         String   @id
  credentialPublicKey  String
  counter              Int      @default(0)
  transports           String?
  userId               String
  user                 User     @relation(fields: [userId], references: [id], onDelete: Cascade)
  credentialDeviceType String
  credentialBackedUp   Boolean  @default(false)
  createdAt            DateTime @default(now())

  @@index([userId])
}
```

```bash
npx prisma db push
npx prisma generate
```

**Usage:**

```ts
import { PrismaClient } from '@prisma/client';
import { PrismaAdapter } from '@custom-auth/prisma';

const prisma = new PrismaClient();

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new PrismaAdapter(prisma),
});
```

---

### Mongoose

```bash
npm install @custom-auth/mongoose mongoose
```

```ts
import mongoose from 'mongoose';
import { MongooseAdapter } from '@custom-auth/mongoose';

await mongoose.connect(process.env.MONGODB_URI!);

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new MongooseAdapter(),
  // adapter automatically registers User, Session, VerificationToken (compound unique { token, type }), and Authenticator models
  // Pass custom models if you already have them:
  // adapter: new MongooseAdapter({ UserModel: MyUser, SessionModel: MySession })
});
```

**Built-in Mongoose schemas are exported for extension:**

```ts
import {
  MongooseAdapter,
  UserSchema,
  SessionSchema,
  VerificationTokenSchema,
  AuthenticatorSchema,
} from '@custom-auth/mongoose';

// Add custom fields to the user schema
UserSchema.add({ stripeCustomerId: String, plan: { type: String, default: 'free' } });
const UserModel = mongoose.model('User', UserSchema);

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new MongooseAdapter({ UserModel }),
});
```

---

### Custom Adapter

Implement the `DatabaseAdapter` interface to support any data store:

```ts
import type {
  DatabaseAdapter,
  User,
  Session,
  VerificationToken,
  Authenticator,
  CreateUserInput,
  UpdateUserInput,
} from '@custom-auth/core';

class MyAdapter implements DatabaseAdapter {
  // ── Required ──────────────────────────────────────────────────────────
  async createUser(data: CreateUserInput): Promise<User> { /* ... */ }
  async getUserByEmail(email: string): Promise<User | null> { /* ... */ }
  async getUserById(id: string): Promise<User | null> { /* ... */ }

  // ── Optional — enables DB-backed sessions (real revocation) ───────────
  async updateUser?(idOrEmail: string, data: UpdateUserInput): Promise<User> { /* ... */ }
  async createSession?(userId: string, expiresAt: Date): Promise<Session> { /* ... */ }
  async getSession?(sessionId: string): Promise<Session | null> { /* ... */ }
  async deleteSession?(sessionId: string): Promise<void> { /* ... */ }
  async deleteSessionsByUserId?(userId: string): Promise<void> { /* ... */ }
  async listSessionsByUserId?(userId: string, options?: { limit?: number }): Promise<Session[]> { /* ... */ }
  async deleteSessionByIdAndUserId?(sessionId: string, userId: string): Promise<boolean> { /* ... */ }
  async deleteOtherSessionsByUserId?(userId: string, keepSessionId?: string): Promise<number> { /* ... */ }
  async deleteExpiredSessions?(now?: Date): Promise<number> { /* ... */ }

  // ── Optional — required for magic link, email verify, password reset, OTP, MFA ──
  async createVerificationToken?(data: VerificationToken): Promise<void> { /* ... */ }
  async getVerificationToken?(token: string, type: VerificationToken['type']): Promise<VerificationToken | null> { /* ... */ }
  async deleteVerificationToken?(token: string, type: VerificationToken['type']): Promise<void> { /* ... */ }
  async deleteExpiredVerificationTokens?(now?: Date): Promise<number> { /* ... */ }

  // ── Optional — required for WebAuthn / Passkeys ───────────────────────
  async createAuthenticator?(data: Authenticator): Promise<void> { /* ... */ }
  async getAuthenticatorById?(credentialID: string): Promise<Authenticator | null> { /* ... */ }
  async listAuthenticatorsByUserId?(userId: string): Promise<Authenticator[]> { /* ... */ }
  async updateAuthenticatorCounter?(credentialID: string, counter: number): Promise<void> { /* ... */ }
  async deleteAuthenticator?(credentialID: string, userId?: string): Promise<boolean> { /* ... */ }

  // ── Optional — enables GDPR DELETE /account erasure ───────────────────
  async deleteUser?(userId: string): Promise<void> { /* ... */ }
}
```

> `updateUser` receives either a user `id` or an `email` address. Detect which with `idOrEmail.includes('@')`.

---

## Email Adapters

Three built-in/official options share the `EmailAdapter` interface — one-line swap.

| | Console (Built-in) | SMTP (Nodemailer) | Resend |
|---|---|---|---|
| **Works in** | Anywhere (Node.js + Edge) | Node.js | Node.js + Edge (Vercel Edge, CF Workers) |
| **Cost** | Free (no external sends) | Depends on provider — many are **free** | Free up to 3,000/mo; paid after |
| **Vendors** | None (terminal output) | Any SMTP: Gmail, Brevo, Zoho, Mailgun, Postmark, SES, custom | Resend only |
| **Local dev** | Zero config (built into `@custom-auth/core`) | Ethereal fake inbox | Real sends (or test address) |
| **Vendor lock-in** | None | None | Resend account required |

**TL;DR:**
- Local dev / quick start → **`ConsoleEmailAdapter`** (from `@custom-auth/core`) or **Ethereal**
- Edge runtime (Vercel Edge / Cloudflare Workers) → **Resend** (`timeoutMs` defaults to `10_000`)
- Node.js server → **SMTP** (free, no vendor dependency)
- Free custom domain email (`noreply@yourco.com`) → **Zoho + SMTP**

---

### Option A — Console (local dev, zero config)

Included directly in `@custom-auth/core`:

```ts
import { ConsoleEmailAdapter } from '@custom-auth/core';

const emailAdapter = new ConsoleEmailAdapter();
// Logs verification URLs, password-reset URLs, magic links, and OTP codes to console.log
```

---

### Option B — SMTP (Nodemailer)

```bash
npm install @custom-auth/adapter-nodemailer
```

#### Pick a preset

```ts
import { SmtpEmailAdapter, smtpPresets } from '@custom-auth/adapter-nodemailer';

new SmtpEmailAdapter({
  ...smtpPresets.brevo,    // or: gmail | zoho | mailgun | postmark | office365 | awsSes | outlook | yahoo
  auth: {
    user: process.env.SMTP_USER!,
    pass: process.env.SMTP_PASS!,
  },
  from: 'My App <noreply@yourdomain.com>',
})
```

#### Preset quick-reference

| Preset | Provider | Free tier | Notes |
|---|---|---|---|
| `brevo` | Brevo (Sendinblue) | **300/day** — no credit card | Best all-round free option |
| `zoho` | Zoho Mail | 50/day | **Free custom domain email** forever |
| `gmail` | Gmail | 500/day | Requires App Password (not account password) |
| `mailgun` | Mailgun | 100/day (3 months) | Pay-as-you-go after trial |
| `postmark` | Postmark | 100 test/month | Best deliverability; production is paid |
| `outlook` | Outlook.com | 300/day | @outlook.com / @hotmail.com accounts |
| `office365` | Microsoft 365 | Included in M365 | Admin must enable SMTP AUTH |
| `awsSes` | AWS SES | 62k/mo from EC2 | Change `host` for non-us-east-1 |
| `yahoo` | Yahoo Mail | Limited | Requires App Password |
| `ethereal` | Ethereal | ∞ (fake) | Local dev only — emails never delivered |

#### Per-provider setup

**Gmail**
```ts
// Requires an App Password — not your regular account password
// Google Account → Security → 2-Step Verification → App passwords
new SmtpEmailAdapter({
  ...smtpPresets.gmail,
  auth: { user: 'you@gmail.com', pass: process.env.GMAIL_APP_PASSWORD! },
  from: 'My App <you@gmail.com>',
})
```

**Brevo** (best free option)
```ts
// SMTP key from: app.brevo.com → Settings → SMTP & API → SMTP Keys
new SmtpEmailAdapter({
  ...smtpPresets.brevo,
  auth: { user: process.env.BREVO_LOGIN_EMAIL!, pass: process.env.BREVO_SMTP_KEY! },
  from: 'My App <noreply@yourdomain.com>',
})
```

**Zoho Mail** (free custom domain)
```ts
// zoho.com/mail → add domain → verify DNS → create mailbox → enable SMTP
new SmtpEmailAdapter({
  ...smtpPresets.zoho,
  auth: { user: 'noreply@yourdomain.com', pass: process.env.ZOHO_PASS! },
  from: 'My App <noreply@yourdomain.com>',
})
```

**AWS SES**
```ts
// SES Console → SMTP Settings → Create SMTP Credentials
// These are NOT your AWS access keys — they're separate SMTP credentials
new SmtpEmailAdapter({
  ...smtpPresets.awsSes,          // defaults to us-east-1
  // other regions: host: 'email-smtp.eu-west-1.amazonaws.com'
  auth: { user: process.env.SES_SMTP_USER!, pass: process.env.SES_SMTP_PASS! },
  from: 'My App <noreply@yourdomain.com>',
})
```

**Custom / self-hosted SMTP**
```ts
new SmtpEmailAdapter({
  host: 'mail.yourdomain.com',
  port: 465,
  secure: true,     // true = TLS (port 465) | false = STARTTLS (port 587)
  auth: { user: 'noreply@yourdomain.com', pass: process.env.SMTP_PASS! },
  from: 'noreply@yourdomain.com',
})
```

**Ethereal — local development**
```ts
// Zero config — no real emails sent — preview at ethereal.email/messages
const emailAdapter = await SmtpEmailAdapter.createEtherealTransport();
// Logs: Preview URL → https://ethereal.email/messages
```

**Verify connection on startup** (catch misconfigured credentials at boot, not at send time)
```ts
const emailAdapter = new SmtpEmailAdapter({ ... });
await emailAdapter.verify(); // throws if SMTP connection fails
```

---

### Option C — Resend (edge-compatible)

```bash
npm install @custom-auth/adapter-resend
```

1. Sign up at [resend.com](https://resend.com) — free, no credit card
2. Get API key from the dashboard
3. Verify your sending domain (or use `onboarding@resend.dev` while testing)

```ts
import { ResendEmailAdapter } from '@custom-auth/adapter-resend';

new ResendEmailAdapter({
  apiKey: process.env.RESEND_API_KEY!,   // re_xxxxxxxxxxxxxxxx
  from: 'My App <noreply@yourdomain.com>',
  timeoutMs: 10_000, // optional request timeout in ms (default: 10_000)
})
```

**Resend free tier:** 100 emails/day · 3,000/month · no credit card

---

### Custom Email Templates

Both `SmtpEmailAdapter` and `ResendEmailAdapter` accept identical `templates` config and automatically HTML-escape interpolated values in built-in templates (both also export `escapeHtml()` for custom templates):

```ts
import { SmtpEmailAdapter, escapeHtml } from '@custom-auth/adapter-nodemailer';

new SmtpEmailAdapter({
  // ...smtp config...
  templates: {
    // Called after registration when emailVerification: true
    verification: (email, url) => ({
      subject: 'Confirm your email',
      html: `
        <h1>Welcome!</h1>
        <p>Click the link to verify your email:</p>
        <a href="${escapeHtml(url)}" style="background:#000;color:#fff;padding:12px 24px;border-radius:4px;text-decoration:none;">
          Verify Email
        </a>
      `,
      text: `Verify your email: ${url}`,
    }),

    // Called by POST /forgot-password
    passwordReset: (email, url) => ({
      subject: 'Reset your password',
      html: `<p>Reset link (expires in 1 hour): <a href="${escapeHtml(url)}">${escapeHtml(url)}</a></p>`,
      text: `Reset your password: ${url}`,
    }),

    // Called by POST /magic-link
    magicLink: (email, url) => ({
      subject: 'Your sign-in link',
      html: `<p>Click to sign in (expires in 15 minutes): <a href="${escapeHtml(url)}">${escapeHtml(url)}</a></p>`,
      text: `Sign in: ${url}`,
    }),

    // Called by POST /otp
    otp: (email, code) => ({
      subject: 'Your verification code',
      html: `<p>Your code (expires in 5 minutes): <strong>${escapeHtml(code)}</strong></p>`,
      text: `Your verification code is: ${code}`,
    }),
  },
})
```

Unoverridden templates use the built-in defaults.

---

## Framework Integration

### Next.js App Router

Create a catch-all route at `app/api/auth/[...auth]/route.ts`:

```ts
// app/api/auth/[...auth]/route.ts
import { createAuth, google, github } from '@custom-auth/core';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import { ResendEmailAdapter } from '@custom-auth/adapter-resend';
import {
  db,
  usersTable,
  sessionsTable,
  verificationTokensTable,
  authenticatorsTable,
} from '@/db/schema';

const appUrl = process.env.NEXT_PUBLIC_APP_URL ?? 'http://localhost:3000';

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new DrizzleAdapter({
    db,
    usersTable,
    sessionsTable,
    verificationTokensTable,
    authenticatorsTable,
  }),
  emailAdapter: new ResendEmailAdapter({
    apiKey: process.env.RESEND_API_KEY!,
    from: 'My App <noreply@yourdomain.com>',
  }),
  emailVerification: true,
  requireVerifiedEmail: true,
  verifyEmailUrl: `${appUrl}/verify-email`,
  resetPasswordUrl: `${appUrl}/reset-password`,
  magicLinkUrl: `${appUrl}/api/auth/magic-link/verify`,
  providers: [
    google({ clientId: process.env.GOOGLE_CLIENT_ID!, clientSecret: process.env.GOOGLE_CLIENT_SECRET! }),
    github({ clientId: process.env.GITHUB_CLIENT_ID!, clientSecret: process.env.GITHUB_CLIENT_SECRET! }),
  ],
});

// Next.js App Router — native Web Request/Response, no adapter needed
export const GET  = (req: Request) => auth.handleRequest(req);
export const POST = (req: Request) => auth.handleRequest(req);
export const dynamic = 'force-dynamic';
```

---

### Next.js Pages Router

Use `toNodeHandler(auth)` directly — it handles pre-parsed bodies, streams, and multiple `Set-Cookie` headers:

```ts
// pages/api/auth/[...auth].ts
import type { NextApiRequest, NextApiResponse } from 'next';
import { createAuth, toNodeHandler } from '@custom-auth/core';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import { db, usersTable, sessionsTable, verificationTokensTable } from '@/db/schema';

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new DrizzleAdapter({ db, usersTable, sessionsTable, verificationTokensTable }),
});

const handler = toNodeHandler(auth);

export default async function authRoute(req: NextApiRequest, res: NextApiResponse) {
  await handler(req, res);
}

export const config = { api: { bodyParser: false } };
```

---

### Express

```bash
npm install @custom-auth/core @custom-auth/drizzle @custom-auth/adapter-nodemailer express
```

Use `toExpressHandler(auth)` with `app.use('/api/auth', ...)` — works in both Express 4 and Express 5, does not require `express.json()`, and preserves multiple `Set-Cookie` headers:

```ts
import express from 'express';
import { createAuth, toExpressHandler } from '@custom-auth/core';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import { SmtpEmailAdapter, smtpPresets } from '@custom-auth/adapter-nodemailer';
import { db, usersTable, sessionsTable, verificationTokensTable } from './db/schema';

const app = express();

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new DrizzleAdapter({ db, usersTable, sessionsTable, verificationTokensTable }),
  emailAdapter: new SmtpEmailAdapter({
    ...smtpPresets.brevo,
    auth: { user: process.env.SMTP_USER!, pass: process.env.SMTP_PASS! },
    from: 'My App <noreply@yourdomain.com>',
  }),
  emailVerification: true,
  verifyEmailUrl:   `${process.env.APP_URL}/verify-email`,
  resetPasswordUrl: `${process.env.APP_URL}/reset-password`,
  magicLinkUrl:     `${process.env.APP_URL}/api/auth/magic-link/verify`,
});

app.use('/api/auth', toExpressHandler(auth));

app.listen(process.env.PORT ?? 3001);
```

---

### Node.js http

For zero-config local development use `createDevAuth()`, or configure `createAuth()` / `createProductionAuth()` with `process.env.AUTH_SECRET`:

```ts
import { createServer } from 'node:http';
import { createAuth, createDevAuth, toNodeHandler } from '@custom-auth/core';
import { PrismaClient } from '@prisma/client';
import { PrismaAdapter } from '@custom-auth/prisma';

// Option A: Zero-config local dev (uses MemoryAdapter + ConsoleEmailAdapter)
// const auth = createDevAuth();

// Option B: Explicit config requiring AUTH_SECRET from environment
const prisma = new PrismaClient();
const auth = createAuth({
  secret: process.env.AUTH_SECRET!, // >= 32 chars in production
  appUrl: process.env.APP_URL,
  adapter: new PrismaAdapter(prisma),
});

createServer(toNodeHandler(auth)).listen(process.env.PORT ?? 3001);
```

---

### Hono

Hono uses Web-standard `Request`/`Response` natively — simplest integration:

```ts
import { Hono } from 'hono';
import { createAuth } from '@custom-auth/core';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import { db, usersTable, sessionsTable, verificationTokensTable } from './db/schema';

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new DrizzleAdapter({ db, usersTable, sessionsTable, verificationTokensTable }),
});

const app = new Hono();

// Pass the native Web Request directly — no adapter needed
app.all('/api/auth/*', (c) => auth.handleRequest(c.req.raw));

export default app;
```

---

### Fastify

Mount directly using Fastify's typed `FastifyRequest` (for Express or Node.js `http`, use [`toExpressHandler` / `toNodeHandler`](#express) instead):

```ts
import Fastify, { type FastifyRequest } from 'fastify';
import { createAuth } from '@custom-auth/core';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import { db, usersTable, sessionsTable, verificationTokensTable } from './db/schema';

const fastify = Fastify();

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new DrizzleAdapter({ db, usersTable, sessionsTable, verificationTokensTable }),
});

function toWebRequest(req: FastifyRequest): Request {
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) {
      value.forEach((v) => headers.append(key, v));
    } else if (value !== undefined) {
      headers.set(key, value);
    }
  }
  const url = `${req.protocol}://${req.hostname}${req.url}`;
  return new Request(url, {
    method: req.method,
    headers,
    body: ['GET', 'HEAD'].includes(req.method) ? undefined : JSON.stringify(req.body),
  });
}

fastify.all('/api/auth/*', async (request, reply) => {
  const webRes = await auth.handleRequest(toWebRequest(request));
  reply.status(webRes.status);
  const cookies = webRes.headers.getSetCookie?.() ?? [];
  webRes.headers.forEach((v, k) => {
    if (k.toLowerCase() !== 'set-cookie') reply.header(k, v);
  });
  if (cookies.length > 0) reply.header('set-cookie', cookies);
  reply.send(await webRes.text());
});

fastify.listen({ port: 3001 });
```

---

## React Frontend SDK

Wrap your app with `AuthProvider` once, then use hooks anywhere. `AuthProvider` defaults to `tokenStorage="cookie"` (secure `HttpOnly` cookie mode with automatic silent refresh via `expiresAt`), and `customFetch` defaults `credentials: 'include'` and attaches `X-CSRF-Protection: '1'`.

### Setup

```tsx
// app/layout.tsx (Next.js) or index.tsx (CRA / Vite)
import { AuthProvider } from '@custom-auth/react';

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <AuthProvider apiBaseUrl="/api/auth">
      {children}
    </AuthProvider>
  );
}
```

Pass `tokenStorage="localStorage"` only if you explicitly need bearer tokens in `localStorage`.

### `useSession` — current user state

```tsx
import { useSession } from '@custom-auth/react';

function Header() {
  const { user, isAuthenticated, isLoading } = useSession();

  if (isLoading) return <Spinner />;

  return isAuthenticated && user
    ? <span>Hello, {user.email} ({user.role})</span>
    : <a href="/login">Sign in</a>;
}
```

### `useSignIn` — email/password login

`signIn` returns a discriminated union (`SignInResult`) instead of throwing on expected auth failures:

```tsx
import { useSignIn } from '@custom-auth/react';

function LoginForm() {
  const { signIn, isLoading, error } = useSignIn();

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const result = await signIn(fd.get('email') as string, fd.get('password') as string);

    if (result.ok) {
      router.push('/dashboard');
    } else if (result.mfaRequired) {
      // Prompt user for TOTP code and call useMfa().verifyMfa(result.tempToken, code)
    }
    // If !result.ok && !result.mfaRequired, `error` (string) is already populated
  }

  return (
    <form onSubmit={handleSubmit}>
      <div>
        <label htmlFor="login-email">Email</label>
        <input id="login-email" name="email" type="email" autoComplete="email" required />
      </div>
      <div>
        <label htmlFor="login-password">Password</label>
        <input
          id="login-password"
          name="password"
          type="password"
          autoComplete="current-password"
          required
        />
      </div>
      {error && (
        <p role="alert" className="text-red-700">
          {error}
        </p>
      )}
      <button type="submit" disabled={isLoading}>
        {isLoading ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  );
}
```

### `useSignUp` — registration

```tsx
import { useSignUp } from '@custom-auth/react';

function RegisterForm() {
  const { signUp, isLoading, error } = useSignUp();

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    await signUp(fd.get('email') as string, fd.get('password') as string, fd.get('name') as string);
  }

  return (
    <form onSubmit={handleSubmit}>
      <div>
        <label htmlFor="register-name">Name</label>
        <input id="register-name" name="name" type="text" autoComplete="name" />
      </div>
      <div>
        <label htmlFor="register-email">Email</label>
        <input id="register-email" name="email" type="email" autoComplete="email" required />
      </div>
      <div>
        <label htmlFor="register-password">Password (8–72 characters)</label>
        <input
          id="register-password"
          name="password"
          type="password"
          autoComplete="new-password"
          minLength={8}
          maxLength={72}
          required
        />
      </div>
      {error && (
        <p role="alert" className="text-red-700">
          {error}
        </p>
      )}
      <button type="submit" disabled={isLoading}>Create account</button>
    </form>
  );
}
```

### `useSignOut`

```tsx
import { useSignOut } from '@custom-auth/react';

function SignOutButton() {
  const { signOut } = useSignOut();
  return <button type="button" onClick={() => signOut()}>Sign out</button>;
}
```

### `useMagicLink` — passwordless sign-in

```tsx
import { useMagicLink } from '@custom-auth/react';

function MagicLinkForm() {
  const { requestMagicLink, isLoading, sent, error } = useMagicLink();

  if (sent) {
    return (
      <p role="status" aria-live="polite">
        Check your email for a sign-in link.
      </p>
    );
  }

  return (
    <form onSubmit={e => {
      e.preventDefault();
      // callbackUrl is optional when magicLinkUrl is configured on the server
      requestMagicLink(new FormData(e.currentTarget).get('email') as string);
    }}>
      <div>
        <label htmlFor="magic-email">Email</label>
        <input id="magic-email" name="email" type="email" autoComplete="email" required />
      </div>
      {error && (
        <p role="alert" className="text-red-700">
          {error}
        </p>
      )}
      <button type="submit" disabled={isLoading}>Send link</button>
    </form>
  );
}
```

### `useMfa` — TOTP setup & verify

```tsx
import { useState } from 'react';
import { useMfa } from '@custom-auth/react';

function MfaSetup() {
  const { setupMfa, enableMfa, disableMfa, verifyMfa, isLoading, error } = useMfa();
  const [setupData, setSetupData] = useState<{ qrCodeUrl: string; secret: string } | null>(null);
  const [code, setCode] = useState('');

  async function handleStartSetup() {
    setSetupData(await setupMfa());
  }

  async function handleEnable(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    // secret is optional — legacy enableMfa(secret, code) is also supported
    await enableMfa(code);
  }

  return (
    <div>
      <button type="button" onClick={handleStartSetup} disabled={isLoading}>
        Set up authenticator app
      </button>

      {setupData && (
        <div>
          <img src={setupData.qrCodeUrl} alt="Authenticator QR code" />
          <p>
            Manual setup key: <code>{setupData.secret}</code>
          </p>
          <form onSubmit={handleEnable}>
            <label htmlFor="mfa-code">6-digit authenticator code</label>
            <input
              id="mfa-code"
              name="code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              required
            />
            <button type="submit" disabled={isLoading}>Enable MFA</button>
          </form>
        </div>
      )}

      {error && (
        <p role="alert" className="text-red-700">
          {error}
        </p>
      )}
    </div>
  );
}
```

> During login MFA challenges, call `await verifyMfa(tempToken, code)`. To turn off MFA, call `await disableMfa(code)`.

### `useAuthClient` & `useSessions`

Use `useAuthClient()` when you want a single typed client combining session state with `magicLink`, `password`, `profile`, `oauth`, `mfa`, `otp`, `passkeys`, and `sessions`:

```tsx
import { useAuthClient, useSessions } from '@custom-auth/react';

function AccountSessions() {
  const auth = useAuthClient();
  const { listSessions, revokeSession, revokeAllSessions, isLoading, error } = useSessions();

  // auth.signIn(email, password), auth.signOut()
  // auth.sessions.list(), auth.sessions.revoke(id), auth.sessions.revokeAll(includeCurrent)
  // auth.mfa.setup(), auth.mfa.enable(code), auth.mfa.verify(tempToken, code)
  // auth.passkeys.register(), auth.passkeys.login()
  return null;
}
```

### OAuth sign-in

Redirect to the OAuth start URL (optionally pass an origin-validated `?redirectTo=` path/URL) or call `useOAuth().signInWithOAuth('google', '/dashboard')`:

```tsx
<a href="/api/auth/oauth/google?redirectTo=/dashboard">Sign in with Google</a>
<a href="/api/auth/oauth/github?redirectTo=/dashboard">Sign in with GitHub</a>
```

The SDK handles the full OAuth flow, validates `redirectTo`, sets the session cookie on callback, and redirects to `redirectTo` (or returns JSON when omitted).

---

## Next.js Server Helpers

```bash
npm install @custom-auth/nextjs
```

### `getServerSession` — read session in Server Components / Route Handlers

Pins `jwtVerify` to `HS256` and reads the `auth-token` cookie (or `Authorization: Bearer` header). Pass optional `verifySession` for immediate `jti`/DB session revocation checks:

```ts
import { headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { getServerSession } from '@custom-auth/nextjs';

// Server Component
export default async function ProfilePage() {
  const req = new Request('http://localhost', { headers: await headers() });
  const session = await getServerSession(req, { secret: process.env.AUTH_SECRET! });
  if (!session) redirect('/login');
  return <h1>Hello, {session.user.email}</h1>;
}

// Route Handler (with optional live DB session revocation check)
import { dbAdapter } from '@/lib/db';

export async function GET(request: Request) {
  const session = await getServerSession(request, {
    secret: process.env.AUTH_SECRET!,
    verifySession: async (s) => {
      if (!s.jti) return false;
      const record = await dbAdapter.getSession?.(s.jti);
      return Boolean(record && record.expiresAt > new Date());
    },
  });
  if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });
  return Response.json({ user: session.user });
}
```

### `requireSession` — throws 401 if unauthenticated

```ts
import { requireSession } from '@custom-auth/nextjs';

export async function GET(request: Request) {
  const session = await requireSession(request, { secret: process.env.AUTH_SECRET! });
  // guaranteed non-null — throws Response({ status: 401 }) otherwise
  return Response.json({ user: session.user });
}
```

### `withRole` — require a specific role

```ts
import { withRole } from '@custom-auth/nextjs';

export async function DELETE(request: Request) {
  const session = await withRole(request, 'admin', { secret: process.env.AUTH_SECRET! });
  // only admins reach here — returns 403 for wrong role, 401 if unauthenticated
}
```

### `withAuth` — Edge Middleware

Protect routes at the edge with zero DB round-trips by default (or supply `verifySession` when revocation checks are needed). Validates `loginUrl` and `callbackUrl` against open redirects:

```ts
// middleware.ts
import { withAuth } from '@custom-auth/nextjs';

export default withAuth({
  secret: process.env.AUTH_SECRET!,
  loginUrl: '/login',
  publicPaths: [
    '/login',
    '/register',
    '/api/auth',          // prefix match
    '/verify-email',
    '/reset-password',
  ],
  // verifySession: async (session, request) => { ... },
});

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
```

**Session shape available in all helpers:**
```ts
interface NextAuthSession {
  user: {
    id:     string;
    email:  string;
    role:   string;
    name?:  string;
  };
  jti?: string;   // DB session ID — used for revocation
  iat?: number;   // issued at (unix timestamp)
  exp?: number;   // expires at (unix timestamp)
}
```

---

## API Routes Reference

All routes are mounted under your configured base path (default `/api/auth`).

### Authentication

| Method | Path | Body | Description |
|---|---|---|---|
| `POST` | `/register` | `{ email, password, name? }` | Create account. Sends verification email if `emailVerification: true`; omits session when `requireVerifiedEmail: true` |
| `POST` | `/login` | `{ email, password }` | Sign in. Returns `{ user, expiresAt, token? }` or MFA gate `{ mfaRequired: true, tempToken }` |
| `POST` | `/logout` | — | Sign out + revoke DB session + clear cookie |
| `POST` | `/refresh` | — | Rotate session token (rate-limited: 10/min). Returns `{ expiresAt, token? }` |
| `GET`  | `/session` | — | Return current `{ user, expiresAt }` from cookie/Bearer (`{ user: null, expiresAt: null }` if unauthenticated) |

### Passwordless

| Method | Path | Body / Query | Description |
|---|---|---|---|
| `POST` | `/magic-link` | `{ email, callbackUrl? }` | Send magic link (expires in 15 min; `callbackUrl` optional when `magicLinkUrl` is configured, validated against allowed origins) |
| `GET`  | `/magic-link/verify` | `?token=...&email=...` | Verify magic link, create user if needed (unless `disableSignUp`), issue session |
| `POST` | `/otp` | `{ email }` | Send 6-digit email OTP (expires in 5 min) |
| `POST` | `/otp/verify` | `{ email, code }` | Verify email OTP (max 5 failed attempts), create user if needed, issue session |
| `POST` | `/webauthn/register/options` | — | Get Passkey registration options for the authenticated user |
| `POST` | `/webauthn/register/verify` | `{ response, challenge }` | Verify Passkey registration for the authenticated user |
| `POST` | `/webauthn/login/options` | `{ email? }` | Get options to authenticate with a Passkey |
| `POST` | `/webauthn/login/verify` | `{ response, challenge }` | Verify login with a Passkey |

### Email, Password & Profile

| Method | Path | Body / Query | Description |
|---|---|---|---|
| `GET`  | `/verify-email` | `?token=...&email=...` | Verify email after registration |
| `POST` | `/forgot-password` | `{ email }` | Send reset link (expires in 1 hour) |
| `POST` | `/reset-password` | `{ token, email, password }` | Complete password reset and revoke existing sessions |
| `POST` | `/password/update` | `{ currentPassword, newPassword }` | Update password for authenticated user and revoke existing sessions |
| `POST` | `/profile/update` | `{ name?, email? }` | Update profile fields for authenticated user (email change resets `emailVerified` and triggers re-verification) |
| `GET`  | `/account/export` | — | Export authenticated user profile, active sessions, and passkey metadata (GDPR Art. 15/20) |
| `DELETE` | `/account` | — | Delete authenticated user account, sessions, API keys, and credentials (GDPR Art. 17) |

### MFA (TOTP)

| Method | Path | Body | Description |
|---|---|---|---|
| `POST` | `/mfa/setup` | — | Generate encrypted TOTP secret + QR code |
| `POST` | `/mfa/enable` | `{ code }` (or `{ secret, code }`) | Enable MFA after verifying first TOTP code |
| `POST` | `/mfa/disable` | `{ code }` | Disable MFA and clear stored secret |
| `POST` | `/mfa/verify` | `{ tempToken, code }` | Complete MFA gate after login (rate-limited: 5/min, max 5 failed attempts) |

### OAuth

| Method | Path | Description |
|---|---|---|
| `GET` | `/oauth/:provider` | Redirect to OAuth provider (sets CSRF state cookie; supports optional origin-validated `?redirectTo=`) |
| `GET` | `/callback/:provider` | OAuth callback — creates/updates user, sets session cookie, redirects to `redirectTo` (if set) or returns JSON |

---

## Auth Features

### Email / Password

Register creates a bcrypt-hashed password (default rounds: 10, configurable up to 12).
Minimum password length: 8 characters.

```ts
// POST /api/auth/register
{ "email": "user@example.com", "password": "securepassword", "name": "Alice" }

// POST /api/auth/login
{ "email": "user@example.com", "password": "securepassword" }
// Response: { "user": { "id": "...", "email": "...", "role": "user" }, "expiresAt": "...", "token": "..." }
// (token is omitted when cookies.omitTokenInResponse: true)
// Or, if MFA enabled: { "mfaRequired": true, "tempToken": "..." }
```

---

### Magic Link (Passwordless)

Send a one-time sign-in link valid for **15 minutes**. No password required; the user record is created upon verification (unless `disableSignUp: true`).

```ts
// POST /api/auth/magic-link
{ "email": "user@example.com" } // callbackUrl is optional when config.magicLinkUrl is set
// → Sends email with link: https://yourapp.com/api/auth/magic-link/verify?token=...&email=...

// GET /api/auth/magic-link/verify?token=abc123&email=user%40example.com
// → Creates session, sets cookie, returns { user, expiresAt, token? }
```

---

### Email OTP (Passwordless)

Send a secure 6-digit numeric verification code to the user's email valid for **5 minutes** (hashed per-email at rest; invalidated after 5 failed attempts).

```ts
// POST /api/auth/otp
{ "email": "user@example.com" }
// → Sends email with code: 123456

// POST /api/auth/otp/verify
{ "email": "user@example.com", "code": "123456" }
// → Creates session, sets cookie, returns { user, expiresAt, token? }
```

---

### WebAuthn / Passkeys (Passwordless)

Register biometric face/fingerprint scanners (or hardware security keys like YubiKeys) for passwordless authentication.

#### React Hook Usage:

```tsx
import { usePasskeys } from '@custom-auth/react';

function PasskeyAuth() {
  const { registerPasskey, loginWithPasskey, isLoading, error } = usePasskeys();

  // 1. Register a new Passkey for the currently signed-in user (userId is optional)
  const handleRegister = async () => {
    await registerPasskey();
  };

  // 2. Log in passwordlessly using a registered Passkey (supports optional { useBrowserAutofill: true })
  const handleLogin = async () => {
    const { user, expiresAt } = await loginWithPasskey(email);
    // Logged in!
  };
}
```

---

### OAuth & OIDC (Google, GitHub, Okta, Keycloak)

```ts
import { google, github, oidc } from '@custom-auth/core';

// In createAuth config (plain objects { id: 'google' | 'github', clientId, clientSecret } also work):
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
    name: 'Okta',
    clientId: process.env.OKTA_CLIENT_ID!,
    clientSecret: process.env.OKTA_CLIENT_SECRET, // optional for public PKCE clients
    issuer: process.env.OKTA_ISSUER!,           // auto-discovers /.well-known/openid-configuration + PKCE S256
  }),
],
```

**OAuth / OIDC callback URLs to register:**
- Google: `https://yourapp.com/api/auth/callback/google`
- GitHub: `https://yourapp.com/api/auth/callback/github`
- OIDC (`id: 'okta'`): `https://yourapp.com/api/auth/callback/okta`

The SDK handles:
- CSRF state generation + constant-time verification (`timingSafeEqual`)
- PKCE (`S256`) and `/.well-known/openid-configuration` discovery for `oidc()` providers (`requireVerifiedEmail: true` enforces strict `email_verified === true`, HTTPS + SSRF IP/origin/issuer checks, `redirect: 'error'`, and `timeoutMs: 10_000`)
- Origin-validated `?redirectTo=` support on `GET /oauth/:provider`
- Pre-hijacking protection (blocks silent linking to an unverified existing password account)
- User creation on first OAuth sign-in (unless `disableSignUp: true`) and session creation

---

### MFA (TOTP)

Authenticator app-based two-factor authentication (Google Authenticator, Authy, 1Password, etc.). TOTP secrets are encrypted at rest with AES-256-GCM (`AUTH_SECRET`).

**Flow:**

```
1. User enables MFA:
   POST /mfa/setup   → { secret, qrCodeUrl, otpauthUrl }
   User scans qrCodeUrl with authenticator app
   POST /mfa/enable  { code: "123456" }  → MFA active

2. Login with MFA enabled:
   POST /login       → { mfaRequired: true, tempToken: "..." }
   POST /mfa/verify  { tempToken, code: "123456" }  → { user, expiresAt, token? }
   (rate-limited: 5 attempts/min; token locks out after 5 failed attempts)

3. Disable MFA:
   POST /mfa/disable { code: "123456" }
```

---

### Session Management

Sessions are dual-layered: **JWT (`HS256`)** for stateless verification + **DB record** for real revocation.

```ts
// Token in cookie (HttpOnly, SameSite=Lax, auto-Secure in production)
// JWT payload:
{
  sub: "user-id",
  email: "user@example.com",
  role: "user",
  jti: "session-db-id",   // DB session ID for revocation lookup
  iat: 1716300000,
  exp: 1716904800,
}

// Logout revokes the DB session — the JWT is dead even if not expired
// POST /api/auth/logout

// Token refresh rotates the session (old session deleted, new one created)
// POST /api/auth/refresh  (rate-limited: 10/min)
```

---

### Password Reset

```
1. POST /api/auth/forgot-password  { "email": "user@example.com" }
   → Sends email with link valid for 1 hour

2. User clicks link → your frontend reads ?token= and ?email= from URL
   POST /api/auth/reset-password  { "token": "...", "email": "user@example.com", "password": "newpassword" }
   → Password updated, old sessions invalidated
```

---

### Email Verification

When `emailVerification: true`:
1. Registration sends a verification email (link valid 24 hours)
2. `user.emailVerified` is `false` until verified
3. With `requireVerifiedEmail: true`, registration does not issue a session and `login()` with an unverified email returns `EMAIL_NOT_VERIFIED` (HTTP 403)

```
GET /api/auth/verify-email?token=...&email=...
→ Sets emailVerified: true, returns { user }
```

---

## Plugins (`sessionsPlugin`, `auditLogPlugin`, `apiKeysPlugin`)

`@custom-auth/core` includes three modular plugins that compose cleanly via `plugins: [...]`:

```ts
import {
  createProductionAuth,
  sessionsPlugin,
  auditLogPlugin,
  apiKeysPlugin,
} from '@custom-auth/core';

export const auth = createProductionAuth({
  // ...adapter, emailAdapter, appUrl
  plugins: [
    sessionsPlugin(), // GET /sessions, DELETE /sessions/:id, DELETE /sessions (?all=true) across Prisma/Drizzle/Mongoose/Memory
    auditLogPlugin({
      piiMode: 'masked', // 'masked' (default on console sink) | 'hashed' | 'raw' (default for custom onEvent)
    }),
    apiKeysPlugin({
      allowedScopes: ['sessions:read', 'profile:read'], // or authorizeScopes(session, requestedScopes)
      maxExpiresInDays: 365,
      maxKeysPerUser: 25,
    }),
  ],
});
```

Verify API keys programmatically in API routes or MCP tool servers with `authenticateApiKey(request, store, requiredScopes, { adapter, requiredRoles })` or `verifyApiKey(store, rawKey, requiredScopes, { adapter, requiredRoles })`.

---

## RBAC — Role-Based Access Control

```ts
import { RBACManager } from '@custom-auth/core';

const rbac = new RBACManager({
  roles: {
    admin: {
      permissions: ['users:read', 'users:write', 'users:delete', 'settings:write'],
    },
    editor: {
      permissions: ['posts:read', 'posts:write'],
      inherits: ['viewer'],         // inherits all viewer permissions
    },
    viewer: {
      permissions: ['posts:read'],
    },
  },
});

// Check permission
rbac.hasPermission(user, 'posts:write');  // true | false

// In a Web-standard Route Handler (e.g. Next.js App Router):
import { getServerSession } from '@custom-auth/nextjs';

export async function DELETE(request: Request) {
  const session = await getServerSession(request, { secret: process.env.AUTH_SECRET! });
  if (!session || !rbac.hasPermission(session.user, 'posts:delete')) {
    return Response.json({ error: 'Forbidden' }, { status: 403 });
  }
  // ...
}
```

Roles are stored on the `User` object and included in the JWT. The default role for new users is `"user"`.

---

## Rate Limiting

When `rateLimiter` is configured, the SDK rate-limits sensitive endpoints by client IP and per-email/identifier (`register`, `login`, `refresh`, `magic-link`, `mfa/verify`, `forgot-password`, `reset-password`, `otp`, `otp/verify`, and `webauthn/*`).

By default, `x-forwarded-for` is **not** trusted so clients cannot spoof their IP. Enable `rateLimit: { trustProxy: true }` behind a trusted reverse proxy/CDN or provide `rateLimit: { getClientIp: (req) => ... }`:

```ts
import type { RateLimiterAdapter } from '@custom-auth/core';
import { createClient } from 'redis';

class RedisRateLimiter implements RateLimiterAdapter {
  private redis = createClient({ url: process.env.REDIS_URL });

  async check(key: string, limit = 10, windowMs = 60_000): Promise<boolean> {
    await this.redis.connect().catch(() => {});
    const count = await this.redis.incr(key);
    if (count === 1) await this.redis.pExpire(key, windowMs);
    return count <= limit;
  }
}

const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  rateLimiter: new RedisRateLimiter(),
  rateLimit: { trustProxy: true },
  // ...
});
```

> `@custom-auth/core` also exports `RateLimiter` and `InMemoryRateLimitStore` for local development and single-process testing.

---

## Lifecycle Hooks & Startup Diagnostics (`auth.doctor()`)

Run `auth.doctor()` (or `validateAuthConfig(config)`) at startup or in CI to catch missing secrets, weak cookie/CSRF flags, missing adapter methods, and dev-only adapters:

```ts
const report = auth.doctor();
if (!report.ok) {
  console.error('Auth configuration errors:', report.errors);
}
if (report.warnings.length > 0) {
  console.warn('Auth configuration warnings:', report.warnings);
}
```

Fire callbacks on any auth event — for audit logs, analytics, Slack alerts, etc.

```ts
const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  hooks: {
    onSuccess: async ({ event, userId, email, timestamp }) => {
      // event: 'register' | 'login' | 'logout' | 'mfa-verify' | 'magic-link-verify'
      //      | 'email-verify' | 'password-reset' | 'oauth-login' | 'token-refresh'
      await db.insert(auditLogTable).values({ event, userId, email, timestamp });
    },

    onError: async ({ event, error, email, timestamp }) => {
      // Called for recoverable errors (invalid credentials, expired tokens, etc.)
      // NOT called for 5xx / config errors
      await metrics.increment(`auth.error.${error.code}`, { email });

      if (error.code === 'INVALID_CREDENTIALS') {
        await slack.notify(`Failed login attempt for ${email}`);
      }
    },
  },
});
```

Hook failures are swallowed — a broken hook never breaks an auth flow.

---

## Error Handling

Every auth failure throws a typed `AuthError` subclass. Catch them by type:

```ts
import {
  AuthFlows,
  AuthError,
  InvalidCredentialsError,
  UserExistsError,
  UserNotFoundError,
  MfaRequiredError,
  MfaInvalidError,
  TokenExpiredError,
  TokenInvalidError,
  RateLimitError,
  PasswordTooShortError,
  EmailNotVerifiedError,
} from '@custom-auth/core';

const flows = new AuthFlows({ secret: process.env.AUTH_SECRET!, adapter });

try {
  await flows.login(email, password);
} catch (e) {
  if (e instanceof MfaRequiredError) {
    // e.tempToken — use to call /mfa/verify
    return res.json({ mfaRequired: true, tempToken: e.tempToken });
  }
  if (e instanceof InvalidCredentialsError) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  if (e instanceof EmailNotVerifiedError) {
    return res.status(403).json({ error: 'Please verify your email first' });
  }
  if (e instanceof AuthError) {
    // e.code — machine-readable error code
    // e.statusCode — suggested HTTP status
    // e.message — human-readable message
    return res.status(e.statusCode).json({ error: e.message, code: e.code });
  }
  throw e; // unexpected — re-throw
}
```

**Error code reference:**

| Class | Code | HTTP |
|---|---|---|
| `InvalidCredentialsError` | `INVALID_CREDENTIALS` | 401 |
| `UserExistsError` | `USER_EXISTS` | 409 |
| `UserNotFoundError` | `USER_NOT_FOUND` | 404 |
| `MfaRequiredError` | `MFA_REQUIRED` | 200 (gate, not error) |
| `MfaInvalidError` | `MFA_INVALID` | 401 |
| `TokenExpiredError` | `TOKEN_EXPIRED` | 401 |
| `TokenInvalidError` | `TOKEN_INVALID` | 401 |
| `RateLimitError` | `RATE_LIMIT` | 429 |
| `PasswordTooShortError` | `PASSWORD_TOO_SHORT` | 400 |
| `EmailNotVerifiedError` | `EMAIL_NOT_VERIFIED` | 403 |
| `MissingAdapterError` | `MISSING_ADAPTER` / `ADAPTER_MISSING_METHOD` | 500 |
| `MissingConfigError` | `MISSING_CONFIG` | 500 |
| `OAuthError` | `OAUTH_ERROR` | 400 |

Unexpected non-`AuthError` exceptions in HTTP handlers return HTTP `500` without leaking internal details.

---

## Security

| Mechanism | Implementation |
|---|---|
| **Password hashing** | bcrypt with configurable work factor (default 10) |
| **JWT signing** | `HS256` pinned in both `@custom-auth/core` and `@custom-auth/nextjs`, secret ≥ 32 chars in production |
| **Session revocation** | DB-backed sessions — logout, password reset, and password update revoke DB sessions (`jti`) |
| **Cookies** | `httpOnly=true`, `sameSite=Lax`, `Secure` auto-set in production, `Max-Age` synced with `session.expiresIn`, optional `omitTokenInResponse` |
| **Token hashing & lockouts** | Verification tokens & MFA pending tokens are SHA-256 hashed at rest; OTPs are scoped per email; OTP & MFA verify lock out after 5 failed attempts |
| **MFA encryption at rest** | `mfaSecret` is encrypted with AES-256-GCM (`AUTH_SECRET`) |
| **OAuth CSRF & pre-hijack** | `HttpOnly` state cookie verified with `timingSafeEqual`; `redirectTo` origin-validated; blocks linking to unverified password accounts |
| **Origin & HTML safety** | Magic-link `callbackUrl` and `POST` requests validated against allowed origins; email templates HTML-escape interpolated values |
| **Rate limiting** | IP + per-email/identifier rate limits across auth endpoints; `x-forwarded-for` ignored unless `rateLimit.trustProxy` or `getClientIp` is configured |

### Production Security Checklist

See [`SECURITY.md`](./SECURITY.md) for the full checklist; at minimum ensure:

1. **`AUTH_SECRET` >= 32 random chars** (`NODE_ENV=production` enforces this).
2. **Cookie-only mode**: keep `AuthProvider` at its default `tokenStorage="cookie"` and set `cookies: { omitTokenInResponse: true }`.
3. **Proxy IP trust**: set `rateLimit: { trustProxy: true }` (or `getClientIp`) only when behind a trusted reverse proxy/CDN, paired with a distributed `rateLimiter` (e.g., Redis).
4. **Verified email enforcement**: enable `emailVerification: true` + `requireVerifiedEmail: true` (and `disableSignUp: true` if invite-only).
5. **Allowed origins & URLs**: set `magicLinkUrl`, `verifyEmailUrl`, `resetPasswordUrl`, and explicit `csrf: { allowedOrigins: [...] }`.
6. **Run `auth.doctor()`** at startup/CI and use a persistent database adapter (never `MemoryAdapter` in production).

---

## Upgrading & Database Migrations

Follow these expand-and-contract steps when upgrading existing production databases to composite `(token, type)` verification keys and hashed tokens:

### PostgreSQL (Drizzle / Prisma)

Create unique and secondary indexes `CONCURRENTLY` outside a transaction block before altering the primary key constraint so live reads/writes are not blocked by `ACCESS EXCLUSIVE` or `SHARE` locks:

```sql
-- Prisma example (adjust table/column names for Drizzle auth_verification_tokens / auth_sessions)
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "VerificationToken_token_type_uidx"
  ON "VerificationToken" ("token", "type");
CREATE INDEX CONCURRENTLY IF NOT EXISTS "Session_userId_idx"
  ON "Session" ("userId");
CREATE INDEX CONCURRENTLY IF NOT EXISTS "Session_expiresAt_idx"
  ON "Session" ("expiresAt");
CREATE INDEX CONCURRENTLY IF NOT EXISTS "VerificationToken_expiresAt_idx"
  ON "VerificationToken" ("expiresAt");

ALTER TABLE "VerificationToken"
  DROP CONSTRAINT IF EXISTS "VerificationToken_pkey",
  ADD CONSTRAINT "VerificationToken_pkey"
    PRIMARY KEY USING INDEX "VerificationToken_token_type_uidx";
```

### MongoDB (Mongoose)

Mongoose `autoIndex` does **not** drop legacy single-field `token_1` unique indexes on existing collections (and `autoIndex: false` skips creating new indexes). Run an explicit index cutover:

```ts
await VerificationTokenModel.collection.dropIndex('token_1').catch(() => {});
await VerificationTokenModel.createIndexes();
```

> **Verification token hashing cutover:** Verification tokens (`email-verify`, `magic-link`, `password-reset`, `mfa-pending`, `email-otp`, `webauthn-challenge`) are SHA-256 hashed at rest. Pre-upgrade plaintext tokens in existing tables/collections will not match hashed lookups after upgrade.

---

## Environment Variables

```env
# ── Required ────────────────────────────────────────────────────────────────
AUTH_SECRET=your-secret-key-minimum-32-chars-change-this    # JWT signing secret

# ── Database ─────────────────────────────────────────────────────────────────
DATABASE_URL=postgresql://user:pass@localhost:5432/mydb      # Drizzle / Prisma
# or:
MONGODB_URI=mongodb://localhost:27017/mydb                   # Mongoose

# ── Email — SMTP (Nodemailer) ─────────────────────────────────────────────────
SMTP_USER=you@yourdomain.com
SMTP_PASS=your-smtp-password-or-key

# ── Email — Resend ────────────────────────────────────────────────────────────
RESEND_API_KEY=re_xxxxxxxxxxxxxxxx

# ── OAuth — Google ────────────────────────────────────────────────────────────
GOOGLE_CLIENT_ID=xxxxxxxx.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=GOCSPX-xxxxxxxxxxxxxxxxxx

# ── OAuth — GitHub ────────────────────────────────────────────────────────────
GITHUB_CLIENT_ID=Iv1.xxxxxxxxxxxxxxxx
GITHUB_CLIENT_SECRET=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# ── App ───────────────────────────────────────────────────────────────────────
APP_URL=https://yourapp.com                                  # or http://localhost:3000 in dev
NEXT_PUBLIC_APP_URL=https://yourapp.com                     # Next.js public env

# ── Optional ──────────────────────────────────────────────────────────────────
REDIS_URL=redis://localhost:6379                             # For Redis-backed rate limiter
NODE_ENV=production                                          # Enables Secure cookie flag
```

---

## Development Setup

```bash
# Clone and install
git clone https://github.com/DevCodeHub99/custom-auth.git
cd custom-auth
npm install

# Build all packages
npm run build

# Typecheck, lint, and run tests
npm run typecheck
npm run lint --if-present
npm test

# Watch mode for a specific package
cd packages/core && npm run dev

# Run the Express example (zero-config with MemoryAdapter + ConsoleEmailAdapter)
npm run typecheck --workspace=examples/express
npm run dev --workspace=examples/express

# Run the Next.js example
cd examples/nextjs
cp ../../.env.example .env.local   # fill in DATABASE_URL, AUTH_SECRET
npx prisma generate                # required before first run
npm run dev
```

**Monorepo structure:**
```
packages/
├── core/                     — Auth engine (flows, handlers, session, RBAC, errors, MemoryAdapter, ConsoleEmailAdapter)
│   └── src/
│       ├── adapters/         — Built-in dev adapters (MemoryAdapter, ConsoleEmailAdapter)
│       ├── diagnostics/      — Startup validation (auth.doctor(), validateAuthConfig)
│       ├── interfaces/       — TypeScript types
│       ├── errors/           — Typed error hierarchy
│       ├── session/          — JWT + DB session management
│       ├── flows/            — Modular auth flows (credentials, mfa, passwordless, oauth, webauthn)
│       ├── handlers/         — Modular HTTP router (/api/auth/*) + toExpressHandler / toNodeHandler
│       ├── utils/            — Crypto helpers (sha256Hex, AES-GCM secret encryption, timingSafeEqual, tokens)
│       ├── security/         — Rate limiting
│       ├── providers/        — OAuth abstractions + google() / github() factories
│       └── rbac/             — Role-based access control
├── react/                    — React hooks + cookie-first AuthProvider
├── nextjs/                   — Edge middleware + server helpers (HS256 pinned, verifySession)
└── adapters/
    ├── drizzle/              — Drizzle ORM adapter + PostgreSQL schema
    ├── prisma/               — Prisma adapter + schema (including Authenticator)
    ├── mongoose/             — Mongoose adapter
    ├── nodemailer/           — SMTP email adapter
    └── resend/               — Resend API email adapter

examples/
├── nextjs/                   — Next.js App Router example (Prisma + ConsoleEmailAdapter)
└── express/                  — Express example (toExpressHandler + MemoryAdapter + ConsoleEmailAdapter)
```

---

## License

MIT
