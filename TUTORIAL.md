# `@custom-auth` v1.1.0 — Complete Visual Tutorial & Field Guide

> [!TIP]
> **Prefer an interactive, color-rich browser handbook?** Open [`docs/index.html`](./docs/index.html) (or visit the [GitHub Pages site](https://devcodehub99.github.io/custom-auth/)) for dark/light theme switching, instant search filtering, accessible code-tab switchers, one-click Copy buttons, and a live **Stack Builder** that generates your exact setup.

---

## 1. The 30-Second Mental Model

`@custom-auth` is a **framework-agnostic TypeScript authentication engine** built on standard Web `Request` and `Response` objects. You keep full ownership of your database and email provider with zero SaaS lock-in.

```mermaid
flowchart LR
  C["Browser / App Client"] -->|"Cookie + X-CSRF-Protection: 1"| RL["Rate Limiter & CSRF Guard"]
  RL -->|"auth.handleRequest(req)"| R["CustomAuth Router & Plugins"]
  R --> F["AuthFlows (Bcrypt, AES-256-GCM, PKCE)"]
  F --> DB[("DatabaseAdapter (Prisma / Drizzle / Mongoose / Memory)")]
  F --> EM["EmailAdapter (Resend / Nodemailer / Console)"]
```

> [!IMPORTANT]
> **Dual-Layer Session Security:** Every login creates a signed **HS256 JWT** inside an `HttpOnly` cookie **and** stores a `jti` session record in your database. Logging out, changing passwords, or revoking a device via `sessionsPlugin()` invalidates the session immediately — even before the JWT expires.

---

## 2. Which Package Do I Install?

| Package                           | Version | Purpose                                                                                                               |
| :-------------------------------- | :-----: | :-------------------------------------------------------------------------------------------------------------------- |
| `@custom-auth/core`               | `1.1.0` | Core engine, flows, HTTP/Node/Express handlers, plugins, RBAC, rate limiters, `MemoryAdapter`, `ConsoleEmailAdapter`. |
| `@custom-auth/react`              | `1.1.0` | `'use client';` React `<AuthProvider>`, individual hooks, and unified `useAuthClient()`.                              |
| `@custom-auth/nextjs`             | `1.1.0` | Edge-safe `withAuth` middleware (`matcher`, `publicPaths`) & `getServerSession` / `verifySession`.                    |
| `@custom-auth/prisma`             | `1.1.0` | `PrismaAdapter` + `schema.prisma` (`@prisma/client` is an optional peer dependency).                                  |
| `@custom-auth/drizzle`            | `1.1.0` | `DrizzleAdapter` + `@custom-auth/drizzle/schema` with composite keys and indexes.                                     |
| `@custom-auth/mongoose`           | `1.1.0` | `MongooseAdapter` + `UserSchema`, `SessionSchema`, `VerificationTokenSchema`, `AuthenticatorSchema`.                  |
| `@custom-auth/adapter-nodemailer` | `1.1.0` | SMTP email via Nodemailer + presets (`gmail`, `brevo`, `zoho`, `ses`).                                                |
| `@custom-auth/adapter-resend`     | `1.1.0` | Edge-safe Resend REST email adapter (`fetch` + `AbortSignal.timeout`).                                                |

---

## 3. Quickstarts (Zero-Config to Production)

### Case A: Zero-Config Local Sandbox (`createDevAuth`)

Best for trying everything in 10 seconds with zero database or SMTP keys. Automatically throws if `NODE_ENV === 'production'`.

```ts
import http from "node:http";
import { createDevAuth, toNodeHandler } from "@custom-auth/core";

const auth = createDevAuth();
http.createServer(toNodeHandler(auth)).listen(3000);
```

### Case B: Express.js (`toExpressHandler`)

```ts
import express from "express";
import {
  createAuth,
  toExpressHandler,
  MemoryAdapter,
  ConsoleEmailAdapter,
} from "@custom-auth/core";

const app = express();
const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  appUrl: "http://localhost:4000",
  adapter: new MemoryAdapter(),
  emailAdapter: new ConsoleEmailAdapter(),
});

app.use("/api/auth", toExpressHandler(auth));
app.listen(4000);
```

### Case C: Next.js App Router (`route.ts`)

```ts
// app/api/auth/[...auth]/route.ts
import {
  createAuth,
  MemoryAdapter,
  ConsoleEmailAdapter,
} from "@custom-auth/core";

export const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  appUrl: process.env.NEXT_PUBLIC_APP_URL ?? "http://localhost:3000",
  adapter: new MemoryAdapter(), // Swap for PrismaAdapter(prisma) in production
  emailAdapter:
    process.env.NODE_ENV !== "production"
      ? new ConsoleEmailAdapter()
      : undefined,
});

export const GET = (req: Request) => auth.handleRequest(req);
export const POST = (req: Request) => auth.handleRequest(req);
export const DELETE = (req: Request) => auth.handleRequest(req);
```

### Case D: Strict Production (`createProductionAuth`)

`createProductionAuth()` enforces `secret.length >= 32`, `requireVerifiedEmail: true`, and `omitTokenInResponse: true`, and rejects `MemoryAdapter` and `ConsoleEmailAdapter` by default.

```ts
import {
  createProductionAuth,
  sessionsPlugin,
  auditLogPlugin,
} from "@custom-auth/core";
import { PrismaAdapter } from "@custom-auth/prisma";
import { ResendEmailAdapter } from "@custom-auth/adapter-resend";

export const auth = createProductionAuth({
  secret: process.env.AUTH_SECRET!,
  appUrl: "https://myapp.com",
  adapter: new PrismaAdapter(prisma),
  emailAdapter: new ResendEmailAdapter({
    apiKey: process.env.RESEND_API_KEY!,
    from: "Auth <no-reply@myapp.com>",
  }),
  plugins: [sessionsPlugin(), auditLogPlugin({ piiMode: "masked" })],
});
```

---

## 4. Every Authentication Flow Explained with Examples

### A. Email + Password, Profile Updates & GDPR Erasure

- **Password rules:** `8` to `72` characters (bcrypt byte boundary).
- **Email verification:** Set `emailVerification: true` and `requireVerifiedEmail: true` in `AuthConfig`.
- **Safe email change:** `POST /profile/update` with a new email resets `emailVerified: false`, revokes active sessions, and re-sends verification when configured.
- **GDPR compliance:** Authenticated users can call `GET /account/export` (exports user/session/authenticator JSON without `passwordHash` or `mfaSecret`) and `DELETE /account` (cascading account/session/key deletion).

### B. Passwordless: Magic Links & 6-Digit Email OTP

- Tokens are hashed with SHA-256 at rest; OTP tokens are scoped per normalized email (`sha256("${email}:${code}")`) with a **5-attempt lockout**.
- Both `verifyMagicLinkFlow` and `verifyOtpFlow` enforce `MfaRequiredError` when `user.mfaEnabled` is active and clear any unverified pre-squatted `passwordHash`.
- To use `emailAdapter` only for resets/verification without passwordless login routes, set `passwordless: { magicLink: false, otp: false }`.

```ts
// Trigger & verify Email OTP from browser fetch
await fetch("/api/auth/otp", {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-CSRF-Protection": "1" },
  body: JSON.stringify({ email: "alice@example.com" }),
});

await fetch("/api/auth/otp/verify", {
  method: "POST",
  credentials: "include",
  headers: { "Content-Type": "application/json", "X-CSRF-Protection": "1" },
  body: JSON.stringify({ email: "alice@example.com", code: "482910" }),
});
```

### C. TOTP 2FA & WebAuthn Passkeys

```mermaid
sequenceDiagram
  participant U as User
  participant A as CustomAuth
  participant DB as Database
  U->>A: POST /login (email, password)
  A->>DB: Create short-lived mfa-pending token
  A-->>U: { mfaRequired: true, tempToken }
  U->>A: POST /mfa/verify (tempToken, 6-digit TOTP)
  A->>DB: Verify & consume token + create Session
  A-->>U: Set-Cookie: auth-token (HttpOnly)
```

- **TOTP secrets:** Encrypted at rest with AES-256-GCM. Silent overwrite on `POST /mfa/setup` is blocked when `mfaEnabled` is already `true`. Rotate keys cleanly via `encryptionSecret` + `fallbackSecrets`.
- **Passkeys:** Pass `webauthn: true` alongside `appUrl` to derive `rpName`, `rpID`, and `origin` automatically.

### D. Google, GitHub & Enterprise OIDC + PKCE (`S256`)

```ts
import { createAuth, google, github, oidc } from "@custom-auth/core";

const auth = createAuth({
  appUrl: "https://myapp.com",
  providers: [
    google({
      clientId: process.env.GOOGLE_ID!,
      clientSecret: process.env.GOOGLE_SECRET!,
      timeoutMs: 10_000,
    }),
    github({
      clientId: process.env.GITHUB_ID!,
      clientSecret: process.env.GITHUB_SECRET!,
    }),
    oidc({
      id: "corp-sso",
      issuer: "https://idp.example.com",
      clientId: process.env.OIDC_CLIENT_ID!,
      pkce: true, // Default S256; rejects unverified emails (email_verified !== true) & SSRF/private IPs
    }),
  ],
  adapter: new PrismaAdapter(prisma),
});
```

---

## 5. Plugins, Hooks & RBAC

1. **`sessionsPlugin()`**: Adds `GET /sessions`, `DELETE /sessions/:id`, and `DELETE /sessions` (`?all=true`).
2. **`auditLogPlugin({ piiMode: 'masked' | 'hashed' | 'raw', onEvent })`**: Logs structured auth events; defaults to `'masked'` in stdout logs.
3. **`apiKeysPlugin({ allowedScopes, authorizeScopes, maxExpiresInDays, maxKeysPerUser, store })`**: Mints `ca_live_*` keys hashed with SHA-256 (`POST /api-keys`, `GET /api-keys`, `DELETE /api-keys/:id`), verified via `verifyApiKey()` or `authenticateApiKey()`.
4. **`RBACManager`**: Supports role inheritance with cycle detection (`hasPermission(user, permission)`, `authorize(user, permission)`).

---

## 6. React Hooks & Next.js Edge Middleware

```tsx
// app/layout.tsx ('use client' directive is already bundled in @custom-auth/react)
import { AuthProvider } from "@custom-auth/react";

export default function Layout({ children }: { children: React.ReactNode }) {
  return <AuthProvider apiBaseUrl="/api/auth">{children}</AuthProvider>;
}
```

- **Hooks available:** `useAuth()`, `useSession()`, `useAuthClient()`, `useSignIn()`, `useSignUp()`, `useSignOut()`, `useMfa()`, `usePasskeys()` (supports `{ useBrowserAutofill: true }`), `useMagicLink()`, `useOtp()`, `useForgotPassword()`, `useResetPassword()`, `useUpdatePassword()`, `useUpdateProfile()`, `useOAuth()`, `useSessions()`.
- **Accessibility & UX helpers:** All mutation hooks expose `isLoading`, `error`, `clearError()`, and `reset()`. Exported `MIN_PASSWORD_LENGTH` (`8`) and `MAX_PASSWORD_LENGTH` (`72`) keep HTML validation and server rules in sync.

```ts
// middleware.ts (@custom-auth/nextjs — Edge-safe, HS256 pinned)
import { withAuth } from "@custom-auth/nextjs";

export default withAuth({
  secret: process.env.AUTH_SECRET!,
  loginUrl: "/login",
  publicPaths: ["/", "/login", "/api/auth"],
  matcher: ["/dashboard/:path*", "/api/private/:path*"],
});
```

---

## 7. Production Security, `auth.doctor()` & Database Migration Tips

> [!WARNING]
> **Live Database Upgrades from `1.x`:**
>
> - **PostgreSQL (Prisma / Drizzle):** Build new indexes (`Session(userId)`, `Session(expiresAt)`, `VerificationToken(expiresAt)`, `Authenticator(userId)`) with `CREATE INDEX CONCURRENTLY` to avoid write locks.
> - **MongoDB (Mongoose):** Explicitly drop the legacy `token_1` unique index (`db.verificationtokens.dropIndex('token_1')`) before syncing the compound `{ token: 1, type: 1 }` index.

- **Distributed Rate Limiting:** Use `HttpRedisRateLimitStore` (Upstash REST) or `RedisClientRateLimitStore` (`ioredis`/`node-redis`) wrapped in `new RateLimiter(store)`. Behind a reverse proxy, set `rateLimit: { trustProxy: true }` or `getClientIp`.
- **Startup Diagnostics:** Run `const report = auth.doctor()` to surface misconfigurations before traffic hits production.

---

## 8. Complete HTTP Endpoints Reference

| Method & Path (under `basePath`, default `/api/auth`)                             | Description                                                  |
| :-------------------------------------------------------------------------------- | :----------------------------------------------------------- |
| `POST /register`, `POST /login`, `POST /logout`, `POST /refresh`, `GET /session`  | Credentials auth, cookie issuance, and session verification. |
| `GET /verify-email`, `POST /forgot-password`, `POST /reset-password`              | Email verification & password reset (revokes old sessions).  |
| `POST /password/update`, `POST /profile/update`                                   | Authenticated password & profile updates.                    |
| `GET /account/export`, `DELETE /account`                                          | GDPR export & cascading user erasure.                        |
| `POST /magic-link`, `GET /magic-link/verify`, `POST /otp`, `POST /otp/verify`     | Passwordless magic-link & 6-digit OTP flows.                 |
| `POST /mfa/setup`, `/mfa/enable`, `/mfa/verify`, `/mfa/disable`                   | TOTP two-factor enrollment and login challenge.              |
| `POST /webauthn/register/options\|verify`, `POST /webauthn/login/options\|verify` | Passkey registration & sign-in ceremonies.                   |
| `GET /oauth/:provider`, `/oauth/:provider/callback`, `/callback/:provider`        | Google, GitHub, and OIDC + PKCE login.                       |
| `GET /sessions`, `DELETE /sessions`, `DELETE /sessions/:id`                       | Active device session management (`sessionsPlugin`).         |
| `POST /api-keys`, `GET /api-keys`, `DELETE /api-keys/:id`                         | Scoped API key CRUD (`apiKeysPlugin`).                       |
