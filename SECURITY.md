# Security Policy

## Supported Versions

Security fixes are backported and released for the `1.x` release line of `@custom-auth/*` npm packages (currently `1.1.0`; the private monorepo root `package.json` is not published).

| Version | Supported | Notes |
| --- | --- | --- |
| `1.x` (`1.1.0`) | ✅ Supported | Active security fixes & npm SLSA provenance releases (`--provenance`) |
| `< 1.0` | ❌ Not supported | Upgrade to the latest `1.x` release |

---

## Reporting a Vulnerability (Private Disclosure)

**Please do NOT open a public GitHub issue, discussion, or pull request for security vulnerabilities.**

Use one of the following private channels:

1. **GitHub Security Advisories** *(preferred when enabled)*: Submit a private report via **Security → Advisories → Report a vulnerability** at [`https://github.com/DevCodeHub99/custom-auth/security/advisories/new`](https://github.com/DevCodeHub99/custom-auth/security/advisories/new).
2. **Maintainer Email**: Send details to **[dev.codehub99@gmail.com](mailto:dev.codehub99@gmail.com)**.

Please include:
- Affected package(s) and version(s) (e.g., `@custom-auth/core@1.1.0`, `@custom-auth/nextjs@1.1.0`)
- Vulnerability type and realistic security impact
- Minimal reproduction steps or proof-of-concept (with real secrets redacted)
- Runtime / adapter context (Node.js / Edge, Prisma / Drizzle / Mongoose) and any suggested mitigation

### Response, Triage & Patch SLAs

| Stage | Target SLA | Details |
| --- | --- | --- |
| **Initial acknowledgement** | **≤ 48 hours** (2 business days) | Confirm receipt and establish a private communication channel |
| **Triage & severity assessment** | **≤ 5 business days** | Reproduce, confirm scope, and classify severity |
| **Critical / High patch** | **7–14 days** | Release patched npm package(s) or coordinated mitigation guidance |
| **Medium / Low patch** | **≤ 30 days** | Include fix in the next scheduled `1.x` patch release |
| **Coordinated disclosure** | **On patch release** | Publish advisory notes once fixed packages are live on npm |

**Safe Harbor:** We welcome good-faith security research tested strictly against local or self-hosted environments without accessing unauthorized data, disrupting third-party services, or social-engineering maintainers.

---

## Security Architecture & Expectations

`@custom-auth` enforces defense-in-depth defaults across `@custom-auth/core`, `@custom-auth/react`, `@custom-auth/nextjs`, and `@custom-auth/adapters/*`:

### 1. Secrets & Cryptography (`AUTH_SECRET`)
- **Production key length**: `NODE_ENV=production` enforces `secret.length >= 32` (`assertValidAuthConfig` and `createProductionAuth`). Generate secrets with high entropy (e.g. `openssl rand -base64 32`) and never commit them or allow fallback dev secrets in production.
- **Pinned JWT algorithm**: Both `@custom-auth/core` (`SessionManager`) and `@custom-auth/nextjs` (`getServerSession` / `withAuth`) pin `jwtVerify` to `algorithms: ['HS256']`.
- **MFA secret encryption at rest**: `mfaSecret` is encrypted using **AES-256-GCM** (`enc:v1:...`) with a domain-separated SHA-256 key derived from `config.secret` (`custom-auth:aes-gcm:v1:`). Rotating `AUTH_SECRET` invalidates active JWTs and prevents decrypting existing `mfaSecret` entries unless re-encrypted.

### 2. Cookie-Only Session Delivery & Revocation
- **Cookie-first client default**: `@custom-auth/react`'s `AuthProvider` defaults to `tokenStorage="cookie"` (`HttpOnly`, `SameSite=Lax`, `Secure` auto-enabled in production, `Max-Age` synced with `session.expiresIn`). Avoid `'localStorage'` unless cross-origin constraints explicitly require bearer tokens.
- **Omit raw JWTs from JSON**: Set `cookies: { omitTokenInResponse: true }` (default in `createProductionAuth()`) so session-issuing endpoints never return raw `token` fields in JSON bodies. Never set `sameSite: 'None'` with `secure: false`.
- **Database-backed revocation (`jti`)**: Store sessions in a persistent `DatabaseAdapter` (`@custom-auth/drizzle`, `@custom-auth/prisma`, or `@custom-auth/mongoose`)—never `MemoryAdapter` in production. Pass `verifySession` to `@custom-auth/nextjs` (`getServerSession`, `requireSession`, `withRole`, `withAuth`) when Edge or server routes require immediate `jti` revocation checks.

### 3. Hashed Tokens, Lockouts & Composite Uniqueness
- **Hashed verification tokens**: `email-verify`, `magic-link`, `password-reset`, `mfa-pending`, and `webauthn-challenge` tokens are SHA-256 hashed (`sha256Hex`) prior to database persistence and lookup.
- **Per-email scoped OTPs & attempt lockouts**: `email-otp` tokens are hashed as `sha256Hex("${normalizedEmail}:${code}")` to prevent cross-user 6-digit collisions. Both `verifyOtp` and `verifyMfaToken` lock out and invalidate the active token after **5 failed attempts** (`MAX_VERIFICATION_ATTEMPTS = 5`).
- **Composite `(token, type)` keys**: All official DB schemas scope verification tokens by `(token, type)` (`@@id([token, type])` in Prisma, `primaryKey([token, type])` in Drizzle, compound unique `{ token: 1, type: 1 }` in Mongoose).
- **Bulk revocation on credential changes**: `resetPassword` and `updatePassword` invoke `deleteSessionsByUserId` to invalidate existing sessions.

### 4. OAuth, PKCE & OIDC SSRF / Issuer Trust
- **OAuth CSRF & pre-hijacking defense**: OAuth state cookies (`HttpOnly`) are verified using constant-time `timingSafeEqual`. `handleOAuthCallback` rejects silent auto-linking when an existing local password account has `!user.emailVerified && user.passwordHash` (`OAuthError`), and GitHub profile resolution prioritizes `primary && verified` emails.
- **PKCE (`S256`) & email verification**: `OidcProvider` enables **PKCE (`S256`)** (`pkce !== false`) and **`requireVerifiedEmail: true`** (strict `email_verified === true` required) by default, with a `10_000` ms `AbortSignal.timeout` and `redirect: 'error'`.
- **OIDC SSRF & issuer trust**: `OidcProvider` enforces `https:` by default (`allowInsecureHttp: false`), blocks loopback/RFC1918/link-local metadata IPs and URL userinfo credentials, validates `discovery.issuer` against the configured issuer, and enforces same-origin/safe discovered endpoints. **Never** pass untrusted user, query, or tenant inputs into `issuer` or explicit OIDC endpoint URLs.

### 5. Rate Limiting, Proxy Trust & Origin Controls
- **Distributed rate limiting**: Pair `RateLimiter` with `HttpRedisRateLimitStore` (Edge/Upstash) or `RedisClientRateLimitStore` (`ioredis` / `node-redis`) in multi-instance production instead of `InMemoryRateLimitStore`.
- **Anti-spoofing IP extraction**: `rateLimit.trustProxy` defaults to **`false`**, so spoofable `x-forwarded-for`, `x-real-ip`, and `cf-connecting-ip` headers are ignored unless `trustProxy: true` is enabled behind a trusted proxy/CDN that overwrites those headers, or a custom `rateLimit.getClientIp` extractor is supplied.
- **CSRF & redirect validation**: Never set `csrf: { disabled: true }` in production. Configure `appUrl` or explicit `csrf.allowedOrigins`, plus server-side `verifyEmailUrl`, `resetPasswordUrl`, and `magicLinkUrl`. Magic-link `callbackUrl`, OAuth `?redirectTo=`, and Next.js `withAuth` `loginUrl` / `callbackUrl` are validated against open redirects.
- **Email HTML injection safety**: Built-in templates in `@custom-auth/adapter-nodemailer` and `@custom-auth/adapter-resend` escape dynamic values with `escapeHtml()`. Escape all dynamic strings in custom templates.

### 6. Production Pre-Flight Checklist
- [ ] Run `auth.doctor()` / `validateAuthConfig(config)` in startup or CI checks to catch missing secrets, weak configs, or dev adapters.
- [ ] Configure `AUTH_SECRET` (`>= 32` chars) and `NODE_ENV=production`.
- [ ] Use persistent DB and email adapters (`DrizzleAdapter` / `PrismaAdapter` / `MongooseAdapter` + `SmtpEmailAdapter` / `ResendEmailAdapter`).
- [ ] Enable `emailVerification: true`, `requireVerifiedEmail: true`, `cookies: { omitTokenInResponse: true }`, and a distributed `rateLimiter`.
- [ ] Set `disableSignUp: true` if registration should be closed to uninvited users.

---

## AI, Agent & MCP Integration Security Guidance

When exposing `@custom-auth`-protected APIs to AI agents, Model Context Protocol (MCP) servers, or automated workflows:

- **Scoped, short-lived API keys (`apiKeysPlugin`)**:
  - Issue dedicated machine keys via `apiKeysPlugin` (`POST /api-keys`, prefixed `ca_live_*`, stored strictly as SHA-256 `keyHash`) with `allowedScopes` / `authorizeScopes`, bounded `maxExpiresInDays` (default `365`), and `maxKeysPerUser` (default `25`).
  - Enforce `authenticateApiKey(req, store, requiredScopes, { adapter, requiredRoles })` or `verifyApiKey(store, rawKey, requiredScopes, { adapter, requiredRoles })` on every agent/MCP endpoint.
  - Back `apiKeysPlugin` with a persistent `ApiKeyStore` in production (`MemoryApiKeyStore` warns in `NODE_ENV=production` and is non-persistent).
  - Never expose `AUTH_SECRET`, user `auth-token` session cookies, or un-scoped human credentials to autonomous agent contexts.
- **GDPR erasure, export & audit PII hygiene**:
  - `@custom-auth/core` provides `GET /account/export` (`exportUserDataFlow`) and `DELETE /account` (`deleteUserFlow`) to export or cascade-delete user profiles, sessions, authenticators, and API keys.
  - `auditLogPlugin` defaults to `piiMode: 'masked'` on its built-in console logger (supporting `'masked' | 'hashed' | 'raw'`).
- **Human-in-the-loop & least privilege**:
  - Require explicit human confirmation before executing privileged auth mutations (password/email updates, MFA setup/disable, WebAuthn registration, API key issuance/revocation, or RBAC privilege changes via `RBACManager`).
  - Scope agent permissions strictly and revoke compromised keys immediately via `DELETE /api-keys/:id`.
- **No untrusted URL interpolation**:
  - Never allow LLM outputs, prompt variables, or untrusted tool arguments to populate `appUrl`, `verifyEmailUrl`, `resetPasswordUrl`, `magicLinkUrl`, `callbackUrl`, `redirectTo`, or `OidcProvider` `issuer` / endpoint URLs. Derive all callback and issuer URLs strictly from trusted server configuration.
- **Untrusted claims & context hygiene**:
  - Treat user-controlled strings (`name`, `email`, OAuth claims, `auditLogPlugin` entries) as untrusted when rendering HTML (`escapeHtml`) or passing data into agent prompts (to mitigate indirect prompt injection), and never log or place `passwordHash`, `mfaSecret`, raw tokens, or `keyHash` into model context windows.
