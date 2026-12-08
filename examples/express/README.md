# Express Example — `@custom-auth/core`

Minimal Express server demonstrating `@custom-auth/core` with `toExpressHandler`, `MemoryAdapter`, and `ConsoleEmailAdapter` for zero-config local development.

> **Note for standalone apps:** In a standalone project outside this monorepo, do **not** name your package `"express"` in `package.json`, and install the runtime `express` package explicitly (`npm install express @custom-auth/core` plus `@types/express` for TypeScript).

## Quick Start (Zero-Config)

1. From the monorepo root, install dependencies and build packages:

   ```bash
   npm install
   npm run build
   ```

2. Typecheck or start the Express example:

   ```bash
   npm run typecheck --workspace=examples/express
   npm run dev --workspace=examples/express
   ```

3. Test endpoints on `http://localhost:3001`:

   ```bash
   # Register
   curl -i -X POST http://localhost:3001/api/auth/register \
     -H "Content-Type: application/json" \
     -H "X-CSRF-Protection: 1" \
     -d '{"email":"alice@example.com","password":"password123","name":"Alice"}'

   # Check session (pass cookie from register/login response)
   curl http://localhost:3001/api/auth/session -H "Cookie: auth-token=<token>"
   ```

   Verification links, password resets, magic links, and OTP codes are printed directly to the terminal via `ConsoleEmailAdapter`.

## Switching to Prisma + PostgreSQL for Production

1. Replace `new MemoryAdapter()` in `src/index.ts` with `new PrismaAdapter(new PrismaClient())` from `@custom-auth/prisma` (see [`packages/adapters/prisma/README.md`](../../packages/adapters/prisma/README.md) for the schema).
2. Replace `ConsoleEmailAdapter` with `@custom-auth/adapter-nodemailer` or `@custom-auth/adapter-resend`.
3. Set `AUTH_SECRET` (32+ chars), `DATABASE_URL`, `NODE_ENV=production`, and `requireVerifiedEmail: true` / `cookies: { omitTokenInResponse: true }` (see [`SECURITY.md`](../../SECURITY.md)).

## Environment Variables

| Variable | Description |
|---|---|
| `AUTH_SECRET` | JWT signing secret (`>= 32` chars required in production) |
| `PORT` | Server port (default: `3001`) |
| `APP_URL` | Base URL for verification/reset/magic links (default: `http://localhost:3001`) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Optional Google OAuth credentials |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | Optional GitHub OAuth credentials |
