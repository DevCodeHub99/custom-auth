# Next.js App Router Example — `@custom-auth`

Full-stack Next.js App Router example wiring `@custom-auth/core` with `@custom-auth/prisma` at `src/app/api/auth/[...auth]/route.ts` and `ConsoleEmailAdapter` for local development email output.

## Prerequisites

- Node.js 20+
- PostgreSQL database (for Prisma)

## Getting Started

1. From the monorepo root, install dependencies and build the workspace packages:

   ```bash
   npm install
   npm run build
   ```

2. Configure environment variables in `examples/nextjs/.env.local` (see [`../../.env.example`](../../.env.example)):

   ```env
   AUTH_SECRET=replace-with-a-random-string-of-at-least-32-chars
   DATABASE_URL=postgresql://user:password@localhost:5432/mydb
   NEXT_PUBLIC_APP_URL=http://localhost:3000

   # Optional OAuth (Google and/or GitHub — each works independently)
   # GOOGLE_CLIENT_ID=...
   # GOOGLE_CLIENT_SECRET=...
   # GITHUB_CLIENT_ID=...
   # GITHUB_CLIENT_SECRET=...
   ```

3. Push the Prisma schema and generate the Prisma client:

   ```bash
   cd examples/nextjs
   npx prisma db push
   npx prisma generate
   ```

4. Start the development server:

   ```bash
   npm run dev --workspace=examples/nextjs
   ```

   Open [http://localhost:3000](http://localhost:3000) in your browser. Auth endpoints are mounted under `/api/auth/*` (for example `/api/auth/register`, `/api/auth/login`, `/api/auth/session`, `/api/auth/magic-link`, `/api/auth/oauth/google`, `/api/auth/oauth/github`).

## Lint & Production Hardening

Run ESLint from the monorepo root:

```bash
npm run lint --workspace=examples/nextjs
```

Before deploying to production:
- Replace `ConsoleEmailAdapter` in `src/app/api/auth/[...auth]/route.ts` with `ResendEmailAdapter` (`@custom-auth/adapter-resend`) or `SmtpEmailAdapter` (`@custom-auth/adapter-nodemailer`).
- Set `AUTH_SECRET` (32+ characters), `requireVerifiedEmail: true`, and `cookies: { omitTokenInResponse: true }`.
- Review the full checklist in [`SECURITY.md`](../../SECURITY.md).
