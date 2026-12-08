<!-- BEGIN:nextjs-agent-rules -->
# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.
<!-- END:nextjs-agent-rules -->

## Commands & Workflows

Run workspace commands from the monorepo root unless noted:

- **Build local workspace packages first** (required so `@custom-auth/core` and `@custom-auth/prisma` `dist/` exports exist):
  ```bash
  npm run build
  ```
- **Push schema & generate Prisma client** (run inside `examples/nextjs/` before `dev`, `build`, or `tsc`):
  ```bash
  cd examples/nextjs
  npx prisma db push
  npx prisma generate
  ```
- **Dev server**: `npm run dev --workspace=examples/nextjs` (`http://localhost:3000`)
- **Production build / start**: `npm run build --workspace=examples/nextjs` and `npm run start --workspace=examples/nextjs`
- **Lint**: `npm run lint --workspace=examples/nextjs`
- **Typecheck** (inside `examples/nextjs/`, after root `npm run build` and `npx prisma generate`): `npx tsc --noEmit`

## Architecture & Key Files

- `src/app/api/auth/[...auth]/route.ts` — App Router catch-all route (`GET` and `POST` delegate to `auth.handleRequest(req)` with `export const dynamic = 'force-dynamic'`), configured with `PrismaAdapter`, `ConsoleEmailAdapter`, and optional `google` / `github` providers.
- `prisma/schema.prisma` — PostgreSQL schema (`User`, `Session`, `VerificationToken` with `@@id([token, type])` and `@@index([email, type])`, `Authenticator` with `@@index([userId])`).
- `src/app/layout.tsx`, `src/app/page.tsx`, `src/app/globals.css` — Next.js `16.2.6` App Router, React `19.2.4`, and Tailwind CSS v4 (`@tailwindcss/postcss`).
- `eslint.config.mjs` — ESLint 9 flat config (`eslint-config-next/core-web-vitals` + `typescript`).
- `tsconfig.json` — TypeScript `moduleResolution: "bundler"` with path alias `@/*` → `./src/*`.

## Gotchas & Constraints

- **Hoisted `next/dist/docs/` path**: In this npm workspaces monorepo, `next` may be hoisted to `../../node_modules/next/dist/docs/` (available after running `npm ci` at the monorepo root).
- **Package scope**: `examples/nextjs/package.json` installs `@custom-auth/core` and `@custom-auth/prisma` (`@prisma/client` `^5.13.0`), **not** `@custom-auth/react` or `@custom-auth/nextjs`. Do not change `"name"` or `"dependencies"` without regenerating the root `package-lock.json` (`npm ci` invariant).
- **Dev-only defaults in `route.ts`**: `ConsoleEmailAdapter` logs emails to stdout and `secret` falls back to a dev string only when `NODE_ENV !== 'production'`. Before production, swap in `@custom-auth/adapter-resend` or `@custom-auth/adapter-nodemailer` and set `AUTH_SECRET` (32+ chars), `requireVerifiedEmail: true`, and `cookies: { omitTokenInResponse: true }`.
- **Environment file**: Copy `../../.env.example` to `examples/nextjs/.env.local` (`AUTH_SECRET`, `DATABASE_URL`, `NEXT_PUBLIC_APP_URL`). Never commit `.env.local`.
