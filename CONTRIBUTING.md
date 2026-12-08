# Contributing to `@custom-auth`

Thank you for helping improve `@custom-auth`! This guide covers local monorepo setup, adapter conformance and security expectations, AI-assisted contribution rules, commit conventions, and the pull request workflow.

All participants must follow our [Code of Conduct](./CODE_OF_CONDUCT.md).

> **Security Vulnerabilities:** **Never** open a public GitHub issue or pull request for a security bug. Follow the private disclosure instructions in [`SECURITY.md`](./SECURITY.md) (GitHub Security Advisories or `dev.codehub99@gmail.com`).

---

## Development Setup

The repository is an **npm workspaces** monorepo tested across **Node.js 22.x and 24.x** in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) (publishing in [`.github/workflows/publish.yml`](./.github/workflows/publish.yml) targets **Node.js 24.x** with native OIDC provenance).

1. **Fork** and **clone** the repository:
   ```bash
   git clone https://github.com/<your-username>/custom-auth.git
   cd custom-auth
   ```
2. **Install dependencies** reproducibly from `package-lock.json`:
   ```bash
   npm ci
   ```
   *(Use `npm install` only when intentionally adding or updating dependencies.)*
3. **Build all workspace packages** (`@custom-auth/core`, `@custom-auth/react`, `@custom-auth/nextjs`, and all 5 adapters):
   ```bash
   npm run build
   ```
4. **Run the full verification suite** (same checks as CI):
   ```bash
   npm run typecheck
   npm run lint --if-present
   npm test
   ```
   `npm test` executes `node --test tests` using Node's native test runner with zero external test-runner dependencies.

### Useful Scoped Commands

```bash
# Build a single package
npm run build --workspace=packages/core

# Typecheck or lint an example app
npm run typecheck --workspace=examples/express
npm run lint --workspace=examples/nextjs
```

### Monorepo Structure

```text
packages/
  core/                 # @custom-auth/core — flows, HTTP handlers, session, RBAC, plugins, MemoryAdapter, ConsoleEmailAdapter
  react/                # @custom-auth/react — cookie-first AuthProvider and hooks
  nextjs/               # @custom-auth/nextjs — Edge-safe helpers (HS256-pinned jwtVerify, withAuth, verifySession)
  adapters/
    drizzle/            # @custom-auth/drizzle — Drizzle ORM adapter + PostgreSQL schema
    prisma/             # @custom-auth/prisma — Prisma adapter (PrismaClientLike) + schema.prisma
    mongoose/           # @custom-auth/mongoose — Mongoose / MongoDB adapter + schemas
    nodemailer/         # @custom-auth/adapter-nodemailer — SMTP email adapter
    resend/             # @custom-auth/adapter-resend — Resend REST email adapter (Edge-safe)
examples/
  express/              # Express integration example (toExpressHandler)
  nextjs/               # Next.js App Router example
tests/                  # Unit & integration tests (node --test)
```

---

## Adapter Conformance & Security Checklist

Changes to `DatabaseAdapter`, `EmailAdapter`, or any package under `packages/adapters/` must maintain behavioral parity and pass the checklist below.

### Database Adapters (`DatabaseAdapter`)

- [ ] **Required & optional contract parity**: Implement `createUser`, `getUserByEmail`, `getUserById`, and document/implement optional session, verification token, and WebAuthn authenticator methods (`packages/core/src/interfaces/index.ts`). Throw `MissingAdapterError` when an optional table/model/delegate is omitted at runtime.
- [ ] **Hashed token fidelity**: `@custom-auth/core` hashes verification tokens (`email-verify`, `magic-link`, `password-reset`, `mfa-pending`, `webauthn-challenge`) via `sha256Hex` and scopes `email-otp` as `sha256Hex("${normalizedEmail}:${code}")` before persistence. Store and query `token` verbatim without truncation or case folding.
- [ ] **Composite `(token, type)` uniqueness**: Scope verification token primary/unique keys to `(token, type)`—never `token` alone (e.g., Prisma `@@id([token, type])`, Drizzle `primaryKey({ columns: [table.token, table.type] })`, Mongoose compound unique index `{ token: 1, type: 1 }`)—alongside an `(email, type)` index and expiration cleanup/TTL (`expiresAt`).
- [ ] **Safe ID validation (`isValidObjectId`)**: Database drivers with strict ID formats (such as MongoDB/Mongoose) must validate IDs (e.g., `mongoose.isValidObjectId(...)`) before querying in `getUserById`, `getSession`, `deleteSession`, `deleteSessionsByUserId`, `listAuthenticatorsByUserId`, and non-email `updateUser` calls—returning `null`/`[]` or throwing `Error('User not found')` instead of leaking `CastError`.
- [ ] **Session revocation & listing parity (`deleteSessionsByUserId` / `listSessionsByUserId`)**:
  - Implement `deleteSessionsByUserId(userId)` so password resets and password updates revoke all existing sessions.
  - Implement `listSessionsByUserId(userId)` to support `sessionsPlugin()` active-session listing and selective revocation (`MemoryAdapter` already implements both; adapter PRs adding session management parity must keep filter/ownership semantics aligned).
- [ ] **`updateUser(idOrEmail, data)` & field normalization**: Detect email vs ID via `idOrEmail.includes('@')`, normalize nullable DB values (`null` → `undefined`), and support explicit `mfaSecret: null` clearing when MFA is disabled.
- [ ] **WebAuthn & relational integrity**: Index `Authenticator` by `userId`, enforce cascade deletion on user removal where relational, and enforce monotonic counter updates (`counter < newCounter`).
- [ ] **Zero generated-client build coupling**: Avoid build failures when codegen has not run (e.g., `@custom-auth/prisma` uses a structural `PrismaClientLike` interface instead of coupling DTS output to a generated `PrismaClient`).

### Email Adapters (`EmailAdapter`)

- [ ] **HTML escaping**: Escape all interpolated values (`url`, `email`, `code`) in HTML email templates (e.g., `escapeHtml()`) to prevent HTML/attribute injection, while keeping plain-text `text` fallbacks unescaped.
- [ ] **Bounded timeouts**: Apply deterministic network timeouts on HTTP-based transports (e.g., `AbortSignal.timeout(timeoutMs)` with a `10_000` ms default in `ResendEmailAdapter`).

---

## AI-Assisted Contribution Policy

Contributions authored with AI coding assistants, LLMs, or autonomous agents are welcome, subject to strict human accountability:

1. **Human ownership & comprehension**: You are personally responsible for every line in your pull request. Do not submit code you have not read, understood, and verified line by line.
2. **Zero hallucinated APIs or dead flags**: Verify every import, config option, CLI command, and file path against live workspace source files.
3. **Full local verification**: Run `npm run build`, `npm run typecheck`, `npm run lint --if-present`, and `npm test` after your final edits. Include deterministic tests covering happy, boundary, and failure paths for behavioral changes.
4. **Transparent disclosure**: Check the AI-assistance box in the [Pull Request Template](./.github/PULL_REQUEST_TEMPLATE.md) when AI tools generated substantial code or documentation, and confirm you checked for licensing conflicts, leaked secrets, and insecure defaults.
5. **Quality over volume**: Unverified, uncompilable, or low-signal automated PRs will be closed without review.

---

## Commit Conventions & Developer Certificate of Origin (DCO)

### Conventional Commits

Write clear, imperative commit messages following [Conventional Commits](https://www.conventionalcommits.org/):

- `feat: add ...` — new user-facing capability or export
- `fix: resolve ...` — bug fix
- `security: harden ...` — defensive security improvement (for non-embargoed hardening; private vulnerabilities still go to `SECURITY.md`)
- `docs: update ...` — documentation, READMEs, `llms.txt`, governance files
- `test: add ...` — test coverage additions or fixes
- `refactor: simplify ...` — internal restructure with no behavior change
- `ci: update ...` / `chore: ...` — workflow, tooling, or maintenance changes

### Developer Certificate of Origin (DCO)

By submitting a pull request, you certify under the [Developer Certificate of Origin (DCO)](https://developercertificate.org/) that you have the right to submit the contribution under the project's [MIT License](./LICENSE). Sign off your commits using `git commit -s`:

```bash
git commit -s -m "feat: add listSessionsByUserId to PrismaAdapter"
# Adds: Signed-off-by: Your Name <you@example.com>
```

---

## Submitting a Pull Request

1. Create a focused branch from `main`:
   ```bash
   git checkout -b feat/my-change
   ```
2. Make minimal, well-scoped edits. Do **not** bump package versions in feature PRs.
3. Update relevant documentation (`README.md`, package `README.md`, `SECURITY.md`, or root [`llms.txt`](./llms.txt)) when public APIs, defaults, or security behavior change.
4. Re-run `npm run build`, `npm run typecheck`, `npm run lint --if-present`, and `npm test`.
5. Push your branch and open a pull request completing [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md).
