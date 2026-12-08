# @custom-auth/drizzle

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


The official Drizzle ORM adapter for `@custom-auth`.

## Installation

```bash
# Install the core engine, the Drizzle adapter, and your chosen email adapter
npm install @custom-auth/core @custom-auth/drizzle <your-email-adapter>
```

## Quick Start

Pass your Drizzle `db` instance and schema tables into `new DrizzleAdapter({ ... })` and `createAuth(...)`:

```typescript
import { createAuth } from '@custom-auth/core';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import { db } from './db'; // Your initialized Drizzle db instance
import {
  usersTable,
  sessionsTable,
  verificationTokensTable,
  authenticatorsTable, // Required for WebAuthn / Passkeys
} from './db/schema';

export const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new DrizzleAdapter({
    db,
    usersTable,
    sessionsTable,
    verificationTokensTable,
    authenticatorsTable,
  }),
  // ...other config
});
```

## Schema Setup

Drizzle requires you to export the provided schema tables so they can be pushed to your database.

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

**Built-in tables:**

| Table | Purpose |
|---|---|
| `auth_users` | User accounts, password hashes, email verification, and encrypted MFA secrets |
| `auth_sessions` | Persistent DB sessions (`jti`) for logout & password-change revocation |
| `auth_verification_tokens` | Composite PK `(token, type)` + `(email, type)` index for verification, reset, magic-link, OTP, MFA, and WebAuthn challenges |
| `auth_authenticators` | WebAuthn / Passkey credentials (`credentialID`, `credentialPublicKey`, `counter`, `transports`, `userId`, `credentialDeviceType`, `credentialBackedUp`) |

**Step 2 — Push schema**

```bash
npx drizzle-kit push:pg
```

## Expired Record Cleanup

`DrizzleAdapter` exposes optional cleanup helpers for scheduled maintenance jobs:

```ts
const adapter = new DrizzleAdapter({ db, usersTable, sessionsTable, verificationTokensTable });

await adapter.deleteExpiredSessions();
await adapter.deleteExpiredVerificationTokens();
```

## Upgrading & PostgreSQL Migration Notes

When upgrading an existing production PostgreSQL database to composite `(token, type)` primary keys and secondary indexes, avoid long `ACCESS EXCLUSIVE` / `SHARE` table locks by creating indexes `CONCURRENTLY` outside a transaction block first:

```sql
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS auth_verification_tokens_token_type_uidx
  ON auth_verification_tokens (token, type);
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_sessions_user_id_idx
  ON auth_sessions (user_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_sessions_expires_at_idx
  ON auth_sessions (expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_verification_tokens_expires_at_idx
  ON auth_verification_tokens (expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_authenticators_user_id_idx
  ON auth_authenticators (user_id);

ALTER TABLE auth_verification_tokens
  DROP CONSTRAINT IF EXISTS auth_verification_tokens_pkey,
  ADD CONSTRAINT auth_verification_tokens_pkey
    PRIMARY KEY USING INDEX auth_verification_tokens_token_type_uidx;
```

> **Token hashing cutover:** Verification tokens are SHA-256 hashed at rest. Pre-upgrade plaintext rows in `auth_verification_tokens` will not match hashed lookups after upgrade.

## Documentation

For full documentation, please visit the [Main Repository](https://github.com/DevCodeHub99/custom-auth).

