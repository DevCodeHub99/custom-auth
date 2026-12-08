# @custom-auth/prisma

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


The official Prisma ORM adapter for `@custom-auth`.

## Installation

```bash
# Install the core engine, the Prisma adapter, @prisma/client, and your chosen email adapter
npm install @custom-auth/core @custom-auth/prisma @prisma/client <your-email-adapter>
```

## Quick Start

Pass `PrismaAdapter` into `createAuth()` from `@custom-auth/core`:

```typescript
import { createAuth } from '@custom-auth/core';
import { PrismaAdapter } from '@custom-auth/prisma';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

export const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new PrismaAdapter(prisma),
  // ...other config
});
```

`PrismaAdapter` accepts any `PrismaClient` instance matching the structural `PrismaClientLike` interface (it does not require `@prisma/client` to be generated before building your library code).

## Required Schema

Add the following models to your `prisma/schema.prisma` file (`Authenticator` is required when using WebAuthn / Passkeys; `VerificationToken` uses a composite `@@id([token, type])` so hashed tokens never collide across flows):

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
  user      User     @relation(fields: [userId], references: [id], onDelete: Cascade)
  expiresAt DateTime
  createdAt DateTime @default(now())

  @@index([userId])
  @@index([expiresAt])
}

model VerificationToken {
  token     String
  email     String
  type      String   // "magic-link" | "email-verify" | "password-reset" | "mfa-pending" | "email-otp" | "webauthn-challenge"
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

Then push your schema and generate the Prisma client:

```bash
npx prisma db push
npx prisma generate
```

## Upgrading & PostgreSQL Migration Notes

When upgrading an existing production PostgreSQL database to the composite `@@id([token, type])` primary key and session/token indexes without taking long table locks, create indexes `CONCURRENTLY` outside a transaction first before swapping the primary key constraint:

```sql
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

> **Token hashing cutover:** Verification tokens are SHA-256 hashed at rest. Any pre-upgrade plaintext tokens in `"VerificationToken"` will become invalid after deploying.

## Documentation

For full documentation, please visit the [Main Repository](https://github.com/DevCodeHub99/custom-auth).

