# @custom-auth/mongoose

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


The official Mongoose (MongoDB) adapter for `@custom-auth`.

## Installation

```bash
# Install the core engine, the Mongoose adapter, and your chosen email adapter
npm install @custom-auth/core @custom-auth/mongoose <your-email-adapter>
```

## Quick Start

```typescript
import { createAuth } from '@custom-auth/core';
import { MongooseAdapter } from '@custom-auth/mongoose';
import mongoose from 'mongoose';

await mongoose.connect(process.env.MONGODB_URI!);

export const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new MongooseAdapter(),
  // ...other config
});
```

## Built-in Models & Extending the Schema

`MongooseAdapter` automatically registers four Mongoose models and indexes:

- **`User`** (`UserSchema`) — user profile, password hash, role, email verification, and MFA fields
- **`Session`** (`SessionSchema`) — persistent sessions with TTL expiry index
- **`VerificationToken`** (`VerificationTokenSchema`) — compound unique index on `{ token: 1, type: 1 }`, `{ email: 1, type: 1 }` index, and TTL expiry index
- **`Authenticator`** (`AuthenticatorSchema`) — WebAuthn / Passkey credentials (`credentialID`, `credentialPublicKey`, `counter`, `transports`, `userId`, `credentialDeviceType`, `credentialBackedUp`)

You can extend any built-in schema and pass custom models into `MongooseAdapter`:

```ts
import mongoose from 'mongoose';
import {
  MongooseAdapter,
  UserSchema,
  AuthenticatorSchema,
} from '@custom-auth/mongoose';

// Add custom fields to the user schema
UserSchema.add({ stripeCustomerId: String, plan: { type: String, default: 'free' } });
const UserModel = mongoose.model('User', UserSchema);

// Optional: customize other models (SessionModel, VerificationTokenModel, AuthenticatorModel)
const AuthenticatorModel = mongoose.model('Authenticator', AuthenticatorSchema);

export const auth = createAuth({
  secret: process.env.AUTH_SECRET!,
  adapter: new MongooseAdapter({ UserModel, AuthenticatorModel }),
});
```

## Upgrading & Index Migration Notes

If upgrading an existing MongoDB collection created with an older single-field `token` unique index, Mongoose `autoIndex` does **not** automatically drop legacy indexes (`autoIndex: false` also skips creating new indexes). Run an explicit index migration before deploying:

```ts
// Drop the legacy single-field unique index and ensure composite/TTL indexes exist
await VerificationTokenModel.collection.dropIndex('token_1').catch(() => {});
await VerificationTokenModel.createIndexes();
```

> **Token hashing cutover:** Verification tokens (`email-verify`, `magic-link`, `password-reset`, `mfa-pending`, `email-otp`, `webauthn-challenge`) are SHA-256 hashed at rest. Pre-upgrade plaintext tokens in existing collections will not match hashed lookups after upgrade.

## Documentation

For full documentation, please visit the [Main Repository](https://github.com/DevCodeHub99/custom-auth).

