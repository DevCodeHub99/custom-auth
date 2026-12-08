# @custom-auth/nextjs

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


Edge-compatible Next.js helpers for `@custom-auth/core`. Works in App Router, Pages Router, and Edge Middleware. Zero Node.js dependencies — uses only Web APIs.

## Installation

```bash
# Install the core engine, nextjs helpers, and your chosen adapters
npm install @custom-auth/nextjs @custom-auth/core jose <your-db-adapter> <your-email-adapter>
```

## getServerSession

Verify the auth token from a request in Server Components or Route Handlers. By default it reads the `auth-token` `HttpOnly` cookie (with `Authorization: Bearer <token>` fallback) and pins `jwtVerify` to `HS256`.

```ts
// app/api/profile/route.ts
import { getServerSession } from '@custom-auth/nextjs';

export async function GET(request: Request) {
  const session = await getServerSession(request, {
    secret: process.env.AUTH_SECRET!,
  });

  if (!session) {
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }

  return Response.json({ user: session.user });
}
```

### Immediate Revocation with `verifySession`

JWT verification is stateless by default. When you need immediate DB/session revocation on server or Edge routes (for example, checking `session.jti` against your DB or Redis revocation list), pass `verifySession`:

```ts
import { getServerSession } from '@custom-auth/nextjs';
import { dbAdapter } from '@/lib/db';

export async function GET(request: Request) {
  const session = await getServerSession(request, {
    secret: process.env.AUTH_SECRET!,
    verifySession: async (session) => {
      if (!session.jti) return false;
      const dbSession = await dbAdapter.getSession?.(session.jti);
      return Boolean(dbSession && dbSession.expiresAt > new Date());
    },
  });

  if (!session) {
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }

  return Response.json({ user: session.user });
}
```

## requireSession

Like `getServerSession` (and accepts the same `GetServerSessionOptions`, including `verifySession`), but throws a `401 Response` if unauthenticated:

```ts
import { requireSession } from '@custom-auth/nextjs';

export async function GET(request: Request) {
  const session = await requireSession(request, { secret: process.env.AUTH_SECRET! });
  // guaranteed non-null here
  return Response.json({ user: session.user });
}
```

## withRole

Require a specific role (returns `401` if unauthenticated, `403` for wrong role):

```ts
import { withRole } from '@custom-auth/nextjs';

export async function DELETE(request: Request) {
  const session = await withRole(request, 'admin', { secret: process.env.AUTH_SECRET! });
  // only admins reach here
  return Response.json({ ok: true, admin: session.user.email });
}
```

## withAuth Middleware

Protect routes at the edge — zero DB round-trips by default, or pass `verifySession` for custom session revocation checks. `withAuth` pins JWT verification to `HS256` and validates `loginUrl` / `callbackUrl` against open redirects.

```ts
// middleware.ts
import { withAuth } from '@custom-auth/nextjs';

export default withAuth({
  secret: process.env.AUTH_SECRET!,
  loginUrl: '/login',
  publicPaths: ['/login', '/register', '/api/auth'],
  // Optional: enforce live session revocation check (e.g. via Redis REST / DB adapter)
  // verifySession: async (session) => Boolean(session.jti && (await dbAdapter.getSession?.(session.jti))),
});

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
```

## Options Reference

```ts
interface GetServerSessionOptions {
  secret: string;
  cookieName?: string; // default: 'auth-token'
  verifySession?: (session: NextAuthSession, request: Request) => Promise<boolean>;
}

interface WithAuthOptions {
  secret: string;
  loginUrl?: string; // default: '/login' (validated against open redirects)
  returnUnauthorized?: boolean; // default: false (returns 401 JSON instead of redirect)
  matcher?: string[]; // optional path patterns to protect (prefix, /*, :path*, :param); default: all non-public paths
  publicPaths?: string[]; // default: ['/login', '/register', '/api/auth']
  cookieName?: string; // default: 'auth-token'
  verifySession?: (session: NextAuthSession, request: Request) => Promise<boolean>;
}
```

## Session shape

```ts
interface NextAuthSession {
  user: {
    id: string;
    email: string;
    role: string;
    name?: string;
  };
  jti?: string;   // DB session ID (for revocation)
  iat?: number;
  exp?: number;
}
```


## Documentation

For full documentation, please visit the [Main Repository](https://github.com/DevCodeHub99/custom-auth).

