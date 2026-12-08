---
name: Bug report
about: Report a non-security bug or unexpected behavior in @custom-auth
title: '[Bug]: '
labels: bug
assignees: ''
---

> **Security notice:** If you found a security vulnerability, **do not** open a public issue. Follow the private disclosure instructions in [`SECURITY.md`](../../SECURITY.md) (GitHub Security Advisories or `dev.codehub99@gmail.com`).

**Describe the bug**
A clear and concise description of what went wrong and what you expected instead.

**Minimal reproduction**
Provide the smallest possible config/code snippet or API request that reproduces the issue (redact all secrets and tokens):

```ts
// Example snippet
```

Steps to reproduce:
1. ...
2. ...
3. ...

**Logs / Error output**
Include relevant `AuthError.code`, HTTP status, or `auth.doctor()` output (with secrets redacted):

```text

```

**Environment**
- **Affected Package(s) & Version(s):** (e.g., `@custom-auth/core@1.0.17`, `@custom-auth/react@1.0.17`)
- **Runtime & Version:** (e.g., Node.js 24.x, Node.js 22.x, Vercel Edge, Cloudflare Workers, Browser)
- **Framework / Integration:** (e.g., Next.js App Router, Express, Hono, Node `http`)
- **Database Adapter:** (e.g., Drizzle, Prisma, Mongoose, `MemoryAdapter`, Custom)
- **Email Adapter:** (e.g., `ConsoleEmailAdapter`, Resend, Nodemailer, None)
- **OS:** (e.g., Linux, macOS, Windows)

**Checklist**
- [ ] I searched existing issues to confirm this is not a duplicate
- [ ] I verified my config with `auth.doctor()` and reproduced against the latest `1.x` release
- [ ] I redacted all secrets, API keys, and personal tokens
