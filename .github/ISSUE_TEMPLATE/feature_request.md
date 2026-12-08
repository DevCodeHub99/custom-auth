---
name: Feature request
about: Propose a new capability, adapter improvement, or DX enhancement
title: '[Feat]: '
labels: enhancement
assignees: ''
---

**Affected Package(s)**
- [ ] `@custom-auth/core`
- [ ] `@custom-auth/react`
- [ ] `@custom-auth/nextjs`
- [ ] Database / Email Adapter (`prisma`, `drizzle`, `mongoose`, `nodemailer`, `resend`)
- [ ] Plugins (`sessions`, `audit-log`, `api-keys`)
- [ ] Examples / Documentation

**Problem Statement**
Describe the limitation or use case motivating this request.

**Proposed Solution / API**
Describe the desired behavior and include an example TypeScript interface or usage snippet if applicable:

```ts
// Proposed usage
```

**Security, Edge & Adapter Parity Considerations**
- Does this require new `DatabaseAdapter` methods or schema migrations across Prisma/Drizzle/Mongoose?
- Does this remain Edge-compatible (Web Crypto / `fetch`, zero Node-only APIs in `@custom-auth/nextjs` and core browser/Edge paths)?
- Are there security implications (cookies, CSRF, rate limiting, OAuth/OIDC, token storage)?

**Alternatives Considered**
Describe any workarounds or alternative designs you evaluated.
