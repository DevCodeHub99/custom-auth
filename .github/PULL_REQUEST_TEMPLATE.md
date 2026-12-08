## Summary

Please describe what this PR changes, why it is needed, and any relevant trade-offs.

Fixes #

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Breaking change (fix or feature causing existing API/schema behavior to change)
- [ ] Security hardening *(Reminder: never open a public PR/issue for an undisclosed vulnerability — see `SECURITY.md`)*
- [ ] Database / Email adapter change
- [ ] Documentation / Governance / Examples
- [ ] CI / Tooling / Dependencies

## Verification Checklist

- [ ] `npm run build` passes across all workspace packages
- [ ] `npm run typecheck` passes with 0 errors
- [ ] `npm run lint --if-present` passes
- [ ] `npm test` (`node --test tests`) passes locally after final edits, with new/updated tests for happy, boundary, and failure cases

## Security, Adapter Parity & Docs

- [ ] **Security check**: No hardcoded secrets, unhashed verification tokens/OTPs, open redirects, unescaped HTML email interpolations, `as any` boundary leaks, or untrusted proxy/OIDC URL inputs
- [ ] **Adapter parity**: If `DatabaseAdapter`, `EmailAdapter`, or schemas changed, parity is verified across Prisma, Drizzle, Mongoose, and `MemoryAdapter` (composite `(token, type)` keys, `isValidObjectId`, session revocation/listing, `Authenticator` support)
- [ ] **Breaking changes**: Any API, cookie, or schema migration steps are documented below
- [ ] **Documentation updated**: Relevant `README.md`, `packages/**/README.md`, `SECURITY.md`, and root `llms.txt` are updated to match live code
- [ ] **AI-assisted contribution policy**: If AI tools generated substantial portions of this PR, I have reviewed, understood, and tested every line per `CONTRIBUTING.md`
- [ ] **DCO sign-off**: Commits include `Signed-off-by` (`git commit -s`)

## Breaking Changes / Migration Notes

Describe any required schema migrations, env var changes, or upgrade steps (or write `None`).
