import { AuthDemo } from '@/components/auth-demo';

const ENDPOINTS = [
  { method: 'POST', path: '/api/auth/register', label: 'Register with email & password' },
  { method: 'POST', path: '/api/auth/login', label: 'Sign in (with MFA challenge support)' },
  { method: 'GET', path: '/api/auth/session', label: 'Read current HttpOnly cookie session' },
  { method: 'POST', path: '/api/auth/magic-link', label: 'Send passwordless magic link' },
  { method: 'POST', path: '/api/auth/otp', label: 'Request 6-digit email OTP' },
  { method: 'POST', path: '/api/auth/webauthn/login/options', label: 'Start WebAuthn passkey login' },
] as const;

export default function Home() {
  return (
    <div className="flex flex-1 flex-col bg-zinc-50 font-sans dark:bg-black">
      <main
        id="main-content"
        className="mx-auto flex w-full max-w-5xl flex-1 flex-col gap-10 px-6 py-12 sm:px-12 sm:py-16"
      >
        <header className="space-y-4">
          <p className="inline-flex items-center rounded-full border border-zinc-900/30 px-3 py-1 text-xs font-medium text-zinc-900 dark:border-zinc-100/35 dark:text-zinc-100">
            @custom-auth · Next.js App Router
          </p>
          <h1 className="text-3xl font-semibold tracking-tight text-zinc-950 sm:text-4xl dark:text-zinc-50">
            Self-hosted authentication for Next.js App Router
          </h1>
          <p className="max-w-2xl text-base leading-7 text-zinc-700 dark:text-zinc-300">
            Powered by{' '}
            <code className="rounded bg-zinc-200/70 px-1.5 py-0.5 font-mono text-sm text-zinc-950 dark:bg-zinc-800 dark:text-zinc-50">
              @custom-auth/core
            </code>
            ,{' '}
            <code className="rounded bg-zinc-200/70 px-1.5 py-0.5 font-mono text-sm text-zinc-950 dark:bg-zinc-800 dark:text-zinc-50">
              @custom-auth/prisma
            </code>
            , and{' '}
            <code className="rounded bg-zinc-200/70 px-1.5 py-0.5 font-mono text-sm text-zinc-950 dark:bg-zinc-800 dark:text-zinc-50">
              @custom-auth/react
            </code>{' '}
            with cookie-first sessions, CSRF protection, and zero external SaaS
            lock-in.
          </p>
        </header>

        <AuthDemo />

        <section
          aria-labelledby="endpoints-heading"
          className="rounded-xl border border-zinc-900/30 bg-white p-6 dark:border-zinc-100/35 dark:bg-zinc-950"
        >
          <h2
            id="endpoints-heading"
            className="text-lg font-semibold text-zinc-950 dark:text-zinc-50"
          >
            Mounted API routes
          </h2>
          <p className="mt-1 text-sm text-zinc-700 dark:text-zinc-300">
            Served via{' '}
            <code className="font-mono text-xs">
              src/app/api/auth/[...auth]/route.ts
            </code>
            .
          </p>
          <ul className="mt-4 grid gap-3 sm:grid-cols-2">
            {ENDPOINTS.map((endpoint) => (
              <li
                key={endpoint.path}
                className="rounded-lg border border-zinc-900/20 px-3.5 py-2.5 dark:border-zinc-100/25"
              >
                <div className="flex items-center gap-2 font-mono text-xs text-zinc-950 dark:text-zinc-50">
                  <span className="rounded bg-zinc-900 px-1.5 py-0.5 text-[11px] font-semibold text-white dark:bg-zinc-100 dark:text-zinc-950">
                    {endpoint.method}
                  </span>
                  <span className="truncate">{endpoint.path}</span>
                </div>
                <p className="mt-1 text-xs text-zinc-700 dark:text-zinc-300">
                  {endpoint.label}
                </p>
              </li>
            ))}
          </ul>
        </section>

        <footer className="flex flex-wrap items-center gap-6 border-t border-zinc-900/20 pt-6 text-sm text-zinc-700 dark:border-zinc-100/25 dark:text-zinc-300">
          <a
            href="https://github.com/DevCodeHub99/custom-auth#readme"
            target="_blank"
            rel="noopener noreferrer"
            className="font-medium text-zinc-950 underline underline-offset-4 hover:text-zinc-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 dark:text-zinc-50 dark:hover:text-zinc-300 dark:focus-visible:outline-blue-300"
          >
            Documentation
            <span className="sr-only"> (opens in a new tab)</span>
          </a>
          <a
            href="https://github.com/DevCodeHub99/custom-auth/blob/main/SECURITY.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-medium text-zinc-950 underline underline-offset-4 hover:text-zinc-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 dark:text-zinc-50 dark:hover:text-zinc-300 dark:focus-visible:outline-blue-300"
          >
            Security checklist
            <span className="sr-only"> (opens in a new tab)</span>
          </a>
        </footer>
      </main>
    </div>
  );
}
