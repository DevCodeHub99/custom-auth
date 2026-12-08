# @custom-auth/react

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


React hooks and context providers for seamlessly integrating `@custom-auth` into your React applications.

## Installation

The React SDK works alongside the core engine. You also need to install your chosen database and email adapters on your backend:

```bash
# General Format
npm install @custom-auth/core @custom-auth/react <your-db-adapter> <your-email-adapter>

# Example
npm install @custom-auth/core @custom-auth/react @custom-auth/prisma @custom-auth/adapter-resend
```

## Quick Start

`AuthProvider` defaults to `tokenStorage="cookie"` (secure `HttpOnly` cookie mode with automatic silent refresh driven by `expiresAt` from the server). `customFetch` automatically sets `credentials: 'include'` and the `X-CSRF-Protection: '1'` header on every request.

Wrap your application in `AuthProvider` and use the provided hooks anywhere in your component tree:

```tsx
import { AuthProvider, useAuth } from '@custom-auth/react';

function App() {
  return (
    <AuthProvider apiBaseUrl="/api/auth">
      <UserProfile />
    </AuthProvider>
  );
}

function UserProfile() {
  const { user, isLoading, signOut } = useAuth();

  if (isLoading) return <div>Loading...</div>;
  if (!user) return <div>Please log in</div>;

  return (
    <div>
      <p>Welcome back, {user.name ?? user.email}!</p>
      <button onClick={() => signOut()}>Sign out</button>
    </div>
  );
}
```

## Detailed Documentation

### `AuthProvider`

Wrap your root component with `AuthProvider` to enable the auth context:

```tsx
import { AuthProvider } from '@custom-auth/react';

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <AuthProvider
      apiBaseUrl="/api/auth"
      tokenStorage="cookie" // default: 'cookie' (recommended); 'localStorage' also supported
    >
      {children}
    </AuthProvider>
  );
}
```

- **Cookie-first by default:** `tokenStorage="cookie"` stores no JWTs in `localStorage` and isolates configuration per `AuthProvider` instance (safe for SSR and multiple providers). Silent refresh schedules automatically using `expiresAt` returned by `/session`, `/login`, `/register`, `/refresh`, and verification endpoints (with `parseJwt(token)?.exp` fallback in `'localStorage'` mode).
- **Bearer mode (opt-in):** Pass `tokenStorage="localStorage"` only if you need client-readable tokens (for example, cross-origin APIs without cookie sharing). Note that `setTokenStorage()` is deprecated and is a no-op; configure `tokenStorage` via `<AuthProvider tokenStorage={...} />` instead.

### `useAuth`, `useSession`, `useSignIn`, `useSignUp`, `useSignOut`

```tsx
import { useSignIn } from '@custom-auth/react';

function LoginForm() {
  const { signIn, isLoading, error } = useSignIn();

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const result = await signIn(fd.get('email') as string, fd.get('password') as string);
    if (result.ok) {
      // Signed in: result.user
    } else if (result.mfaRequired) {
      // Prompt for TOTP code and call useMfa().verifyMfa(result.tempToken, code)
    }
    // On failure, `result.error` and `error` are populated automatically
  }

  return (
    <form onSubmit={handleSubmit}>
      <div>
        <label htmlFor="login-email">Email</label>
        <input id="login-email" name="email" type="email" autoComplete="email" required />
      </div>
      <div>
        <label htmlFor="login-password">Password</label>
        <input
          id="login-password"
          name="password"
          type="password"
          autoComplete="current-password"
          minLength={8}
          maxLength={72}
          required
        />
      </div>
      {error && (
        <p role="alert" style={{ color: '#b91c1c' }}>
          {error}
        </p>
      )}
      <button type="submit" disabled={isLoading}>
        {isLoading ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  );
}
```

- `useSession()` returns `{ user, isLoading, isAuthenticated }`.
- `useSignIn()` returns `{ signIn, isLoading, error, clearError, reset }` (`signIn` returns a discriminated union `SignInResult`, and `error` is `string | null`).
- `useSignUp()` returns `{ signUp, isLoading, error, clearError, reset }` (`signUp` returns `SignUpResult` with `requiresEmailVerification`).
- `useSignOut()` returns `{ signOut, isLoading, error, clearError, reset }`.
- `MIN_PASSWORD_LENGTH` (`8`) and `MAX_PASSWORD_LENGTH` (`72`) are exported from `@custom-auth/react` for upfront form hints (`minLength` / `maxLength`).

### `useMfa` Hook (Simplified 1-Arg `enableMfa`)

Manage TOTP two-factor authentication:

```tsx
import { useState } from 'react';
import { useMfa } from '@custom-auth/react';

function MfaSettings() {
  const { setupMfa, enableMfa, verifyMfa, disableMfa, isLoading, error } = useMfa();
  const [setupData, setSetupData] = useState<{ qrCodeUrl: string; secret: string } | null>(null);
  const [code, setCode] = useState('');

  const handleStartSetup = async () => {
    setSetupData(await setupMfa());
  };

  const handleEnable = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    // secret is optional (legacy 2-arg enableMfa(secret, code) still works)
    await enableMfa(code);
  };

  return (
    <div>
      <button type="button" onClick={handleStartSetup} disabled={isLoading}>
        Generate MFA Secret
      </button>

      {setupData && (
        <div>
          <img src={setupData.qrCodeUrl} alt="Authenticator QR code" />
          <p>
            Manual setup key: <code>{setupData.secret}</code>
          </p>
          <form onSubmit={handleEnable}>
            <label htmlFor="mfa-totp-code">6-digit authenticator code</label>
            <input
              id="mfa-totp-code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={e => setCode(e.target.value)}
              required
            />
            <button type="submit" disabled={isLoading}>Enable MFA</button>
          </form>
        </div>
      )}

      {error && (
        <p role="alert" style={{ color: '#b91c1c' }}>
          {error}
        </p>
      )}
    </div>
  );
  // During MFA login gate (after signIn returns { ok: false, mfaRequired: true, tempToken }):
  // await verifyMfa(tempToken, code);
  // To turn off MFA:
  // await disableMfa(code);
}
```

### `usePasskeys` Hook (Simplified `registerPasskey`)

Register and authenticate with WebAuthn / Passkeys:

```tsx
import { usePasskeys } from '@custom-auth/react';

function PasskeyControls() {
  const { registerPasskey, loginWithPasskey, isLoading, error, clearError } = usePasskeys();

  // Register a passkey for the currently authenticated user (userId is optional)
  const handleRegister = async () => {
    await registerPasskey();
  };

  // Sign in passwordlessly (email is optional for discoverable credentials)
  const handleLogin = async (email?: string) => {
    const { user, expiresAt } = await loginWithPasskey(email);
    console.log('Signed in:', user, 'expiresAt:', expiresAt);
  };

  // Optional Conditional UI (autofill-assisted passkey prompt)
  const handleAutofillLogin = async () => {
    await loginWithPasskey(undefined, { useBrowserAutofill: true });
  };
}
```

### `useMagicLink` Hook

```tsx
import { useMagicLink } from '@custom-auth/react';

function MagicLinkLogin() {
  const { requestMagicLink, sent, isLoading, error } = useMagicLink();

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const email = new FormData(e.currentTarget).get('email') as string;
    // callbackUrl is optional when magicLinkUrl is configured on the server
    await requestMagicLink(email);
  };

  if (sent) {
    return (
      <p role="status" aria-live="polite">
        Check your email for a sign-in link.
      </p>
    );
  }

  return (
    <form onSubmit={handleSubmit}>
      <label htmlFor="magic-link-email">Email</label>
      <input id="magic-link-email" name="email" type="email" autoComplete="email" required />
      {error && (
        <p role="alert" style={{ color: '#b91c1c' }}>
          {error}
        </p>
      )}
      <button type="submit" disabled={isLoading}>Send Sign-In Link</button>
    </form>
  );
}
```

### `useOtp` Hook

Request and verify email one-time passwords (OTP):

```tsx
import { useOtp } from '@custom-auth/react';
import { useState } from 'react';

function OtpLogin() {
  const [email, setEmail] = useState('');
  const [code, setCode] = useState('');
  const { requestOtp, verifyOtp, sent, isLoading, error } = useOtp();

  const handleRequest = async () => {
    await requestOtp(email);
  };

  const handleVerify = async () => {
    const { user } = await verifyOtp(email, code);
    console.log('Logged in user:', user);
  };

  return (
    <div>
      {!sent ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleRequest();
          }}
        >
          <label htmlFor="otp-email">Email</label>
          <input
            id="otp-email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
          <button type="submit" disabled={isLoading}>Send Code</button>
        </form>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleVerify();
          }}
        >
          <p role="status" aria-live="polite">
            A 6-digit verification code was sent to {email}.
          </p>
          <label htmlFor="otp-code">6-digit code</label>
          <input
            id="otp-code"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            required
          />
          <button type="submit" disabled={isLoading}>Verify &amp; Login</button>
        </form>
      )}
      {error && (
        <p role="alert" style={{ color: '#b91c1c' }}>
          {error}
        </p>
      )}
    </div>
  );
}
```

### `useAuthClient` (Unified Client) & `useSessions`

Prefer one unified client object instead of importing multiple hooks? Use `useAuthClient()` (supports typed generic user `<TUser>` on `useAuthClient<TUser>()`, `useAuth<TUser>()`, and `useSession<TUser>()`):

```tsx
import { useAuthClient } from '@custom-auth/react';

function AccountConsole() {
  const auth = useAuthClient();

  // auth.signIn(email, password), auth.signOut()
  // auth.otp.request(email), auth.otp.verify(email, code)
  // auth.mfa.setup(), auth.mfa.enable(code), auth.mfa.verify(tempToken, code)
  // auth.passkeys.register(), auth.passkeys.login()
  // auth.magicLink.request(email), auth.password.update(oldPw, newPw)
  // auth.sessions.list(), auth.sessions.revoke(id), auth.sessions.revokeAll()
}
```

### Additional Hooks

- `useSessions(apiBaseUrl?)` → `{ listSessions(), revokeSession(id), revokeAllSessions(includeCurrent?), isLoading, error, clearError, reset }`
- `useOAuth(apiBaseUrl?)` → `{ signInWithOAuth(provider, redirectTo?) }`
- `useForgotPassword(apiBaseUrl?)` → `{ requestReset(email), isLoading, error, sent, clearError, reset }`
- `useResetPassword(apiBaseUrl?)` → `{ resetPassword(token, email, password), isLoading, error, success, clearError, reset }`
- `useUpdatePassword(apiBaseUrl?)` → `{ updatePassword(currentPassword, newPassword), isLoading, error, success, clearError, reset }`
- `useUpdateProfile(apiBaseUrl?)` → `{ updateProfile({ name?, email? }), isLoading, error, success, clearError, reset }`
- `customFetch(url, options?)` → wrapper around `fetch` that defaults `credentials: 'include'` and attaches `X-CSRF-Protection: '1'`.

## Documentation

For full documentation, please visit the [Main Repository](https://github.com/DevCodeHub99/custom-auth).

