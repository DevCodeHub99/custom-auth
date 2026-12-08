'use client';

import Image from 'next/image';
import { useState, type FormEvent } from 'react';
import {
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  type MfaSetupResponse,
  useAuth,
  useMagicLink,
  useMfa,
  useOtp,
  usePasskeys,
  useSignIn,
  useSignOut,
  useSignUp,
} from '@custom-auth/react';

type AuthTab = 'signin' | 'signup' | 'magic-link' | 'otp' | 'passkey';

const TAB_ITEMS: ReadonlyArray<{ id: AuthTab; label: string }> = [
  { id: 'signin', label: 'Sign in' },
  { id: 'signup', label: 'Create account' },
  { id: 'magic-link', label: 'Magic link' },
  { id: 'otp', label: 'Email OTP' },
  { id: 'passkey', label: 'Passkey' },
];

const INPUT_CLASS =
  'min-h-11 w-full rounded-lg border border-zinc-900/30 bg-white px-3.5 py-2.5 text-sm text-zinc-950 placeholder:text-zinc-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 dark:border-zinc-100/35 dark:bg-zinc-950 dark:text-zinc-50 dark:placeholder:text-zinc-400 dark:focus-visible:outline-blue-300';

const PRIMARY_BUTTON_CLASS =
  'inline-flex min-h-11 w-full items-center justify-center rounded-lg bg-zinc-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-60 motion-reduce:transition-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 dark:bg-zinc-50 dark:text-zinc-950 dark:hover:bg-zinc-200 dark:focus-visible:outline-blue-300';

const SECONDARY_BUTTON_CLASS =
  'inline-flex min-h-11 items-center justify-center rounded-lg border border-zinc-900/30 bg-transparent px-4 py-2.5 text-sm font-medium text-zinc-900 transition-colors hover:bg-zinc-100 disabled:cursor-not-allowed disabled:opacity-60 motion-reduce:transition-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 dark:border-zinc-100/35 dark:text-zinc-50 dark:hover:bg-zinc-900 dark:focus-visible:outline-blue-300';

export function AuthDemo() {
  const { user, isLoading: isSessionLoading } = useAuth();
  const {
    signIn,
    isLoading: isSigningIn,
    error: signInError,
    clearError: clearSignInError,
  } = useSignIn();
  const {
    signUp,
    isLoading: isSigningUp,
    error: signUpError,
    requiresEmailVerification,
    clearError: clearSignUpError,
  } = useSignUp();
  const {
    signOut,
    isLoading: isSigningOut,
    error: signOutError,
  } = useSignOut();
  const {
    requestMagicLink,
    sent: magicLinkSent,
    isLoading: isSendingMagicLink,
    error: magicLinkError,
    reset: resetMagicLink,
  } = useMagicLink();
  const {
    requestOtp,
    verifyOtp,
    sent: otpSent,
    isLoading: isOtpLoading,
    error: otpError,
    reset: resetOtp,
  } = useOtp();
  const {
    registerPasskey,
    loginWithPasskey,
    isLoading: isPasskeyLoading,
    error: passkeyError,
    clearError: clearPasskeyError,
  } = usePasskeys();
  const {
    setupMfa,
    enableMfa,
    verifyMfa,
    disableMfa,
    isLoading: isMfaLoading,
    error: mfaError,
    clearError: clearMfaError,
  } = useMfa();

  const [activeTab, setActiveTab] = useState<AuthTab>('signin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaSetup, setMfaSetup] = useState<MfaSetupResponse | null>(null);
  const [mfaEnableCode, setMfaEnableCode] = useState('');
  const [mfaDisableCode, setMfaDisableCode] = useState('');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  function handleTabChange(tab: AuthTab) {
    setActiveTab(tab);
    setStatusMessage(null);
    setMfaChallengeToken(null);
    setMfaCode('');
    clearSignInError();
    clearSignUpError();
    resetMagicLink();
    resetOtp();
    clearPasskeyError();
    clearMfaError();
  }

  async function handleSignInSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    const result = await signIn(email, password);
    if (!result.ok && result.mfaRequired) {
      setMfaChallengeToken(result.tempToken);
    }
  }

  async function handleMfaVerifySubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!mfaChallengeToken) return;
    try {
      await verifyMfa(mfaChallengeToken, mfaCode);
      setMfaChallengeToken(null);
      setMfaCode('');
    } catch {
      // Error surfaced via mfaError
    }
  }

  async function handleSignUpSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      const result = await signUp(email, password, name.trim() || undefined);
      if (result.requiresEmailVerification) {
        setStatusMessage(
          'Account created. Check your server console or inbox for the verification link.'
        );
      }
    } catch {
      // Error surfaced via signUpError
    }
  }

  async function handleMagicLinkSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      await requestMagicLink(email);
    } catch {
      // Error surfaced via magicLinkError
    }
  }

  async function handleOtpRequestSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      await requestOtp(email);
    } catch {
      // Error surfaced via otpError
    }
  }

  async function handleOtpVerifySubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      await verifyOtp(email, otpCode);
      setOtpCode('');
    } catch {
      // Error surfaced via otpError
    }
  }

  async function handlePasskeySignIn(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      await loginWithPasskey(email.trim() || undefined);
    } catch {
      // Error surfaced via passkeyError
    }
  }

  async function handleSetupMfa() {
    setStatusMessage(null);
    try {
      const data = await setupMfa();
      setMfaSetup(data);
    } catch {
      // Error surfaced via mfaError
    }
  }

  async function handleEnableMfa(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      await enableMfa(mfaEnableCode);
      setMfaSetup(null);
      setMfaEnableCode('');
      setStatusMessage('Two-factor authentication is now enabled.');
    } catch {
      // Error surfaced via mfaError
    }
  }

  async function handleDisableMfa(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      await disableMfa(mfaDisableCode);
      setMfaDisableCode('');
      setStatusMessage('Two-factor authentication has been disabled.');
    } catch {
      // Error surfaced via mfaError
    }
  }

  async function handleRegisterPasskey() {
    setStatusMessage(null);
    try {
      await registerPasskey();
      setStatusMessage('Passkey registered for your account.');
    } catch {
      // Error surfaced via passkeyError
    }
  }

  if (isSessionLoading) {
    return (
      <section
        aria-label="Authentication status"
        aria-busy="true"
        role="status"
        className="w-full rounded-xl border border-zinc-900/30 bg-white p-6 dark:border-zinc-100/35 dark:bg-zinc-950"
      >
        <div className="space-y-4">
          <div className="h-5 w-44 animate-pulse rounded bg-zinc-200 motion-reduce:animate-none dark:bg-zinc-800" />
          <div className="h-11 w-full animate-pulse rounded-lg bg-zinc-200 motion-reduce:animate-none dark:bg-zinc-800" />
          <div className="h-11 w-full animate-pulse rounded-lg bg-zinc-200 motion-reduce:animate-none dark:bg-zinc-800" />
          <p className="text-sm text-zinc-700 dark:text-zinc-300">
            Checking active session...
          </p>
        </div>
      </section>
    );
  }

  if (user) {
    return (
      <section
        aria-labelledby="signed-in-heading"
        className="w-full space-y-6 rounded-xl border border-zinc-900/30 bg-white p-6 dark:border-zinc-100/35 dark:bg-zinc-950"
      >
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2
              id="signed-in-heading"
              className="text-xl font-semibold text-zinc-950 dark:text-zinc-50"
            >
              Signed in
            </h2>
            <p className="mt-1 text-sm text-zinc-700 dark:text-zinc-300">
              {user.name ? `${user.name} (${user.email})` : user.email} · Role:{' '}
              <span className="font-mono">{user.role}</span>
            </p>
          </div>
          <button
            type="button"
            onClick={() => void signOut()}
            disabled={isSigningOut}
            className={SECONDARY_BUTTON_CLASS}
          >
            {isSigningOut ? 'Signing out...' : 'Sign out'}
          </button>
        </div>

        {(signOutError || passkeyError || mfaError) && (
          <p
            role="alert"
            className="rounded-lg border border-[#b91c1c]/60 bg-red-50 px-3.5 py-2.5 text-sm font-medium text-[#b91c1c] dark:border-[#fca5a5]/60 dark:bg-red-950/40 dark:text-[#fca5a5]"
          >
            {signOutError ?? passkeyError ?? mfaError}
          </p>
        )}

        {statusMessage && (
          <p
            aria-live="polite"
            className="rounded-lg border border-[#15803d]/50 bg-green-50 px-3.5 py-2.5 text-sm font-medium text-[#15803d] dark:border-[#86efac]/50 dark:bg-green-950/40 dark:text-[#86efac]"
          >
            {statusMessage}
          </p>
        )}

        <div className="grid gap-4 border-t border-zinc-900/20 pt-5 sm:grid-cols-2 dark:border-zinc-100/25">
          <div className="space-y-3">
            <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
              Passkeys
            </h3>
            <p className="text-sm text-zinc-700 dark:text-zinc-300">
              Register a hardware key or platform biometric authenticator.
            </p>
            <button
              type="button"
              onClick={() => void handleRegisterPasskey()}
              disabled={isPasskeyLoading}
              className={SECONDARY_BUTTON_CLASS}
            >
              {isPasskeyLoading ? 'Waiting for passkey...' : 'Register passkey'}
            </button>
          </div>

          <div className="space-y-3">
            <h3 className="text-base font-semibold text-zinc-950 dark:text-zinc-50">
              Two-factor authentication
            </h3>
            {!mfaSetup ? (
              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={() => void handleSetupMfa()}
                  disabled={isMfaLoading}
                  className={SECONDARY_BUTTON_CLASS}
                >
                  {isMfaLoading ? 'Loading setup...' : 'Set up authenticator app'}
                </button>
              </div>
            ) : (
              <form onSubmit={handleEnableMfa} className="space-y-3">
                <Image
                  src={mfaSetup.qrCodeUrl}
                  alt="Scan this QR code with your authenticator app"
                  width={160}
                  height={160}
                  unoptimized
                  className="rounded-lg border border-zinc-900/30 bg-white p-2 dark:border-zinc-100/35"
                />
                <p className="text-xs text-zinc-700 dark:text-zinc-300">
                  Can&apos;t scan the QR code? Enter this secret manually:{' '}
                  <code className="break-all rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-zinc-950 dark:bg-zinc-900 dark:text-zinc-50">
                    {mfaSetup.secret}
                  </code>
                </p>
                <div>
                  <label
                    htmlFor="mfa-enable-code"
                    className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
                  >
                    6-digit verification code
                  </label>
                  <input
                    id="mfa-enable-code"
                    name="mfaEnableCode"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    required
                    value={mfaEnableCode}
                    onChange={(e) => setMfaEnableCode(e.target.value)}
                    placeholder="123456"
                    className={INPUT_CLASS}
                  />
                </div>
                <button
                  type="submit"
                  disabled={isMfaLoading}
                  className={PRIMARY_BUTTON_CLASS}
                >
                  {isMfaLoading ? 'Enabling...' : 'Enable two-factor'}
                </button>
              </form>
            )}

            <form onSubmit={handleDisableMfa} className="flex flex-col gap-2 pt-2 sm:flex-row">
              <label htmlFor="mfa-disable-code" className="sr-only">
                Current 6-digit code to disable two-factor authentication
              </label>
              <input
                id="mfa-disable-code"
                name="mfaDisableCode"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={mfaDisableCode}
                onChange={(e) => setMfaDisableCode(e.target.value)}
                placeholder="Code to disable MFA"
                className={INPUT_CLASS}
              />
              <button
                type="submit"
                disabled={isMfaLoading || !mfaDisableCode.trim()}
                className={SECONDARY_BUTTON_CLASS}
              >
                Disable MFA
              </button>
            </form>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section
      aria-labelledby="auth-playground-heading"
      className="w-full rounded-xl border border-zinc-900/30 bg-white p-6 dark:border-zinc-100/35 dark:bg-zinc-950"
    >
      <div className="mb-5">
        <h2
          id="auth-playground-heading"
          className="text-xl font-semibold text-zinc-950 dark:text-zinc-50"
        >
          Interactive Auth Playground
        </h2>
        <p className="mt-1 text-sm text-zinc-700 dark:text-zinc-300">
          Cookie-first sessions with CSRF protection, email verification, OTP,
          TOTP MFA, and WebAuthn passkeys.
        </p>
      </div>

      <div
        role="tablist"
        aria-label="Authentication methods"
        className="mb-6 flex flex-wrap gap-2 border-b border-zinc-900/20 pb-4 dark:border-zinc-100/25"
      >
        {TAB_ITEMS.map((tab) => {
          const isSelected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              id={`tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={isSelected}
              aria-controls={`panel-${tab.id}`}
              onClick={() => handleTabChange(tab.id)}
              className={`min-h-10 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors motion-reduce:transition-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 dark:focus-visible:outline-blue-300 ${
                isSelected
                  ? 'bg-zinc-900 text-white dark:bg-zinc-50 dark:text-zinc-950'
                  : 'border border-zinc-900/30 text-zinc-900 hover:bg-zinc-100 dark:border-zinc-100/35 dark:text-zinc-100 dark:hover:bg-zinc-900'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {activeTab === 'signin' && (
        <div
          id="panel-signin"
          role="tabpanel"
          aria-labelledby="tab-signin"
          className="space-y-4"
        >
          {mfaChallengeToken ? (
            <form onSubmit={handleMfaVerifySubmit} className="space-y-4">
              <p className="text-sm text-zinc-700 dark:text-zinc-300">
                Enter the 6-digit code from your authenticator app to finish
                signing in.
              </p>
              <div>
                <label
                  htmlFor="signin-mfa-code"
                  className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
                >
                  Authenticator code
                </label>
                <input
                  id="signin-mfa-code"
                  name="mfaCode"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="123456"
                  className={INPUT_CLASS}
                />
              </div>
              {mfaError && (
                <p
                  role="alert"
                  className="text-sm font-medium text-[#b91c1c] dark:text-[#fca5a5]"
                >
                  {mfaError}
                </p>
              )}
              <div className="flex flex-col gap-3 sm:flex-row">
                <button
                  type="submit"
                  disabled={isMfaLoading}
                  className={PRIMARY_BUTTON_CLASS}
                >
                  {isMfaLoading ? 'Verifying...' : 'Verify code'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMfaChallengeToken(null);
                    setMfaCode('');
                    clearMfaError();
                  }}
                  className={SECONDARY_BUTTON_CLASS}
                >
                  Back
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleSignInSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="signin-email"
                  className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
                >
                  Email address
                </label>
                <input
                  id="signin-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="ada@example.com"
                  className={INPUT_CLASS}
                />
              </div>

              <div>
                <label
                  htmlFor="signin-password"
                  className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
                >
                  Password
                </label>
                <input
                  id="signin-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  minLength={MIN_PASSWORD_LENGTH}
                  maxLength={MAX_PASSWORD_LENGTH}
                  required
                  aria-describedby="signin-password-hint"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={INPUT_CLASS}
                />
                <p
                  id="signin-password-hint"
                  className="mt-1.5 text-xs text-zinc-700 dark:text-zinc-300"
                >
                  Must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}{' '}
                  characters.
                </p>
              </div>

              {signInError && (
                <p
                  role="alert"
                  className="text-sm font-medium text-[#b91c1c] dark:text-[#fca5a5]"
                >
                  {signInError}
                </p>
              )}

              <button
                type="submit"
                disabled={isSigningIn}
                className={PRIMARY_BUTTON_CLASS}
              >
                {isSigningIn ? 'Signing in...' : 'Sign in'}
              </button>
            </form>
          )}
        </div>
      )}

      {activeTab === 'signup' && (
        <form
          id="panel-signup"
          role="tabpanel"
          aria-labelledby="tab-signup"
          onSubmit={handleSignUpSubmit}
          className="space-y-4"
        >
          <div>
            <label
              htmlFor="signup-name"
              className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
            >
              Name (optional)
            </label>
            <input
              id="signup-name"
              name="name"
              type="text"
              autoComplete="name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Ada Lovelace"
              className={INPUT_CLASS}
            />
          </div>

          <div>
            <label
              htmlFor="signup-email"
              className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
            >
              Email address
            </label>
            <input
              id="signup-email"
              name="email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="ada@example.com"
              className={INPUT_CLASS}
            />
          </div>

          <div>
            <label
              htmlFor="signup-password"
              className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
            >
              Password
            </label>
            <input
              id="signup-password"
              name="password"
              type="password"
              autoComplete="new-password"
              minLength={MIN_PASSWORD_LENGTH}
              maxLength={MAX_PASSWORD_LENGTH}
              required
              aria-describedby="signup-password-hint"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={INPUT_CLASS}
            />
            <p
              id="signup-password-hint"
              className="mt-1.5 text-xs text-zinc-700 dark:text-zinc-300"
            >
              Use {MIN_PASSWORD_LENGTH}–{MAX_PASSWORD_LENGTH} characters.
            </p>
          </div>

          {signUpError && (
            <p
              role="alert"
              className="text-sm font-medium text-[#b91c1c] dark:text-[#fca5a5]"
            >
              {signUpError}
            </p>
          )}

          {(requiresEmailVerification || statusMessage) && (
            <p
              aria-live="polite"
              className="text-sm font-medium text-[#15803d] dark:text-[#86efac]"
            >
              {statusMessage ??
                'Account created. Please verify your email address before signing in.'}
            </p>
          )}

          <button
            type="submit"
            disabled={isSigningUp}
            className={PRIMARY_BUTTON_CLASS}
          >
            {isSigningUp ? 'Creating account...' : 'Create account'}
          </button>
        </form>
      )}

      {activeTab === 'magic-link' && (
        <form
          id="panel-magic-link"
          role="tabpanel"
          aria-labelledby="tab-magic-link"
          onSubmit={handleMagicLinkSubmit}
          className="space-y-4"
        >
          <div>
            <label
              htmlFor="magic-email"
              className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
            >
              Email address
            </label>
            <input
              id="magic-email"
              name="email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="ada@example.com"
              className={INPUT_CLASS}
            />
          </div>

          {magicLinkError && (
            <p
              role="alert"
              className="text-sm font-medium text-[#b91c1c] dark:text-[#fca5a5]"
            >
              {magicLinkError}
            </p>
          )}

          {magicLinkSent && (
            <p
              aria-live="polite"
              className="text-sm font-medium text-[#15803d] dark:text-[#86efac]"
            >
              Magic link sent. Check your inbox or dev console logs to sign in.
            </p>
          )}

          <button
            type="submit"
            disabled={isSendingMagicLink}
            className={PRIMARY_BUTTON_CLASS}
          >
            {isSendingMagicLink ? 'Sending link...' : 'Send magic link'}
          </button>
        </form>
      )}

      {activeTab === 'otp' && (
        <div
          id="panel-otp"
          role="tabpanel"
          aria-labelledby="tab-otp"
          className="space-y-4"
        >
          {!otpSent ? (
            <form onSubmit={handleOtpRequestSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="otp-email"
                  className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
                >
                  Email address
                </label>
                <input
                  id="otp-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="ada@example.com"
                  className={INPUT_CLASS}
                />
              </div>

              {otpError && (
                <p
                  role="alert"
                  className="text-sm font-medium text-[#b91c1c] dark:text-[#fca5a5]"
                >
                  {otpError}
                </p>
              )}

              <button
                type="submit"
                disabled={isOtpLoading}
                className={PRIMARY_BUTTON_CLASS}
              >
                {isOtpLoading ? 'Sending code...' : 'Send one-time code'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleOtpVerifySubmit} className="space-y-4">
              <p
                aria-live="polite"
                className="text-sm text-[#15803d] dark:text-[#86efac]"
              >
                A 6-digit code was sent to {email}.
              </p>
              <div>
                <label
                  htmlFor="otp-code"
                  className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
                >
                  6-digit code
                </label>
                <input
                  id="otp-code"
                  name="code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="123456"
                  className={INPUT_CLASS}
                />
              </div>

              {otpError && (
                <p
                  role="alert"
                  className="text-sm font-medium text-[#b91c1c] dark:text-[#fca5a5]"
                >
                  {otpError}
                </p>
              )}

              <div className="flex flex-col gap-3 sm:flex-row">
                <button
                  type="submit"
                  disabled={isOtpLoading}
                  className={PRIMARY_BUTTON_CLASS}
                >
                  {isOtpLoading ? 'Verifying...' : 'Verify & sign in'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    resetOtp();
                    setOtpCode('');
                  }}
                  className={SECONDARY_BUTTON_CLASS}
                >
                  Use different email
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {activeTab === 'passkey' && (
        <form
          id="panel-passkey"
          role="tabpanel"
          aria-labelledby="tab-passkey"
          onSubmit={handlePasskeySignIn}
          className="space-y-4"
        >
          <div>
            <label
              htmlFor="passkey-email"
              className="mb-1.5 block text-sm font-medium text-zinc-900 dark:text-zinc-100"
            >
              Email address (optional for discoverable passkeys)
            </label>
            <input
              id="passkey-email"
              name="email"
              type="email"
              autoComplete="username webauthn"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="ada@example.com"
              className={INPUT_CLASS}
            />
          </div>

          {passkeyError && (
            <p
              role="alert"
              className="text-sm font-medium text-[#b91c1c] dark:text-[#fca5a5]"
            >
              {passkeyError}
            </p>
          )}

          <button
            type="submit"
            disabled={isPasskeyLoading}
            className={PRIMARY_BUTTON_CLASS}
          >
            {isPasskeyLoading ? 'Waiting for passkey...' : 'Sign in with passkey'}
          </button>
        </form>
      )}
    </section>
  );
}
