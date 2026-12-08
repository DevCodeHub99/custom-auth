import type { ReactNode } from 'react';

export type TokenStorageMode = 'cookie' | 'localStorage';

// ── User & JWT types ─────────────────────────────────────────────────────

export interface User {
  id: string;
  email: string;
  name?: string;
  role: string;
}

export interface JwtPayload {
  sub?: string;
  email?: string;
  role?: string;
  name?: string;
  jti?: string;
  iat?: number;
  exp?: number;
  [key: string]: unknown;
}

export interface AuthSessionResponse {
  user?: User | null;
  token?: string;
  expiresAt?: string | number | null;
  error?: string;
}

export interface AuthResponseData extends AuthSessionResponse {
  mfaRequired?: boolean;
  tempToken?: string;
  requiresEmailVerification?: boolean;
}

// ── Discriminated union for signIn & signUp results ──────────────────────

export type SignInResult =
  | { ok: true; user: User }
  | { ok: false; mfaRequired: true; tempToken: string }
  | { ok: false; mfaRequired?: never; error: string };

export interface SignUpResult {
  user: User | null;
  requiresEmailVerification: boolean;
}

// ── Context & Provider ───────────────────────────────────────────────────

export interface AuthContextType {
  user: User | null;
  expiresAt: number | null;
  isLoading: boolean;
  signIn: (email: string, password: string) => Promise<SignInResult>;
  signUp: (email: string, password: string, name?: string) => Promise<SignUpResult>;
  signOut: () => Promise<void>;
  refresh: () => Promise<void>;
  setSession: (
    user: User | null,
    token: string | null,
    expiresAt?: string | number | null
  ) => void;
}

export type TypedAuthContextType<TUser extends User = User> = Omit<
  AuthContextType,
  'user' | 'setSession'
> & {
  user: TUser | null;
  setSession: (
    user: TUser | null,
    token: string | null,
    expiresAt?: string | number | null
  ) => void;
};

export interface SessionInfo {
  id: string;
  userId: string;
  expiresAt: string;
  current: boolean;
}

export interface UseSessionsResult {
  listSessions: () => Promise<SessionInfo[]>;
  revokeSession: (sessionId: string) => Promise<void>;
  revokeAllSessions: (includeCurrent?: boolean) => Promise<void>;
  isLoading: boolean;
  error: string | null;
  clearError: () => void;
  reset: () => void;
}

export interface AuthConfigContextValue {
  apiBaseUrl: string;
  tokenStorage: TokenStorageMode;
  updateUser?: (user: User) => void;
}

export interface AuthProviderProps {
  children: ReactNode | object | string | number | boolean | bigint | null | undefined;
  apiBaseUrl?: string;
  tokenStorage?: TokenStorageMode;
}

export interface CustomFetchOptions extends RequestInit {
  tokenStorage?: TokenStorageMode;
  tokenKey?: string;
  token?: string | null;
}

// ── Hook Result Types ────────────────────────────────────────────────────

export interface UseMagicLinkResult {
  requestMagicLink: (email: string, callbackUrl?: string) => Promise<void>;
  isLoading: boolean;
  error: string | null;
  sent: boolean;
  clearError: () => void;
  reset: () => void;
}

export interface UseForgotPasswordResult {
  requestReset: (email: string) => Promise<void>;
  isLoading: boolean;
  error: string | null;
  sent: boolean;
  clearError: () => void;
  reset: () => void;
}

export interface UseResetPasswordResult {
  resetPassword: (token: string, email: string, password: string) => Promise<void>;
  isLoading: boolean;
  error: string | null;
  success: boolean;
  clearError: () => void;
  reset: () => void;
}

export interface UseOAuthResult {
  signInWithOAuth: (provider: string, redirectTo?: string) => void;
}

export interface MfaSetupResponse {
  secret: string;
  qrCodeUrl: string;
  otpauthUrl: string;
}

export interface UseMfaResult {
  /** Submit TOTP code for a pending MFA challenge */
  verifyMfa: (tempToken: string, code: string) => Promise<{ user: User }>;
  /** Fetch setup QR code + secret for a logged-in user */
  setupMfa: () => Promise<MfaSetupResponse>;
  /** Enable MFA after user verifies the setup code (secret is optional) */
  enableMfa: (codeOrSecret: string, maybeCode?: string) => Promise<void>;
  /** Disable MFA — requires a valid TOTP code to confirm */
  disableMfa: (code: string) => Promise<void>;
  isLoading: boolean;
  error: string | null;
  clearError: () => void;
  reset: () => void;
}

export interface UseOtpResult {
  requestOtp: (email: string) => Promise<void>;
  verifyOtp: (email: string, code: string) => Promise<{ user: User }>;
  isLoading: boolean;
  error: string | null;
  sent: boolean;
  clearError: () => void;
  reset: () => void;
}

export interface LoginWithPasskeyOptions {
  /** Enable browser Conditional UI / passkey autofill prompts on inputs. */
  useBrowserAutofill?: boolean;
  /** Verify a matching autofill-capable input is present when `useBrowserAutofill` is enabled. */
  verifyBrowserAutofillInput?: boolean;
}

export interface UsePasskeysResult {
  registerPasskey: (userId?: string) => Promise<void>;
  loginWithPasskey: (
    email?: string,
    options?: LoginWithPasskeyOptions
  ) => Promise<{ user: User; token?: string; expiresAt?: string | number | null }>;
  isLoading: boolean;
  error: string | null;
  clearError: () => void;
  reset: () => void;
}

export interface UseUpdatePasswordResult {
  updatePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  isLoading: boolean;
  error: string | null;
  success: boolean;
  clearError: () => void;
  reset: () => void;
}

export interface UseUpdateProfileResult {
  updateProfile: (data: { name?: string; email?: string }) => Promise<User>;
  isLoading: boolean;
  error: string | null;
  success: boolean;
  clearError: () => void;
  reset: () => void;
}
