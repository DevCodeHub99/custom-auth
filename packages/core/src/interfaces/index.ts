export interface User {
  id: string;
  email: string;
  name?: string;
  role: string;
  passwordHash?: string;
  emailVerified?: boolean;
  mfaEnabled?: boolean;
  mfaSecret?: string;
  [key: string]: any;
}

export type UserWith<TExtra extends Record<string, unknown> = Record<string, unknown>> = User & TExtra;

export type SanitizedUser<TExtra extends Record<string, unknown> = Record<string, unknown>> = Omit<
  UserWith<TExtra>,
  'passwordHash' | 'mfaSecret'
>;

export interface Session {
  id: string;
  userId: string;
  expiresAt: Date;
}

export interface VerificationToken {
  token: string;
  email: string;
  /**
   * 'magic-link'     — passwordless sign-in
   * 'email-verify'   — verify new account email
   * 'password-reset' — forgot password flow
   * 'mfa-pending'    — temporary token held during MFA challenge
   * 'email-otp'      — passwordless one-time password flow
   * 'webauthn-challenge' — temporary challenge stored for passkey verification
   */
  type: 'magic-link' | 'email-verify' | 'password-reset' | 'mfa-pending' | 'email-otp' | 'webauthn-challenge';
  expiresAt: Date;
}

export interface CookieOptions {
  httpOnly?: boolean;
  /**
   * When omitted, the SDK auto-detects: Secure=true in production,
   * Secure=false in development (NODE_ENV !== 'production').
   * Set explicitly to override.
   */
  secure?: boolean;
  sameSite?: 'Lax' | 'Strict' | 'None';
  path?: string;
  maxAge?: number; // seconds
  /**
   * When true, omits the raw `token` field from JSON responses on session-issuing
   * endpoints (login, register, refresh, verify, oauth callback), keeping the
   * token strictly in the HttpOnly cookie.
   */
  omitTokenInResponse?: boolean;
}

export interface RateLimitConfig {
  /**
   * Whether to trust proxy IP headers (`x-forwarded-for`, `x-real-ip`, `cf-connecting-ip`).
   * Default: false (prevents client header spoofing unless behind a trusted proxy).
   */
  trustProxy?: boolean;
  /**
   * Number of trusted reverse proxies appending to `x-forwarded-for` (from the right).
   * Default: 1 (extracts the rightmost proxy-appended client IP when multiple hops appear).
   */
  trustedProxyHops?: number;
  /**
   * Custom client IP extractor. Takes precedence over built-in extraction.
   */
  getClientIp?: (req: Request) => string;
}

export interface PlainOAuthProviderConfig {
  id: 'google' | 'github';
  clientId: string;
  clientSecret: string;
  redirectUri?: string;
  callbackUrl?: string;
  name?: string;
  type?: 'oauth';
}

export interface WebAuthnConfig {
  rpName?: string;
  rpID?: string;
  origin?: string;
}

export interface AuthenticatedSession {
  userId: string;
  user: SanitizedUser;
  jti?: string;
  payload: Record<string, unknown>;
}

export interface AuthPluginContext {
  config: AuthConfig;
  providers: Provider[];
  createSessionToken: (user: User) => Promise<{ token: string; expiresAt: Date }>;
  verifyToken: (token: string) => Promise<Record<string, unknown> | null>;
  getAuthenticatedSession: (req: Request) => Promise<AuthenticatedSession | null>;
  requireAuth: (req: Request) => Promise<AuthenticatedSession>;
}

export type AuthPluginRouteHandler = (
  ctx: AuthPluginContext,
  req: Request,
  params: Record<string, string>
) => Promise<Response>;

export interface AuthPluginDiagnostic {
  code: string;
  severity: 'error' | 'warning' | 'info';
  field: string;
  message: string;
}

export interface AuthPlugin {
  id: string;
  routes?: Record<string, AuthPluginRouteHandler>;
  hooks?: AuthLifecycleHooks;
  onInit?: (ctx: AuthPluginContext) => void | Promise<void>;
  extendSessionClaims?: (user: User) => Record<string, unknown> | Promise<Record<string, unknown>>;
  doctor?: (config: AuthConfig) => AuthPluginDiagnostic[];
}

export interface BcryptConfig {
  /**
   * Work factor passed to bcrypt.hash(). Default: 10.
   * Higher = slower (more secure). Recommended range: 10–12.
   */
  rounds?: number;
}

export interface AuthLifecycleHooks {
  /**
   * Called after a successful login, register, or magic-link verification.
   * Useful for audit logs, analytics, etc.
   */
  onSuccess?: (event: AuthEvent) => void | Promise<void>;
  /**
   * Called when any auth flow throws a recoverable error (e.g. invalid
   * credentials, expired token). NOT called for 5xx/config errors.
   */
  onError?: (event: AuthErrorEvent) => void | Promise<void>;
  /**
   * Optional error handler invoked when `onSuccess` or `onError` throws.
   * Defaults to `console.error`.
   */
  onHookError?: (error: unknown, info: { hook: 'onSuccess' | 'onError'; event: AuthEventName }) => void;
}

export type AuthEventName =
  | 'register'
  | 'login'
  | 'logout'
  | 'mfa-verify'
  | 'magic-link-verify'
  | 'email-verify'
  | 'password-reset'
  | 'password-update'
  | 'profile-update'
  | 'account-delete'
  | 'oauth-login'
  | 'token-refresh'
  | 'otp-verify'
  | 'webauthn-register'
  | 'webauthn-login';

export interface AuthEvent {
  event: AuthEventName;
  userId?: string;
  email?: string;
  timestamp: Date;
}

export interface AuthErrorEvent {
  event: AuthEventName;
  error: Error;
  email?: string;
  timestamp: Date;
}

export interface AuthConfig {
  /** JWT signing secret. Falls back to `process.env.AUTH_SECRET` when omitted. Must be >= 32 chars in production. */
  secret?: string;
  /** Optional dedicated encryption key for MFA TOTP secrets at rest. Falls back to `secret`. */
  encryptionSecret?: string;
  /** Optional rotated previous secrets used as decryption fallbacks for stored MFA TOTP secrets. */
  fallbackSecrets?: string[];
  /** Base application URL (e.g. "https://myapp.com"). Auto-derives verify/reset/magicLink URLs, WebAuthn, and CSRF origins. */
  appUrl?: string;
  /** Base path where auth routes are mounted. Default: "/api/auth". */
  basePath?: string;
  session?: {
    expiresIn?: string | number; // e.g. "1d", "7d", or seconds
  };
  cookies?: CookieOptions;
  providers?: Array<Provider | PlainOAuthProviderConfig>;
  plugins?: AuthPlugin[];
  adapter?: DatabaseAdapter;
  emailAdapter?: EmailAdapter;
  /**
   * bcrypt configuration. Defaults to { rounds: 10 }.
   */
  bcrypt?: BcryptConfig;
  /**
   * Lifecycle hooks fired on auth events.
   */
  hooks?: AuthLifecycleHooks;
  /**
   * If true, a verification email is sent after registration and the user's
   * emailVerified flag is false until they click the link.
   */
  emailVerification?: boolean;
  /**
   * If true, users must verify their email before signing in with password.
   * `register()` will not issue a session token before verification, and
   * `login()` throws `EmailNotVerifiedError` when `!user.emailVerified`.
   */
  requireVerifiedEmail?: boolean;
  /**
   * If true, disables automatic user creation in passwordless (OTP / magic-link)
   * and OAuth sign-in flows when no account exists yet.
   */
  disableSignUp?: boolean;
  /**
   * Base URL used to build the email-verification link, e.g. "https://example.com/verify-email".
   * Auto-derived from `appUrl` when omitted. Required when emailVerification is true without `appUrl`.
   */
  verifyEmailUrl?: string;
  /**
   * Base URL used to build the password-reset link, e.g. "https://example.com/reset-password".
   * Auto-derived from `appUrl` when omitted.
   */
  resetPasswordUrl?: string;
  /**
   * Default callback URL used to build magic-link emails when the client does
   * not supply `callbackUrl` in `POST /magic-link`. Auto-derived from `appUrl` + `basePath` when omitted.
   */
  magicLinkUrl?: string;
  rateLimiter?: RateLimiterAdapter;
  rateLimit?: RateLimitConfig;
  /**
   * Pass `true` with `appUrl` to derive `rpID`, `origin`, and `rpName` automatically,
   * or provide explicit/partial WebAuthn Relying Party settings.
   */
  webauthn?: boolean | {
    rpName: string;
    rpID: string;
    origin: string;
  } | WebAuthnConfig;
  /**
   * Controls built-in passwordless routes and flows (`magicLink` and `otp`).
   * Both default to `true` when omitted for backwards compatibility.
   */
  passwordless?: {
    magicLink?: boolean;
    otp?: boolean;
  };
  csrf?: {
    disabled?: boolean;
    allowedOrigins?: string[];
  };
}

export interface ResolvedWebAuthnConfig {
  rpName: string;
  rpID: string;
  origin: string;
}

export interface ResolvedAuthConfig extends Omit<AuthConfig, 'secret' | 'basePath' | 'webauthn' | 'plugins'> {
  secret: string;
  basePath: string;
  plugins: AuthPlugin[];
  webauthn?: ResolvedWebAuthnConfig;
}

export interface DatabaseAdapter {
  createUser(data: CreateUserInput): Promise<User>;
  getUserByEmail(email: string): Promise<User | null>;
  getUserById(id: string): Promise<User | null>;
  /**
   * idOrEmail accepts either the user's numeric/string id OR their email address.
   * Implementors should detect which is passed (contains '@' → email, else id).
   */
  updateUser?(idOrEmail: string, data: UpdateUserInput): Promise<User>;
  createSession?(userId: string, expiresAt: Date): Promise<Session>;
  getSession?(sessionId: string): Promise<Session | null>;
  deleteSession?(sessionId: string): Promise<void>;
  /** Delete all sessions for a user (e.g., on password change) */
  deleteSessionsByUserId?(userId: string): Promise<void>;
  /** List non-expired sessions belonging to a user (optional; enables `sessionsPlugin`) */
  listSessionsByUserId?(userId: string, options?: { limit?: number }): Promise<Session[]>;
  /** Atomically delete a single session only if owned by `userId` */
  deleteSessionByIdAndUserId?(sessionId: string, userId: string): Promise<boolean>;
  /** Delete all sessions for `userId` except an optional `keepSessionId` */
  deleteOtherSessionsByUserId?(userId: string, keepSessionId?: string): Promise<number>;
  /** Delete a user and cascade-delete all associated sessions, tokens, and authenticators */
  deleteUser?(userId: string): Promise<void>;
  /** Prune expired sessions and return deleted count */
  deleteExpiredSessions?(now?: Date): Promise<number>;
  // Verification tokens (magic link, email verify, password reset, mfa-pending)
  createVerificationToken?(data: VerificationToken): Promise<void>;
  getVerificationToken?(token: string, type: VerificationToken['type']): Promise<VerificationToken | null>;
  deleteVerificationToken?(token: string, type: VerificationToken['type']): Promise<void>;
  /** Prune expired verification tokens and return deleted count */
  deleteExpiredVerificationTokens?(now?: Date): Promise<number>;

  // WebAuthn Authenticators
  createAuthenticator?(data: Authenticator): Promise<void>;
  getAuthenticatorById?(credentialID: string): Promise<Authenticator | null>;
  listAuthenticatorsByUserId?(userId: string, options?: { limit?: number }): Promise<Authenticator[]>;
  updateAuthenticatorCounter?(credentialID: string, counter: number): Promise<void>;
  /** Delete a single WebAuthn authenticator (optionally scoped by `userId`) */
  deleteAuthenticator?(credentialID: string, userId?: string): Promise<boolean>;
}

export interface CreateUserInput {
  email: string;
  name?: string;
  passwordHash?: string;
  role?: string;
  emailVerified?: boolean;
}

export interface UpdateUserInput {
  name?: string;
  email?: string;
  /** Pass null to explicitly clear an unverified password hash */
  passwordHash?: string | null;
  role?: string;
  emailVerified?: boolean;
  mfaEnabled?: boolean;
  /** Pass null to explicitly clear the secret (e.g. when disabling MFA) */
  mfaSecret?: string | null;
}

export interface EmailAdapter {
  sendVerificationEmail(email: string, url: string): Promise<void>;
  sendPasswordResetEmail(email: string, url: string): Promise<void>;
  sendMagicLinkEmail(email: string, url: string): Promise<void>;
  sendOtpEmail?(email: string, code: string): Promise<void>;
}

export interface RateLimiterAdapter {
  check(key: string, limit?: number, windowMs?: number): Promise<boolean>;
}

export interface Provider {
  id: string;
  name: string;
  type: 'oauth' | 'credentials' | 'magic-link';
  /** OAuth-specific credentials */
  clientId?: string;
  clientSecret?: string;
  /** Override the auto-generated callback URL */
  callbackUrl?: string;
  [key: string]: any;
}

export interface Authenticator {
  credentialID: string;
  credentialPublicKey: string;
  counter: number;
  transports?: string; // Comma-separated list (e.g. "internal,usb")
  userId: string;
  credentialDeviceType: string;
  credentialBackedUp: boolean;
}
