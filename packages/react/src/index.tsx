export type {
  AuthContextType,
  AuthProviderProps,
  CustomFetchOptions,
  JwtPayload,
  LoginWithPasskeyOptions,
  MfaSetupResponse,
  SessionInfo,
  SignInResult,
  SignUpResult,
  TokenStorageMode,
  TypedAuthContextType,
  UseForgotPasswordResult,
  UseMagicLinkResult,
  UseMfaResult,
  UseOAuthResult,
  UseOtpResult,
  UsePasskeysResult,
  UseResetPasswordResult,
  UseSessionsResult,
  UseUpdatePasswordResult,
  UseUpdateProfileResult,
  User,
} from './types.js';

export { MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from './constants.js';

export {
  MAX_TIMEOUT_MS,
  computeRefreshDelayMs,
  customFetch,
  formatHttpErrorMessage,
  parseExpiresAt,
  parseJwt,
  parseRetryAfterSeconds,
  requestAuthJson,
  setTokenStorage,
} from './fetch.js';

export { AuthProvider } from './provider.js';

export {
  useAuth,
  useAuthClient,
  useForgotPassword,
  useMagicLink,
  useMfa,
  useOAuth,
  useOtp,
  usePasskeys,
  useResetPassword,
  useSession,
  useSessions,
  useSignIn,
  useSignOut,
  useSignUp,
  useUpdatePassword,
  useUpdateProfile,
  type AuthClient,
  type AuthClientForgotPassword,
  type AuthClientResetPassword,
  type AuthClientUpdatePassword,
} from './hooks/index.js';
