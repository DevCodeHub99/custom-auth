import { useMemo } from 'react';
import type { TypedAuthContextType, User } from '../types.js';
import { useAuth } from './useAuth.js';
import { useMagicLink } from './useMagicLink.js';
import { useMfa } from './useMfa.js';
import { useOAuth } from './useOAuth.js';
import { useOtp } from './useOtp.js';
import { usePasskeys } from './usePasskeys.js';
import { useForgotPassword, useResetPassword, useUpdatePassword } from './usePassword.js';
import { useUpdateProfile } from './useProfile.js';
import { useSessions } from './useSessions.js';

export type AuthClientForgotPassword = ((email: string) => Promise<void>) & {
  sent: boolean;
  isLoading: boolean;
  error: string | null;
  clearError: () => void;
  reset: () => void;
};

export type AuthClientResetPassword = ((
  token: string,
  email: string,
  password: string
) => Promise<void>) & {
  success: boolean;
  isLoading: boolean;
  error: string | null;
  clearError: () => void;
  reset: () => void;
};

export type AuthClientUpdatePassword = ((
  currentPassword: string,
  newPassword: string
) => Promise<void>) & {
  success: boolean;
  isLoading: boolean;
  error: string | null;
  clearError: () => void;
  reset: () => void;
};

export interface AuthClient<TUser extends User = User> extends TypedAuthContextType<TUser> {
  isAuthenticated: boolean;
  magicLink: {
    request: (email: string, callbackUrl?: string) => Promise<void>;
    sent: boolean;
    isLoading: boolean;
    error: string | null;
    clearError: () => void;
    reset: () => void;
  };
  password: {
    forgot: AuthClientForgotPassword;
    reset: AuthClientResetPassword;
    update: AuthClientUpdatePassword;
    isLoading: boolean;
    error: string | null;
    clearError: () => void;
    resetAll: () => void;
  };
  profile: {
    update: (data: { name?: string; email?: string }) => Promise<User>;
    success: boolean;
    isLoading: boolean;
    error: string | null;
    clearError: () => void;
    reset: () => void;
  };
  oauth: {
    signIn: (provider: string, redirectTo?: string) => void;
  };
  mfa: {
    setup: ReturnType<typeof useMfa>['setupMfa'];
    enable: ReturnType<typeof useMfa>['enableMfa'];
    verify: ReturnType<typeof useMfa>['verifyMfa'];
    disable: ReturnType<typeof useMfa>['disableMfa'];
    isLoading: boolean;
    error: string | null;
    clearError: () => void;
    reset: () => void;
  };
  otp: {
    request: (email: string) => Promise<void>;
    verify: (email: string, code: string) => Promise<{ user: User }>;
    sent: boolean;
    isLoading: boolean;
    error: string | null;
    clearError: () => void;
    reset: () => void;
  };
  passkeys: {
    register: (userId?: string) => Promise<void>;
    login: ReturnType<typeof usePasskeys>['loginWithPasskey'];
    isLoading: boolean;
    error: string | null;
    clearError: () => void;
    reset: () => void;
  };
  sessions: {
    list: ReturnType<typeof useSessions>['listSessions'];
    revoke: ReturnType<typeof useSessions>['revokeSession'];
    revokeAll: ReturnType<typeof useSessions>['revokeAllSessions'];
    isLoading: boolean;
    error: string | null;
    clearError: () => void;
    reset: () => void;
  };
}

/**
 * Unified React client combining session state with namespaced methods for
 * magic-link, password, profile, OAuth, MFA, OTP, passkeys, and active sessions.
 */
export function useAuthClient<TUser extends User = User>(apiBaseUrl?: string): AuthClient<TUser> {
  const auth = useAuth<TUser>();
  const magic = useMagicLink(apiBaseUrl);
  const forgot = useForgotPassword(apiBaseUrl);
  const reset = useResetPassword(apiBaseUrl);
  const updatePw = useUpdatePassword(apiBaseUrl);
  const prof = useUpdateProfile(apiBaseUrl);
  const oauth = useOAuth(apiBaseUrl);
  const mfa = useMfa(apiBaseUrl);
  const otp = useOtp(apiBaseUrl);
  const passkeys = usePasskeys(apiBaseUrl);
  const sessions = useSessions(apiBaseUrl);

  return useMemo(() => {
    const forgotAction: AuthClientForgotPassword = Object.assign(
      (email: string) => forgot.requestReset(email),
      {
        sent: forgot.sent,
        isLoading: forgot.isLoading,
        error: forgot.error,
        clearError: forgot.clearError,
        reset: forgot.reset,
      }
    );

    const resetAction: AuthClientResetPassword = Object.assign(
      (token: string, email: string, password: string) =>
        reset.resetPassword(token, email, password),
      {
        success: reset.success,
        isLoading: reset.isLoading,
        error: reset.error,
        clearError: reset.clearError,
        reset: reset.reset,
      }
    );

    const updateAction: AuthClientUpdatePassword = Object.assign(
      (currentPassword: string, newPassword: string) =>
        updatePw.updatePassword(currentPassword, newPassword),
      {
        success: updatePw.success,
        isLoading: updatePw.isLoading,
        error: updatePw.error,
        clearError: updatePw.clearError,
        reset: updatePw.reset,
      }
    );

    return {
      ...auth,
      isAuthenticated: !!auth.user,
      magicLink: {
        request: magic.requestMagicLink,
        sent: magic.sent,
        isLoading: magic.isLoading,
        error: magic.error,
        clearError: magic.clearError,
        reset: magic.reset,
      },
      password: {
        forgot: forgotAction,
        reset: resetAction,
        update: updateAction,
        isLoading: forgot.isLoading || reset.isLoading || updatePw.isLoading,
        error: forgot.error ?? reset.error ?? updatePw.error,
        clearError: () => {
          forgot.clearError();
          reset.clearError();
          updatePw.clearError();
        },
        resetAll: () => {
          forgot.reset();
          reset.reset();
          updatePw.reset();
        },
      },
      profile: {
        update: prof.updateProfile,
        success: prof.success,
        isLoading: prof.isLoading,
        error: prof.error,
        clearError: prof.clearError,
        reset: prof.reset,
      },
      oauth: {
        signIn: oauth.signInWithOAuth,
      },
      mfa: {
        setup: mfa.setupMfa,
        enable: mfa.enableMfa,
        verify: mfa.verifyMfa,
        disable: mfa.disableMfa,
        isLoading: mfa.isLoading,
        error: mfa.error,
        clearError: mfa.clearError,
        reset: mfa.reset,
      },
      otp: {
        request: otp.requestOtp,
        verify: otp.verifyOtp,
        sent: otp.sent,
        isLoading: otp.isLoading,
        error: otp.error,
        clearError: otp.clearError,
        reset: otp.reset,
      },
      passkeys: {
        register: passkeys.registerPasskey,
        login: passkeys.loginWithPasskey,
        isLoading: passkeys.isLoading,
        error: passkeys.error,
        clearError: passkeys.clearError,
        reset: passkeys.reset,
      },
      sessions: {
        list: sessions.listSessions,
        revoke: sessions.revokeSession,
        revokeAll: sessions.revokeAllSessions,
        isLoading: sessions.isLoading,
        error: sessions.error,
        clearError: sessions.clearError,
        reset: sessions.reset,
      },
    };
  }, [auth, magic, forgot, reset, updatePw, prof, oauth, mfa, otp, passkeys, sessions]);
}
