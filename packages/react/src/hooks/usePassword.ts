import { useCallback, useState } from 'react';
import { postAuthJson } from '../fetch.js';
import { useAuthConfig } from '../provider.js';
import type {
  UseForgotPasswordResult,
  UseResetPasswordResult,
  UseUpdatePasswordResult,
} from '../types.js';
import { useAsyncState } from './useAsyncState.js';

export function useForgotPassword(apiBaseUrl?: string): UseForgotPasswordResult {
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const {
    isLoading,
    error,
    clearError,
    reset: resetAsyncState,
    run,
  } = useAsyncState('Failed to send reset email');
  const [sent, setSent] = useState(false);

  const reset = useCallback(() => {
    resetAsyncState();
    setSent(false);
  }, [resetAsyncState]);

  const requestReset = useCallback(
    (email: string) => {
      setSent(false);
      return run(async () => {
        await postAuthJson(
          `${resolvedBaseUrl}/forgot-password`,
          { email },
          config.tokenStorage,
          'Failed to send reset email'
        );
        setSent(true);
      });
    },
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  return { requestReset, isLoading, error, sent, clearError, reset };
}

export function useResetPassword(apiBaseUrl?: string): UseResetPasswordResult {
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const {
    isLoading,
    error,
    clearError,
    reset: resetAsyncState,
    run,
  } = useAsyncState('Password reset failed');
  const [success, setSuccess] = useState(false);

  const reset = useCallback(() => {
    resetAsyncState();
    setSuccess(false);
  }, [resetAsyncState]);

  const resetPassword = useCallback(
    (token: string, email: string, password: string) => {
      setSuccess(false);
      return run(async () => {
        await postAuthJson(
          `${resolvedBaseUrl}/reset-password`,
          { token, email, password },
          config.tokenStorage,
          'Password reset failed'
        );
        setSuccess(true);
      });
    },
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  return { resetPassword, isLoading, error, success, clearError, reset };
}

export function useUpdatePassword(apiBaseUrl?: string): UseUpdatePasswordResult {
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const {
    isLoading,
    error,
    clearError,
    reset: resetAsyncState,
    run,
  } = useAsyncState('Password update failed');
  const [success, setSuccess] = useState(false);

  const reset = useCallback(() => {
    resetAsyncState();
    setSuccess(false);
  }, [resetAsyncState]);

  const updatePassword = useCallback(
    (currentPassword: string, newPassword: string) => {
      setSuccess(false);
      return run(async () => {
        await postAuthJson(
          `${resolvedBaseUrl}/password/update`,
          { currentPassword, newPassword },
          config.tokenStorage,
          'Password update failed'
        );
        setSuccess(true);
      });
    },
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  return { updatePassword, isLoading, error, success, clearError, reset };
}
