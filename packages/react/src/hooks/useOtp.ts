import { useCallback, useState } from 'react';
import { postAuthJson, syncSessionFromResponse } from '../fetch.js';
import { useAuthConfig, useOptionalAuthContext } from '../provider.js';
import type { AuthSessionResponse, UseOtpResult, User } from '../types.js';
import { useAsyncState } from './useAsyncState.js';

export function useOtp(apiBaseUrl?: string): UseOtpResult {
  const authContext = useOptionalAuthContext();
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const {
    isLoading,
    error,
    clearError,
    reset: resetAsyncState,
    run,
  } = useAsyncState('OTP operation failed');
  const [sent, setSent] = useState(false);

  const reset = useCallback(() => {
    resetAsyncState();
    setSent(false);
  }, [resetAsyncState]);

  const requestOtp = useCallback(
    (email: string) => {
      setSent(false);
      return run(async () => {
        await postAuthJson(
          `${resolvedBaseUrl}/otp`,
          { email },
          config.tokenStorage,
          'Failed to request OTP'
        );
        setSent(true);
      }, 'Failed to request OTP');
    },
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  const verifyOtp = useCallback(
    (email: string, code: string) =>
      run(async () => {
        const data = await postAuthJson<AuthSessionResponse>(
          `${resolvedBaseUrl}/otp/verify`,
          { email, code },
          config.tokenStorage,
          'OTP verification failed'
        );
        syncSessionFromResponse(authContext, config.tokenStorage, data);
        return data as { user: User };
      }, 'OTP verification failed'),
    [resolvedBaseUrl, config.tokenStorage, authContext, run]
  );

  return { requestOtp, verifyOtp, isLoading, error, sent, clearError, reset };
}
