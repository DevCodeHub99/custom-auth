import { useCallback, useState } from 'react';
import { getStoredToken, postAuthJson } from '../fetch.js';
import { useAuthConfig, useOptionalAuthContext } from '../provider.js';
import type { UseUpdateProfileResult, User } from '../types.js';
import { useAsyncState } from './useAsyncState.js';

export function useUpdateProfile(apiBaseUrl?: string): UseUpdateProfileResult {
  const authContext = useOptionalAuthContext();
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const {
    isLoading,
    error,
    clearError,
    reset: resetAsyncState,
    run,
  } = useAsyncState('Profile update failed');
  const [success, setSuccess] = useState(false);

  const reset = useCallback(() => {
    resetAsyncState();
    setSuccess(false);
  }, [resetAsyncState]);

  const updateProfile = useCallback(
    (updateData: { name?: string; email?: string }) => {
      setSuccess(false);
      return run(async () => {
        const data = await postAuthJson<{
          user: User;
          token?: string;
          expiresAt?: string | number | null;
        }>(
          `${resolvedBaseUrl}/profile/update`,
          updateData,
          config.tokenStorage,
          'Profile update failed'
        );

        if (data.user) {
          if (config.updateUser) {
            config.updateUser(data.user);
          } else if (authContext) {
            authContext.setSession(
              data.user,
              data.token ?? getStoredToken(config.tokenStorage),
              data.expiresAt ?? authContext.expiresAt ?? null
            );
          }
        }

        setSuccess(true);
        return data.user as User;
      });
    },
    [resolvedBaseUrl, config, authContext, run]
  );

  return { updateProfile, isLoading, error, success, clearError, reset };
}
