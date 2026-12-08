import { useCallback } from 'react';
import { postAuthJson, syncSessionFromResponse } from '../fetch.js';
import { useAuthConfig, useOptionalAuthContext } from '../provider.js';
import type {
  AuthSessionResponse,
  MfaSetupResponse,
  UseMfaResult,
  User,
} from '../types.js';
import { useAsyncState } from './useAsyncState.js';

export function useMfa(apiBaseUrl?: string): UseMfaResult {
  const authContext = useOptionalAuthContext();
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const { isLoading, error, clearError, reset, run } = useAsyncState(
    'MFA operation failed'
  );

  const verifyMfa = useCallback(
    (tempToken: string, code: string) =>
      run(async () => {
        const data = await postAuthJson<AuthSessionResponse>(
          `${resolvedBaseUrl}/mfa/verify`,
          { tempToken, code },
          config.tokenStorage,
          'MFA verification failed'
        );
        syncSessionFromResponse(authContext, config.tokenStorage, data);
        return data as { user: User };
      }, 'MFA verification failed'),
    [resolvedBaseUrl, config.tokenStorage, authContext, run]
  );

  const setupMfa = useCallback(
    () =>
      run(async () => {
        const data = await postAuthJson<MfaSetupResponse>(
          `${resolvedBaseUrl}/mfa/setup`,
          undefined,
          config.tokenStorage,
          'MFA setup failed'
        );
        return data as MfaSetupResponse;
      }, 'MFA setup failed'),
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  const enableMfa = useCallback(
    (codeOrSecret: string, maybeCode?: string) =>
      run(async () => {
        const body =
          maybeCode !== undefined
            ? { secret: codeOrSecret, code: maybeCode }
            : { code: codeOrSecret };
        await postAuthJson(
          `${resolvedBaseUrl}/mfa/enable`,
          body,
          config.tokenStorage,
          'MFA enable failed'
        );
      }, 'MFA enable failed'),
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  const disableMfa = useCallback(
    (code: string) =>
      run(async () => {
        await postAuthJson(
          `${resolvedBaseUrl}/mfa/disable`,
          { code },
          config.tokenStorage,
          'MFA disable failed'
        );
      }, 'MFA disable failed'),
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  return {
    verifyMfa,
    setupMfa,
    enableMfa,
    disableMfa,
    isLoading,
    error,
    clearError,
    reset,
  };
}
