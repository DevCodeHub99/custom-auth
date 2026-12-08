import { useCallback } from 'react';
import { requestAuthJson } from '../fetch.js';
import { useAuthConfig, useOptionalAuthContext } from '../provider.js';
import type { SessionInfo, UseSessionsResult } from '../types.js';
import { useAsyncState } from './useAsyncState.js';

export function useSessions(apiBaseUrl?: string): UseSessionsResult {
  const authContext = useOptionalAuthContext();
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const { isLoading, error, clearError, reset, run } = useAsyncState(
    'Session operation failed'
  );

  const listSessions = useCallback(
    () =>
      run(async () => {
        const data = await requestAuthJson<{ sessions: SessionInfo[] }>(
          `${resolvedBaseUrl}/sessions`,
          'GET',
          config.tokenStorage,
          'Failed to list sessions'
        );
        return data.sessions ?? [];
      }, 'Failed to list sessions'),
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  const revokeSession = useCallback(
    (sessionId: string) =>
      run(async () => {
        await requestAuthJson(
          `${resolvedBaseUrl}/sessions/${encodeURIComponent(sessionId)}`,
          'DELETE',
          config.tokenStorage,
          'Failed to revoke session'
        );
      }, 'Failed to revoke session'),
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  const revokeAllSessions = useCallback(
    (includeCurrent = false) =>
      run(async () => {
        const suffix = includeCurrent ? '?all=true' : '';
        await requestAuthJson(
          `${resolvedBaseUrl}/sessions${suffix}`,
          'DELETE',
          config.tokenStorage,
          'Failed to revoke sessions'
        );
        if (includeCurrent && authContext) {
          authContext.setSession(null, null, null);
        }
      }, 'Failed to revoke sessions'),
    [resolvedBaseUrl, config.tokenStorage, authContext, run]
  );

  return {
    listSessions,
    revokeSession,
    revokeAllSessions,
    isLoading,
    error,
    clearError,
    reset,
  };
}
