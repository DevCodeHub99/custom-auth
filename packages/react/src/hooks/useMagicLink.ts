import { useCallback, useState } from 'react';
import { postAuthJson } from '../fetch.js';
import { useAuthConfig } from '../provider.js';
import type { UseMagicLinkResult } from '../types.js';
import { useAsyncState } from './useAsyncState.js';

export function useMagicLink(apiBaseUrl?: string): UseMagicLinkResult {
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const {
    isLoading,
    error,
    clearError,
    reset: resetAsyncState,
    run,
  } = useAsyncState('Failed to send magic link');
  const [sent, setSent] = useState(false);

  const reset = useCallback(() => {
    resetAsyncState();
    setSent(false);
  }, [resetAsyncState]);

  const requestMagicLink = useCallback(
    (email: string, callbackUrl?: string) => {
      setSent(false);
      return run(async () => {
        const body = callbackUrl ? { email, callbackUrl } : { email };
        await postAuthJson(
          `${resolvedBaseUrl}/magic-link`,
          body,
          config.tokenStorage,
          'Failed to send magic link'
        );
        setSent(true);
      });
    },
    [resolvedBaseUrl, config.tokenStorage, run]
  );

  return { requestMagicLink, isLoading, error, sent, clearError, reset };
}
