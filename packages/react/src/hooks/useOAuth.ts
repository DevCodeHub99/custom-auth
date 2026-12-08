import { useCallback } from 'react';
import { useAuthConfig } from '../provider.js';
import type { UseOAuthResult } from '../types.js';

export function useOAuth(apiBaseUrl?: string): UseOAuthResult {
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;

  const signInWithOAuth = useCallback(
    (provider: string, redirectTo?: string) => {
      const basePath = `${resolvedBaseUrl}/oauth/${encodeURIComponent(provider)}`;
      if (typeof window !== 'undefined') {
        window.location.href = redirectTo
          ? `${basePath}?redirectTo=${encodeURIComponent(redirectTo)}`
          : basePath;
      }
    },
    [resolvedBaseUrl]
  );

  return { signInWithOAuth };
}
