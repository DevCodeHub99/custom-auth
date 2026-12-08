import { useCallback, useState } from 'react';

export function useAsyncState(defaultError: string) {
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const clearError = useCallback(() => {
    setError(null);
  }, []);

  const reset = useCallback(() => {
    setError(null);
    setIsLoading(false);
  }, []);

  const run = useCallback(
    async <T,>(fn: () => Promise<T>, fallback = defaultError): Promise<T> => {
      setIsLoading(true);
      setError(null);
      try {
        return await fn();
      } catch (e: unknown) {
        const msg = e instanceof Error ? e.message : fallback;
        setError(msg);
        throw e;
      } finally {
        setIsLoading(false);
      }
    },
    [defaultError]
  );

  return { isLoading, error, clearError, reset, run };
}
