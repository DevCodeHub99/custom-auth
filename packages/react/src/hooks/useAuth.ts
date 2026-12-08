import { useCallback, useState } from 'react';
import { useOptionalAuthContext } from '../provider.js';
import type { SignInResult, TypedAuthContextType, User } from '../types.js';
import { useAsyncState } from './useAsyncState.js';

export const useAuth = <TUser extends User = User>(): TypedAuthContextType<TUser> => {
  const context = useOptionalAuthContext();
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context as unknown as TypedAuthContextType<TUser>;
};

export const useSession = <TUser extends User = User>() => {
  const { user, isLoading } = useAuth<TUser>();
  return { user, isLoading, isAuthenticated: !!user };
};

export const useSignIn = () => {
  const { signIn } = useAuth();
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const clearError = useCallback(() => {
    setError(null);
  }, []);

  const reset = useCallback(() => {
    setError(null);
    setIsLoading(false);
  }, []);

  const execute = useCallback(
    async (email: string, password: string): Promise<SignInResult> => {
      setIsLoading(true);
      setError(null);
      try {
        const result = await signIn(email, password);
        if (!result.ok && !result.mfaRequired) {
          setError(result.error);
        }
        return result;
      } catch (e: unknown) {
        const msg =
          e instanceof Error && e.message && e.name !== 'TypeError'
            ? e.message
            : 'Unable to reach the server. Check your connection and try again.';
        setError(msg);
        return { ok: false, error: msg };
      } finally {
        setIsLoading(false);
      }
    },
    [signIn]
  );

  return { signIn: execute, isLoading, error, clearError, reset };
};

export const useSignUp = () => {
  const { signUp } = useAuth();
  const {
    isLoading,
    error,
    clearError,
    reset: resetAsyncState,
    run,
  } = useAsyncState('Sign up failed');
  const [requiresEmailVerification, setRequiresEmailVerification] = useState(false);

  const reset = useCallback(() => {
    resetAsyncState();
    setRequiresEmailVerification(false);
  }, [resetAsyncState]);

  const execute = useCallback(
    (email: string, password: string, name?: string) => {
      setRequiresEmailVerification(false);
      return run(async () => {
        const result = await signUp(email, password, name);
        setRequiresEmailVerification(result.requiresEmailVerification);
        return result;
      });
    },
    [signUp, run]
  );

  return {
    signUp: execute,
    isLoading,
    error,
    requiresEmailVerification,
    clearError,
    reset,
  };
};

export const useSignOut = () => {
  const { signOut } = useAuth();
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const clearError = useCallback(() => {
    setError(null);
  }, []);

  const reset = useCallback(() => {
    setError(null);
    setIsLoading(false);
  }, []);

  const execute = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      await signOut();
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Sign out failed';
      setError(msg);
    } finally {
      setIsLoading(false);
    }
  }, [signOut]);

  return { signOut: execute, isLoading, error, clearError, reset };
};
