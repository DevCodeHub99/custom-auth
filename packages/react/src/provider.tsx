import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import {
  computeRefreshDelayMs,
  customFetch,
  formatHttpErrorMessage,
  getStoredToken,
  parseExpiresAt,
  parseJsonSafe,
  parseJwtExpiryMs,
  removeStoredToken,
  resolveExpiresAtMs,
  storeToken,
} from './fetch.js';
import type {
  AuthConfigContextValue,
  AuthContextType,
  AuthProviderProps,
  AuthResponseData,
  AuthSessionResponse,
  SignInResult,
  SignUpResult,
  User,
} from './types.js';

const NETWORK_RETRY_DELAY_MS = 10_000;
const NETWORK_ERROR_MESSAGE =
  'Unable to reach the server. Check your connection and try again.';

const AuthContext = createContext<AuthContextType | undefined>(undefined);

const AuthConfigContext = createContext<AuthConfigContextValue>({
  apiBaseUrl: '/api/auth',
  tokenStorage: 'cookie',
});

export function useOptionalAuthContext(): AuthContextType | undefined {
  return useContext(AuthContext);
}

export function useAuthConfig(): AuthConfigContextValue {
  return useContext(AuthConfigContext);
}

export const AuthProvider: React.FC<AuthProviderProps> = ({
  children,
  apiBaseUrl = '/api/auth',
  tokenStorage = 'cookie',
}) => {
  const [user, setUser] = useState<User | null>(null);
  const [expiresAt, setExpiresAt] = useState<number | null>(() =>
    parseJwtExpiryMs(getStoredToken(tokenStorage))
  );
  const [isLoading, setIsLoading] = useState(true);
  const mountedRef = useRef(true);
  const refreshTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshAbortRef = useRef<AbortController | null>(null);
  const refreshRequestIdRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      refreshAbortRef.current?.abort();
      refreshAbortRef.current = null;
    };
  }, []);

  const setSession = useCallback(
    (
      newUser: User | null,
      newToken: string | null,
      newExpiresAt?: string | number | null
    ) => {
      if (!newUser) {
        removeStoredToken(tokenStorage);
        if (mountedRef.current) {
          setUser(null);
          setExpiresAt(null);
        }
        return;
      }

      if (newToken && tokenStorage === 'localStorage') {
        storeToken(tokenStorage, newToken);
      } else if (!newToken) {
        removeStoredToken(tokenStorage);
      }

      if (mountedRef.current) {
        setUser(newUser);
        setExpiresAt(resolveExpiresAtMs(newExpiresAt, newToken));
      }
    },
    [tokenStorage]
  );

  const updateUser = useCallback((updatedUser: User) => {
    if (mountedRef.current) {
      setUser(updatedUser);
    }
  }, []);

  const refresh = useCallback(async () => {
    refreshAbortRef.current?.abort();
    const controller =
      typeof AbortController !== 'undefined' ? new AbortController() : null;
    refreshAbortRef.current = controller;
    const requestId = ++refreshRequestIdRef.current;

    if (mountedRef.current) {
      setIsLoading(true);
    }

    try {
      const res = await customFetch(`${apiBaseUrl}/session`, {
        tokenStorage,
        ...(controller ? { signal: controller.signal } : {}),
      });

      if (
        controller?.signal.aborted ||
        !mountedRef.current ||
        requestId !== refreshRequestIdRef.current
      ) {
        return;
      }

      if (res.ok) {
        const data = await parseJsonSafe<AuthSessionResponse>(res);
        if (
          controller?.signal.aborted ||
          !mountedRef.current ||
          requestId !== refreshRequestIdRef.current
        ) {
          return;
        }
        if (data.user) {
          const currentToken = getStoredToken(tokenStorage);
          setUser(data.user);
          setExpiresAt(
            resolveExpiresAtMs(data.expiresAt, data.token ?? currentToken)
          );
        } else {
          setSession(null, null, null);
        }
      } else if (res.status === 401 || res.status === 403) {
        setSession(null, null, null);
      }
      // Preserve existing client session on 5xx / transient server responses.
    } catch {
      // Preserve existing client session on aborted or transient network errors.
    } finally {
      if (refreshAbortRef.current === controller) {
        refreshAbortRef.current = null;
      }
      if (mountedRef.current && requestId === refreshRequestIdRef.current) {
        setIsLoading(false);
      }
    }
  }, [apiBaseUrl, tokenStorage, setSession]);

  useEffect(() => {
    void refresh();
    return () => {
      refreshAbortRef.current?.abort();
    };
  }, [refresh]);

  // Automatic Silent Refresh Scheduler (supports both cookie-only expiresAt and JWT exp)
  useEffect(() => {
    if (refreshTimeoutRef.current) {
      clearTimeout(refreshTimeoutRef.current);
      refreshTimeoutRef.current = null;
    }

    if (!expiresAt || typeof window === 'undefined') {
      return;
    }

    const delay = computeRefreshDelayMs(expiresAt);
    if (delay === null) {
      return;
    }

    let cancelled = false;
    let silentController: AbortController | null = null;

    refreshTimeoutRef.current = setTimeout(async () => {
      if (cancelled || !mountedRef.current) return;
      silentController =
        typeof AbortController !== 'undefined' ? new AbortController() : null;
      try {
        const res = await customFetch(`${apiBaseUrl}/refresh`, {
          method: 'POST',
          tokenStorage,
          ...(silentController ? { signal: silentController.signal } : {}),
        });
        if (cancelled || !mountedRef.current) return;

        if (res.ok) {
          const data = await parseJsonSafe<AuthSessionResponse>(res);
          if (cancelled || !mountedRef.current) return;

          if (data.token && tokenStorage === 'localStorage') {
            storeToken(tokenStorage, data.token);
          }
          if (data.user) {
            setUser(data.user);
          }

          const nextExpiresAt =
            parseExpiresAt(data.expiresAt) ?? parseJwtExpiryMs(data.token);
          if (nextExpiresAt !== null) {
            setExpiresAt(nextExpiresAt);
          } else {
            await refresh();
          }
        } else if (res.status === 401 || res.status === 403) {
          setSession(null, null, null);
        } else {
          refreshTimeoutRef.current = setTimeout(() => {
            if (!cancelled && mountedRef.current) void refresh();
          }, NETWORK_RETRY_DELAY_MS);
        }
      } catch {
        if (!cancelled && mountedRef.current) {
          refreshTimeoutRef.current = setTimeout(() => {
            if (!cancelled && mountedRef.current) void refresh();
          }, NETWORK_RETRY_DELAY_MS);
        }
      }
    }, delay);

    return () => {
      cancelled = true;
      silentController?.abort();
      if (refreshTimeoutRef.current) {
        clearTimeout(refreshTimeoutRef.current);
        refreshTimeoutRef.current = null;
      }
    };
  }, [expiresAt, apiBaseUrl, tokenStorage, refresh, setSession]);

  /**
   * Sign in with email + password.
   * Returns a discriminated union — never throws for expected auth or network outcomes.
   */
  const signIn = useCallback(
    async (email: string, password: string): Promise<SignInResult> => {
      try {
        const res = await customFetch(`${apiBaseUrl}/login`, {
          method: 'POST',
          tokenStorage,
          body: JSON.stringify({ email, password }),
        });

        const data = await parseJsonSafe<AuthResponseData>(res);

        if (!res.ok) {
          return {
            ok: false,
            error: formatHttpErrorMessage(res, data.error, 'Sign in failed'),
          };
        }

        if (data.mfaRequired && data.tempToken) {
          return { ok: false, mfaRequired: true, tempToken: data.tempToken };
        }

        if (data.user) {
          setSession(data.user, data.token ?? null, data.expiresAt ?? null);
          return { ok: true, user: data.user };
        }

        return { ok: false, error: data.error ?? 'Sign in failed' };
      } catch {
        return { ok: false, error: NETWORK_ERROR_MESSAGE };
      }
    },
    [apiBaseUrl, tokenStorage, setSession]
  );

  const signUp = useCallback(
    async (
      email: string,
      password: string,
      name?: string
    ): Promise<SignUpResult> => {
      const res = await customFetch(`${apiBaseUrl}/register`, {
        method: 'POST',
        tokenStorage,
        body: JSON.stringify({ email, password, name }),
      });

      const data = await parseJsonSafe<AuthResponseData>(res);
      if (!res.ok) {
        throw new Error(formatHttpErrorMessage(res, data.error, 'Sign up failed'));
      }

      const requiresEmailVerification = Boolean(data.requiresEmailVerification);

      if (data.user && (data.token || data.expiresAt)) {
        setSession(data.user, data.token ?? null, data.expiresAt ?? null);
      } else {
        await refresh();
      }

      return {
        user: data.user ?? null,
        requiresEmailVerification,
      };
    },
    [apiBaseUrl, tokenStorage, setSession, refresh]
  );

  const signOut = useCallback(async () => {
    try {
      const res = await customFetch(`${apiBaseUrl}/logout`, {
        method: 'POST',
        tokenStorage,
      });
      if (!res.ok) {
        const data = await parseJsonSafe<AuthSessionResponse>(res);
        throw new Error(formatHttpErrorMessage(res, data.error, 'Sign out failed'));
      }
    } catch (err) {
      if (err instanceof Error && err.message && err.name !== 'TypeError') {
        throw err;
      }
      throw new Error(NETWORK_ERROR_MESSAGE);
    } finally {
      setSession(null, null, null);
    }
  }, [apiBaseUrl, tokenStorage, setSession]);

  const configValue = useMemo<AuthConfigContextValue>(
    () => ({ apiBaseUrl, tokenStorage, updateUser }),
    [apiBaseUrl, tokenStorage, updateUser]
  );

  const contextValue = useMemo<AuthContextType>(
    () => ({
      user,
      expiresAt,
      isLoading,
      signIn,
      signUp,
      signOut,
      refresh,
      setSession,
    }),
    [user, expiresAt, isLoading, signIn, signUp, signOut, refresh, setSession]
  );

  return (
    <AuthConfigContext.Provider value={configValue}>
      <AuthContext.Provider value={contextValue}>
        {children as React.ReactNode}
      </AuthContext.Provider>
    </AuthConfigContext.Provider>
  );
};
