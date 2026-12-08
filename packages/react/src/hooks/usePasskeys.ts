import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';
import { useCallback } from 'react';
import { postAuthJson, syncSessionFromResponse } from '../fetch.js';
import { useAuthConfig, useOptionalAuthContext } from '../provider.js';
import type {
  AuthSessionResponse,
  LoginWithPasskeyOptions,
  UsePasskeysResult,
  User,
} from '../types.js';
import { useAsyncState } from './useAsyncState.js';

function getErrorMeta(err: unknown): { name?: string; code?: string } {
  if (!err || typeof err !== 'object') return {};
  const record = err as { name?: unknown; code?: unknown; cause?: unknown };
  const causeRecord =
    record.cause && typeof record.cause === 'object'
      ? (record.cause as { name?: unknown; code?: unknown })
      : undefined;

  return {
    name:
      typeof record.name === 'string'
        ? record.name
        : typeof causeRecord?.name === 'string'
          ? causeRecord.name
          : undefined,
    code:
      typeof record.code === 'string'
        ? record.code
        : typeof causeRecord?.code === 'string'
          ? causeRecord.code
          : undefined,
  };
}

function formatPasskeyError(err: unknown, mode: 'register' | 'login'): Error {
  const { name, code } = getErrorMeta(err);
  const causeName =
    err &&
    typeof err === 'object' &&
    'cause' in err &&
    err.cause &&
    typeof err.cause === 'object' &&
    'name' in err.cause &&
    typeof (err.cause as { name?: unknown }).name === 'string'
      ? (err.cause as { name: string }).name
      : undefined;

  if (
    name === 'NotAllowedError' ||
    name === 'AbortError' ||
    causeName === 'NotAllowedError' ||
    causeName === 'AbortError' ||
    code === 'ERROR_CEREMONY_ABORTED'
  ) {
    return new Error(
      mode === 'register'
        ? 'Passkey setup was cancelled or timed out. Please try again.'
        : 'Passkey verification was cancelled or timed out. Please try again.'
    );
  }

  if (
    name === 'InvalidStateError' ||
    causeName === 'InvalidStateError' ||
    code === 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED'
  ) {
    return new Error('This passkey is already registered on your account.');
  }

  if (name === 'NotSupportedError' || causeName === 'NotSupportedError') {
    return new Error('Passkeys are not supported in this browser or device.');
  }

  if (
    name === 'SecurityError' ||
    causeName === 'SecurityError' ||
    code === 'ERROR_INVALID_DOMAIN' ||
    code === 'ERROR_INVALID_RP_ID'
  ) {
    return new Error(
      'Passkey verification could not complete for this domain.'
    );
  }

  if (err instanceof Error) return err;
  return new Error(
    mode === 'register' ? 'Passkey registration failed' : 'Passkey sign in failed'
  );
}

export function usePasskeys(apiBaseUrl?: string): UsePasskeysResult {
  const authContext = useOptionalAuthContext();
  const config = useAuthConfig();
  const resolvedBaseUrl = apiBaseUrl ?? config.apiBaseUrl;
  const { isLoading, error, clearError, reset, run } = useAsyncState(
    'Passkey operation failed'
  );

  const registerPasskey = useCallback(
    (userId?: string) =>
      run(async () => {
        const resolvedUserId = userId ?? authContext?.user?.id;
        const { startRegistration } = await import('@simplewebauthn/browser');
        const optionsData = await postAuthJson<PublicKeyCredentialCreationOptionsJSON>(
          `${resolvedBaseUrl}/webauthn/register/options`,
          resolvedUserId ? { userId: resolvedUserId } : {},
          config.tokenStorage,
          'Failed to get registration options'
        );

        const optionsJSON = optionsData as PublicKeyCredentialCreationOptionsJSON;
        let credentialResponse;
        try {
          credentialResponse = await startRegistration({ optionsJSON });
        } catch (err) {
          throw formatPasskeyError(err, 'register');
        }

        await postAuthJson(
          `${resolvedBaseUrl}/webauthn/register/verify`,
          {
            ...(resolvedUserId ? { userId: resolvedUserId } : {}),
            response: credentialResponse,
            challenge: optionsJSON.challenge,
          },
          config.tokenStorage,
          'Failed to verify registration options'
        );
      }, 'Passkey registration failed'),
    [resolvedBaseUrl, config.tokenStorage, authContext, run]
  );

  const loginWithPasskey = useCallback(
    (email?: string, options?: LoginWithPasskeyOptions) =>
      run(async () => {
        const { startAuthentication } = await import('@simplewebauthn/browser');
        const optionsData = await postAuthJson<PublicKeyCredentialRequestOptionsJSON>(
          `${resolvedBaseUrl}/webauthn/login/options`,
          email ? { email } : undefined,
          config.tokenStorage,
          'Failed to get login options'
        );

        const optionsJSON = optionsData as PublicKeyCredentialRequestOptionsJSON;
        let credentialResponse;
        try {
          credentialResponse = await startAuthentication({
            optionsJSON,
            ...(options?.useBrowserAutofill !== undefined
              ? { useBrowserAutofill: options.useBrowserAutofill }
              : {}),
            ...(options?.verifyBrowserAutofillInput !== undefined
              ? { verifyBrowserAutofillInput: options.verifyBrowserAutofillInput }
              : {}),
          });
        } catch (err) {
          throw formatPasskeyError(err, 'login');
        }

        const verifyData = await postAuthJson<AuthSessionResponse>(
          `${resolvedBaseUrl}/webauthn/login/verify`,
          {
            response: credentialResponse,
            challenge: optionsJSON.challenge,
          },
          config.tokenStorage,
          'Failed to verify login'
        );

        syncSessionFromResponse(authContext, config.tokenStorage, verifyData);

        return verifyData as {
          user: User;
          token?: string;
          expiresAt?: string | number | null;
        };
      }, 'Passkey sign in failed'),
    [resolvedBaseUrl, config.tokenStorage, authContext, run]
  );

  return {
    registerPasskey,
    loginWithPasskey,
    isLoading,
    error,
    clearError,
    reset,
  };
}
