import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialDescriptorJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import {
  AuthError,
  MissingConfigError,
  TokenExpiredError,
  TokenInvalidError,
  UserNotFoundError,
} from '../errors';
import { User } from '../interfaces';
import { base64UrlToBytes, bytesToBase64Url, sha256Hex } from '../utils/crypto';
import {
  fireSuccess,
  FlowContext,
  normalizeEmail,
  requireAdapter,
  validateEmail,
  WEBAUTHN_CHALLENGE_TTL_MS,
} from './shared';

export async function generateRegistrationOptionsFlow(
  ctx: FlowContext,
  userId: string
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  const { config } = ctx;
  if (!config.webauthn) {
    throw new MissingConfigError('webauthn config is required for Passkey authentication');
  }

  const db = requireAdapter(config, 'getUserById');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();

  const existing = db.listAuthenticatorsByUserId
    ? await db.listAuthenticatorsByUserId(userId)
    : [];

  const excludeCredentials: PublicKeyCredentialDescriptorJSON[] = existing.map(auth => ({
    id: auth.credentialID,
    type: 'public-key',
  }));

  const { generateRegistrationOptions } = await import('@simplewebauthn/server');
  const options = await generateRegistrationOptions({
    rpName: config.webauthn.rpName,
    rpID: config.webauthn.rpID,
    userID: new TextEncoder().encode(user.id),
    userName: user.email,
    userDisplayName: user.name || user.email,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'required',
      userVerification: 'preferred',
    },
    excludeCredentials,
  });

  const createTokenDb = requireAdapter(config, 'createVerificationToken');
  const challengeHash = await sha256Hex(options.challenge);
  await createTokenDb.createVerificationToken!({
    token: challengeHash,
    email: user.email,
    type: 'webauthn-challenge',
    expiresAt: new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
  });

  return options;
}

export async function verifyRegistrationFlow(
  ctx: FlowContext,
  userId: string,
  response: RegistrationResponseJSON,
  challenge: string
): Promise<void> {
  const { config } = ctx;
  if (!config.webauthn) {
    throw new MissingConfigError('webauthn config is required');
  }
  if (
    !response ||
    typeof response !== 'object' ||
    typeof response.id !== 'string' ||
    response.id.trim().length === 0 ||
    typeof challenge !== 'string' ||
    challenge.trim().length === 0
  ) {
    throw new AuthError('Invalid WebAuthn registration response.', 'UNKNOWN', 400);
  }

  const db = requireAdapter(config, 'getUserById');
  const user = await db.getUserById(userId);
  if (!user) throw new UserNotFoundError();

  const dbToken = requireAdapter(config, 'getVerificationToken');
  const challengeHash = await sha256Hex(challenge);
  const tokenRecord = await dbToken.getVerificationToken!(challengeHash, 'webauthn-challenge');

  if (!tokenRecord || tokenRecord.email !== normalizeEmail(user.email)) {
    throw new TokenInvalidError('Challenge is invalid or does not match user');
  }
  if (tokenRecord.expiresAt < new Date()) {
    await dbToken.deleteVerificationToken?.(challengeHash, 'webauthn-challenge');
    throw new TokenExpiredError('Challenge has expired or is invalid');
  }
  await dbToken.deleteVerificationToken?.(challengeHash, 'webauthn-challenge');

  const { verifyRegistrationResponse } = await import('@simplewebauthn/server');
  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: config.webauthn.origin,
    expectedRPID: config.webauthn.rpID,
  });

  if (!verification.verified || !verification.registrationInfo) {
    throw new AuthError('WebAuthn registration verification failed');
  }

  const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
  const { id: credentialID, publicKey: credentialPublicKey, counter } = credential;

  const rawCredentialID = typeof credentialID === 'string'
    ? credentialID
    : bytesToBase64Url(credentialID);

  const createAuthDb = requireAdapter(config, 'createAuthenticator');
  await createAuthDb.createAuthenticator!({
    credentialID: rawCredentialID,
    credentialPublicKey: bytesToBase64Url(credentialPublicKey),
    counter,
    userId: user.id,
    credentialDeviceType,
    credentialBackedUp,
    transports: response.response.transports?.join(','),
  });

  await fireSuccess(config, {
    event: 'webauthn-register',
    userId: user.id,
    email: user.email,
    timestamp: new Date(),
  });
}

export async function generateLoginOptionsFlow(
  ctx: FlowContext,
  email?: string
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  const { config } = ctx;
  if (!config.webauthn) {
    throw new MissingConfigError('webauthn config is required');
  }

  let normalizedEmail = '';
  let allowCredentials: PublicKeyCredentialDescriptorJSON[] = [];
  if (email) {
    validateEmail(email);
    normalizedEmail = normalizeEmail(email);
    const db = requireAdapter(config, 'getUserByEmail');
    const user = await db.getUserByEmail(normalizedEmail);
    if (user && db.listAuthenticatorsByUserId) {
      const existing = await db.listAuthenticatorsByUserId(user.id);
      allowCredentials = existing.map(auth => ({
        id: auth.credentialID,
        type: 'public-key',
      }));
    }
  }

  const { generateAuthenticationOptions } = await import('@simplewebauthn/server');
  const options = await generateAuthenticationOptions({
    rpID: config.webauthn.rpID,
    allowCredentials,
    userVerification: 'preferred',
  });

  const createTokenDb = requireAdapter(config, 'createVerificationToken');
  const challengeHash = await sha256Hex(options.challenge);
  await createTokenDb.createVerificationToken!({
    token: challengeHash,
    email: normalizedEmail,
    type: 'webauthn-challenge',
    expiresAt: new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
  });

  return options;
}

export async function verifyLoginFlow(
  ctx: FlowContext,
  response: AuthenticationResponseJSON,
  challenge: string
): Promise<{ user: User; token: string; expiresAt: Date }> {
  const { config } = ctx;
  if (!config.webauthn) {
    throw new MissingConfigError('webauthn config is required');
  }
  if (
    !response ||
    typeof response !== 'object' ||
    typeof response.id !== 'string' ||
    response.id.trim().length === 0 ||
    typeof challenge !== 'string' ||
    challenge.trim().length === 0
  ) {
    throw new AuthError('Invalid WebAuthn authentication response.', 'UNKNOWN', 400);
  }

  const dbToken = requireAdapter(config, 'getVerificationToken');
  const challengeHash = await sha256Hex(challenge);
  const tokenRecord = await dbToken.getVerificationToken!(challengeHash, 'webauthn-challenge');
  if (!tokenRecord || tokenRecord.expiresAt < new Date()) {
    if (tokenRecord) {
      await dbToken.deleteVerificationToken?.(challengeHash, 'webauthn-challenge');
    }
    throw new TokenExpiredError('Challenge has expired or is invalid');
  }
  await dbToken.deleteVerificationToken?.(challengeHash, 'webauthn-challenge');

  const dbAuth = requireAdapter(config, 'getAuthenticatorById');
  const authenticator = await dbAuth.getAuthenticatorById!(response.id);
  if (!authenticator) {
    throw new AuthError('Authenticator not found or not registered to any user');
  }

  const dbUser = requireAdapter(config, 'getUserById');
  const user = await dbUser.getUserById(authenticator.userId);
  if (!user) throw new UserNotFoundError();

  if (tokenRecord.email && tokenRecord.email !== normalizeEmail(user.email)) {
    throw new TokenInvalidError('Challenge does not match the authenticating user');
  }

  const { verifyAuthenticationResponse } = await import('@simplewebauthn/server');
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: config.webauthn.origin,
    expectedRPID: config.webauthn.rpID,
    credential: {
      id: authenticator.credentialID,
      publicKey: base64UrlToBytes(authenticator.credentialPublicKey).slice(),
      counter: authenticator.counter,
    },
  });

  if (!verification.verified || !verification.authenticationInfo) {
    throw new AuthError('WebAuthn authentication verification failed');
  }

  const updateDb = requireAdapter(config, 'updateAuthenticatorCounter');
  await updateDb.updateAuthenticatorCounter!(
    authenticator.credentialID,
    verification.authenticationInfo.newCounter
  );

  const { token: sessionToken, expiresAt } = await ctx.sessionManager.createSessionToken(user);

  await fireSuccess(config, {
    event: 'webauthn-login',
    userId: user.id,
    email: user.email,
    timestamp: new Date(),
  });

  return { user, token: sessionToken, expiresAt };
}
