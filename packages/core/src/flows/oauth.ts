import { MissingConfigError, OAuthError } from '../errors';
import { UpdateUserInput, User } from '../interfaces';
import { isOAuthProvider } from '../providers';
import { timingSafeEqual } from '../utils/crypto';
import {
  fireError,
  fireSuccess,
  FlowContext,
  normalizeEmail,
  requireAdapter,
} from './shared';

export async function handleOAuthCallbackFlow(
  ctx: FlowContext,
  providerId: string,
  code: string,
  state: string,
  storedState: string,
  redirectUriOverride?: string,
  codeVerifier?: string
): Promise<{ user: User; token: string; expiresAt: Date }> {
  const db = requireAdapter(ctx.config);
  if (!ctx.providers || ctx.providers.length === 0) {
    throw new MissingConfigError('providers');
  }

  // CSRF check — constant-time comparison to prevent timing oracle attacks
  if (!state || !storedState || !timingSafeEqual(state, storedState)) {
    throw new OAuthError('Invalid OAuth state parameter. Possible CSRF attack.');
  }

  const provider = ctx.providers.find(p => p.id === providerId);
  if (!provider || !isOAuthProvider(provider)) {
    throw new OAuthError(`Unknown OAuth provider: ${providerId}`);
  }

  if (provider.supportsPkce && !codeVerifier) {
    throw new OAuthError('OAuth PKCE verifier missing. Please restart sign-in.');
  }

  const { accessToken } = await provider.getTokens(code, redirectUriOverride, codeVerifier);
  const profile = await provider.getUserProfile(accessToken);

  if (!profile.email) {
    throw new OAuthError('OAuth provider did not return an email address.');
  }

  const email = normalizeEmail(profile.email);
  let user = await db.getUserByEmail(email);

  if (user) {
    // Prevent OAuth pre-hijacking of an unverified local password account
    if (!user.emailVerified && user.passwordHash) {
      const err = new OAuthError(
        'An unverified account with this email already exists. Please verify your email or sign in with your password.'
      );
      await fireError(ctx.config, { event: 'oauth-login', error: err, email, timestamp: new Date() });
      throw err;
    }

    if (db.updateUser) {
      const updates: UpdateUserInput = {};
      if (!user.name && profile.name) updates.name = profile.name;
      if (!user.emailVerified && !user.passwordHash) updates.emailVerified = true;
      if (Object.keys(updates).length > 0) {
        user = await db.updateUser(user.id, updates);
      }
    }
  } else {
    if (ctx.config.disableSignUp) {
      throw new OAuthError('Sign-up is disabled.');
    }
    user = await db.createUser({
      email,
      name: profile.name,
      role: 'user',
      emailVerified: true,
    });
  }

  const { token: sessionToken, expiresAt } = await ctx.sessionManager.createSessionToken(user);
  await fireSuccess(ctx.config, { event: 'oauth-login', userId: user.id, email: user.email, timestamp: new Date() });
  return { user, token: sessionToken, expiresAt };
}
