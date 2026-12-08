import { OAuthError } from '../errors';
import {
  extractSafeTokenError,
  OAuthConfig,
  OAuthProvider,
  OAuthProviderFactoryConfig,
  OAuthTokens,
  OAuthUserProfile,
  sanitizeOAuthText,
} from './oauth';

interface GoogleTokenResponse {
  access_token?: string;
  id_token?: string;
  refresh_token?: string;
  error?: string;
  error_description?: string;
}

interface GoogleUserInfoResponse {
  sub?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
}

export class GoogleProvider extends OAuthProvider {
  id = 'google';
  name = 'Google';

  constructor(config: OAuthConfig) {
    super(config);
  }

  getAuthorizationUrl(state: string, redirectUriOverride?: string): string {
    const redirectUri = this.resolveRedirectUri(redirectUriOverride);
    const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    url.searchParams.append('client_id', this.config.clientId);
    url.searchParams.append('redirect_uri', redirectUri);
    url.searchParams.append('response_type', 'code');
    url.searchParams.append('scope', 'openid email profile');
    url.searchParams.append('access_type', 'offline');
    url.searchParams.append('state', state);
    return url.toString();
  }

  async getTokens(code: string, redirectUriOverride?: string): Promise<OAuthTokens> {
    const redirectUri = this.resolveRedirectUri(redirectUriOverride);
    const response = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: this.clientId,
        client_secret: this.clientSecret,
        code,
        grant_type: 'authorization_code',
        redirect_uri: redirectUri,
      }),
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!response.ok) {
      throw new OAuthError(await extractSafeTokenError('Google', response));
    }

    const data = (await response.json()) as GoogleTokenResponse;
    if (data.error || !data.access_token) {
      const errDetail = sanitizeOAuthText(
        data.error_description || data.error || 'Missing access_token'
      );
      throw new OAuthError(`Google OAuth error: ${errDetail}`);
    }

    return {
      accessToken: data.access_token,
      idToken: data.id_token,
      refreshToken: data.refresh_token,
    };
  }

  async getUserProfile(accessToken: string): Promise<OAuthUserProfile> {
    const response = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${accessToken}` },
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!response.ok) {
      throw new OAuthError('Failed to fetch Google user profile');
    }

    const data = (await response.json()) as GoogleUserInfoResponse;

    if (!data.email_verified) {
      throw new OAuthError('Google account email is not verified. Please verify your Google email first.');
    }

    if (!data.sub || !data.email) {
      throw new OAuthError('Google account profile is missing required fields.');
    }

    return {
      id: data.sub,
      email: data.email,
      name: data.name,
      image: data.picture,
    };
  }
}

export function google(config: OAuthProviderFactoryConfig): GoogleProvider {
  return new GoogleProvider(config);
}
