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

interface GitHubTokenResponse {
  access_token?: string;
  error?: string;
  error_description?: string;
}

interface GitHubUserResponse {
  id: number | string;
  login?: string;
  name?: string | null;
  avatar_url?: string;
}

interface GitHubEmailEntry {
  email: string;
  primary?: boolean;
  verified?: boolean;
}

export class GitHubProvider extends OAuthProvider {
  id = 'github';
  name = 'GitHub';

  constructor(config: OAuthConfig) {
    super(config);
  }

  getAuthorizationUrl(state: string, redirectUriOverride?: string): string {
    const redirectUri = this.resolveRedirectUri(redirectUriOverride);
    const url = new URL('https://github.com/login/oauth/authorize');
    url.searchParams.append('client_id', this.config.clientId);
    url.searchParams.append('redirect_uri', redirectUri);
    url.searchParams.append('scope', 'read:user user:email');
    url.searchParams.append('state', state);
    return url.toString();
  }

  async getTokens(code: string, redirectUriOverride?: string): Promise<OAuthTokens> {
    const redirectUri = this.resolveRedirectUri(redirectUriOverride);
    const response = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        client_id: this.config.clientId,
        client_secret: this.config.clientSecret,
        code,
        redirect_uri: redirectUri,
      }),
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!response.ok) {
      throw new OAuthError(await extractSafeTokenError('GitHub', response));
    }

    const data = (await response.json()) as GitHubTokenResponse;
    if (data.error || !data.access_token) {
      const errDetail = sanitizeOAuthText(
        data.error_description || data.error || 'Missing access_token'
      );
      throw new OAuthError(`GitHub OAuth error: ${errDetail}`);
    }
    return {
      accessToken: data.access_token,
    };
  }

  async getUserProfile(accessToken: string): Promise<OAuthUserProfile> {
    const profileResponse = await fetch('https://api.github.com/user', {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/vnd.github.v3+json' },
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!profileResponse.ok) {
      throw new OAuthError('Failed to fetch GitHub user profile');
    }

    const profileData = (await profileResponse.json()) as GitHubUserResponse;

    let email: string | undefined;
    const emailResponse = await fetch('https://api.github.com/user/emails', {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/vnd.github.v3+json' },
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!emailResponse.ok) {
      throw new OAuthError(`Failed to fetch GitHub user emails (HTTP ${emailResponse.status}).`);
    }

    const emails = (await emailResponse.json()) as GitHubEmailEntry[];
    const primaryVerified = emails.find(e => e.primary && e.verified);
    const anyVerified = emails.find(e => e.verified);
    const selected = primaryVerified ?? anyVerified;
    if (selected) email = selected.email;

    if (!email) {
      throw new OAuthError(
        'GitHub account has no verified email address. Please verify your email on GitHub first.'
      );
    }

    return {
      id: profileData.id.toString(),
      email,
      name: profileData.name || profileData.login,
      image: profileData.avatar_url,
    };
  }
}

export function github(config: OAuthProviderFactoryConfig): GitHubProvider {
  return new GitHubProvider(config);
}
