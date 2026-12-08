import { PlainOAuthProviderConfig, Provider } from '../interfaces';
import { GitHubProvider } from './github';
import { GoogleProvider } from './google';
import { OAuthProvider } from './oauth';

export * from './oauth';
export * from './google';
export * from './github';
export * from './oidc';

export function isOAuthProvider(
  provider: Provider | PlainOAuthProviderConfig
): provider is OAuthProvider {
  const candidate = provider as Partial<OAuthProvider>;
  return (
    candidate.type === 'oauth' &&
    typeof candidate.getAuthorizationUrl === 'function' &&
    typeof candidate.getTokens === 'function' &&
    typeof candidate.getUserProfile === 'function'
  );
}

function isPlainOAuthConfig(
  provider: Provider | PlainOAuthProviderConfig
): provider is PlainOAuthProviderConfig {
  return (
    !isOAuthProvider(provider) &&
    (provider.id === 'google' || provider.id === 'github') &&
    typeof provider.clientId === 'string' &&
    typeof provider.clientSecret === 'string'
  );
}

/**
 * Normalizes plain OAuth config objects (`{ id: 'google' | 'github', clientId, clientSecret, redirectUri? }`)
 * into `GoogleProvider` / `GitHubProvider` instances while preserving already-instantiated providers.
 */
export function normalizeProviders(
  providers?: Array<Provider | PlainOAuthProviderConfig>
): Provider[] | undefined {
  if (!providers) return undefined;

  return providers.map(provider => {
    if (isPlainOAuthConfig(provider)) {
      const cfg = {
        clientId: provider.clientId,
        clientSecret: provider.clientSecret,
        redirectUri: provider.redirectUri ?? provider.callbackUrl,
      };
      return provider.id === 'google' ? new GoogleProvider(cfg) : new GitHubProvider(cfg);
    }
    return provider;
  });
}
