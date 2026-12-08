import { MissingConfigError, OAuthError } from '../errors';
import {
  extractSafeTokenError,
  OAuthProvider,
  OAuthTokens,
  OAuthUserProfile,
  PkceChallenge,
  sanitizeOAuthText,
  validateSafeOutboundUrl,
} from './oauth';

export interface OidcProviderConfig {
  /** Unique provider ID used in `/oauth/:id` and `/callback/:id` (e.g. 'keycloak', 'okta', 'auth0'). */
  id: string;
  /** Human-friendly display name (defaults to capitalized `id`). */
  name?: string;
  clientId: string;
  /** Optional for public PKCE clients; required for confidential clients. */
  clientSecret?: string;
  /** OIDC issuer base URL (used to auto-discover `/.well-known/openid-configuration`). */
  issuer?: string;
  authorizationUrl?: string;
  tokenUrl?: string;
  userInfoUrl?: string;
  /** OAuth scopes. Default: `['openid', 'email', 'profile']`. */
  scopes?: string[];
  redirectUri?: string;
  callbackUrl?: string;
  /** Enables PKCE (S256). Default: `true`. */
  pkce?: boolean;
  /** Rejects profiles unless `email_verified === true`. Default: `true`. */
  requireVerifiedEmail?: boolean;
  /** Allow `http://` OIDC issuer/endpoints (not recommended outside non-localhost test setups). Default: `false`. */
  allowInsecureHttp?: boolean;
  /** Request timeout in ms for discovery/token/userinfo calls. Default: `10_000`. */
  timeoutMs?: number;
}

interface OidcDiscoveryDocument {
  issuer?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  userinfo_endpoint?: string;
}

const DISCOVERY_CACHE_TTL_MS = 3_600_000; // 1 hour

interface OidcTokenResponse {
  access_token?: string;
  id_token?: string;
  refresh_token?: string;
  error?: string;
  error_description?: string;
}

interface OidcUserInfoResponse {
  sub?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  picture?: string;
}

/**
 * Generic OpenID Connect / OAuth 2.0 provider with automatic
 * `.well-known/openid-configuration` discovery and PKCE (`S256`) support.
 */
export class OidcProvider extends OAuthProvider {
  id: string;
  name: string;
  override supportsPkce: boolean;

  private readonly oidcConfig: OidcProviderConfig;
  private discoveryPromise: Promise<OidcDiscoveryDocument> | null = null;
  private discoveryFetchedAt = 0;

  constructor(config: OidcProviderConfig) {
    if (!config.id?.trim()) {
      throw new MissingConfigError('oidc.id');
    }
    if (!config.clientId?.trim()) {
      throw new MissingConfigError(`${config.id}.clientId`);
    }
    const hasExplicitEndpoints =
      Boolean(config.authorizationUrl && config.tokenUrl && config.userInfoUrl);
    if (!config.issuer && !hasExplicitEndpoints) {
      throw new MissingConfigError(
        `${config.id}.issuer (or explicit authorizationUrl, tokenUrl, and userInfoUrl)`
      );
    }

    super({
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      redirectUri: config.redirectUri,
      callbackUrl: config.callbackUrl,
      timeoutMs: config.timeoutMs,
    });

    this.oidcConfig = config;
    this.id = config.id.trim();
    this.name = config.name?.trim() || this.id;
    this.supportsPkce = config.pkce !== false;

    const urlOpts = { allowInsecureHttp: config.allowInsecureHttp };
    if (config.issuer) {
      validateSafeOutboundUrl(config.issuer, `${this.id}.issuer`, urlOpts);
    }
    if (config.authorizationUrl) {
      validateSafeOutboundUrl(config.authorizationUrl, `${this.id}.authorizationUrl`, urlOpts);
    }
    if (config.tokenUrl) {
      validateSafeOutboundUrl(config.tokenUrl, `${this.id}.tokenUrl`, urlOpts);
    }
    if (config.userInfoUrl) {
      validateSafeOutboundUrl(config.userInfoUrl, `${this.id}.userInfoUrl`, urlOpts);
    }
  }

  private get urlValidationOpts(): { allowInsecureHttp?: boolean } {
    return { allowInsecureHttp: this.oidcConfig.allowInsecureHttp };
  }

  private async resolveEndpoints(): Promise<{
    authorizationUrl: string;
    tokenUrl: string;
    userInfoUrl: string;
  }> {
    let authUrl = this.oidcConfig.authorizationUrl;
    let tokenUrl = this.oidcConfig.tokenUrl;
    let userInfoUrl = this.oidcConfig.userInfoUrl;

    if ((!authUrl || !tokenUrl || !userInfoUrl) && this.oidcConfig.issuer) {
      const discovery = await this.fetchDiscoveryDocument();
      authUrl = authUrl ?? discovery.authorization_endpoint;
      tokenUrl = tokenUrl ?? discovery.token_endpoint;
      userInfoUrl = userInfoUrl ?? discovery.userinfo_endpoint;
    }

    if (!authUrl || !tokenUrl || !userInfoUrl) {
      throw new OAuthError(
        `OIDC provider "${this.id}" is missing required endpoints (authorization, token, or userinfo).`
      );
    }

    validateSafeOutboundUrl(authUrl, `${this.id}.authorizationUrl`, this.urlValidationOpts);
    validateSafeOutboundUrl(tokenUrl, `${this.id}.tokenUrl`, this.urlValidationOpts);
    validateSafeOutboundUrl(userInfoUrl, `${this.id}.userInfoUrl`, this.urlValidationOpts);

    return { authorizationUrl: authUrl, tokenUrl, userInfoUrl };
  }

  private async fetchDiscoveryDocument(): Promise<OidcDiscoveryDocument> {
    const now = Date.now();
    if (!this.discoveryPromise || now - this.discoveryFetchedAt >= DISCOVERY_CACHE_TTL_MS) {
      const issuerBase = this.oidcConfig.issuer!.trim().replace(/\/+$/, '');
      const issuerUrl = validateSafeOutboundUrl(
        issuerBase,
        `${this.id}.issuer`,
        this.urlValidationOpts
      );
      const discoveryUrl = `${issuerBase}/.well-known/openid-configuration`;
      validateSafeOutboundUrl(discoveryUrl, `${this.id}.discoveryUrl`, this.urlValidationOpts);

      this.discoveryFetchedAt = now;
      this.discoveryPromise = (async () => {
        const res = await fetch(discoveryUrl, {
          headers: { Accept: 'application/json' },
          redirect: 'error',
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (!res.ok) {
          throw new OAuthError(`OIDC discovery failed for ${this.id} (HTTP ${res.status}).`);
        }
        const doc = (await res.json()) as OidcDiscoveryDocument;
        if (doc.issuer !== undefined) {
          const normalizedDocIssuer = String(doc.issuer).trim().replace(/\/+$/, '');
          if (normalizedDocIssuer !== issuerBase) {
            throw new OAuthError(`OIDC discovery issuer mismatch for ${this.id}.`);
          }
        }
        const discoveredEndpoints: Array<[string, string | undefined]> = [
          ['authorization_endpoint', doc.authorization_endpoint],
          ['token_endpoint', doc.token_endpoint],
          ['userinfo_endpoint', doc.userinfo_endpoint],
        ];
        for (const [field, endpoint] of discoveredEndpoints) {
          if (endpoint !== undefined) {
            const parsed = validateSafeOutboundUrl(
              endpoint,
              `${this.id}.${field}`,
              this.urlValidationOpts
            );
            if (parsed.origin !== issuerUrl.origin) {
              throw new OAuthError(
                `OIDC discovery ${field} origin does not match issuer origin for ${this.id}.`
              );
            }
          }
        }
        return doc;
      })().catch(err => {
        this.discoveryPromise = null;
        this.discoveryFetchedAt = 0;
        throw err;
      });
    }

    return this.discoveryPromise;
  }

  private buildAuthorizationUrl(
    authorizationEndpoint: string,
    state: string,
    redirectUriOverride?: string,
    pkce?: PkceChallenge
  ): string {
    const redirectUri = this.resolveRedirectUri(redirectUriOverride);
    const scopes = this.oidcConfig.scopes?.length
      ? this.oidcConfig.scopes.join(' ')
      : 'openid email profile';

    const url = validateSafeOutboundUrl(
      authorizationEndpoint,
      `${this.id}.authorizationUrl`,
      this.urlValidationOpts
    );
    url.searchParams.set('client_id', this.oidcConfig.clientId);
    url.searchParams.set('redirect_uri', redirectUri);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', scopes);
    url.searchParams.set('state', state);

    if (pkce && this.supportsPkce) {
      url.searchParams.set('code_challenge', pkce.codeChallenge);
      url.searchParams.set('code_challenge_method', pkce.codeChallengeMethod);
    }

    return url.toString();
  }

  getAuthorizationUrl(
    state: string,
    redirectUriOverride?: string,
    pkce?: PkceChallenge
  ): string {
    if (!this.oidcConfig.authorizationUrl) {
      throw new MissingConfigError(
        `${this.id}.authorizationUrl (or use prepareAuthorizationUrl() when using OIDC issuer discovery)`
      );
    }
    return this.buildAuthorizationUrl(
      this.oidcConfig.authorizationUrl,
      state,
      redirectUriOverride,
      pkce
    );
  }

  override async prepareAuthorizationUrl(
    state: string,
    redirectUriOverride?: string,
    pkce?: PkceChallenge
  ): Promise<string> {
    const { authorizationUrl } = await this.resolveEndpoints();
    return this.buildAuthorizationUrl(authorizationUrl, state, redirectUriOverride, pkce);
  }

  async getTokens(
    code: string,
    redirectUriOverride?: string,
    codeVerifier?: string
  ): Promise<OAuthTokens> {
    const { tokenUrl } = await this.resolveEndpoints();
    const redirectUri = this.resolveRedirectUri(redirectUriOverride);

    const params = new URLSearchParams({
      client_id: this.oidcConfig.clientId,
      code,
      grant_type: 'authorization_code',
      redirect_uri: redirectUri,
    });
    if (this.oidcConfig.clientSecret) {
      params.set('client_secret', this.oidcConfig.clientSecret);
    }
    if (codeVerifier) {
      params.set('code_verifier', codeVerifier);
    }

    const response = await fetch(tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: params,
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!response.ok) {
      throw new OAuthError(await extractSafeTokenError(this.name, response));
    }

    const data = (await response.json()) as OidcTokenResponse;
    if (data.error || !data.access_token) {
      const errDetail = sanitizeOAuthText(
        data.error_description || data.error || 'Missing access_token'
      );
      throw new OAuthError(`${this.name} OAuth error: ${errDetail}`);
    }

    return {
      accessToken: data.access_token,
      idToken: data.id_token,
      refreshToken: data.refresh_token,
    };
  }

  async getUserProfile(accessToken: string): Promise<OAuthUserProfile> {
    const { userInfoUrl } = await this.resolveEndpoints();

    const response = await fetch(userInfoUrl, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!response.ok) {
      throw new OAuthError(`Failed to fetch ${this.name} user profile`);
    }

    const data = (await response.json()) as OidcUserInfoResponse;
    if (this.oidcConfig.requireVerifiedEmail !== false && data.email_verified !== true) {
      throw new OAuthError(`${this.name} account email is not verified.`);
    }

    if (!data.sub || !data.email) {
      throw new OAuthError(`${this.name} user profile is missing required sub or email claim.`);
    }

    return {
      id: data.sub,
      email: data.email,
      name: data.name ?? data.preferred_username,
      image: data.picture,
    };
  }
}

export function oidc(config: OidcProviderConfig): OidcProvider {
  return new OidcProvider(config);
}
