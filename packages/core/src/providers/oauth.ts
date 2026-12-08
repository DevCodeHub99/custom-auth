import { MissingConfigError, OAuthError } from '../errors';
import { Provider } from '../interfaces';

export interface OAuthConfig {
  clientId: string;
  clientSecret?: string;
  redirectUri?: string;
  callbackUrl?: string;
  /** Request timeout in ms for token/userinfo fetches. Default: `10_000`. */
  timeoutMs?: number;
}

export interface PkceChallenge {
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface OAuthProviderFactoryConfig {
  clientId: string;
  clientSecret: string;
  redirectUri?: string;
  callbackUrl?: string;
  timeoutMs?: number;
}

export interface OAuthTokens {
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
}

export interface OAuthUserProfile {
  id: string;
  email: string;
  name?: string;
  image?: string;
}

const DEFAULT_OAUTH_TIMEOUT_MS = 10_000;

export function sanitizeOAuthText(input: string, maxLen = 180): string {
  const cleaned = input.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}...` : cleaned;
}

export async function extractSafeTokenError(
  providerName: string,
  response: Response
): Promise<string> {
  const raw = await response.text().catch(() => '');
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as { error?: unknown; error_description?: unknown };
      const detail =
        typeof parsed.error_description === 'string' && parsed.error_description.trim()
          ? parsed.error_description
          : typeof parsed.error === 'string' && parsed.error.trim()
            ? parsed.error
            : '';
      if (detail) {
        return `Failed to fetch ${providerName} tokens: ${sanitizeOAuthText(detail)}`;
      }
    } catch {
      // Do not echo arbitrary raw HTML or upstream error bodies
    }
  }
  return `Failed to fetch ${providerName} tokens (HTTP ${response.status}).`;
}

function isBlockedIpv4(a: number, b: number, _c: number, _d: number): boolean {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function parseIpv4Quad(host: string): [number, number, number, number] | null {
  const match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return null;
  const parts = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  if (parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return [parts[0], parts[1], parts[2], parts[3]];
}

function parseIpv6Words(rawHost: string): number[] | null {
  const host = rawHost.split('%')[0];
  if (!host.includes(':')) return null;

  const doubleColonParts = host.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (seg: string): number[] | null => {
    if (!seg) return [];
    const tokens = seg.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Quad(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSegmentList(doubleColonParts[0]);
  if (!left) return null;

  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSegmentList(doubleColonParts[1]);
  if (!right) return null;
  const zeroCount = 8 - (left.length + right.length);
  if (zeroCount < 1) return null;
  return [...left, ...new Array<number>(zeroCount).fill(0), ...right];
}

function isBlockedIpv6(words: number[]): boolean {
  const isAllZeroPrefix = words.slice(0, 5).every(w => w === 0);
  // ::1 loopback or :: unspecified
  if (isAllZeroPrefix && words[5] === 0 && words[6] === 0 && (words[7] === 0 || words[7] === 1)) {
    return true;
  }
  // ::ffff:0:0/96 IPv4-mapped or ::/96 IPv4-compatible
  if (isAllZeroPrefix && (words[5] === 0xffff || words[5] === 0)) {
    const a = words[6] >> 8;
    const b = words[6] & 0xff;
    const c = words[7] >> 8;
    const d = words[7] & 0xff;
    if (isBlockedIpv4(a, b, c, d)) return true;
  }
  // fc00::/7 Unique Local Address
  if ((words[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 Link-local
  if ((words[0] & 0xffc0) === 0xfe80) return true;
  // ff00::/8 Multicast
  if ((words[0] & 0xff00) === 0xff00) return true;
  return false;
}

/**
 * Validates outbound OAuth/OIDC URLs against SSRF targets (loopback, RFC1918,
 * link-local/cloud metadata, IPv6 ULA/link-local, credentials, and non-HTTPS schemes).
 */
export function validateSafeOutboundUrl(
  rawUrl: string,
  label: string,
  options: { allowInsecureHttp?: boolean } = {}
): URL {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new OAuthError(`Invalid ${label} URL.`);
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new OAuthError(`Invalid ${label} URL.`);
  }

  if (parsed.username || parsed.password) {
    throw new OAuthError(`Invalid ${label} URL: credentials are not allowed.`);
  }

  const allowHttp = options.allowInsecureHttp === true;
  if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
    throw new OAuthError(
      `Invalid ${label} URL: ${allowHttp ? 'http:// or https://' : 'https://'} is required.`
    );
  }

  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const cleanHost = rawHost.startsWith('[') && rawHost.endsWith(']')
    ? rawHost.slice(1, -1)
    : rawHost;

  if (
    !cleanHost ||
    cleanHost === 'localhost' ||
    cleanHost.endsWith('.localhost') ||
    cleanHost === 'metadata.google.internal' ||
    cleanHost === 'metadata'
  ) {
    throw new OAuthError(`Invalid ${label} URL: private or loopback host is not allowed.`);
  }

  const v4 = parseIpv4Quad(cleanHost);
  if (v4 && isBlockedIpv4(v4[0], v4[1], v4[2], v4[3])) {
    throw new OAuthError(`Invalid ${label} URL: private or metadata IP address is not allowed.`);
  }

  const v6Words = parseIpv6Words(cleanHost);
  if (v6Words && isBlockedIpv6(v6Words)) {
    throw new OAuthError(`Invalid ${label} URL: private or loopback IPv6 address is not allowed.`);
  }

  return parsed;
}

export abstract class OAuthProvider implements Provider {
  abstract id: string;
  abstract name: string;
  type: 'oauth' = 'oauth';
  supportsPkce?: boolean;
  clientId: string;
  clientSecret: string;
  callbackUrl?: string;
  protected readonly timeoutMs: number;

  constructor(protected config: OAuthConfig) {
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret ?? '';
    this.callbackUrl = config.redirectUri ?? config.callbackUrl;

    const timeoutMs = config.timeoutMs ?? DEFAULT_OAUTH_TIMEOUT_MS;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new OAuthError('OAuth timeoutMs must be a positive finite number.');
    }
    this.timeoutMs = timeoutMs;
  }

  protected resolveRedirectUri(redirectUriOverride?: string): string {
    const uri = redirectUriOverride ?? this.config.redirectUri ?? this.config.callbackUrl;
    if (!uri) {
      throw new MissingConfigError(`${this.id}.redirectUri`);
    }
    return uri;
  }

  /**
   * Returns the authorization URL to redirect the user to.
   * @param state — CSRF state token; must be included in the URL and verified on callback
   * @param redirectUriOverride — fallback callback URI derived from incoming request origin
   * @param pkce — optional PKCE S256 challenge parameters
   */
  abstract getAuthorizationUrl(
    state: string,
    redirectUriOverride?: string,
    pkce?: PkceChallenge
  ): string;

  prepareAuthorizationUrl?(
    state: string,
    redirectUriOverride?: string,
    pkce?: PkceChallenge
  ): Promise<string>;

  abstract getTokens(
    code: string,
    redirectUriOverride?: string,
    codeVerifier?: string
  ): Promise<OAuthTokens>;
  abstract getUserProfile(accessToken: string): Promise<OAuthUserProfile>;
}
