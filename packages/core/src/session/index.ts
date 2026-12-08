import { SignJWT, jwtVerify, type JWTPayload } from 'jose';
import { resolveAuthConfig } from '../config';
import { AuthConfig, ResolvedAuthConfig, Session, User } from '../interfaces';
import { generateToken } from '../utils/crypto';

export const DEFAULT_SESSION_EXPIRES_IN_SECONDS = 7 * 24 * 60 * 60; // 7 days

const RESERVED_JWT_CLAIMS = new Set(['sub', 'jti', 'iat', 'exp']);

export class SessionManager {
  private config: ResolvedAuthConfig;
  private secret: Uint8Array;
  private expiresIn: string | number;

  constructor(config: AuthConfig) {
    this.config = resolveAuthConfig(config);
    this.secret = new TextEncoder().encode(this.config.secret);
    this.expiresIn = this.config.session?.expiresIn ?? '7d';
  }

  /**
   * Creates a signed JWT for the user AND, if the adapter supports it,
   * persists a DB session row. Returns both the signed token and its
   * resolved expiration timestamp.
   */
  async createSessionToken(user: User): Promise<{ token: string; expiresAt: Date }> {
    const rawExpiresAt = resolveExpiresAt(this.expiresIn);
    const expSeconds = Math.floor(rawExpiresAt.getTime() / 1000);
    let expiresAt = new Date(expSeconds * 1000);

    // Persist DB session when the adapter supports it
    let jti: string;
    if (this.config.adapter?.createSession) {
      const session = await this.config.adapter.createSession(user.id, expiresAt);
      jti = session.id;
      if (session.expiresAt instanceof Date) {
        expiresAt = session.expiresAt;
      }
    } else {
      // Fallback: random jti (revocation won't work without an adapter)
      jti = generateToken(16);
    }

    const payload: JWTPayload = {};
    for (const plugin of this.config.plugins) {
      if (typeof plugin.extendSessionClaims === 'function') {
        const extraClaims = await plugin.extendSessionClaims(user);
        if (extraClaims && typeof extraClaims === 'object') {
          for (const [key, value] of Object.entries(extraClaims)) {
            if (!RESERVED_JWT_CLAIMS.has(key)) {
              payload[key] = value;
            }
          }
        }
      }
    }

    payload.sub = user.id;
    payload.email = user.email;
    payload.role = user.role;
    if (typeof user.name === 'string') {
      payload.name = user.name;
    }
    payload.jti = jti;

    const token = await new SignJWT(payload)
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuedAt()
      .setExpirationTime(Math.floor(expiresAt.getTime() / 1000))
      .sign(this.secret);

    return { token, expiresAt };
  }

  /**
   * Creates a signed JWT for the user AND, if the adapter supports it,
   * persists a DB session row. The DB session's id is stored as `jti`
   * so that logout / revocation actually works.
   */
  async createToken(user: User): Promise<string> {
    const { token } = await this.createSessionToken(user);
    return token;
  }

  /**
   * Verifies a session JWT (catching JWT signature/expiry errors only) and validates
   * the backing DB session when `adapter.getSession` is configured. Database errors
   * propagate so transient DB outages do not look like logged-out sessions.
   */
  async verifySessionToken(
    token: string
  ): Promise<{ payload: JWTPayload; session: Session | null } | null> {
    let payload: JWTPayload;
    try {
      const verified = await jwtVerify(token, this.secret, {
        algorithms: ['HS256'],
      });
      payload = verified.payload;
    } catch {
      return null;
    }

    if (payload.jti && this.config.adapter?.getSession) {
      const session = await this.config.adapter.getSession(payload.jti);
      if (!session) {
        return null;
      }
      const expiresAt =
        session.expiresAt instanceof Date ? session.expiresAt : new Date(session.expiresAt);
      if (expiresAt < new Date()) {
        return null;
      }
      return { payload, session };
    }

    return { payload, session: null };
  }

  async verifyToken(token: string): Promise<JWTPayload | null> {
    const verified = await this.verifySessionToken(token);
    return verified ? verified.payload : null;
  }
}

// ── helpers ───────────────────────────────────────────────────────────────

/**
 * Parse a session expiresIn duration ("7d", "1h", "30m", or seconds as number)
 * into whole seconds. Defaults to 7 days (604800s) when omitted or unrecognized.
 */
export function parseExpiresInSeconds(expiresIn?: string | number): number {
  if (expiresIn === undefined || expiresIn === null) {
    return DEFAULT_SESSION_EXPIRES_IN_SECONDS;
  }
  if (typeof expiresIn === 'number') {
    return Number.isFinite(expiresIn) && expiresIn > 0
      ? Math.floor(expiresIn)
      : DEFAULT_SESSION_EXPIRES_IN_SECONDS;
  }
  const trimmed = String(expiresIn).trim();
  if (/^\d+$/.test(trimmed)) {
    const secs = parseInt(trimmed, 10);
    return secs > 0 ? secs : DEFAULT_SESSION_EXPIRES_IN_SECONDS;
  }
  const match = trimmed.match(/^(\d+)(s|m|h|d|w)$/i);
  if (!match) {
    return DEFAULT_SESSION_EXPIRES_IN_SECONDS;
  }

  const amount = parseInt(match[1], 10);
  const unit = match[2].toLowerCase();
  const multipliers: Record<string, number> = {
    s: 1,
    m: 60,
    h: 3_600,
    d: 86_400,
    w: 604_800,
  };
  return amount > 0 ? amount * multipliers[unit] : DEFAULT_SESSION_EXPIRES_IN_SECONDS;
}

/**
 * Convert jose-style expiresIn (e.g. "7d", "1h", or seconds as number)
 * to a concrete Date — needed to store in the DB session row.
 */
export function resolveExpiresAt(expiresIn?: string | number): Date {
  return new Date(Date.now() + parseExpiresInSeconds(expiresIn) * 1000);
}
