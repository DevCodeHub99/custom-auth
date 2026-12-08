import {
  Authenticator,
  CreateUserInput,
  DatabaseAdapter,
  Session,
  UpdateUserInput,
  User,
  VerificationToken,
} from '../interfaces';
import { generateToken } from '../utils/crypto';

export interface MemoryAdapterOptions {
  /**
   * Logs a warning when instantiated with `NODE_ENV === 'production'`.
   * Defaults to `true`.
   */
  warnInProduction?: boolean;
  /**
   * Explicitly allows usage in `createProductionAuth()` despite non-persistence.
   * Defaults to `false`.
   */
  allowInProduction?: boolean;
}

/**
 * Zero-config in-memory `DatabaseAdapter` for local development and testing.
 * Do not use in production — data is non-persistent and single-process only.
 */
export class MemoryAdapter implements DatabaseAdapter {
  readonly allowInProduction: boolean;
  private usersById = new Map<string, User>();
  private userIdsByEmail = new Map<string, string>();
  private sessions = new Map<string, Session>();
  private verificationTokens = new Map<string, VerificationToken>();
  private authenticators = new Map<string, Authenticator>();

  constructor(options: MemoryAdapterOptions = {}) {
    this.allowInProduction = options.allowInProduction === true;
    const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
    if (isProd && options.warnInProduction !== false) {
      console.warn(
        '[custom-auth] WARNING: MemoryAdapter is intended for local development and testing only. ' +
          'Configure a persistent DatabaseAdapter (Prisma, Drizzle, or Mongoose) in production.'
      );
    }
  }

  private normalizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

  private tokenKey(token: string, type: VerificationToken['type']): string {
    return `${type}::${token}`;
  }

  async createUser(data: CreateUserInput): Promise<User> {
    const email = this.normalizeEmail(data.email);
    if (this.userIdsByEmail.has(email)) {
      throw new Error(`User already exists with email: ${email}`);
    }

    const id = generateToken(12);
    const user: User = {
      id,
      email,
      name: data.name,
      passwordHash: data.passwordHash,
      role: data.role ?? 'user',
      emailVerified: data.emailVerified ?? false,
      mfaEnabled: false,
    };

    this.usersById.set(id, user);
    this.userIdsByEmail.set(email, id);
    return { ...user };
  }

  async getUserByEmail(email: string): Promise<User | null> {
    const id = this.userIdsByEmail.get(this.normalizeEmail(email));
    if (!id) return null;
    const user = this.usersById.get(id);
    return user ? { ...user } : null;
  }

  async getUserById(id: string): Promise<User | null> {
    const user = this.usersById.get(id);
    return user ? { ...user } : null;
  }

  async updateUser(idOrEmail: string, data: UpdateUserInput): Promise<User> {
    const existingId = idOrEmail.includes('@')
      ? this.userIdsByEmail.get(this.normalizeEmail(idOrEmail))
      : idOrEmail;

    if (!existingId) {
      throw new Error('User not found');
    }

    const existing = this.usersById.get(existingId);
    if (!existing) {
      throw new Error('User not found');
    }

    const updated: User = { ...existing };

    if (data.name !== undefined) updated.name = data.name;
    if (data.passwordHash === null) {
      delete updated.passwordHash;
    } else if (data.passwordHash !== undefined) {
      updated.passwordHash = data.passwordHash;
    }
    if (data.role !== undefined) updated.role = data.role;
    if (data.emailVerified !== undefined) updated.emailVerified = data.emailVerified;
    if (data.mfaEnabled !== undefined) updated.mfaEnabled = data.mfaEnabled;

    if (data.mfaSecret === null) {
      delete updated.mfaSecret;
    } else if (data.mfaSecret !== undefined) {
      updated.mfaSecret = data.mfaSecret;
    }

    if (data.email !== undefined) {
      const nextEmail = this.normalizeEmail(data.email);
      if (nextEmail !== existing.email) {
        const conflict = this.userIdsByEmail.get(nextEmail);
        if (conflict && conflict !== existing.id) {
          throw new Error(`Email already in use: ${nextEmail}`);
        }
        this.userIdsByEmail.delete(existing.email);
        this.userIdsByEmail.set(nextEmail, existing.id);
        updated.email = nextEmail;
      }
    }

    this.usersById.set(existing.id, updated);
    return { ...updated };
  }

  async createSession(userId: string, expiresAt: Date): Promise<Session> {
    if (this.sessions.size >= 500) {
      await this.deleteExpiredSessions();
    }
    const session: Session = {
      id: generateToken(16),
      userId,
      expiresAt: new Date(expiresAt.getTime()),
    };
    this.sessions.set(session.id, session);
    return { ...session, expiresAt: new Date(session.expiresAt.getTime()) };
  }

  async getSession(sessionId: string): Promise<Session | null> {
    const session = this.sessions.get(sessionId);
    if (!session) return null;
    return { ...session, expiresAt: new Date(session.expiresAt.getTime()) };
  }

  async deleteSession(sessionId: string): Promise<void> {
    this.sessions.delete(sessionId);
  }

  async deleteSessionsByUserId(userId: string): Promise<void> {
    for (const [id, session] of this.sessions.entries()) {
      if (session.userId === userId) {
        this.sessions.delete(id);
      }
    }
  }

  async deleteSessionByIdAndUserId(sessionId: string, userId: string): Promise<boolean> {
    const existing = this.sessions.get(sessionId);
    if (!existing || existing.userId !== userId) {
      return false;
    }
    this.sessions.delete(sessionId);
    return true;
  }

  async deleteOtherSessionsByUserId(userId: string, keepSessionId?: string): Promise<number> {
    let count = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (session.userId === userId && id !== keepSessionId) {
        this.sessions.delete(id);
        count++;
      }
    }
    return count;
  }

  async listSessionsByUserId(userId: string, options?: { limit?: number }): Promise<Session[]> {
    const now = new Date();
    const limit =
      typeof options?.limit === 'number' && Number.isFinite(options.limit) && options.limit > 0
        ? Math.floor(options.limit)
        : undefined;
    const result: Session[] = [];
    for (const [id, session] of this.sessions.entries()) {
      if (session.expiresAt < now) {
        this.sessions.delete(id);
        continue;
      }
      if (session.userId === userId) {
        result.push({ ...session, expiresAt: new Date(session.expiresAt.getTime()) });
        if (limit !== undefined && result.length >= limit) {
          break;
        }
      }
    }
    return result;
  }

  async deleteExpiredSessions(now = new Date()): Promise<number> {
    let count = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (session.expiresAt < now) {
        this.sessions.delete(id);
        count++;
      }
    }
    return count;
  }

  async createVerificationToken(data: VerificationToken): Promise<void> {
    if (this.verificationTokens.size >= 500) {
      await this.deleteExpiredVerificationTokens();
    }
    const key = this.tokenKey(data.token, data.type);
    this.verificationTokens.set(key, {
      token: data.token,
      email: this.normalizeEmail(data.email),
      type: data.type,
      expiresAt: new Date(data.expiresAt.getTime()),
    });
  }

  async getVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<VerificationToken | null> {
    const record = this.verificationTokens.get(this.tokenKey(token, type));
    if (!record) return null;
    return {
      ...record,
      expiresAt: new Date(record.expiresAt.getTime()),
    };
  }

  async deleteVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<void> {
    this.verificationTokens.delete(this.tokenKey(token, type));
  }

  async deleteExpiredVerificationTokens(now = new Date()): Promise<number> {
    let count = 0;
    for (const [key, record] of this.verificationTokens.entries()) {
      if (record.expiresAt < now) {
        this.verificationTokens.delete(key);
        count++;
      }
    }
    return count;
  }

  async createAuthenticator(data: Authenticator): Promise<void> {
    this.authenticators.set(data.credentialID, { ...data });
  }

  async getAuthenticatorById(credentialID: string): Promise<Authenticator | null> {
    const auth = this.authenticators.get(credentialID);
    return auth ? { ...auth } : null;
  }

  async listAuthenticatorsByUserId(
    userId: string,
    options?: { limit?: number }
  ): Promise<Authenticator[]> {
    const limit =
      typeof options?.limit === 'number' && Number.isFinite(options.limit) && options.limit > 0
        ? Math.floor(options.limit)
        : undefined;
    const result: Authenticator[] = [];
    for (const auth of this.authenticators.values()) {
      if (auth.userId === userId) {
        result.push({ ...auth });
        if (limit !== undefined && result.length >= limit) {
          break;
        }
      }
    }
    return result;
  }

  async updateAuthenticatorCounter(credentialID: string, counter: number): Promise<void> {
    const existing = this.authenticators.get(credentialID);
    if (existing && existing.counter < counter) {
      existing.counter = counter;
    }
  }

  async deleteAuthenticator(credentialID: string, userId?: string): Promise<boolean> {
    const existing = this.authenticators.get(credentialID);
    if (!existing) return false;
    if (userId !== undefined && existing.userId !== userId) {
      return false;
    }
    this.authenticators.delete(credentialID);
    return true;
  }

  async deleteUser(userId: string): Promise<void> {
    const user = this.usersById.get(userId);
    if (user) {
      const normalizedEmail = this.normalizeEmail(user.email);
      this.userIdsByEmail.delete(normalizedEmail);
      this.usersById.delete(userId);
      for (const [key, record] of this.verificationTokens.entries()) {
        if (this.normalizeEmail(record.email) === normalizedEmail) {
          this.verificationTokens.delete(key);
        }
      }
    }
    await this.deleteSessionsByUserId(userId);
    for (const [credId, auth] of this.authenticators.entries()) {
      if (auth.userId === userId) {
        this.authenticators.delete(credId);
      }
    }
  }

  /** Clears all in-memory records (useful between tests). */
  clear(): void {
    this.usersById.clear();
    this.userIdsByEmail.clear();
    this.sessions.clear();
    this.verificationTokens.clear();
    this.authenticators.clear();
  }
}
