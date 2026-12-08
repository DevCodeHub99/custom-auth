import {
  DatabaseAdapter,
  User,
  Session,
  VerificationToken,
  CreateUserInput,
  UpdateUserInput,
  Authenticator,
  MissingAdapterError,
} from '@custom-auth/core';

export interface PrismaUserRecord {
  id: string;
  email: string;
  name?: string | null;
  passwordHash?: string | null;
  role?: string;
  emailVerified?: boolean;
  mfaEnabled?: boolean;
  mfaSecret?: string | null;
}

export interface PrismaSessionRecord {
  id: string;
  userId: string;
  expiresAt: Date;
}

export interface PrismaVerificationTokenRecord {
  token: string;
  email: string;
  type: string;
  expiresAt: Date;
}

export interface PrismaAuthenticatorRecord {
  credentialID: string;
  credentialPublicKey: string;
  counter: number;
  transports?: string | null;
  userId: string;
  credentialDeviceType: string;
  credentialBackedUp: boolean;
}

export interface PrismaUserDelegate {
  create(args: {
    data: {
      email: string;
      name?: string | null;
      passwordHash?: string | null;
      role?: string;
      emailVerified?: boolean;
    };
  }): PromiseLike<PrismaUserRecord>;
  findUnique(args: { where: { email: string } | { id: string } }): PromiseLike<PrismaUserRecord | null>;
  update(args: {
    where: { email: string } | { id: string };
    data: UpdateUserInput;
  }): PromiseLike<PrismaUserRecord>;
  delete?(args: { where: { email: string } | { id: string } }): PromiseLike<unknown>;
}

export interface PrismaSessionDelegate {
  create(args: { data: { userId: string; expiresAt: Date } }): PromiseLike<PrismaSessionRecord>;
  findUnique(args: { where: { id: string } }): PromiseLike<PrismaSessionRecord | null>;
  findMany?(args: {
    where: { userId: string; expiresAt?: { gte: Date } };
    orderBy?: { expiresAt: 'asc' | 'desc' };
    take?: number;
  }): PromiseLike<PrismaSessionRecord[]>;
  deleteMany(args: {
    where:
      | { id: string }
      | { userId: string }
      | { id: string; userId: string }
      | { userId: string; NOT: { id: string } }
      | { expiresAt: { lt: Date } };
  }): PromiseLike<unknown>;
}

export interface PrismaVerificationTokenDelegate {
  create(args: { data: VerificationToken }): PromiseLike<unknown>;
  findFirst(args: {
    where: { token: string; type: VerificationToken['type'] };
  }): PromiseLike<PrismaVerificationTokenRecord | null>;
  deleteMany(args: {
    where: {
      token?: string;
      type?: VerificationToken['type'] | string;
      email?: string;
      expiresAt?: { lt: Date };
    };
  }): PromiseLike<unknown>;
}

export interface PrismaAuthenticatorDelegate {
  create(args: { data: Authenticator }): PromiseLike<unknown>;
  findUnique(args: {
    where: { credentialID: string };
  }): PromiseLike<PrismaAuthenticatorRecord | null>;
  findMany(args: {
    where: { userId: string };
    take?: number;
  }): PromiseLike<PrismaAuthenticatorRecord[]>;
  updateMany(args: {
    where: { credentialID: string; counter: { lt: number } };
    data: { counter: number };
  }): PromiseLike<unknown>;
  deleteMany?(args: {
    where: { credentialID?: string; userId?: string };
  }): PromiseLike<unknown>;
}

const DEFAULT_LIST_LIMIT = 100;
const MAX_LIST_LIMIT = 1000;

function coerceDate(value: Date | string | number): Date {
  return value instanceof Date ? value : new Date(value);
}

function normalizeLimit(limit?: number): number | null {
  if (limit === undefined) return DEFAULT_LIST_LIMIT;
  if (typeof limit !== 'number' || !Number.isFinite(limit) || limit <= 0) {
    return null;
  }
  return Math.min(Math.floor(limit), MAX_LIST_LIMIT);
}

function extractBatchCount(result: unknown): number {
  if (result && typeof result === 'object' && 'count' in result) {
    const count = (result as { count?: unknown }).count;
    return typeof count === 'number' && Number.isFinite(count) ? count : 0;
  }
  return 0;
}

function isPrismaNotFoundError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: unknown }).code === 'P2025'
  );
}

/**
 * Structural interface matching any generated `PrismaClient` (and lightweight mocks)
 * without requiring `prisma generate` prior to building `@custom-auth/prisma`.
 */
export interface PrismaClientLike {
  user: PrismaUserDelegate;
  session: PrismaSessionDelegate;
  verificationToken: PrismaVerificationTokenDelegate;
  authenticator?: PrismaAuthenticatorDelegate;
}

export class PrismaAdapter implements DatabaseAdapter {
  constructor(private prisma: PrismaClientLike) {
    if (!prisma) {
      throw new Error('PrismaAdapter: prisma client instance is required.');
    }
  }

  private normalizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

  private mapUser(record: PrismaUserRecord): User {
    return {
      ...record,
      id: record.id,
      email: record.email,
      name: record.name ?? undefined,
      role: record.role ?? 'user',
      passwordHash: record.passwordHash ?? undefined,
      emailVerified: record.emailVerified ?? false,
      mfaEnabled: record.mfaEnabled ?? false,
      mfaSecret: record.mfaSecret ?? undefined,
    };
  }

  private mapSession(record: PrismaSessionRecord): Session {
    return {
      id: record.id,
      userId: record.userId,
      expiresAt: coerceDate(record.expiresAt as Date | string | number),
    };
  }

  private mapVerificationToken(record: PrismaVerificationTokenRecord): VerificationToken {
    return {
      token: record.token,
      email: record.email,
      type: record.type as VerificationToken['type'],
      expiresAt: coerceDate(record.expiresAt as Date | string | number),
    };
  }

  private mapAuthenticator(record: PrismaAuthenticatorRecord): Authenticator {
    return {
      credentialID: record.credentialID,
      credentialPublicKey: record.credentialPublicKey,
      counter: record.counter,
      transports: record.transports ?? undefined,
      userId: record.userId,
      credentialDeviceType: record.credentialDeviceType,
      credentialBackedUp: record.credentialBackedUp,
    };
  }

  private requireAuthenticatorDelegate(method: string): PrismaAuthenticatorDelegate {
    if (!this.prisma.authenticator) {
      throw new MissingAdapterError(
        `${method} (PrismaClient is missing the authenticator model delegate)`
      );
    }
    return this.prisma.authenticator;
  }

  async createUser(data: CreateUserInput): Promise<User> {
    const user = await this.prisma.user.create({
      data: {
        email: this.normalizeEmail(data.email),
        name: data.name,
        passwordHash: data.passwordHash,
        role: data.role ?? 'user',
        emailVerified: data.emailVerified ?? false,
      },
    });
    return this.mapUser(user);
  }

  async getUserByEmail(email: string): Promise<User | null> {
    const user = await this.prisma.user.findUnique({
      where: { email: this.normalizeEmail(email) },
    });
    return user ? this.mapUser(user) : null;
  }

  async getUserById(id: string): Promise<User | null> {
    const user = await this.prisma.user.findUnique({ where: { id } });
    return user ? this.mapUser(user) : null;
  }

  async updateUser(idOrEmail: string, data: UpdateUserInput): Promise<User> {
    const where = idOrEmail.includes('@')
      ? { email: this.normalizeEmail(idOrEmail) }
      : { id: idOrEmail };

    const updateData: UpdateUserInput = {};
    for (const [key, value] of Object.entries(data)) {
      if (value === undefined) continue;
      if (key === 'email' && typeof value === 'string') {
        updateData.email = this.normalizeEmail(value);
      } else {
        (updateData as Record<string, unknown>)[key] = value;
      }
    }

    if (Object.keys(updateData).length === 0) {
      const existing = await this.prisma.user.findUnique({ where });
      if (!existing) throw new Error('User not found');
      return this.mapUser(existing);
    }

    try {
      const user = await this.prisma.user.update({ where, data: updateData });
      return this.mapUser(user);
    } catch (err) {
      if (isPrismaNotFoundError(err)) {
        throw new Error('User not found');
      }
      throw err;
    }
  }

  async deleteUser(userId: string): Promise<void> {
    if (typeof this.prisma.user.delete !== 'function') {
      throw new MissingAdapterError(
        'deleteUser (PrismaClient user.delete is not available)'
      );
    }

    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (user) {
      await this.prisma.verificationToken.deleteMany({
        where: { email: this.normalizeEmail(user.email) },
      });
    }
    await this.prisma.session.deleteMany({ where: { userId } });
    if (this.prisma.authenticator && typeof this.prisma.authenticator.deleteMany === 'function') {
      await this.prisma.authenticator.deleteMany({ where: { userId } });
    }
    if (!user) return;

    try {
      await this.prisma.user.delete({ where: { id: userId } });
    } catch (err) {
      if (!isPrismaNotFoundError(err)) {
        throw err;
      }
    }
  }

  async createSession(userId: string, expiresAt: Date): Promise<Session> {
    const session = await this.prisma.session.create({ data: { userId, expiresAt } });
    return this.mapSession(session);
  }

  async getSession(sessionId: string): Promise<Session | null> {
    const session = await this.prisma.session.findUnique({ where: { id: sessionId } });
    return session ? this.mapSession(session) : null;
  }

  async listSessionsByUserId(
    userId: string,
    options?: { limit?: number }
  ): Promise<Session[]> {
    if (typeof this.prisma.session.findMany !== 'function') {
      throw new MissingAdapterError(
        'listSessionsByUserId (PrismaClient session.findMany is not available)'
      );
    }
    const take = normalizeLimit(options?.limit);
    if (take === null) return [];

    const records = await this.prisma.session.findMany({
      where: { userId, expiresAt: { gte: new Date() } },
      orderBy: { expiresAt: 'desc' },
      take,
    });
    return records.map((record) => this.mapSession(record));
  }

  async deleteSession(sessionId: string): Promise<void> {
    await this.prisma.session.deleteMany({ where: { id: sessionId } });
  }

  async deleteSessionByIdAndUserId(sessionId: string, userId: string): Promise<boolean> {
    const result = await this.prisma.session.deleteMany({
      where: { id: sessionId, userId },
    });
    return extractBatchCount(result) > 0;
  }

  async deleteSessionsByUserId(userId: string): Promise<void> {
    await this.prisma.session.deleteMany({ where: { userId } });
  }

  async deleteOtherSessionsByUserId(userId: string, keepSessionId?: string): Promise<number> {
    const result = await this.prisma.session.deleteMany({
      where: keepSessionId
        ? { userId, NOT: { id: keepSessionId } }
        : { userId },
    });
    return extractBatchCount(result);
  }

  async deleteExpiredSessions(now: Date = new Date()): Promise<number> {
    const result = await this.prisma.session.deleteMany({
      where: { expiresAt: { lt: now } },
    });
    return extractBatchCount(result);
  }

  async createVerificationToken(data: VerificationToken): Promise<void> {
    await this.prisma.verificationToken.create({
      data: {
        ...data,
        email: this.normalizeEmail(data.email),
      },
    });
  }

  async getVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<VerificationToken | null> {
    const record = await this.prisma.verificationToken.findFirst({
      where: { token, type },
    });
    return record ? this.mapVerificationToken(record) : null;
  }

  async deleteVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<void> {
    await this.prisma.verificationToken.deleteMany({
      where: { token, type },
    });
  }

  async deleteExpiredVerificationTokens(now: Date = new Date()): Promise<number> {
    const result = await this.prisma.verificationToken.deleteMany({
      where: { expiresAt: { lt: now } },
    });
    return extractBatchCount(result);
  }

  async createAuthenticator(data: Authenticator): Promise<void> {
    const authenticator = this.requireAuthenticatorDelegate('createAuthenticator');
    if (typeof data.credentialID !== 'string' || data.credentialID.length === 0) {
      throw new Error('PrismaAdapter: credentialID must be a non-empty string');
    }
    await authenticator.create({ data });
  }

  async getAuthenticatorById(credentialID: string): Promise<Authenticator | null> {
    const authenticator = this.requireAuthenticatorDelegate('getAuthenticatorById');
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return null;
    }
    const record = await authenticator.findUnique({
      where: { credentialID },
    });
    return record ? this.mapAuthenticator(record) : null;
  }

  async listAuthenticatorsByUserId(
    userId: string,
    options?: { limit?: number }
  ): Promise<Authenticator[]> {
    const authenticator = this.requireAuthenticatorDelegate('listAuthenticatorsByUserId');
    const take = normalizeLimit(options?.limit);
    if (take === null) return [];

    const records = await authenticator.findMany({
      where: { userId },
      take,
    });
    return records.map((record) => this.mapAuthenticator(record));
  }

  async updateAuthenticatorCounter(credentialID: string, counter: number): Promise<void> {
    const authenticator = this.requireAuthenticatorDelegate('updateAuthenticatorCounter');
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return;
    }
    await authenticator.updateMany({
      where: { credentialID, counter: { lt: counter } },
      data: { counter },
    });
  }

  async deleteAuthenticator(credentialID: string, userId?: string): Promise<boolean> {
    const authenticator = this.requireAuthenticatorDelegate('deleteAuthenticator');
    if (typeof authenticator.deleteMany !== 'function') {
      throw new MissingAdapterError(
        'deleteAuthenticator (PrismaClient authenticator.deleteMany is not available)'
      );
    }
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return false;
    }
    const result = await authenticator.deleteMany({
      where: userId ? { credentialID, userId } : { credentialID },
    });
    return extractBatchCount(result) > 0;
  }
}
