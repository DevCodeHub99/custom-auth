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

// Re-export schema for use in consumer apps
export * from './schema';
import { eq, and, lt, gte, ne, desc, type SQL, type SQLWrapper } from 'drizzle-orm';

/**
 * Structural column marker compatible with Drizzle Pg/MySQL/SQLite columns
 * across both CJS and ESM builds, as well as lightweight test mocks.
 */
export type DrizzleColumn = { readonly name: string } | Record<string, unknown> | string | symbol;
export type DrizzleRow = Record<string, unknown>;

export interface DrizzleUsersTable {
  id: DrizzleColumn;
  email: DrizzleColumn;
}

export interface DrizzleSessionsTable {
  id: DrizzleColumn;
  userId: DrizzleColumn;
  expiresAt: DrizzleColumn;
}

export interface DrizzleVerificationTokensTable {
  token: DrizzleColumn;
  email: DrizzleColumn;
  type: DrizzleColumn;
  expiresAt: DrizzleColumn;
}

export interface DrizzleAuthenticatorsTable {
  credentialID: DrizzleColumn;
  userId: DrizzleColumn;
  counter: DrizzleColumn;
}

export type DrizzleTableLike =
  | DrizzleUsersTable
  | DrizzleSessionsTable
  | DrizzleVerificationTokensTable
  | DrizzleAuthenticatorsTable;

export interface DrizzleInsertQuery {
  values(value: Record<string, unknown>): DrizzleInsertReturningQuery;
}

export interface DrizzleInsertReturningQuery extends PromiseLike<unknown> {
  returning?(): PromiseLike<DrizzleRow[]>;
}

export interface DrizzleSelectResultQuery extends PromiseLike<DrizzleRow[]> {
  orderBy?(...columns: never[]): DrizzleSelectResultQuery;
  limit?(count: number): PromiseLike<DrizzleRow[]>;
}

export interface DrizzleSelectQuery {
  from(table: never): DrizzleWhereQuery;
}

export interface DrizzleUpdateQuery {
  set(values: Record<string, unknown>): DrizzleUpdateWhereQuery;
}

export interface DrizzleUpdateWhereQuery {
  where(condition: SQL | undefined): DrizzleUpdateReturningQuery;
}

export interface DrizzleUpdateReturningQuery extends PromiseLike<unknown> {
  returning?(): PromiseLike<DrizzleRow[]>;
}

export interface DrizzleDeleteResultQuery extends PromiseLike<unknown> {
  returning?(): PromiseLike<DrizzleRow[]>;
}

export interface DrizzleDeleteQuery {
  where(condition: SQL | undefined): DrizzleDeleteResultQuery;
}

export interface DrizzleWhereQuery extends PromiseLike<DrizzleRow[]> {
  where(condition: SQL | undefined): DrizzleSelectResultQuery;
  orderBy?(...columns: never[]): DrizzleWhereQuery;
  limit?(count: number): PromiseLike<DrizzleRow[]>;
}

export interface DrizzleDatabaseLike {
  insert(table: never): DrizzleInsertQuery;
  select(): DrizzleSelectQuery;
  update(table: never): DrizzleUpdateQuery;
  delete(table: never): DrizzleDeleteQuery;
}

export interface DrizzleConfig {
  db: DrizzleDatabaseLike;
  usersTable: DrizzleUsersTable;
  sessionsTable?: DrizzleSessionsTable;
  verificationTokensTable?: DrizzleVerificationTokensTable;
  authenticatorsTable?: DrizzleAuthenticatorsTable;
}

const DEFAULT_LIST_LIMIT = 100;
const MAX_LIST_LIMIT = 1000;

function coerceDate(val: unknown): Date {
  return val instanceof Date ? val : new Date(val as string | number);
}

function normalizeLimit(limit?: number): number | null {
  if (limit === undefined) return DEFAULT_LIST_LIMIT;
  if (typeof limit !== 'number' || !Number.isFinite(limit) || limit <= 0) {
    return null;
  }
  return Math.min(Math.floor(limit), MAX_LIST_LIMIT);
}

function extractDrizzleAffectedCount(result: unknown): number {
  if (result && typeof result === 'object') {
    const obj = result as Record<string, unknown>;
    for (const key of ['rowCount', 'changes', 'count', 'affectedRows', 'rowsAffected']) {
      const val = obj[key];
      if (typeof val === 'number' && Number.isFinite(val)) {
        return val;
      }
    }
  }
  if (Array.isArray(result)) {
    if (
      result.length > 0 &&
      typeof result[0] === 'object' &&
      result[0] !== null &&
      'affectedRows' in result[0]
    ) {
      const affected = (result[0] as { affectedRows?: unknown }).affectedRows;
      return typeof affected === 'number' && Number.isFinite(affected) ? affected : 0;
    }
    return result.length;
  }
  return 0;
}

export class DrizzleAdapter implements DatabaseAdapter {
  private db: DrizzleDatabaseLike;
  private usersTable: DrizzleUsersTable;
  private sessionsTable?: DrizzleSessionsTable;
  private verificationTokensTable?: DrizzleVerificationTokensTable;
  private authenticatorsTable?: DrizzleAuthenticatorsTable;

  readonly capabilities: {
    readonly sessions: boolean;
    readonly verificationTokens: boolean;
    readonly authenticators: boolean;
  };

  constructor(config: DrizzleConfig) {
    if (!config?.db) {
      throw new MissingAdapterError('DrizzleAdapter (db instance is required)');
    }
    if (!config?.usersTable) {
      throw new MissingAdapterError('DrizzleAdapter (usersTable is required)');
    }
    this.db = config.db;
    this.usersTable = config.usersTable;
    this.sessionsTable = config.sessionsTable;
    this.verificationTokensTable = config.verificationTokensTable;
    this.authenticatorsTable = config.authenticatorsTable;
    this.capabilities = {
      sessions: Boolean(config.sessionsTable),
      verificationTokens: Boolean(config.verificationTokensTable),
      authenticators: Boolean(config.authenticatorsTable),
    };
  }

  private normalizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

  private requireSessionsTable(method: string): DrizzleSessionsTable {
    if (!this.sessionsTable) {
      throw new MissingAdapterError(`${method} (sessionsTable not provided to DrizzleAdapter)`);
    }
    return this.sessionsTable;
  }

  private requireVerificationTokensTable(method: string): DrizzleVerificationTokensTable {
    if (!this.verificationTokensTable) {
      throw new MissingAdapterError(
        `${method} (verificationTokensTable not provided to DrizzleAdapter)`
      );
    }
    return this.verificationTokensTable;
  }

  private requireAuthenticatorsTable(method: string): DrizzleAuthenticatorsTable {
    if (!this.authenticatorsTable) {
      throw new MissingAdapterError(
        `${method} (authenticatorsTable not provided to DrizzleAdapter)`
      );
    }
    return this.authenticatorsTable;
  }

  private mapUser(row: DrizzleRow): User {
    return {
      ...row,
      id: String(row.id),
      email: String(row.email),
      name: (row.name as string | null | undefined) ?? undefined,
      role: (row.role as string | undefined) ?? 'user',
      passwordHash: (row.passwordHash as string | null | undefined) ?? undefined,
      emailVerified: (row.emailVerified as boolean | undefined) ?? false,
      mfaEnabled: (row.mfaEnabled as boolean | undefined) ?? false,
      mfaSecret: (row.mfaSecret as string | null | undefined) ?? undefined,
    };
  }

  private mapSession(row: DrizzleRow): Session {
    return {
      id: String(row.id),
      userId: String(row.userId),
      expiresAt: coerceDate(row.expiresAt),
    };
  }

  private mapVerificationToken(row: DrizzleRow): VerificationToken {
    return {
      token: String(row.token),
      email: String(row.email),
      type: row.type as VerificationToken['type'],
      expiresAt: coerceDate(row.expiresAt),
    };
  }

  private mapAuthenticator(row: DrizzleRow): Authenticator {
    return {
      credentialID: String(row.credentialID),
      credentialPublicKey: String(row.credentialPublicKey),
      counter: Number(row.counter),
      transports: (row.transports as string | null | undefined) ?? undefined,
      userId: String(row.userId),
      credentialDeviceType: String(row.credentialDeviceType),
      credentialBackedUp: Boolean(row.credentialBackedUp),
    };
  }

  private col(column: DrizzleColumn): SQLWrapper {
    return column as unknown as SQLWrapper;
  }

  private table(table: DrizzleTableLike): never {
    return table as unknown as never;
  }

  private orderExpr(expr: SQL): never {
    return expr as unknown as never;
  }

  private async executeDeleteCount(query: DrizzleDeleteResultQuery): Promise<number> {
    if (typeof query.returning === 'function') {
      const rows = await query.returning();
      return Array.isArray(rows) ? rows.length : extractDrizzleAffectedCount(rows);
    }
    const result = await query;
    return extractDrizzleAffectedCount(result);
  }

  async createUser(data: CreateUserInput): Promise<User> {
    const normalizedEmail = this.normalizeEmail(data.email);
    const insertQuery = this.db
      .insert(this.table(this.usersTable))
      .values({
        email: normalizedEmail,
        name: data.name,
        passwordHash: data.passwordHash,
        role: data.role ?? 'user',
        emailVerified: data.emailVerified ?? false,
      });

    let user: DrizzleRow | undefined;
    if (typeof insertQuery.returning === 'function') {
      [user] = await insertQuery.returning();
    } else {
      await insertQuery;
      [user] = await this.db
        .select()
        .from(this.table(this.usersTable))
        .where(eq(this.col(this.usersTable.email), normalizedEmail));
    }

    if (!user) throw new Error('DrizzleAdapter: failed to create user');
    return this.mapUser(user);
  }

  async getUserByEmail(email: string): Promise<User | null> {
    const [user] = await this.db
      .select()
      .from(this.table(this.usersTable))
      .where(eq(this.col(this.usersTable.email), this.normalizeEmail(email)));
    return user ? this.mapUser(user) : null;
  }

  async getUserById(id: string): Promise<User | null> {
    const [user] = await this.db
      .select()
      .from(this.table(this.usersTable))
      .where(eq(this.col(this.usersTable.id), id));
    return user ? this.mapUser(user) : null;
  }

  async updateUser(idOrEmail: string, data: UpdateUserInput): Promise<User> {
    const isEmailLookup = idOrEmail.includes('@');
    const lookupValue = isEmailLookup ? this.normalizeEmail(idOrEmail) : idOrEmail;
    const where = isEmailLookup
      ? eq(this.col(this.usersTable.email), lookupValue)
      : eq(this.col(this.usersTable.id), lookupValue);

    const updateValues: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(data)) {
      if (value === undefined) continue;
      if (key === 'email' && typeof value === 'string') {
        updateValues.email = this.normalizeEmail(value);
      } else {
        updateValues[key] = value;
      }
    }

    if (Object.keys(updateValues).length === 0) {
      const [existing] = await this.db
        .select()
        .from(this.table(this.usersTable))
        .where(where);
      if (!existing) throw new Error('User not found');
      return this.mapUser(existing);
    }

    const updateQuery = this.db
      .update(this.table(this.usersTable))
      .set(updateValues)
      .where(where);

    if (typeof updateQuery.returning === 'function') {
      const [user] = await updateQuery.returning();
      if (!user) throw new Error('User not found');
      return this.mapUser(user);
    }

    const [existing] = await this.db
      .select()
      .from(this.table(this.usersTable))
      .where(where);
    if (!existing) throw new Error('User not found');

    await updateQuery;
    const [updated] = await this.db
      .select()
      .from(this.table(this.usersTable))
      .where(eq(this.col(this.usersTable.id), String(existing.id)));
    if (!updated) throw new Error('User not found');
    return this.mapUser(updated);
  }

  async deleteUser(userId: string): Promise<void> {
    const existing = await this.getUserById(userId);
    if (!existing) return;

    if (this.verificationTokensTable) {
      await this.db
        .delete(this.table(this.verificationTokensTable))
        .where(
          eq(this.col(this.verificationTokensTable.email), this.normalizeEmail(existing.email))
        );
    }
    if (this.sessionsTable) {
      await this.db
        .delete(this.table(this.sessionsTable))
        .where(eq(this.col(this.sessionsTable.userId), userId));
    }
    if (this.authenticatorsTable) {
      await this.db
        .delete(this.table(this.authenticatorsTable))
        .where(eq(this.col(this.authenticatorsTable.userId), userId));
    }
    await this.db
      .delete(this.table(this.usersTable))
      .where(eq(this.col(this.usersTable.id), userId));
  }

  async createSession(userId: string, expiresAt: Date): Promise<Session> {
    const sessionsTable = this.requireSessionsTable('createSession');
    const insertQuery = this.db
      .insert(this.table(sessionsTable))
      .values({ userId, expiresAt });

    let session: DrizzleRow | undefined;
    if (typeof insertQuery.returning === 'function') {
      [session] = await insertQuery.returning();
    } else {
      await insertQuery;
      const baseQuery = this.db
        .select()
        .from(this.table(sessionsTable))
        .where(eq(this.col(sessionsTable.userId), userId));
      const ordered =
        typeof baseQuery.orderBy === 'function'
          ? baseQuery.orderBy(this.orderExpr(desc(this.col(sessionsTable.expiresAt))))
          : baseQuery;
      const rows = await ordered;
      session = rows[0];
    }

    if (!session) throw new Error('DrizzleAdapter: failed to create session');
    return this.mapSession(session);
  }

  async getSession(sessionId: string): Promise<Session | null> {
    const sessionsTable = this.requireSessionsTable('getSession');
    const [session] = await this.db
      .select()
      .from(this.table(sessionsTable))
      .where(eq(this.col(sessionsTable.id), sessionId));
    return session ? this.mapSession(session) : null;
  }

  async listSessionsByUserId(
    userId: string,
    options?: { limit?: number }
  ): Promise<Session[]> {
    const sessionsTable = this.requireSessionsTable('listSessionsByUserId');
    const limit = normalizeLimit(options?.limit);
    if (limit === null) return [];

    const now = new Date();
    const baseQuery = this.db
      .select()
      .from(this.table(sessionsTable))
      .where(
        and(
          eq(this.col(sessionsTable.userId), userId),
          gte(this.col(sessionsTable.expiresAt), now)
        )
      );
    const orderedQuery =
      typeof baseQuery.orderBy === 'function'
        ? baseQuery.orderBy(this.orderExpr(desc(this.col(sessionsTable.expiresAt))))
        : baseQuery;
    const rows =
      typeof orderedQuery.limit === 'function'
        ? await orderedQuery.limit(limit)
        : (await orderedQuery).slice(0, limit);

    return rows.map((row) => this.mapSession(row));
  }

  async deleteSession(sessionId: string): Promise<void> {
    const sessionsTable = this.requireSessionsTable('deleteSession');
    await this.db
      .delete(this.table(sessionsTable))
      .where(eq(this.col(sessionsTable.id), sessionId));
  }

  async deleteSessionByIdAndUserId(sessionId: string, userId: string): Promise<boolean> {
    const sessionsTable = this.requireSessionsTable('deleteSessionByIdAndUserId');
    const query = this.db
      .delete(this.table(sessionsTable))
      .where(
        and(
          eq(this.col(sessionsTable.id), sessionId),
          eq(this.col(sessionsTable.userId), userId)
        )
      );
    return (await this.executeDeleteCount(query)) > 0;
  }

  async deleteSessionsByUserId(userId: string): Promise<void> {
    const sessionsTable = this.requireSessionsTable('deleteSessionsByUserId');
    await this.db
      .delete(this.table(sessionsTable))
      .where(eq(this.col(sessionsTable.userId), userId));
  }

  async deleteOtherSessionsByUserId(userId: string, keepSessionId?: string): Promise<number> {
    const sessionsTable = this.requireSessionsTable('deleteOtherSessionsByUserId');
    const condition = keepSessionId
      ? and(
          eq(this.col(sessionsTable.userId), userId),
          ne(this.col(sessionsTable.id), keepSessionId)
        )
      : eq(this.col(sessionsTable.userId), userId);
    const query = this.db.delete(this.table(sessionsTable)).where(condition);
    return this.executeDeleteCount(query);
  }

  async deleteExpiredSessions(now: Date = new Date()): Promise<number> {
    const sessionsTable = this.requireSessionsTable('deleteExpiredSessions');
    const result = await this.db
      .delete(this.table(sessionsTable))
      .where(lt(this.col(sessionsTable.expiresAt), now));
    return extractDrizzleAffectedCount(result);
  }

  async createVerificationToken(data: VerificationToken): Promise<void> {
    const verificationTokensTable = this.requireVerificationTokensTable('createVerificationToken');
    await this.db.insert(this.table(verificationTokensTable)).values({
      ...data,
      email: this.normalizeEmail(data.email),
    });
  }

  async getVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<VerificationToken | null> {
    const verificationTokensTable = this.requireVerificationTokensTable('getVerificationToken');
    const [record] = await this.db
      .select()
      .from(this.table(verificationTokensTable))
      .where(
        and(
          eq(this.col(verificationTokensTable.token), token),
          eq(this.col(verificationTokensTable.type), type)
        )
      );
    return record ? this.mapVerificationToken(record) : null;
  }

  async deleteVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<void> {
    const verificationTokensTable = this.requireVerificationTokensTable('deleteVerificationToken');
    await this.db
      .delete(this.table(verificationTokensTable))
      .where(
        and(
          eq(this.col(verificationTokensTable.token), token),
          eq(this.col(verificationTokensTable.type), type)
        )
      );
  }

  async deleteExpiredVerificationTokens(now: Date = new Date()): Promise<number> {
    const verificationTokensTable = this.requireVerificationTokensTable(
      'deleteExpiredVerificationTokens'
    );
    const result = await this.db
      .delete(this.table(verificationTokensTable))
      .where(lt(this.col(verificationTokensTable.expiresAt), now));
    return extractDrizzleAffectedCount(result);
  }

  async createAuthenticator(data: Authenticator): Promise<void> {
    const authenticatorsTable = this.requireAuthenticatorsTable('createAuthenticator');
    if (typeof data.credentialID !== 'string' || data.credentialID.length === 0) {
      throw new Error('DrizzleAdapter: credentialID must be a non-empty string');
    }
    await this.db
      .insert(this.table(authenticatorsTable))
      .values(data as unknown as Record<string, unknown>);
  }

  async getAuthenticatorById(credentialID: string): Promise<Authenticator | null> {
    const authenticatorsTable = this.requireAuthenticatorsTable('getAuthenticatorById');
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return null;
    }
    const [record] = await this.db
      .select()
      .from(this.table(authenticatorsTable))
      .where(eq(this.col(authenticatorsTable.credentialID), credentialID));
    return record ? this.mapAuthenticator(record) : null;
  }

  async listAuthenticatorsByUserId(
    userId: string,
    options?: { limit?: number }
  ): Promise<Authenticator[]> {
    const authenticatorsTable = this.requireAuthenticatorsTable('listAuthenticatorsByUserId');
    const limit = normalizeLimit(options?.limit);
    if (limit === null) return [];

    const baseQuery = this.db
      .select()
      .from(this.table(authenticatorsTable))
      .where(eq(this.col(authenticatorsTable.userId), userId));
    const rows =
      typeof baseQuery.limit === 'function'
        ? await baseQuery.limit(limit)
        : (await baseQuery).slice(0, limit);
    return rows.map((record) => this.mapAuthenticator(record));
  }

  async updateAuthenticatorCounter(credentialID: string, counter: number): Promise<void> {
    const authenticatorsTable = this.requireAuthenticatorsTable('updateAuthenticatorCounter');
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return;
    }
    await this.db
      .update(this.table(authenticatorsTable))
      .set({ counter })
      .where(
        and(
          eq(this.col(authenticatorsTable.credentialID), credentialID),
          lt(this.col(authenticatorsTable.counter), counter)
        )
      );
  }

  async deleteAuthenticator(credentialID: string, userId?: string): Promise<boolean> {
    const authenticatorsTable = this.requireAuthenticatorsTable('deleteAuthenticator');
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return false;
    }
    const condition = userId
      ? and(
          eq(this.col(authenticatorsTable.credentialID), credentialID),
          eq(this.col(authenticatorsTable.userId), userId)
        )
      : eq(this.col(authenticatorsTable.credentialID), credentialID);
    const query = this.db.delete(this.table(authenticatorsTable)).where(condition);
    return (await this.executeDeleteCount(query)) > 0;
  }
}
