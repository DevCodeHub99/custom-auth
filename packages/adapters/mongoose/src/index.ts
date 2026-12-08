import mongoose, { Schema } from 'mongoose';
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

export const UserSchema = new Schema(
  {
    email:         { type: String, required: true, unique: true, lowercase: true, trim: true },
    name:          { type: String },
    passwordHash:  { type: String },
    role:          { type: String, default: 'user' },
    emailVerified: { type: Boolean, default: false },
    mfaEnabled:    { type: Boolean, default: false },
    mfaSecret:     { type: String },
  },
  { timestamps: true }
);

export const SessionSchema = new Schema(
  {
    userId:    { type: Schema.Types.ObjectId, required: true, ref: 'User' },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true }
);
SessionSchema.index({ userId: 1 });
SessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

/**
 * Migration note for existing MongoDB deployments upgrading from single-field
 * `token` uniqueness or running with `autoIndex: false`:
 * Mongoose `autoIndex` does not drop legacy indexes. Run
 * `await VerificationTokenModel.collection?.dropIndex('token_1')` (ignoring
 * IndexNotFound) followed by `await VerificationTokenModel.createIndexes()`
 * so the compound `{ token: 1, type: 1 }` unique index takes effect.
 */
export const VerificationTokenSchema = new Schema(
  {
    token:     { type: String, required: true },
    email:     { type: String, required: true, lowercase: true, trim: true },
    type:      { type: String, required: true }, // 'magic-link' | 'email-verify' | 'password-reset' | 'mfa-pending' | 'email-otp' | 'webauthn-challenge'
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true }
);
VerificationTokenSchema.index({ token: 1, type: 1 }, { unique: true });
VerificationTokenSchema.index({ email: 1, type: 1 });
VerificationTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const AuthenticatorSchema = new Schema(
  {
    credentialID:         { type: String, required: true, unique: true },
    credentialPublicKey:  { type: String, required: true },
    counter:              { type: Number, required: true },
    transports:           { type: String },
    userId:               { type: Schema.Types.ObjectId, required: true, ref: 'User' },
    credentialDeviceType: { type: String, required: true },
    credentialBackedUp:   { type: Boolean, required: true },
  },
  { timestamps: true }
);
AuthenticatorSchema.index({ userId: 1 });

export interface MongooseIdLike {
  toString(): string;
}

export interface MongooseUserRecord {
  _id: MongooseIdLike;
  email: string;
  name?: string | null;
  passwordHash?: string | null;
  role?: string;
  emailVerified?: boolean;
  mfaEnabled?: boolean;
  mfaSecret?: string | null;
}

export interface MongooseSessionRecord {
  _id: MongooseIdLike;
  userId: MongooseIdLike;
  expiresAt: Date | string | number;
}

export interface MongooseVerificationTokenRecord {
  token: string;
  email: string;
  type: string;
  expiresAt: Date | string | number;
}

export interface MongooseAuthenticatorRecord {
  credentialID: string;
  credentialPublicKey: string;
  counter: number;
  transports?: string | null;
  userId: MongooseIdLike;
  credentialDeviceType: string;
  credentialBackedUp: boolean;
}

export interface MongooseFindQueryLike<TRecord> extends PromiseLike<TRecord[]> {
  sort?(sort: Record<string, 1 | -1>): MongooseFindQueryLike<TRecord>;
  limit?(count: number): PromiseLike<TRecord[]>;
}

export interface MongooseDeleteResult {
  deletedCount?: number;
}

export interface MongooseModelLike<TRecord> {
  create(doc: Record<string, unknown>): PromiseLike<TRecord>;
  findOne(filter: Record<string, unknown>): PromiseLike<TRecord | null>;
  findById?(id: string): PromiseLike<TRecord | null>;
  find?(filter: Record<string, unknown>): MongooseFindQueryLike<TRecord>;
  findOneAndUpdate?(
    filter: Record<string, unknown>,
    update: Record<string, unknown>,
    options?: { new?: boolean }
  ): PromiseLike<TRecord | null>;
  findByIdAndUpdate?(
    id: string,
    update: Record<string, unknown>,
    options?: { new?: boolean }
  ): PromiseLike<TRecord | null>;
  findByIdAndDelete?(id: string): PromiseLike<TRecord | null>;
  findOneAndDelete?(filter: Record<string, unknown>): PromiseLike<TRecord | null>;
  deleteOne?(filter: Record<string, unknown>): PromiseLike<MongooseDeleteResult | unknown>;
  deleteMany?(filter: Record<string, unknown>): PromiseLike<MongooseDeleteResult | unknown>;
  updateOne?(
    filter: Record<string, unknown>,
    update: Record<string, unknown>
  ): PromiseLike<unknown>;
}

export interface MongooseConfig {
  UserModel?: MongooseModelLike<MongooseUserRecord>;
  SessionModel?: MongooseModelLike<MongooseSessionRecord>;
  VerificationTokenModel?: MongooseModelLike<MongooseVerificationTokenRecord>;
  AuthenticatorModel?: MongooseModelLike<MongooseAuthenticatorRecord>;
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

function extractMongooseDeleteCount(result: unknown): number {
  if (result && typeof result === 'object' && 'deletedCount' in result) {
    const count = (result as { deletedCount?: unknown }).deletedCount;
    return typeof count === 'number' && Number.isFinite(count) ? count : 0;
  }
  return 0;
}

function resolveDefaultModel<TRecord>(
  name: string,
  schema: Schema
): MongooseModelLike<TRecord> {
  const existing = mongoose.models[name] as unknown as MongooseModelLike<TRecord> | undefined;
  return existing ?? (mongoose.model(name, schema) as unknown as MongooseModelLike<TRecord>);
}

export class MongooseAdapter implements DatabaseAdapter {
  private userModel: MongooseModelLike<MongooseUserRecord>;
  private sessionModel: MongooseModelLike<MongooseSessionRecord>;
  private verificationTokenModel: MongooseModelLike<MongooseVerificationTokenRecord>;
  private authenticatorModel: MongooseModelLike<MongooseAuthenticatorRecord>;

  constructor(config?: MongooseConfig) {
    this.userModel =
      config?.UserModel ?? resolveDefaultModel<MongooseUserRecord>('User', UserSchema);
    this.sessionModel =
      config?.SessionModel ??
      resolveDefaultModel<MongooseSessionRecord>('Session', SessionSchema);
    this.verificationTokenModel =
      config?.VerificationTokenModel ??
      resolveDefaultModel<MongooseVerificationTokenRecord>(
        'VerificationToken',
        VerificationTokenSchema
      );
    this.authenticatorModel =
      config?.AuthenticatorModel ??
      resolveDefaultModel<MongooseAuthenticatorRecord>('Authenticator', AuthenticatorSchema);
  }

  private normalizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

  private mapUser(doc: MongooseUserRecord): User {
    return {
      id:            doc._id.toString(),
      email:         doc.email,
      name:          doc.name ?? undefined,
      passwordHash:  doc.passwordHash ?? undefined,
      role:          doc.role ?? 'user',
      emailVerified: doc.emailVerified ?? false,
      mfaEnabled:    doc.mfaEnabled ?? false,
      mfaSecret:     doc.mfaSecret ?? undefined,
    };
  }

  private mapSession(doc: MongooseSessionRecord): Session {
    return {
      id:        doc._id.toString(),
      userId:    doc.userId.toString(),
      expiresAt: coerceDate(doc.expiresAt),
    };
  }

  private mapAuthenticator(record: MongooseAuthenticatorRecord): Authenticator {
    return {
      credentialID: record.credentialID,
      credentialPublicKey: record.credentialPublicKey,
      counter: record.counter,
      transports: record.transports ?? undefined,
      userId: record.userId.toString(),
      credentialDeviceType: record.credentialDeviceType,
      credentialBackedUp: record.credentialBackedUp,
    };
  }

  private async deleteMatching(
    model: MongooseModelLike<unknown>,
    filter: Record<string, unknown>,
    method: string
  ): Promise<number> {
    if (typeof model.deleteOne === 'function') {
      const res = await model.deleteOne(filter);
      return extractMongooseDeleteCount(res);
    }
    if (typeof model.findOneAndDelete === 'function') {
      const doc = await model.findOneAndDelete(filter);
      return doc ? 1 : 0;
    }
    if (typeof model.deleteMany === 'function') {
      const res = await model.deleteMany(filter);
      return extractMongooseDeleteCount(res);
    }
    throw new MissingAdapterError(method);
  }

  async createUser(data: CreateUserInput): Promise<User> {
    const user = await this.userModel.create({
      email:         this.normalizeEmail(data.email),
      name:          data.name,
      passwordHash:  data.passwordHash,
      role:          data.role ?? 'user',
      emailVerified: data.emailVerified ?? false,
    });
    return this.mapUser(user);
  }

  async getUserByEmail(email: string): Promise<User | null> {
    if (typeof email !== 'string' || email.trim().length === 0) return null;
    const user = await this.userModel.findOne({ email: this.normalizeEmail(email) });
    return user ? this.mapUser(user) : null;
  }

  async getUserById(id: string): Promise<User | null> {
    if (!mongoose.isValidObjectId(id)) return null;
    if (typeof this.userModel.findById !== 'function') {
      throw new MissingAdapterError('getUserById');
    }
    const user = await this.userModel.findById(id);
    return user ? this.mapUser(user) : null;
  }

  async updateUser(idOrEmail: string, data: UpdateUserInput): Promise<User> {
    const isEmail = idOrEmail.includes('@');
    if (!isEmail && !mongoose.isValidObjectId(idOrEmail)) {
      throw new Error('User not found');
    }

    const $set: Record<string, unknown> = {};
    const $unset: Record<string, 1> = {};

    for (const [key, value] of Object.entries(data)) {
      if (value === undefined) continue;
      if (key === 'mfaSecret' && value === null) {
        $unset.mfaSecret = 1;
      } else if (key === 'email' && typeof value === 'string') {
        $set.email = this.normalizeEmail(value);
      } else {
        $set[key] = value;
      }
    }

    const updatePayload: Record<string, unknown> = {};
    if (Object.keys($set).length > 0) updatePayload.$set = $set;
    if (Object.keys($unset).length > 0) updatePayload.$unset = $unset;

    if (Object.keys(updatePayload).length === 0) {
      const existing = isEmail
        ? await this.getUserByEmail(idOrEmail)
        : await this.getUserById(idOrEmail);
      if (!existing) throw new Error('User not found');
      return existing;
    }

    let user: MongooseUserRecord | null = null;
    if (isEmail) {
      if (typeof this.userModel.findOneAndUpdate !== 'function') {
        throw new MissingAdapterError('updateUser');
      }
      user = await this.userModel.findOneAndUpdate(
        { email: this.normalizeEmail(idOrEmail) },
        updatePayload,
        { new: true }
      );
    } else {
      if (typeof this.userModel.findByIdAndUpdate !== 'function') {
        throw new MissingAdapterError('updateUser');
      }
      user = await this.userModel.findByIdAndUpdate(idOrEmail, updatePayload, { new: true });
    }

    if (!user) throw new Error('User not found');
    return this.mapUser(user);
  }

  async deleteUser(userId: string): Promise<void> {
    if (!mongoose.isValidObjectId(userId)) return;
    if (typeof this.userModel.findById !== 'function') {
      throw new MissingAdapterError('deleteUser');
    }

    const user = await this.userModel.findById(userId);
    if (user && typeof this.verificationTokenModel.deleteMany === 'function') {
      await this.verificationTokenModel.deleteMany({
        email: this.normalizeEmail(user.email),
      });
    }
    if (typeof this.sessionModel.deleteMany === 'function') {
      await this.sessionModel.deleteMany({ userId });
    }
    if (typeof this.authenticatorModel.deleteMany === 'function') {
      await this.authenticatorModel.deleteMany({ userId });
    }

    if (!user) return;

    if (typeof this.userModel.deleteOne === 'function') {
      await this.userModel.deleteOne({ _id: userId });
    } else if (typeof this.userModel.findByIdAndDelete === 'function') {
      await this.userModel.findByIdAndDelete(userId);
    } else if (typeof this.userModel.deleteMany === 'function') {
      await this.userModel.deleteMany({ _id: userId });
    } else {
      throw new MissingAdapterError('deleteUser');
    }
  }

  async createSession(userId: string, expiresAt: Date): Promise<Session> {
    if (!mongoose.isValidObjectId(userId)) {
      throw new Error('MongooseAdapter: invalid userId ObjectId');
    }
    const session = await this.sessionModel.create({ userId, expiresAt });
    return this.mapSession(session);
  }

  async getSession(sessionId: string): Promise<Session | null> {
    if (!mongoose.isValidObjectId(sessionId)) return null;
    if (typeof this.sessionModel.findById !== 'function') {
      throw new MissingAdapterError('getSession');
    }
    const session = await this.sessionModel.findById(sessionId);
    return session ? this.mapSession(session) : null;
  }

  async listSessionsByUserId(
    userId: string,
    options?: { limit?: number }
  ): Promise<Session[]> {
    if (!mongoose.isValidObjectId(userId)) return [];
    if (typeof this.sessionModel.find !== 'function') {
      throw new MissingAdapterError('listSessionsByUserId');
    }
    const limit = normalizeLimit(options?.limit);
    if (limit === null) return [];

    const query = this.sessionModel.find({
      userId,
      expiresAt: { $gte: new Date() },
    });
    const sorted = typeof query.sort === 'function' ? query.sort({ expiresAt: -1 }) : query;
    const records =
      typeof sorted.limit === 'function'
        ? await sorted.limit(limit)
        : (await sorted).slice(0, limit);
    return records.map((doc) => this.mapSession(doc));
  }

  async deleteSession(sessionId: string): Promise<void> {
    if (!mongoose.isValidObjectId(sessionId)) return;
    if (typeof this.sessionModel.findByIdAndDelete !== 'function') {
      throw new MissingAdapterError('deleteSession');
    }
    await this.sessionModel.findByIdAndDelete(sessionId);
  }

  async deleteSessionByIdAndUserId(sessionId: string, userId: string): Promise<boolean> {
    if (!mongoose.isValidObjectId(sessionId) || !mongoose.isValidObjectId(userId)) {
      return false;
    }
    const deleted = await this.deleteMatching(
      this.sessionModel,
      { _id: sessionId, userId },
      'deleteSessionByIdAndUserId'
    );
    return deleted > 0;
  }

  async deleteSessionsByUserId(userId: string): Promise<void> {
    if (!mongoose.isValidObjectId(userId)) return;
    if (typeof this.sessionModel.deleteMany !== 'function') {
      throw new MissingAdapterError('deleteSessionsByUserId');
    }
    await this.sessionModel.deleteMany({ userId });
  }

  async deleteOtherSessionsByUserId(userId: string, keepSessionId?: string): Promise<number> {
    if (!mongoose.isValidObjectId(userId)) return 0;
    if (typeof this.sessionModel.deleteMany !== 'function') {
      throw new MissingAdapterError('deleteOtherSessionsByUserId');
    }
    const filter: Record<string, unknown> =
      keepSessionId && mongoose.isValidObjectId(keepSessionId)
        ? { userId, _id: { $ne: keepSessionId } }
        : { userId };
    const result = await this.sessionModel.deleteMany(filter);
    return extractMongooseDeleteCount(result);
  }

  async deleteExpiredSessions(now: Date = new Date()): Promise<number> {
    if (typeof this.sessionModel.deleteMany !== 'function') {
      throw new MissingAdapterError('deleteExpiredSessions');
    }
    const result = await this.sessionModel.deleteMany({ expiresAt: { $lt: now } });
    return extractMongooseDeleteCount(result);
  }

  async createVerificationToken(data: VerificationToken): Promise<void> {
    await this.verificationTokenModel.create({
      token: data.token,
      email: this.normalizeEmail(data.email),
      type: data.type,
      expiresAt: data.expiresAt,
    });
  }

  async getVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<VerificationToken | null> {
    if (typeof token !== 'string' || token.length === 0) return null;
    if (typeof type !== 'string' || type.length === 0) return null;
    const record = await this.verificationTokenModel.findOne({ token, type });
    if (!record) return null;
    return {
      token:     record.token,
      email:     record.email,
      type:      record.type as VerificationToken['type'],
      expiresAt: coerceDate(record.expiresAt),
    };
  }

  async deleteVerificationToken(
    token: string,
    type: VerificationToken['type']
  ): Promise<void> {
    if (typeof token !== 'string' || token.length === 0) return;
    if (typeof type !== 'string' || type.length === 0) return;
    if (typeof this.verificationTokenModel.deleteMany !== 'function') {
      throw new MissingAdapterError('deleteVerificationToken');
    }
    await this.verificationTokenModel.deleteMany({ token, type });
  }

  async deleteExpiredVerificationTokens(now: Date = new Date()): Promise<number> {
    if (typeof this.verificationTokenModel.deleteMany !== 'function') {
      throw new MissingAdapterError('deleteExpiredVerificationTokens');
    }
    const result = await this.verificationTokenModel.deleteMany({
      expiresAt: { $lt: now },
    });
    return extractMongooseDeleteCount(result);
  }

  async createAuthenticator(data: Authenticator): Promise<void> {
    if (!mongoose.isValidObjectId(data.userId)) {
      throw new Error('MongooseAdapter: invalid userId ObjectId');
    }
    if (typeof data.credentialID !== 'string' || data.credentialID.length === 0) {
      throw new Error('MongooseAdapter: credentialID must be a non-empty string');
    }
    await this.authenticatorModel.create({
      credentialID: data.credentialID,
      credentialPublicKey: data.credentialPublicKey,
      counter: data.counter,
      transports: data.transports,
      userId: data.userId,
      credentialDeviceType: data.credentialDeviceType,
      credentialBackedUp: data.credentialBackedUp,
    });
  }

  async getAuthenticatorById(credentialID: string): Promise<Authenticator | null> {
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return null;
    }
    const record = await this.authenticatorModel.findOne({ credentialID });
    return record ? this.mapAuthenticator(record) : null;
  }

  async listAuthenticatorsByUserId(
    userId: string,
    options?: { limit?: number }
  ): Promise<Authenticator[]> {
    if (!mongoose.isValidObjectId(userId)) return [];
    if (typeof this.authenticatorModel.find !== 'function') {
      throw new MissingAdapterError('listAuthenticatorsByUserId');
    }
    const limit = normalizeLimit(options?.limit);
    if (limit === null) return [];

    const query = this.authenticatorModel.find({ userId });
    const records =
      typeof query.limit === 'function' ? await query.limit(limit) : (await query).slice(0, limit);
    return records.map((record) => this.mapAuthenticator(record));
  }

  async updateAuthenticatorCounter(credentialID: string, counter: number): Promise<void> {
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return;
    }
    if (typeof this.authenticatorModel.updateOne !== 'function') {
      throw new MissingAdapterError('updateAuthenticatorCounter');
    }
    await this.authenticatorModel.updateOne(
      { credentialID, counter: { $lt: counter } },
      { $set: { counter } }
    );
  }

  async deleteAuthenticator(credentialID: string, userId?: string): Promise<boolean> {
    if (typeof credentialID !== 'string' || credentialID.length === 0) {
      return false;
    }
    if (userId !== undefined && !mongoose.isValidObjectId(userId)) {
      return false;
    }
    const filter: Record<string, unknown> = userId
      ? { credentialID, userId }
      : { credentialID };
    const deleted = await this.deleteMatching(
      this.authenticatorModel,
      filter,
      'deleteAuthenticator'
    );
    return deleted > 0;
  }
}
