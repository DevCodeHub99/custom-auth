import { AuthError } from '../errors';
import { errorResponse, json, parseJsonBody } from '../handlers/http';
import { checkIdentifierRateLimit, checkRateLimit } from '../handlers/rate-limit';
import {
  AuthenticatedSession,
  AuthPlugin,
  AuthPluginContext,
  AuthPluginDiagnostic,
  DatabaseAdapter,
} from '../interfaces';
import { generateToken, sha256Hex } from '../utils/crypto';

export interface ApiKeyRecord {
  id: string;
  userId: string;
  name: string;
  prefix: string;
  keyHash: string;
  scopes: string[];
  createdAt: Date;
  expiresAt?: Date;
  lastUsedAt?: Date;
}

export type PublicApiKey = Omit<ApiKeyRecord, 'keyHash'>;

export interface ApiKeyStore {
  createKey(record: Omit<ApiKeyRecord, 'id' | 'createdAt'>): Promise<ApiKeyRecord>;
  listKeysByUserId(userId: string): Promise<ApiKeyRecord[]>;
  findKeyByHash(keyHash: string): Promise<ApiKeyRecord | null>;
  deleteKey(id: string, userId: string): Promise<boolean>;
  deleteKeysByUserId?(userId: string): Promise<number>;
  touchLastUsed?(id: string, at: Date): Promise<void>;
}

export class MemoryApiKeyStore implements ApiKeyStore {
  private records = new Map<string, ApiKeyRecord>();
  private idByHash = new Map<string, string>();

  constructor(options: { warnInProduction?: boolean } = {}) {
    const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
    if (isProd && options.warnInProduction !== false) {
      console.warn(
        '[custom-auth] WARNING: MemoryApiKeyStore is for local development/testing only. ' +
          'Supply a persistent ApiKeyStore in production.'
      );
    }
  }

  async createKey(input: Omit<ApiKeyRecord, 'id' | 'createdAt'>): Promise<ApiKeyRecord> {
    const record: ApiKeyRecord = {
      ...input,
      id: generateToken(12),
      createdAt: new Date(),
      scopes: [...input.scopes],
    };
    this.records.set(record.id, record);
    this.idByHash.set(record.keyHash, record.id);
    return { ...record, scopes: [...record.scopes] };
  }

  async listKeysByUserId(userId: string): Promise<ApiKeyRecord[]> {
    const out: ApiKeyRecord[] = [];
    for (const record of this.records.values()) {
      if (record.userId === userId) {
        out.push({ ...record, scopes: [...record.scopes] });
      }
    }
    return out;
  }

  async findKeyByHash(keyHash: string): Promise<ApiKeyRecord | null> {
    const id = this.idByHash.get(keyHash);
    if (!id) return null;
    const record = this.records.get(id);
    return record ? { ...record, scopes: [...record.scopes] } : null;
  }

  async deleteKey(id: string, userId: string): Promise<boolean> {
    const existing = this.records.get(id);
    if (!existing || existing.userId !== userId) {
      return false;
    }
    this.records.delete(id);
    this.idByHash.delete(existing.keyHash);
    return true;
  }

  async touchLastUsed(id: string, at: Date): Promise<void> {
    const existing = this.records.get(id);
    if (existing) {
      existing.lastUsedAt = at;
    }
  }

  async deleteKeysByUserId(userId: string): Promise<number> {
    let count = 0;
    for (const [id, record] of this.records.entries()) {
      if (record.userId === userId) {
        this.records.delete(id);
        this.idByHash.delete(record.keyHash);
        count++;
      }
    }
    return count;
  }
}

export interface ApiKeysPluginOptions {
  store?: ApiKeyStore;
  /** Token prefix before random bytes. Default: `'ca_live_'`. */
  keyPrefix?: string;
  /** Route path relative to auth mount. Default: `'/api-keys'`. */
  path?: string;
  /** Allowlist of permitted scopes when minting API keys via `POST /api-keys`. */
  allowedScopes?: string[];
  /** Custom scope authorizer (e.g. RBAC intersection). Overrides `allowedScopes` when set. */
  authorizeScopes?: (
    session: AuthenticatedSession,
    requestedScopes: string[]
  ) => string[] | Promise<string[]>;
  /** Maximum allowed `expiresInDays` on `POST /api-keys`. Default: `365`. */
  maxExpiresInDays?: number;
  /** Maximum number of API keys allowed per user. Default: `25`. */
  maxKeysPerUser?: number;
}

export interface VerifyApiKeyOptions {
  /** Optional database adapter to verify the owning user still exists and check roles. */
  adapter?: DatabaseAdapter;
  /** Optional list of allowed user roles when `adapter` is supplied. */
  requiredRoles?: string[];
}

function toPublicApiKey(record: ApiKeyRecord): PublicApiKey {
  const { keyHash: _keyHash, ...rest } = record;
  return rest;
}

/**
 * Verifies a raw API key string against an `ApiKeyStore` using SHA-256 hashing.
 * Returns the key record (without `keyHash`) when valid and unexpired, or `null`.
 */
export async function verifyApiKey(
  store: ApiKeyStore,
  rawKey: string,
  requiredScopes: string[] = [],
  options: VerifyApiKeyOptions = {}
): Promise<PublicApiKey | null> {
  if (!rawKey || typeof rawKey !== 'string') return null;
  const keyHash = await sha256Hex(rawKey.trim());
  const record = await store.findKeyByHash(keyHash);
  if (!record) return null;
  if (record.expiresAt) {
    const exp = record.expiresAt instanceof Date ? record.expiresAt : new Date(record.expiresAt);
    if (Number.isNaN(exp.getTime()) || exp < new Date()) {
      return null;
    }
  }
  if (requiredScopes.length > 0 && !requiredScopes.every(s => record.scopes.includes(s))) {
    return null;
  }
  if (options.adapter) {
    const user = await options.adapter.getUserById(record.userId);
    if (!user) return null;
    if (options.requiredRoles?.length && !options.requiredRoles.includes(user.role)) {
      return null;
    }
  }
  if (typeof store.touchLastUsed === 'function') {
    await store.touchLastUsed(record.id, new Date());
  }
  return toPublicApiKey(record);
}

/**
 * Extracts and verifies a Bearer API key from an incoming `Request`.
 */
export async function authenticateApiKey(
  req: Request,
  store: ApiKeyStore,
  requiredScopes: string[] = [],
  options: VerifyApiKeyOptions = {}
): Promise<PublicApiKey | null> {
  const authHeader = req.headers.get('authorization') || '';
  if (!/^bearer\s+/i.test(authHeader)) return null;
  return verifyApiKey(store, authHeader.slice(7), requiredScopes, options);
}

/**
 * Plugin adding scoped, SHA-256-hashed API key CRUD endpoints:
 * - `POST /api-keys` — creates a new key and returns the raw secret once
 * - `GET /api-keys` — lists active keys for the authenticated user
 * - `DELETE /api-keys/:id` — revokes an owned API key
 */
export function apiKeysPlugin(options: ApiKeysPluginOptions = {}): AuthPlugin & { store: ApiKeyStore } {
  const store = options.store ?? new MemoryApiKeyStore();
  const keyPrefix = options.keyPrefix ?? 'ca_live_';
  const rawPath = (options.path ?? '/api-keys').trim();
  const routePrefix = (rawPath.startsWith('/') ? rawPath : `/${rawPath}`).replace(/\/+$/, '') || '/api-keys';
  const maxExpiresInDays = options.maxExpiresInDays ?? 365;
  const maxKeysPerUser = options.maxKeysPerUser ?? 25;
  const allowedScopeSet = options.allowedScopes ? new Set(options.allowedScopes) : null;

  return {
    id: 'api-keys',
    store,
    doctor(): AuthPluginDiagnostic[] {
      const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
      const diagnostics: AuthPluginDiagnostic[] = [];
      if (isProd && store instanceof MemoryApiKeyStore) {
        diagnostics.push({
          code: 'API_KEYS_MEMORY_STORE',
          severity: 'warning',
          field: 'plugins.api-keys.store',
          message: '`apiKeysPlugin` is using `MemoryApiKeyStore` in production; keys will not persist across restarts.',
        });
      }
      if (isProd && options.allowedScopes === undefined && !options.authorizeScopes) {
        diagnostics.push({
          code: 'API_KEYS_UNRESTRICTED_SCOPES',
          severity: 'warning',
          field: 'plugins.api-keys.allowedScopes',
          message:
            '`apiKeysPlugin` has neither `allowedScopes` nor `authorizeScopes` configured in production; users may mint keys with arbitrary scope strings.',
        });
      }
      return diagnostics;
    },
    routes: {
      [`POST ${routePrefix}`]: async (ctx: AuthPluginContext, req: Request) => {
        try {
          const rl = await checkRateLimit(ctx.config, req, 'api-keys:create', 10, 60_000);
          if (rl) return rl;

          const auth = await ctx.requireAuth(req);
          const userRl = await checkIdentifierRateLimit(
            ctx.config,
            'api-keys:create:user',
            auth.userId,
            10,
            60_000
          );
          if (userRl) return userRl;

          const existingKeys = await store.listKeysByUserId(auth.userId);
          if (existingKeys.length >= maxKeysPerUser) {
            throw new AuthError(`Maximum limit of ${maxKeysPerUser} API keys reached.`, 'UNKNOWN', 400);
          }

          const body = await parseJsonBody<{
            name?: unknown;
            scopes?: unknown;
            expiresInDays?: unknown;
          }>(req);

          const rawName = typeof body.name === 'string' ? body.name : '';
          if (/[\r\n\x00-\x1f\x7f]/.test(rawName)) {
            throw new AuthError('API key name contains invalid control characters.', 'UNKNOWN', 400);
          }
          const name = rawName.trim();
          if (!name || name.length > 100) {
            throw new AuthError('API key name must be between 1 and 100 characters.', 'UNKNOWN', 400);
          }

          if (body.scopes !== undefined && !Array.isArray(body.scopes)) {
            throw new AuthError('scopes must be an array of strings.', 'UNKNOWN', 400);
          }

          const requestedScopes: string[] = [];
          const seenScopes = new Set<string>();
          if (Array.isArray(body.scopes)) {
            if (body.scopes.length > 50) {
              throw new AuthError('Too many scopes requested (maximum 50).', 'UNKNOWN', 400);
            }
            for (const entry of body.scopes) {
              if (typeof entry !== 'string' || /[\r\n\x00-\x1f\x7f]/.test(entry)) {
                throw new AuthError('Invalid scope value.', 'UNKNOWN', 400);
              }
              const trimmedScope = entry.trim();
              if (!trimmedScope || trimmedScope.length > 64) {
                throw new AuthError('Each scope must be between 1 and 64 characters.', 'UNKNOWN', 400);
              }
              if (!seenScopes.has(trimmedScope)) {
                seenScopes.add(trimmedScope);
                requestedScopes.push(trimmedScope);
              }
            }
          }

          let scopes = requestedScopes;
          if (options.authorizeScopes) {
            scopes = await options.authorizeScopes(auth, requestedScopes);
          } else if (allowedScopeSet) {
            for (const s of requestedScopes) {
              if (!allowedScopeSet.has(s)) {
                throw new AuthError(`Scope "${s}" is not permitted.`, 'UNKNOWN', 403);
              }
            }
          }

          let expiresAt: Date | undefined;
          if (body.expiresInDays !== undefined) {
            if (
              typeof body.expiresInDays !== 'number' ||
              !Number.isFinite(body.expiresInDays) ||
              body.expiresInDays <= 0 ||
              body.expiresInDays > maxExpiresInDays
            ) {
              throw new AuthError(
                `expiresInDays must be a positive number <= ${maxExpiresInDays}.`,
                'UNKNOWN',
                400
              );
            }
            expiresAt = new Date(Date.now() + body.expiresInDays * 86_400_000);
          }

          const rawSecret = `${keyPrefix}${generateToken(24)}`;
          const keyHash = await sha256Hex(rawSecret);
          const prefix = rawSecret.slice(0, keyPrefix.length + 6);

          const created = await store.createKey({
            userId: auth.userId,
            name,
            prefix,
            keyHash,
            scopes,
            expiresAt,
          });

          return json({ key: rawSecret, apiKey: toPublicApiKey(created) }, 201);
        } catch (e) {
          return errorResponse(e);
        }
      },

      [`GET ${routePrefix}`]: async (ctx: AuthPluginContext, req: Request) => {
        try {
          const auth = await ctx.requireAuth(req);
          const keys = await store.listKeysByUserId(auth.userId);
          return json({ apiKeys: keys.map(toPublicApiKey) }, 200);
        } catch (e) {
          return errorResponse(e);
        }
      },

      [`DELETE ${routePrefix}/:id`]: async (
        ctx: AuthPluginContext,
        req: Request,
        params: Record<string, string>
      ) => {
        try {
          const rl = await checkRateLimit(ctx.config, req, 'api-keys:delete', 20, 60_000);
          if (rl) return rl;

          const auth = await ctx.requireAuth(req);
          const userRl = await checkIdentifierRateLimit(
            ctx.config,
            'api-keys:delete:user',
            auth.userId,
            20,
            60_000
          );
          if (userRl) return userRl;

          const id = params.id;
          if (!id) {
            throw new AuthError('API key id is required.', 'UNKNOWN', 400);
          }

          const deleted = await store.deleteKey(id, auth.userId);
          if (!deleted) {
            throw new AuthError('API key not found.', 'UNKNOWN', 404);
          }
          return json({ success: true, revokedId: id }, 200);
        } catch (e) {
          return errorResponse(e);
        }
      },
    },
  };
}
