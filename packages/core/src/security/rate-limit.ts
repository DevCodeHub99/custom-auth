export interface RateLimitStore {
  increment(
    key: string,
    limit: number,
    windowMs: number
  ): Promise<{ success: boolean; remaining: number }>;
}

export interface InMemoryRateLimitStoreOptions {
  /** Maximum tracked keys before evicting expired/oldest entries. Default: `10_000`. */
  maxEntries?: number;
  /** Interval in ms between lazy expired-entry sweeps. Default: `60_000`. */
  cleanupIntervalMs?: number;
}

export class InMemoryRateLimitStore implements RateLimitStore {
  private hits: Map<string, { count: number; expiresAt: number }> = new Map();
  private lastCleanup = Date.now();
  private readonly cleanupIntervalMs: number;
  private readonly maxEntries: number;

  constructor(options: InMemoryRateLimitStoreOptions = {}) {
    const maxEntries = options.maxEntries ?? 10_000;
    if (typeof maxEntries !== 'number' || !Number.isFinite(maxEntries) || maxEntries <= 0) {
      throw new Error('InMemoryRateLimitStore: maxEntries must be a positive finite number.');
    }
    const cleanupIntervalMs = options.cleanupIntervalMs ?? 60_000;
    if (
      typeof cleanupIntervalMs !== 'number' ||
      !Number.isFinite(cleanupIntervalMs) ||
      cleanupIntervalMs <= 0
    ) {
      throw new Error('InMemoryRateLimitStore: cleanupIntervalMs must be a positive finite number.');
    }
    this.maxEntries = Math.floor(maxEntries);
    this.cleanupIntervalMs = cleanupIntervalMs;
  }

  private pruneExpired(now: number): void {
    for (const [k, entry] of this.hits.entries()) {
      if (entry.expiresAt <= now) {
        this.hits.delete(k);
      }
    }
    this.lastCleanup = now;
  }

  async increment(
    key: string,
    limit: number,
    windowMs: number
  ): Promise<{ success: boolean; remaining: number }> {
    const now = Date.now();

    // Lazy periodic cleanup of expired keys
    if (now - this.lastCleanup >= this.cleanupIntervalMs) {
      this.pruneExpired(now);
    }

    const record = this.hits.get(key);

    if (!record || record.expiresAt <= now) {
      if (record) {
        this.hits.delete(key);
      }
      if (this.hits.size >= this.maxEntries) {
        this.pruneExpired(now);
        while (this.hits.size >= this.maxEntries) {
          const oldestKey = this.hits.keys().next().value;
          if (oldestKey === undefined) break;
          this.hits.delete(oldestKey);
        }
      }
      this.hits.set(key, { count: 1, expiresAt: now + windowMs });
      return { success: true, remaining: Math.max(0, limit - 1) };
    }

    if (record.count >= limit) {
      return { success: false, remaining: 0 };
    }

    record.count += 1;
    return { success: true, remaining: Math.max(0, limit - record.count) };
  }
}

export interface HttpRedisRateLimitStoreConfig {
  /** REST endpoint base URL (e.g. `process.env.UPSTASH_REDIS_REST_URL`). */
  url: string;
  /** Bearer auth token (e.g. `process.env.UPSTASH_REDIS_REST_TOKEN`). */
  token: string;
  /** Key namespace prefix. Default: `'custom-auth:rl:'`. */
  prefix?: string;
  /** Request timeout in ms. Default: `3_000`. */
  timeoutMs?: number;
}

/**
 * Edge-safe distributed fixed-window rate limit store over HTTP Redis REST (`/pipeline`),
 * compatible with Upstash Redis with zero external dependencies.
 */
export class HttpRedisRateLimitStore implements RateLimitStore {
  private readonly pipelineUrl: string;
  private readonly token: string;
  private readonly prefix: string;
  private readonly timeoutMs: number;

  constructor(config: HttpRedisRateLimitStoreConfig) {
    if (!config.url) throw new Error('HttpRedisRateLimitStore: url is required.');
    if (!config.token) throw new Error('HttpRedisRateLimitStore: token is required.');

    this.pipelineUrl = `${config.url.replace(/\/+$/, '')}/pipeline`;
    this.token = config.token;
    this.prefix = config.prefix ?? 'custom-auth:rl:';
    const timeoutMs = config.timeoutMs ?? 3_000;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new Error('HttpRedisRateLimitStore: timeoutMs must be a positive finite number.');
    }
    this.timeoutMs = timeoutMs;
  }

  async increment(
    key: string,
    limit: number,
    windowMs: number
  ): Promise<{ success: boolean; remaining: number }> {
    const bucket = Math.floor(Date.now() / windowMs);
    const redisKey = `${this.prefix}${key}:${bucket}`;

    const res = await fetch(this.pipelineUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify([
        ['INCR', redisKey],
        ['PEXPIRE', redisKey, String(windowMs), 'NX'],
      ]),
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!res.ok) {
      throw new Error(`HttpRedisRateLimitStore: HTTP ${res.status}`);
    }

    const results = (await res.json()) as Array<{ result?: number; error?: string }>;
    if (results?.[0]?.error) {
      throw new Error(`HttpRedisRateLimitStore: ${results[0].error}`);
    }
    if (results?.[1]?.error) {
      throw new Error(`HttpRedisRateLimitStore: ${results[1].error}`);
    }
    const count = Number(results?.[0]?.result ?? 0);
    if (!Number.isFinite(count) || count <= 0) {
      throw new Error('HttpRedisRateLimitStore: invalid INCR response.');
    }

    return {
      success: count <= limit,
      remaining: Math.max(0, limit - count),
    };
  }
}

export interface RedisClientLike {
  incr(key: string): Promise<number>;
  pexpire(key: string, ms: number): Promise<unknown>;
  pttl?(key: string): Promise<number>;
  eval?(script: string, numKeys: number, ...args: Array<string | number>): Promise<unknown>;
}

export interface RedisClientRateLimitStoreConfig {
  client: RedisClientLike;
  /** Key namespace prefix. Default: `'custom-auth:rl:'`. */
  prefix?: string;
}

const LUA_FIXED_WINDOW_SCRIPT = `
local current = redis.call('INCR', KEYS[1])
if tonumber(current) == 1 or redis.call('PTTL', KEYS[1]) < 0 then
  redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return current
`;

/**
 * Distributed rate limit store for Node.js Redis clients (`ioredis`, `node-redis`, etc.)
 * using atomic Lua `INCR` + `PEXPIRE` when `eval` is supported.
 */
export class RedisClientRateLimitStore implements RateLimitStore {
  private readonly client: RedisClientLike;
  private readonly prefix: string;

  constructor(config: RedisClientRateLimitStoreConfig) {
    if (!config.client) throw new Error('RedisClientRateLimitStore: client is required.');
    this.client = config.client;
    this.prefix = config.prefix ?? 'custom-auth:rl:';
  }

  async increment(
    key: string,
    limit: number,
    windowMs: number
  ): Promise<{ success: boolean; remaining: number }> {
    const redisKey = `${this.prefix}${key}`;
    let count: number;

    if (typeof this.client.eval === 'function') {
      count = Number(await this.client.eval(LUA_FIXED_WINDOW_SCRIPT, 1, redisKey, windowMs));
    } else {
      count = Number(await this.client.incr(redisKey));
      if (count === 1) {
        await this.client.pexpire(redisKey, windowMs);
      } else if (typeof this.client.pttl === 'function') {
        const ttl = Number(await this.client.pttl(redisKey));
        if (Number.isFinite(ttl) && ttl < 0) {
          await this.client.pexpire(redisKey, windowMs);
        }
      }
    }

    return {
      success: count <= limit,
      remaining: Math.max(0, limit - count),
    };
  }
}

export class RateLimiter {
  private store: RateLimitStore;

  constructor(store?: RateLimitStore) {
    this.store = store || new InMemoryRateLimitStore();
  }

  async check(key: string, limit: number = 10, windowMs: number = 60000): Promise<boolean> {
    const result = await this.store.increment(key, limit, windowMs);
    return result.success;
  }
}
