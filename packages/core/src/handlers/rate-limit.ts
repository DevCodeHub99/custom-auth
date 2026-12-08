import { AuthConfig } from '../interfaces';

const JSON_HEADERS = { 'Content-Type': 'application/json' };

const requestSocketIpMap = new WeakMap<Request, string>();

/**
 * Associates a genuine socket remote IP (e.g. from `toNodeHandler` / `toExpressHandler`)
 * with a Web `Request` without trusting spoofable `x-forwarded-for` headers.
 */
export function setRequestSocketIp(req: Request, ip: string): void {
  if (ip) {
    requestSocketIpMap.set(req, ip);
  }
}

export function resolveClientIp(config: AuthConfig, req: Request): string {
  if (config.rateLimit?.getClientIp) {
    const custom = config.rateLimit.getClientIp(req);
    if (custom) return custom;
  }

  if (config.rateLimit?.trustProxy) {
    const cfIp = req.headers.get('cf-connecting-ip')?.trim();
    if (cfIp) return cfIp;

    const realIp = req.headers.get('x-real-ip')?.trim();
    if (realIp) return realIp;

    const xffHeader = req.headers.get('x-forwarded-for');
    if (xffHeader) {
      const hops = xffHeader
        .split(',')
        .map(part => part.trim())
        .filter(Boolean);
      if (hops.length > 0) {
        const trustedHops =
          typeof config.rateLimit.trustedProxyHops === 'number' &&
          Number.isFinite(config.rateLimit.trustedProxyHops) &&
          config.rateLimit.trustedProxyHops > 0
            ? Math.floor(config.rateLimit.trustedProxyHops)
            : 1;
        return hops[Math.max(0, hops.length - trustedHops)];
      }
    }
  }

  return requestSocketIpMap.get(req) || 'unknown';
}

function rateLimitedResponse(windowMs: number): Response {
  const retryAfter = Math.ceil(windowMs / 1000);
  return new Response(
    JSON.stringify({ error: 'Too many requests. Please try again later.' }),
    {
      status: 429,
      headers: {
        ...JSON_HEADERS,
        'Retry-After': String(retryAfter),
      },
    }
  );
}

export async function checkRateLimit(
  config: AuthConfig,
  req: Request,
  key: string,
  limit = 10,
  windowMs = 60_000
): Promise<Response | null> {
  if (!config.rateLimiter) return null;
  const ip = resolveClientIp(config, req);
  const allowed = await config.rateLimiter.check(`${key}:${ip}`, limit, windowMs);
  if (!allowed) {
    return rateLimitedResponse(windowMs);
  }
  return null;
}

export async function checkIdentifierRateLimit(
  config: AuthConfig,
  key: string,
  identifier: string,
  limit = 10,
  windowMs = 60_000
): Promise<Response | null> {
  if (!config.rateLimiter || !identifier) return null;
  const normalized = identifier.trim().toLowerCase();
  const allowed = await config.rateLimiter.check(`${key}:${normalized}`, limit, windowMs);
  if (!allowed) {
    return rateLimitedResponse(windowMs);
  }
  return null;
}
