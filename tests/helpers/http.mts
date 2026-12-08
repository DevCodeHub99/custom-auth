/**
 * Extracts all Set-Cookie header strings from a Web Response cleanly.
 */
export function getSetCookies(res: Response): string[] {
  const headersWithGetSetCookie = res.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof headersWithGetSetCookie.getSetCookie === 'function') {
    const list = headersWithGetSetCookie.getSetCookie();
    if (list.length > 0) return list;
  }
  const single = res.headers.get('set-cookie');
  return single ? [single] : [];
}

/**
 * Extracts a named cookie value from Set-Cookie headers.
 */
export function extractCookieValue(setCookies: string[], cookieName: string): string | null {
  for (const header of setCookies) {
    const prefix = `${cookieName}=`;
    const firstPart = header.split(';')[0]?.trim() ?? '';
    if (firstPart.startsWith(prefix)) {
      return decodeURIComponent(firstPart.slice(prefix.length));
    }
  }
  return null;
}

/**
 * Builds a JSON Request with standard origin & CSRF headers unless overridden.
 */
export function makeJsonRequest(
  url: string,
  body?: unknown,
  options: {
    method?: string;
    headers?: Record<string, string>;
    cookie?: string;
    csrfHeader?: boolean;
  } = {}
): Request {
  const headers = new Headers(options.headers ?? {});
  if (body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (options.cookie) {
    headers.set('Cookie', options.cookie);
  }
  if (options.csrfHeader !== false && !headers.has('X-CSRF-Protection')) {
    headers.set('X-CSRF-Protection', '1');
  }
  return new Request(url, {
    method: options.method ?? 'POST',
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}
