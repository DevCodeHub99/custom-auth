export interface CapturedFetchCall {
  url: string;
  init: RequestInit;
  headers: Headers;
  bodyText: string | null;
}

export type FetchHandler = (
  url: string,
  init: RequestInit,
  call: CapturedFetchCall
) => Promise<Response> | Response;

export interface FetchMockController {
  calls: CapturedFetchCall[];
  restore(): void;
}

/**
 * Installs a deterministic globalThis.fetch stub for tests and restores the
 * original fetch on restore().
 */
export function mockGlobalFetch(handler: FetchHandler): FetchMockController {
  const originalFetch = globalThis.fetch;
  const calls: CapturedFetchCall[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const headers = new Headers(init.headers ?? {});
    const bodyText = typeof init.body === 'string' ? init.body : null;
    const call: CapturedFetchCall = { url, init, headers, bodyText };
    calls.push(call);
    return handler(url, init, call);
  }) as typeof fetch;

  return {
    calls,
    restore() {
      globalThis.fetch = originalFetch;
    },
  };
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}
