import { setRequestSocketIp } from './rate-limit';

export interface AuthRequestHandler {
  handleRequest(req: Request): Promise<Response>;
}

export interface NodeIncomingMessageLike {
  method?: string;
  url?: string;
  originalUrl?: string;
  protocol?: string;
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  readable?: boolean;
  readableEnded?: boolean;
  socket?: {
    remoteAddress?: string;
    encrypted?: boolean;
  };
  [Symbol.asyncIterator]?: () => AsyncIterator<Uint8Array | string>;
}

export interface NodeServerResponseLike {
  statusCode: number;
  headersSent?: boolean;
  setHeader(name: string, value: string | number | readonly string[]): unknown;
  end(chunk?: unknown): unknown;
}

export type ExpressNextFunction = (err?: unknown) => void;

type HeadersWithGetSetCookie = Headers & {
  getSetCookie?: () => string[];
};

function toWebHeaders(
  rawHeaders: Record<string, string | string[] | undefined>,
  dropContentLength: boolean
): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value === undefined) continue;
    if (dropContentLength && key.toLowerCase() === 'content-length') continue;
    if (Array.isArray(value)) {
      for (const entry of value) {
        headers.append(key, entry);
      }
    } else {
      headers.set(key, value);
    }
  }
  return headers;
}

async function readNodeBody(req: NodeIncomingMessageLike): Promise<{
  body: string | Uint8Array | undefined;
  dropContentLength: boolean;
}> {
  const method = (req.method || 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    return { body: undefined, dropContentLength: false };
  }

  if (req.body !== undefined) {
    if (typeof req.body === 'string') {
      return { body: req.body, dropContentLength: true };
    }
    if (req.body instanceof Uint8Array) {
      return { body: req.body, dropContentLength: true };
    }
    return { body: JSON.stringify(req.body), dropContentLength: true };
  }

  if (typeof req[Symbol.asyncIterator] === 'function' && !req.readableEnded) {
    const chunks: Uint8Array[] = [];
    const encoder = new TextEncoder();
    for await (const chunk of req as AsyncIterable<Uint8Array | string>) {
      chunks.push(typeof chunk === 'string' ? encoder.encode(chunk) : chunk);
    }
    if (chunks.length === 0) {
      return { body: undefined, dropContentLength: false };
    }
    const totalLength = chunks.reduce((sum, c) => sum + c.byteLength, 0);
    const merged = new Uint8Array(totalLength);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { body: merged, dropContentLength: false };
  }

  return { body: undefined, dropContentLength: false };
}

function buildRequestUrl(req: NodeIncomingMessageLike): string {
  const hostHeader = req.headers['host'];
  const host = Array.isArray(hostHeader) ? hostHeader[0] : hostHeader || 'localhost';
  const protocol = req.protocol || (req.socket?.encrypted ? 'https' : 'http');
  const path = req.originalUrl || req.url || '/';
  return `${protocol}://${host}${path}`;
}

function writeWebResponse(webResponse: Response, res: NodeServerResponseLike): void {
  res.statusCode = webResponse.status;

  const responseHeaders = webResponse.headers as HeadersWithGetSetCookie;
  const setCookies =
    typeof responseHeaders.getSetCookie === 'function'
      ? responseHeaders.getSetCookie()
      : [];

  webResponse.headers.forEach((value, key) => {
    if (key.toLowerCase() === 'set-cookie') return;
    res.setHeader(key, value);
  });

  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies);
  } else {
    const singleCookie = webResponse.headers.get('set-cookie');
    if (singleCookie) {
      res.setHeader('set-cookie', singleCookie);
    }
  }
}

async function handleIncoming(
  auth: AuthRequestHandler,
  req: NodeIncomingMessageLike,
  res: NodeServerResponseLike,
  next?: ExpressNextFunction
): Promise<void> {
  try {
    const { body, dropContentLength } = await readNodeBody(req);
    const url = buildRequestUrl(req);
    const headers = toWebHeaders(req.headers, dropContentLength);
    const method = (req.method || 'GET').toUpperCase();

    const init: RequestInit = { method, headers };
    if (body !== undefined) {
      init.body = body instanceof Uint8Array ? body.slice() : body;
    }

    const webRequest = new Request(url, init);
    if (req.socket?.remoteAddress) {
      setRequestSocketIp(webRequest, req.socket.remoteAddress);
    }

    const webResponse = await auth.handleRequest(webRequest);
    writeWebResponse(webResponse, res);

    if (!webResponse.body) {
      res.end();
      return;
    }

    const arrayBuffer = await webResponse.arrayBuffer();
    res.end(new Uint8Array(arrayBuffer));
  } catch (err) {
    if (next) {
      next(err);
      return;
    }
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'Internal server error.' }));
    }
  }
}

/**
 * Adapts a `CustomAuth` instance for Node.js `http.createServer(toNodeHandler(auth))`,
 * preserving multi-value `Set-Cookie` headers and raw request bodies.
 */
export function toNodeHandler(
  auth: AuthRequestHandler
): (req: NodeIncomingMessageLike, res: NodeServerResponseLike) => Promise<void> {
  return (req, res) => handleIncoming(auth, req, res);
}

/**
 * Adapts a `CustomAuth` instance for Express (`app.all('/api/auth/*', toExpressHandler(auth))`
 * or `app.use('/api/auth', toExpressHandler(auth))`), supporting both pre-parsed `express.json()`
 * bodies and raw streams while preserving multiple `Set-Cookie` headers.
 */
export function toExpressHandler(
  auth: AuthRequestHandler
): (
  req: NodeIncomingMessageLike,
  res: NodeServerResponseLike,
  next?: ExpressNextFunction
) => Promise<void> {
  return (req, res, next) => handleIncoming(auth, req, res, next);
}
