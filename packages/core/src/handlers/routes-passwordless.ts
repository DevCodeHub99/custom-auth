import { isOAuthProvider } from '../providers';
import { bytesToBase64Url, generateToken, sha256Bytes } from '../utils/crypto';
import {
  buildGenericCookie,
  buildSessionPayload,
  buildSetCookieHeader,
  errorResponse,
  HandlerContext,
  isSecureContext,
  json,
  parseCookie,
  parseJsonBody,
  resolveOAuthRedirectUri,
  validateAllowedUrl,
} from './http';
import { checkIdentifierRateLimit, checkRateLimit } from './rate-limit';

export async function handleMagicLink(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    if (ctx.config.passwordless?.magicLink === false) {
      return json({ error: 'Magic link sign-in is disabled.' }, 404);
    }
    const rl = await checkRateLimit(ctx.config, req, 'magic-link', 5, 60_000);
    if (rl) return rl;

    const requestUrl = new URL(req.url);
    const body = await parseJsonBody<{ email?: unknown; callbackUrl?: unknown }>(req);
    const email = typeof body.email === 'string' ? body.email : '';
    const clientCallbackUrl = typeof body.callbackUrl === 'string' ? body.callbackUrl : undefined;

    if (!email) {
      return json({ error: 'email is required' }, 400);
    }

    const emailRl = await checkIdentifierRateLimit(ctx.config, 'magic-link:email', email, 5, 60_000);
    if (emailRl) return emailRl;

    const rawCallbackUrl = clientCallbackUrl ?? ctx.config.magicLinkUrl;
    if (!rawCallbackUrl) {
      return json({ error: 'callbackUrl is required' }, 400);
    }

    const validatedCallbackUrl = validateAllowedUrl(
      rawCallbackUrl,
      ctx.config,
      requestUrl,
      'callbackUrl',
      [ctx.config.magicLinkUrl]
    );

    await ctx.flows.requestMagicLink(email, validatedCallbackUrl);
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleMagicLinkVerify(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    if (ctx.config.passwordless?.magicLink === false) {
      return json({ error: 'Magic link sign-in is disabled.' }, 404);
    }
    const url = new URL(req.url);
    const token = url.searchParams.get('token');
    const email = url.searchParams.get('email');

    if (!token || !email) return json({ error: 'token and email are required' }, 400);

    const result = await ctx.flows.verifyMagicLink(token, email);
    const setCookie = buildSetCookieHeader(
      result.token,
      ctx.config.cookies,
      ctx.config.session?.expiresIn,
      ctx.config
    );
    return json(
      buildSessionPayload(ctx.config, result.user, result.token, result.expiresAt),
      200,
      { 'Set-Cookie': setCookie }
    );
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleOtpRequest(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    if (ctx.config.passwordless?.otp === false) {
      return json({ error: 'Email OTP sign-in is disabled.' }, 404);
    }
    const rl = await checkRateLimit(ctx.config, req, 'otp-request', 5, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ email?: unknown }>(req);
    const email = typeof body.email === 'string' ? body.email : '';
    if (!email) return json({ error: 'email is required' }, 400);

    const emailRl = await checkIdentifierRateLimit(ctx.config, 'otp-request:email', email, 5, 60_000);
    if (emailRl) return emailRl;

    await ctx.flows.requestOtp(email);
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleOtpVerify(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    if (ctx.config.passwordless?.otp === false) {
      return json({ error: 'Email OTP sign-in is disabled.' }, 404);
    }
    const rl = await checkRateLimit(ctx.config, req, 'otp-verify', 5, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ email?: unknown; code?: unknown }>(req);
    const email = typeof body.email === 'string' ? body.email : '';
    const code = typeof body.code === 'string' ? body.code : '';
    if (!email || !code) return json({ error: 'email and code are required' }, 400);

    const emailRl = await checkIdentifierRateLimit(ctx.config, 'otp-verify:email', email, 5, 60_000);
    if (emailRl) return emailRl;

    const result = await ctx.flows.verifyOtp(email, code);
    const setCookie = buildSetCookieHeader(
      result.token,
      ctx.config.cookies,
      ctx.config.session?.expiresIn,
      ctx.config
    );
    return json(
      buildSessionPayload(ctx.config, result.user, result.token, result.expiresAt),
      200,
      { 'Set-Cookie': setCookie }
    );
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleOAuthRedirect(
  ctx: HandlerContext,
  req: Request,
  providerId: string
): Promise<Response> {
  try {
    const requestUrl = new URL(req.url);
    const provider = ctx.providers.find(p => p.id === providerId && isOAuthProvider(p));
    if (!provider || !isOAuthProvider(provider)) {
      return json({ error: `Unknown OAuth provider: ${providerId}` }, 404);
    }

    const redirectToParam = requestUrl.searchParams.get('redirectTo');
    const validatedRedirectTo = redirectToParam !== null
      ? validateAllowedUrl(redirectToParam, ctx.config, requestUrl, 'redirectTo')
      : null;

    const state = generateToken(16);
    const redirectUriOverride = resolveOAuthRedirectUri(requestUrl, 'oauth', providerId, ctx.config);

    let pkceVerifier: string | null = null;
    let pkceChallenge: { codeChallenge: string; codeChallengeMethod: 'S256' } | undefined;
    if (provider.supportsPkce) {
      pkceVerifier = generateToken(32);
      const digest = await sha256Bytes(pkceVerifier);
      pkceChallenge = {
        codeChallenge: bytesToBase64Url(digest),
        codeChallengeMethod: 'S256',
      };
    }

    const authUrl = provider.prepareAuthorizationUrl
      ? await provider.prepareAuthorizationUrl(state, redirectUriOverride, pkceChallenge)
      : provider.getAuthorizationUrl(state, redirectUriOverride, pkceChallenge);

    const secure = isSecureContext(ctx.config);
    const stateCookie = buildGenericCookie(`oauth_state_${providerId}`, state, 300, secure);

    const headers = new Headers({ Location: authUrl });
    headers.append('Set-Cookie', stateCookie);

    if (pkceVerifier) {
      headers.append(
        'Set-Cookie',
        buildGenericCookie(`oauth_pkce_${providerId}`, pkceVerifier, 300, secure)
      );
    }

    if (validatedRedirectTo) {
      headers.append(
        'Set-Cookie',
        buildGenericCookie(`oauth_redirect_${providerId}`, validatedRedirectTo, 300, secure)
      );
    } else {
      headers.append(
        'Set-Cookie',
        buildGenericCookie(`oauth_redirect_${providerId}`, '', 0, secure)
      );
    }

    return new Response(null, {
      status: 302,
      headers,
    });
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleOAuthCallback(
  ctx: HandlerContext,
  req: Request,
  providerId: string
): Promise<Response> {
  try {
    const url = new URL(req.url);
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const errorParam = url.searchParams.get('error');

    if (errorParam) return json({ error: `OAuth error: ${errorParam}` }, 400);
    if (!code || !state) return json({ error: 'code and state are required' }, 400);

    const cookieHeader = req.headers.get('cookie') || '';
    const storedState = parseCookie(cookieHeader, `oauth_state_${providerId}`);
    if (!storedState) {
      return json({ error: 'OAuth state cookie missing. Session may have expired.' }, 400);
    }

    const codeVerifier = parseCookie(cookieHeader, `oauth_pkce_${providerId}`) ?? undefined;
    const redirectUriOverride = resolveOAuthRedirectUri(url, 'callback', providerId, ctx.config);
    const result = await ctx.flows.handleOAuthCallback(
      providerId,
      code,
      state,
      storedState,
      redirectUriOverride,
      codeVerifier
    );

    const secure = isSecureContext(ctx.config);
    const authCookie = buildSetCookieHeader(
      result.token,
      ctx.config.cookies,
      ctx.config.session?.expiresIn,
      ctx.config
    );
    const clearState = buildGenericCookie(`oauth_state_${providerId}`, '', 0, secure);

    const rawRedirectTo = parseCookie(cookieHeader, `oauth_redirect_${providerId}`);
    const headers = new Headers();
    headers.append('Set-Cookie', authCookie);
    headers.append('Set-Cookie', clearState);
    if (codeVerifier !== undefined) {
      headers.append(
        'Set-Cookie',
        buildGenericCookie(`oauth_pkce_${providerId}`, '', 0, secure)
      );
    }

    if (rawRedirectTo) {
      const validatedRedirectTo = validateAllowedUrl(
        rawRedirectTo,
        ctx.config,
        url,
        'redirectTo'
      );
      headers.append(
        'Set-Cookie',
        buildGenericCookie(`oauth_redirect_${providerId}`, '', 0, secure)
      );
      headers.set('Location', validatedRedirectTo);
      return new Response(null, { status: 302, headers });
    }

    headers.set('Content-Type', 'application/json');
    return new Response(
      JSON.stringify(
        buildSessionPayload(ctx.config, result.user, result.token, result.expiresAt)
      ),
      {
        status: 200,
        headers,
      }
    );
  } catch (e) {
    return errorResponse(e);
  }
}
