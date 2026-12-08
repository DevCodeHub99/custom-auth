import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { sha256Hex } from '../utils/crypto';
import {
  buildSessionPayload,
  buildSetCookieHeader,
  errorResponse,
  extractToken,
  HandlerContext,
  json,
  parseJsonBody,
} from './http';
import { checkIdentifierRateLimit, checkRateLimit } from './rate-limit';

export async function handleMfaVerify(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'mfa-verify', 5, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ tempToken?: unknown; code?: unknown }>(req);
    const tempToken = typeof body.tempToken === 'string' ? body.tempToken : '';
    const code = typeof body.code === 'string' ? body.code : '';
    if (!tempToken || !code) {
      return json({ error: 'tempToken and code are required' }, 400);
    }

    const tokenKey = await sha256Hex(tempToken);
    const tokenRl = await checkIdentifierRateLimit(ctx.config, 'mfa-verify:token', tokenKey, 5, 60_000);
    if (tokenRl) return tokenRl;

    const result = await ctx.flows.verifyMfaToken(tempToken, code);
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

export async function handleMfaSetup(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'mfa-setup', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const userRl = await checkIdentifierRateLimit(ctx.config, 'mfa-setup:user', payload.sub, 5, 60_000);
    if (userRl) return userRl;

    const result = await ctx.flows.setupMfa(payload.sub);
    return json(result, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleMfaEnable(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'mfa-enable', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const userRl = await checkIdentifierRateLimit(ctx.config, 'mfa-enable:user', payload.sub, 5, 60_000);
    if (userRl) return userRl;

    const body = await parseJsonBody<{ secret?: unknown; code?: unknown }>(req);
    const secret = typeof body.secret === 'string' ? body.secret : undefined;
    const code = typeof body.code === 'string' ? body.code : '';

    if (!code) return json({ error: 'code is required' }, 400);

    if (secret !== undefined) {
      await ctx.flows.enableMfa(payload.sub, secret, code);
    } else {
      await ctx.flows.enableMfa(payload.sub, code);
    }
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleMfaDisable(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'mfa-disable', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const userRl = await checkIdentifierRateLimit(ctx.config, 'mfa-disable:user', payload.sub, 5, 60_000);
    if (userRl) return userRl;

    const body = await parseJsonBody<{ code?: unknown }>(req);
    const code = typeof body.code === 'string' ? body.code : '';
    if (!code) return json({ error: 'code is required' }, 400);

    await ctx.flows.disableMfa(payload.sub, code);
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleWebAuthnRegisterOptions(
  ctx: HandlerContext,
  req: Request
): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'webauthn-register-options', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const options = await ctx.flows.generateRegistrationOptions(payload.sub);
    return json(options, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleWebAuthnRegisterVerify(
  ctx: HandlerContext,
  req: Request
): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'webauthn-register-verify', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const body = await parseJsonBody<{ response?: unknown; challenge?: unknown }>(req);
    const response = body.response as RegistrationResponseJSON | undefined;
    const challenge = typeof body.challenge === 'string' ? body.challenge : '';

    if (
      !response ||
      typeof response !== 'object' ||
      typeof response.id !== 'string' ||
      !response.id.trim() ||
      !challenge
    ) {
      return json({ error: 'response and challenge are required' }, 400);
    }

    await ctx.flows.verifyRegistration(payload.sub, response, challenge);
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleWebAuthnLoginOptions(
  ctx: HandlerContext,
  req: Request
): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'webauthn-login-options', 10, 60_000);
    if (rl) return rl;

    let email: string | undefined;
    try {
      const text = await req.text();
      if (text.trim()) {
        const parsed = JSON.parse(text) as { email?: unknown };
        if (parsed && typeof parsed.email === 'string' && parsed.email.trim()) {
          email = parsed.email;
        }
      }
    } catch {
      return json({ error: 'Invalid JSON request body.' }, 400);
    }

    if (email) {
      const emailRl = await checkIdentifierRateLimit(
        ctx.config,
        'webauthn-login-options:email',
        email,
        10,
        60_000
      );
      if (emailRl) return emailRl;
    }

    const options = await ctx.flows.generateLoginOptions(email);
    return json(options, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleWebAuthnLoginVerify(
  ctx: HandlerContext,
  req: Request
): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'webauthn-login-verify', 10, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ response?: unknown; challenge?: unknown }>(req);
    const response = body.response as AuthenticationResponseJSON | undefined;
    const challenge = typeof body.challenge === 'string' ? body.challenge : '';

    if (
      !response ||
      typeof response !== 'object' ||
      typeof response.id !== 'string' ||
      !response.id.trim() ||
      !challenge
    ) {
      return json({ error: 'response and challenge are required' }, 400);
    }

    const result = await ctx.flows.verifyLogin(response, challenge);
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
