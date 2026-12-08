import { fireSuccess } from '../flows/shared';
import {
  buildSessionPayload,
  buildSetCookieHeader,
  clearCookieHeader,
  errorResponse,
  extractToken,
  HandlerContext,
  json,
  parseJsonBody,
  resolveUserFromPayload,
  sanitizeUser,
} from './http';
import { checkIdentifierRateLimit, checkRateLimit } from './rate-limit';

export async function handleRegister(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'register', 5, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ email?: unknown; password?: unknown; name?: unknown }>(req);
    const email = typeof body.email === 'string' ? body.email : '';
    if (!email) return json({ error: 'email is required' }, 400);

    const emailRl = await checkIdentifierRateLimit(ctx.config, 'register:email', email, 5, 60_000);
    if (emailRl) return emailRl;

    const password = typeof body.password === 'string' ? body.password : undefined;
    const name = typeof body.name === 'string' ? body.name : undefined;

    const result = await ctx.flows.register(email, password, name);
    if (result.token && result.expiresAt) {
      const setCookie = buildSetCookieHeader(
        result.token,
        ctx.config.cookies,
        ctx.config.session?.expiresIn,
        ctx.config
      );
      return json(
        buildSessionPayload(ctx.config, result.user, result.token, result.expiresAt),
        201,
        { 'Set-Cookie': setCookie }
      );
    }

    return json(
      {
        user: sanitizeUser(result.user),
        requiresEmailVerification: true,
      },
      201
    );
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleLogin(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'login', 10, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ email?: unknown; password?: unknown }>(req);
    const email = typeof body.email === 'string' ? body.email : '';
    if (!email) return json({ error: 'email is required' }, 400);

    const emailRl = await checkIdentifierRateLimit(ctx.config, 'login:email', email, 10, 60_000);
    if (emailRl) return emailRl;

    const password = typeof body.password === 'string' ? body.password : undefined;
    const result = await ctx.flows.login(email, password);

    if ('mfaRequired' in result) {
      return json({ mfaRequired: true, tempToken: result.tempToken }, 200);
    }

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

export async function handleLogout(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const token = extractToken(req);

    if (token && ctx.config.adapter?.deleteSession) {
      const payload = await ctx.sessionManager.verifyToken(token);
      if (payload?.jti) {
        await ctx.config.adapter.deleteSession(payload.jti);
      }
    }

    const clearCookie = clearCookieHeader(ctx.config.cookies, ctx.config);
    return json({ success: true }, 200, { 'Set-Cookie': clearCookie });
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleRefresh(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'refresh', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'No session token provided.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload || !payload.sub) {
      return json({ error: 'Invalid or expired token.' }, 401);
    }

    if (payload.jti && ctx.config.adapter?.deleteSession) {
      await ctx.config.adapter.deleteSession(payload.jti);
    }

    const user = await resolveUserFromPayload(
      ctx.config.adapter,
      payload as Record<string, unknown>
    );
    if (!user) return json({ error: 'User not found.' }, 401);

    const { token: newToken, expiresAt } = await ctx.sessionManager.createSessionToken(user);
    const setCookie = buildSetCookieHeader(
      newToken,
      ctx.config.cookies,
      ctx.config.session?.expiresIn,
      ctx.config
    );

    await fireSuccess(ctx.config, {
      event: 'token-refresh',
      userId: user.id,
      email: user.email,
      timestamp: new Date(),
    });

    return json(
      buildSessionPayload(ctx.config, null, newToken, expiresAt),
      200,
      { 'Set-Cookie': setCookie }
    );
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleSession(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const token = extractToken(req);
    if (!token) return json({ user: null, expiresAt: null }, 200);

    const verified = await ctx.sessionManager.verifySessionToken(token);
    if (!verified || !verified.payload.sub) {
      return json({ user: null, expiresAt: null }, 200);
    }

    const { payload, session } = verified;
    let sessionExpiresAt: Date | null =
      typeof payload.exp === 'number' ? new Date(payload.exp * 1000) : null;
    if (session?.expiresAt) {
      sessionExpiresAt =
        session.expiresAt instanceof Date ? session.expiresAt : new Date(session.expiresAt);
    }

    const user = await resolveUserFromPayload(
      ctx.config.adapter,
      payload as Record<string, unknown>
    );
    if (!user) return json({ user: null, expiresAt: null }, 200);

    return json(
      {
        user: sanitizeUser(user),
        expiresAt: sessionExpiresAt ? sessionExpiresAt.toISOString() : null,
      },
      200
    );
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleVerifyEmail(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const url = new URL(req.url);
    const token = url.searchParams.get('token');
    const email = url.searchParams.get('email');

    if (!token || !email) return json({ error: 'token and email are required' }, 400);

    const result = await ctx.flows.verifyEmail(token, email);
    return json({ user: sanitizeUser(result.user) }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleForgotPassword(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'forgot-password', 5, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ email?: unknown }>(req);
    const email = typeof body.email === 'string' ? body.email : '';
    if (!email) return json({ error: 'email is required' }, 400);

    const emailRl = await checkIdentifierRateLimit(ctx.config, 'forgot-password:email', email, 5, 60_000);
    if (emailRl) return emailRl;

    if (!ctx.config.resetPasswordUrl) {
      return json({ error: 'resetPasswordUrl is not configured.' }, 500);
    }

    await ctx.flows.requestPasswordReset(email, ctx.config.resetPasswordUrl);
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleResetPassword(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'reset-password', 5, 60_000);
    if (rl) return rl;

    const body = await parseJsonBody<{ token?: unknown; email?: unknown; password?: unknown }>(req);
    const token = typeof body.token === 'string' ? body.token : '';
    const email = typeof body.email === 'string' ? body.email : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (!token || !email || !password) {
      return json({ error: 'token, email, and password are required' }, 400);
    }

    const emailRl = await checkIdentifierRateLimit(ctx.config, 'reset-password:email', email, 5, 60_000);
    if (emailRl) return emailRl;

    await ctx.flows.resetPassword(token, email, password);
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handlePasswordUpdate(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'password-update', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const userRl = await checkIdentifierRateLimit(ctx.config, 'password-update:user', payload.sub, 5, 60_000);
    if (userRl) return userRl;

    const body = await parseJsonBody<{ currentPassword?: unknown; newPassword?: unknown }>(req);
    const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

    if (!currentPassword || !newPassword) {
      return json({ error: 'currentPassword and newPassword are required' }, 400);
    }

    await ctx.flows.updatePassword(payload.sub, currentPassword, newPassword);
    return json({ success: true }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleProfileUpdate(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'profile-update', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const userRl = await checkIdentifierRateLimit(ctx.config, 'profile-update:user', payload.sub, 10, 60_000);
    if (userRl) return userRl;

    const body = await parseJsonBody<{ name?: unknown; email?: unknown }>(req);
    const updateData: { name?: string; email?: string } = {};
    if (typeof body.name === 'string') updateData.name = body.name;
    if (typeof body.email === 'string') updateData.email = body.email;

    const updatedUser = await ctx.flows.updateProfile(payload.sub, updateData);
    return json({ user: sanitizeUser(updatedUser) }, 200);
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleExportAccount(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'account-export', 10, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const userRl = await checkIdentifierRateLimit(ctx.config, 'account-export:user', payload.sub, 10, 60_000);
    if (userRl) return userRl;

    const exportData = await ctx.flows.exportUserData(payload.sub);
    return json(exportData, 200, { 'Cache-Control': 'no-store' });
  } catch (e) {
    return errorResponse(e);
  }
}

export async function handleDeleteAccount(ctx: HandlerContext, req: Request): Promise<Response> {
  try {
    const rl = await checkRateLimit(ctx.config, req, 'account-delete', 5, 60_000);
    if (rl) return rl;

    const token = extractToken(req);
    if (!token) return json({ error: 'Authentication required.' }, 401);

    const payload = await ctx.sessionManager.verifyToken(token);
    if (!payload?.sub) return json({ error: 'Invalid session.' }, 401);

    const userRl = await checkIdentifierRateLimit(ctx.config, 'account-delete:user', payload.sub, 5, 60_000);
    if (userRl) return userRl;

    await ctx.flows.deleteUser(payload.sub);
    const clearCookie = clearCookieHeader(ctx.config.cookies, ctx.config);
    return json({ success: true, deleted: true }, 200, { 'Set-Cookie': clearCookie });
  } catch (e) {
    return errorResponse(e);
  }
}
