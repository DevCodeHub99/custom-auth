import { AuthError, MissingAdapterError } from '../errors';
import { clearCookieHeader, errorResponse, json } from '../handlers/http';
import { AuthPlugin, AuthPluginContext, AuthPluginDiagnostic } from '../interfaces';

export interface SessionsPluginOptions {
  /** Base path for session endpoints relative to auth root. Default: `'/sessions'`. */
  path?: string;
}

function normalizeRoutePrefix(path?: string): string {
  const raw = (path ?? '/sessions').trim();
  const withLeading = raw.startsWith('/') ? raw : `/${raw}`;
  return withLeading.replace(/\/+$/, '') || '/sessions';
}

/**
 * Plugin exposing active session management endpoints:
 * - `GET /sessions` — lists non-expired sessions for the signed-in user (`current: true` for caller)
 * - `DELETE /sessions/:id` — revokes a specific owned session
 * - `DELETE /sessions` — revokes other sessions (or all sessions with `?all=true`)
 */
export function sessionsPlugin(options: SessionsPluginOptions = {}): AuthPlugin {
  const prefix = normalizeRoutePrefix(options.path);

  return {
    id: 'sessions',
    doctor(config): AuthPluginDiagnostic[] {
      if (config.adapter && typeof config.adapter.listSessionsByUserId !== 'function') {
        return [
          {
            code: 'SESSIONS_PLUGIN_MISSING_ADAPTER_METHOD',
            severity: 'warning',
            field: 'adapter.listSessionsByUserId',
            message:
              '`sessionsPlugin` requires `adapter.listSessionsByUserId` (available on `MemoryAdapter` or custom adapters).',
          },
        ];
      }
      return [];
    },
    routes: {
      [`GET ${prefix}`]: async (ctx: AuthPluginContext, req: Request) => {
        try {
          const auth = await ctx.requireAuth(req);
          const db = ctx.config.adapter;
          if (!db || typeof db.listSessionsByUserId !== 'function') {
            throw new MissingAdapterError('listSessionsByUserId');
          }

          const now = new Date();
          const sessions = (await db.listSessionsByUserId(auth.userId, { limit: 100 }))
            .map(s => {
              const exp = s.expiresAt instanceof Date ? s.expiresAt : new Date(s.expiresAt);
              return { s, exp };
            })
            .filter(({ exp }) => exp >= now)
            .map(({ s, exp }) => ({
              id: s.id,
              userId: s.userId,
              expiresAt: exp.toISOString(),
              current: auth.jti === s.id,
            }));

          return json({ sessions }, 200);
        } catch (e) {
          return errorResponse(e);
        }
      },

      [`DELETE ${prefix}`]: async (ctx: AuthPluginContext, req: Request) => {
        try {
          const auth = await ctx.requireAuth(req);
          const db = ctx.config.adapter;
          if (!db || typeof db.deleteSession !== 'function') {
            throw new MissingAdapterError('deleteSession');
          }

          const url = new URL(req.url);
          const includeAll = url.searchParams.get('all') === 'true';

          if (includeAll) {
            if (typeof db.deleteSessionsByUserId === 'function') {
              await db.deleteSessionsByUserId(auth.userId);
            } else if (typeof db.listSessionsByUserId === 'function') {
              const all = await db.listSessionsByUserId(auth.userId);
              await Promise.all(all.map(s => db.deleteSession!(s.id)));
            } else {
              throw new MissingAdapterError('deleteSessionsByUserId');
            }
            return json({ success: true, revokedAll: true }, 200, {
              'Set-Cookie': clearCookieHeader(ctx.config.cookies, ctx.config),
            });
          }

          if (typeof db.deleteOtherSessionsByUserId === 'function') {
            const revokedCount = await db.deleteOtherSessionsByUserId(auth.userId, auth.jti);
            return json({ success: true, revokedCount }, 200);
          }

          if (typeof db.listSessionsByUserId !== 'function') {
            throw new MissingAdapterError('listSessionsByUserId');
          }
          const sessions = await db.listSessionsByUserId(auth.userId);
          const toRevoke = sessions.filter(s => s.id !== auth.jti);
          await Promise.all(toRevoke.map(s => db.deleteSession!(s.id)));

          return json({ success: true, revokedCount: toRevoke.length }, 200);
        } catch (e) {
          return errorResponse(e);
        }
      },

      [`DELETE ${prefix}/:id`]: async (
        ctx: AuthPluginContext,
        req: Request,
        params: Record<string, string>
      ) => {
        try {
          const auth = await ctx.requireAuth(req);
          const db = ctx.config.adapter;
          if (!db || typeof db.listSessionsByUserId !== 'function') {
            throw new MissingAdapterError('listSessionsByUserId');
          }
          if (typeof db.deleteSession !== 'function') {
            throw new MissingAdapterError('deleteSession');
          }

          const targetId = params.id;
          if (!targetId) {
            throw new AuthError('Session id is required.', 'UNKNOWN', 400);
          }

          if (typeof db.deleteSessionByIdAndUserId === 'function') {
            const deleted = await db.deleteSessionByIdAndUserId(targetId, auth.userId);
            if (!deleted) {
              throw new AuthError('Session not found.', 'UNKNOWN', 404);
            }
          } else {
            if (typeof db.listSessionsByUserId !== 'function') {
              throw new MissingAdapterError('listSessionsByUserId');
            }
            if (typeof db.deleteSession !== 'function') {
              throw new MissingAdapterError('deleteSession');
            }

            const owned = await db.listSessionsByUserId(auth.userId);
            const target = owned.find(s => s.id === targetId);
            if (!target) {
              throw new AuthError('Session not found.', 'UNKNOWN', 404);
            }

            await db.deleteSession(targetId);
          }

          const headers = new Headers();
          if (targetId === auth.jti) {
            headers.set('Set-Cookie', clearCookieHeader(ctx.config.cookies, ctx.config));
          }
          return json({ success: true, revokedId: targetId }, 200, headers);
        } catch (e) {
          return errorResponse(e);
        }
      },
    },
  };
}
