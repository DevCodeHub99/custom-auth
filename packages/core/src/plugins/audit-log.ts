import { AuthErrorEvent, AuthEvent, AuthEventName, AuthPlugin } from '../interfaces';
import { sha256Hex } from '../utils/crypto';

export type AuditPiiMode = 'masked' | 'hashed' | 'raw';

export interface AuditLogEntry {
  outcome: 'success' | 'error';
  event: AuthEventName;
  userId?: string;
  email?: string;
  errorName?: string;
  errorMessage?: string;
  timestamp: string;
}

export interface AuditLogPluginOptions {
  /** Custom sink for normalized audit entries. Defaults to structured JSON `console.info`. */
  onEvent?: (entry: AuditLogEntry) => void | Promise<void>;
  /** Include error events. Default: `true`. */
  includeErrors?: boolean;
  /**
   * Controls PII handling (`email`, `userId`, email-like substrings in `errorMessage`):
   * - `'masked'` (default when using built-in console logger)
   * - `'hashed'` (SHA-256 hex digest)
   * - `'raw'` (default when custom `onEvent` is provided)
   */
  piiMode?: AuditPiiMode;
}

function maskEmailAddress(email: string): string {
  const atIdx = email.indexOf('@');
  if (atIdx <= 0) return '***';
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);
  const visible = local.length > 2 ? local.slice(0, 2) : local.slice(0, 1);
  return `${visible}***@${domain}`;
}

function maskIdentifier(value: string): string {
  if (value.length <= 4) return '***';
  return `${value.slice(0, 2)}***${value.slice(-2)}`;
}

function redactEmailsInMessage(message: string): string {
  return message.replace(/[^\s@]+@[^\s@]+\.[^\s@]+/g, '[redacted-email]');
}

async function formatPiiValue(
  value: string | undefined,
  mode: AuditPiiMode,
  kind: 'email' | 'userId'
): Promise<string | undefined> {
  if (value === undefined || mode === 'raw') return value;
  if (mode === 'masked') {
    return kind === 'email' ? maskEmailAddress(value) : maskIdentifier(value);
  }
  const normalized = kind === 'email' ? value.trim().toLowerCase() : value;
  return sha256Hex(normalized);
}

/**
 * Plugin that normalizes auth successes and recoverable auth errors into a unified
 * `AuditLogEntry` stream without coupling auth logic to a specific logger.
 */
export function auditLogPlugin(options: AuditLogPluginOptions = {}): AuthPlugin {
  const piiMode: AuditPiiMode = options.piiMode ?? (options.onEvent ? 'raw' : 'masked');
  const emit =
    options.onEvent ??
    ((entry: AuditLogEntry) => {
      console.info(`[custom-auth:audit] ${JSON.stringify(entry)}`);
    });

  return {
    id: 'audit-log',
    hooks: {
      onSuccess: async (event: AuthEvent) => {
        await emit({
          outcome: 'success',
          event: event.event,
          userId: await formatPiiValue(event.userId, piiMode, 'userId'),
          email: await formatPiiValue(event.email, piiMode, 'email'),
          timestamp: event.timestamp.toISOString(),
        });
      },
      ...(options.includeErrors !== false && {
        onError: async (event: AuthErrorEvent) => {
          await emit({
            outcome: 'error',
            event: event.event,
            email: await formatPiiValue(event.email, piiMode, 'email'),
            errorName: event.error.name,
            errorMessage:
              piiMode === 'raw' ? event.error.message : redactEmailsInMessage(event.error.message),
            timestamp: event.timestamp.toISOString(),
          });
        },
      }),
    },
  };
}
