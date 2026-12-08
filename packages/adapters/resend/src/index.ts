/**
 * @custom-auth/adapter-resend
 *
 * Edge-compatible email adapter using the Resend API (https://resend.com).
 * Uses only fetch() — no Node.js dependencies. Works in Vercel Edge, Cloudflare
 * Workers, Bun, Deno, and browser environments.
 *
 * Usage:
 *
 *   import { ResendEmailAdapter } from '@custom-auth/adapter-resend';
 *
 *   const auth = createAuth({
 *     secret: process.env.AUTH_SECRET!,
 *     emailAdapter: new ResendEmailAdapter({
 *       apiKey: process.env.RESEND_API_KEY!,
 *       from: 'Auth <noreply@yourdomain.com>',
 *     }),
 *   });
 */

import type { EmailAdapter } from '@custom-auth/core';

// ── Config ────────────────────────────────────────────────────────────────

export interface ResendEmailAdapterConfig {
  /** Resend API key (re_...). */
  apiKey: string;
  /** Sender address. Must be verified in your Resend account. */
  from: string;
  /**
   * Override the default email templates.
   * Each function receives (email, url) and must return { subject, html, text? }.
   */
  templates?: Partial<EmailTemplates>;
  /**
   * Request timeout in milliseconds for Resend API calls.
   * Default: 10_000 (10 seconds).
   */
  timeoutMs?: number;
}

export interface EmailTemplate {
  subject: string;
  html: string;
  text?: string;
}

export interface EmailTemplates {
  verification: (email: string, url: string) => EmailTemplate;
  passwordReset: (email: string, url: string) => EmailTemplate;
  magicLink: (email: string, url: string) => EmailTemplate;
  otp?: (email: string, code: string) => EmailTemplate;
}

// ── HTML escaping ─────────────────────────────────────────────────────────

/**
 * Escapes HTML special characters to prevent HTML and attribute injection
 * when interpolating untrusted or dynamic values into HTML email templates.
 */
export function escapeHtml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validates that an outbound email action URL uses `http:` or `https:`
 * without embedded credentials.
 */
export function validateEmailUrl(url: string): string {
  if (typeof url !== 'string' || url.trim().length === 0) {
    throw new Error('ResendEmailAdapter: email link URL must be a non-empty http:// or https:// URL.');
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('ResendEmailAdapter: email link URL must be a valid http:// or https:// URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('ResendEmailAdapter: email link URL must use http: or https: protocol.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('ResendEmailAdapter: email link URL must not contain embedded credentials.');
  }
  return url;
}

function assertValidEmailAddress(email: string): string {
  if (typeof email !== 'string' || email.trim().length === 0 || /[\r\n\0]/.test(email)) {
    throw new Error('ResendEmailAdapter: invalid recipient email address.');
  }
  return email.trim();
}

// ── Default templates ─────────────────────────────────────────────────────

const defaultTemplates: EmailTemplates = {
  verification: (_email, url) => {
    const safeUrl = escapeHtml(validateEmailUrl(url));
    return {
      subject: 'Verify your email address',
      html: `
      <div lang="en" style="font-family: sans-serif; max-width: 480px; margin: 0 auto;">
        <h2>Verify your email</h2>
        <p>Click the link below to verify your email address. The link expires in 24 hours.</p>
        <a href="${safeUrl}" style="display:inline-block;padding:12px 24px;background:#2563eb;color:#fff;border-radius:6px;text-decoration:none;font-weight:600;">
          Verify Email
        </a>
        <p style="color:#4b5563;font-size:13px;margin-top:16px;">
          Or copy this URL: <a href="${safeUrl}">${safeUrl}</a>
        </p>
      </div>
    `,
      text: `Verify your email by visiting: ${url}`,
    };
  },

  passwordReset: (_email, url) => {
    const safeUrl = escapeHtml(validateEmailUrl(url));
    return {
      subject: 'Reset your password',
      html: `
      <div lang="en" style="font-family: sans-serif; max-width: 480px; margin: 0 auto;">
        <h2>Reset your password</h2>
        <p>Click the link below to set a new password. The link expires in 1 hour.</p>
        <a href="${safeUrl}" style="display:inline-block;padding:12px 24px;background:#2563eb;color:#fff;border-radius:6px;text-decoration:none;font-weight:600;">
          Reset Password
        </a>
        <p style="color:#4b5563;font-size:13px;margin-top:16px;">
          If you didn't request a password reset, you can safely ignore this email.
        </p>
        <p style="color:#4b5563;font-size:13px;">
          Or copy this URL: <a href="${safeUrl}">${safeUrl}</a>
        </p>
      </div>
    `,
      text: `Reset your password by visiting: ${url}`,
    };
  },

  magicLink: (_email, url) => {
    const safeUrl = escapeHtml(validateEmailUrl(url));
    return {
      subject: 'Your sign-in link',
      html: `
      <div lang="en" style="font-family: sans-serif; max-width: 480px; margin: 0 auto;">
        <h2>Sign in to your account</h2>
        <p>Click the link below to sign in. The link expires in 15 minutes and can only be used once.</p>
        <a href="${safeUrl}" style="display:inline-block;padding:12px 24px;background:#2563eb;color:#fff;border-radius:6px;text-decoration:none;font-weight:600;">
          Sign In
        </a>
        <p style="color:#4b5563;font-size:13px;margin-top:16px;">
          If you didn't request this link, you can safely ignore this email.
        </p>
        <p style="color:#4b5563;font-size:13px;">
          Or copy this URL: <a href="${safeUrl}">${safeUrl}</a>
        </p>
      </div>
    `,
      text: `Sign in by visiting: ${url}`,
    };
  },

  otp: (_email, code) => {
    const safeCode = escapeHtml(code);
    return {
      subject: 'Your one-time password (OTP)',
      html: `
      <div lang="en" style="font-family: sans-serif; max-width: 480px; margin: 0 auto;">
        <h2>Your verification code</h2>
        <p>Use the following one-time password to sign in. This code expires in 5 minutes.</p>
        <div style="font-size:32px;font-weight:700;letter-spacing:4px;color:#2563eb;background:#f3f4f6;padding:16px;text-align:center;border-radius:6px;margin-bottom:24px;font-family:monospace;">
          ${safeCode}
        </div>
        <p style="color:#4b5563;font-size:13px;margin-top:16px;">
          If you didn't request this code, you can safely ignore this email.
        </p>
      </div>
    `,
      text: `Your verification code is: ${code}`,
    };
  },
};

// ── Adapter ───────────────────────────────────────────────────────────────

export class ResendEmailAdapter implements EmailAdapter {
  private readonly apiKey: string;
  private readonly from: string;
  private readonly templates: EmailTemplates;
  private readonly timeoutMs: number;

  constructor(config: ResendEmailAdapterConfig) {
    if (!config.apiKey) throw new Error('ResendEmailAdapter: apiKey is required.');
    if (!config.from) throw new Error('ResendEmailAdapter: from is required.');
    if (
      config.timeoutMs !== undefined &&
      (!Number.isFinite(config.timeoutMs) || config.timeoutMs <= 0)
    ) {
      throw new Error('ResendEmailAdapter: timeoutMs must be a positive number.');
    }

    this.apiKey = config.apiKey;
    this.from = config.from;
    this.templates = { ...defaultTemplates, ...config.templates };
    this.timeoutMs = config.timeoutMs ?? 10_000;
  }

  async sendVerificationEmail(email: string, url: string): Promise<void> {
    const safeEmail = assertValidEmailAddress(email);
    const safeUrl = validateEmailUrl(url);
    const tmpl = this.templates.verification(safeEmail, safeUrl);
    await this.send(safeEmail, tmpl);
  }

  async sendPasswordResetEmail(email: string, url: string): Promise<void> {
    const safeEmail = assertValidEmailAddress(email);
    const safeUrl = validateEmailUrl(url);
    const tmpl = this.templates.passwordReset(safeEmail, safeUrl);
    await this.send(safeEmail, tmpl);
  }

  async sendMagicLinkEmail(email: string, url: string): Promise<void> {
    const safeEmail = assertValidEmailAddress(email);
    const safeUrl = validateEmailUrl(url);
    const tmpl = this.templates.magicLink(safeEmail, safeUrl);
    await this.send(safeEmail, tmpl);
  }

  async sendOtpEmail(email: string, code: string): Promise<void> {
    if (!this.templates.otp) throw new Error('ResendEmailAdapter: OTP template builder is missing.');
    const safeEmail = assertValidEmailAddress(email);
    const tmpl = this.templates.otp(safeEmail, code);
    await this.send(safeEmail, tmpl);
  }

  // ── private ─────────────────────────────────────────────────────────

  private async send(to: string, template: EmailTemplate): Promise<void> {
    const body: Record<string, unknown> = {
      from: this.from,
      to: [to],
      subject: template.subject,
      html: template.html,
    };
    if (template.text) body.text = template.text;

    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!res.ok) {
      let detail = '';
      try {
        const data = await res.json();
        detail = data.message ?? JSON.stringify(data);
      } catch {
        detail = await res.text().catch(() => `HTTP ${res.status}`);
      }
      throw new Error(`ResendEmailAdapter: failed to send email — ${detail}`);
    }
  }
}
