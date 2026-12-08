import { EmailAdapter } from '../interfaces';

export interface ConsoleEmailAdapterOptions {
  /** Custom logger function. Defaults to `console.log`. */
  logger?: (message: string) => void;
  /** Logs a warning if instantiated with `NODE_ENV === 'production'`. Defaults to `true`. */
  warnInProduction?: boolean;
  /** Explicitly allows sending emails when `NODE_ENV === 'production'`. Defaults to `false`. */
  allowInProduction?: boolean;
}

/**
 * Zero-config `EmailAdapter` that logs verification links, password reset links,
 * magic links, and OTP codes to the console for local development.
 */
export class ConsoleEmailAdapter implements EmailAdapter {
  readonly allowInProduction: boolean;
  private readonly log: (message: string) => void;

  constructor(options: ConsoleEmailAdapterOptions = {}) {
    this.allowInProduction = options.allowInProduction === true;
    this.log = options.logger ?? ((msg: string) => console.log(msg));
    const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
    if (isProd && options.warnInProduction !== false) {
      console.warn(
        '[custom-auth] WARNING: ConsoleEmailAdapter only logs emails to stdout and should not be used in production.'
      );
    }
  }

  private assertSafeToSend(url?: string): void {
    const isProd = typeof process !== 'undefined' && process.env?.NODE_ENV === 'production';
    if (isProd && !this.allowInProduction) {
      throw new Error(
        'ConsoleEmailAdapter cannot send emails in production unless allowInProduction: true is configured.'
      );
    }
    if (url !== undefined) {
      let parsed: URL;
      try {
        parsed = new URL(url);
      } catch {
        throw new Error('Invalid email link URL.');
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('Invalid email link URL: only http:// and https:// schemes are allowed.');
      }
    }
  }

  async sendVerificationEmail(email: string, url: string): Promise<void> {
    this.assertSafeToSend(url);
    this.log(`[custom-auth][Email Verification] to=${email} url=${url}`);
  }

  async sendPasswordResetEmail(email: string, url: string): Promise<void> {
    this.assertSafeToSend(url);
    this.log(`[custom-auth][Password Reset] to=${email} url=${url}`);
  }

  async sendMagicLinkEmail(email: string, url: string): Promise<void> {
    this.assertSafeToSend(url);
    this.log(`[custom-auth][Magic Link] to=${email} url=${url}`);
  }

  async sendOtpEmail(email: string, code: string): Promise<void> {
    this.assertSafeToSend();
    this.log(`[custom-auth][Email OTP] to=${email} code=${code}`);
  }
}
