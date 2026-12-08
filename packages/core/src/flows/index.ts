import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { resolveAuthConfig } from '../config';
import { AuthConfig, Provider, ResolvedAuthConfig, User } from '../interfaces';
import { normalizeProviders } from '../providers';
import { SessionManager } from '../session';
import {
  deleteUserFlow,
  exportUserDataFlow,
  loginFlow,
  LoginResult,
  registerFlow,
  RegisterResult,
  requestPasswordResetFlow,
  resetPasswordFlow,
  updatePasswordFlow,
  updateProfileFlow,
  UserDataExport,
  verifyEmailFlow,
} from './credentials';
import {
  disableMfaFlow,
  enableMfaFlow,
  setupMfaFlow,
  verifyMfaTokenFlow,
} from './mfa';
import { handleOAuthCallbackFlow } from './oauth';
import {
  requestMagicLinkFlow,
  requestOtpFlow,
  verifyMagicLinkFlow,
  verifyOtpFlow,
} from './passwordless';
import { FlowContext } from './shared';
import {
  generateLoginOptionsFlow,
  generateRegistrationOptionsFlow,
  verifyLoginFlow,
  verifyRegistrationFlow,
} from './webauthn';

export type { LoginResult, RegisterResult, UserDataExport } from './credentials';

export class AuthFlows {
  private ctx: FlowContext;
  private config: ResolvedAuthConfig;

  constructor(
    config: AuthConfig,
    deps?: { sessionManager?: SessionManager; providers?: Provider[] }
  ) {
    this.config = resolveAuthConfig(config);
    this.ctx = {
      config: this.config,
      sessionManager: deps?.sessionManager ?? new SessionManager(this.config),
      providers: deps?.providers ?? normalizeProviders(this.config.providers) ?? [],
      otpAttempts: new Map(),
      mfaAttempts: new Map(),
    };
  }

  register(email: string, password?: string, name?: string): Promise<RegisterResult> {
    return registerFlow(this.ctx, email, password, name);
  }

  login(email: string, password?: string): Promise<LoginResult> {
    return loginFlow(this.ctx, email, password);
  }

  verifyMfaToken(
    tempToken: string,
    totpCode: string
  ): Promise<{ user: User; token: string; expiresAt: Date }> {
    return verifyMfaTokenFlow(this.ctx, tempToken, totpCode);
  }

  verifyEmail(token: string, email: string): Promise<{ user: User }> {
    return verifyEmailFlow(this.ctx, token, email);
  }

  requestMagicLink(email: string, callbackUrl?: string): Promise<void> {
    return requestMagicLinkFlow(this.ctx, email, callbackUrl);
  }

  verifyMagicLink(
    token: string,
    email: string
  ): Promise<{ user: User; token: string; expiresAt: Date }> {
    return verifyMagicLinkFlow(this.ctx, token, email);
  }

  requestPasswordReset(email: string, resetUrl: string): Promise<void> {
    return requestPasswordResetFlow(this.ctx, email, resetUrl);
  }

  resetPassword(token: string, email: string, newPassword: string): Promise<void> {
    return resetPasswordFlow(this.ctx, token, email, newPassword);
  }

  setupMfa(userId: string): Promise<{ secret: string; qrCodeUrl: string; otpauthUrl: string }> {
    return setupMfaFlow(this.ctx, userId);
  }

  enableMfa(userId: string, codeOrSecret: string, maybeCode?: string): Promise<void> {
    return enableMfaFlow(this.ctx, userId, codeOrSecret, maybeCode);
  }

  disableMfa(userId: string, totpCode: string): Promise<void> {
    return disableMfaFlow(this.ctx, userId, totpCode);
  }

  handleOAuthCallback(
    providerId: string,
    code: string,
    state: string,
    storedState: string,
    redirectUriOverride?: string,
    codeVerifier?: string
  ): Promise<{ user: User; token: string; expiresAt: Date }> {
    return handleOAuthCallbackFlow(
      this.ctx,
      providerId,
      code,
      state,
      storedState,
      redirectUriOverride,
      codeVerifier
    );
  }

  requestOtp(email: string): Promise<void> {
    return requestOtpFlow(this.ctx, email);
  }

  verifyOtp(
    email: string,
    code: string
  ): Promise<{ user: User; token: string; expiresAt: Date }> {
    return verifyOtpFlow(this.ctx, email, code);
  }

  generateRegistrationOptions(userId: string): Promise<PublicKeyCredentialCreationOptionsJSON> {
    return generateRegistrationOptionsFlow(this.ctx, userId);
  }

  verifyRegistration(
    userId: string,
    response: RegistrationResponseJSON,
    challenge: string
  ): Promise<void> {
    return verifyRegistrationFlow(this.ctx, userId, response, challenge);
  }

  generateLoginOptions(email?: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
    return generateLoginOptionsFlow(this.ctx, email);
  }

  verifyLogin(
    response: AuthenticationResponseJSON,
    challenge: string
  ): Promise<{ user: User; token: string; expiresAt: Date }> {
    return verifyLoginFlow(this.ctx, response, challenge);
  }

  updatePassword(
    userId: string,
    currentPassword: string,
    newPassword: string
  ): Promise<void> {
    return updatePasswordFlow(this.ctx, userId, currentPassword, newPassword);
  }

  updateProfile(
    userId: string,
    data: { name?: string; email?: string }
  ): Promise<User> {
    return updateProfileFlow(this.ctx, userId, data);
  }

  exportUserData(userId: string): Promise<UserDataExport> {
    return exportUserDataFlow(this.ctx, userId);
  }

  deleteUser(userId: string): Promise<void> {
    return deleteUserFlow(this.ctx, userId);
  }
}
