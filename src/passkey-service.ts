import { randomUUID } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { resolvePasskeyConfig, type PasskeyConfig, type PasskeyServiceConfig } from './config.js';
import { PasskeyError, asPasskeyError } from './errors.js';
import {
  StoreConflictError,
  type AtomicRegistrationStore,
  type CeremonyStore,
  type CredentialStore,
  type SessionStore,
  type UserStore,
} from './stores.js';
import { InMemoryCeremonyStore } from './stores.js';
import { SessionManager } from './session-manager.js';
import type {
  AuthenticatedSession,
  AuthenticationOptionsResult,
  Ceremony,
  CredentialRecord,
  PublicCredential,
  RegistrationOptionsResult,
  SessionToken,
  User,
} from './types.js';

export type WebAuthnPort = {
  generateRegistrationOptions: typeof generateRegistrationOptions;
  generateAuthenticationOptions: typeof generateAuthenticationOptions;
  verifyRegistrationResponse: typeof verifyRegistrationResponse;
  verifyAuthenticationResponse: typeof verifyAuthenticationResponse;
};

export type PasskeyServiceDependencies = {
  config: PasskeyConfig;
  users: UserStore;
  credentials: CredentialStore;
  sessions: SessionStore;
  ceremonies?: CeremonyStore;
  registrationStore?: AtomicRegistrationStore;
  webauthn?: WebAuthnPort;
  now?: () => number;
};

export type SignupInput = { username: string; displayName: string };

export class PasskeyService {
  readonly config: PasskeyServiceConfig;
  readonly sessionManager: SessionManager;
  private readonly ceremonies: CeremonyStore;
  private readonly webauthn: WebAuthnPort;
  private readonly now: () => number;
  readonly #dependencies: PasskeyServiceDependencies;

  constructor(dependencies: PasskeyServiceDependencies) {
    this.#dependencies = dependencies;
    const resolvedConfig = resolvePasskeyConfig(dependencies.config);
    const { sessionSecret: _sessionSecret, ...publicConfig } = resolvedConfig;
    this.config = publicConfig;
    this.ceremonies = dependencies.ceremonies ?? new InMemoryCeremonyStore();
    this.webauthn = dependencies.webauthn ?? {
      generateRegistrationOptions,
      generateAuthenticationOptions,
      verifyRegistrationResponse,
      verifyAuthenticationResponse,
    };
    this.now = dependencies.now ?? Date.now;
    this.sessionManager = new SessionManager(dependencies.sessions, resolvedConfig, this.now);
  }

  async beginSignup(input: SignupInput): Promise<RegistrationOptionsResult> {
    const { username, displayName } = this.validateSignupInput(input);
    if (await this.#dependencies.users.getUserByUsername(username)) {
      throw new PasskeyError('USERNAME_TAKEN', 'That username is already registered.');
    }
    const userId = randomUUID();
    const options = await this.generateRegistrationOptions(userId, username, displayName, []);
    const ceremonyId = randomUUID();
    await this.saveCeremony(ceremonyId, {
      kind: 'signup',
      challenge: options.challenge,
      userId,
      username,
      displayName,
      expiresAt: this.now() + this.config.challengeTtlMs,
    });
    return { ceremonyId, options };
  }

  private async saveCeremony(id: string, ceremony: Ceremony): Promise<void> {
    await this.ceremonies.put(id, ceremony);
  }

  async finishSignup(ceremonyId: string, response: RegistrationResponseJSON, credentialName = 'This device'): Promise<User> {
    this.validateCeremonyId(ceremonyId);
    this.validateRegistrationResponse(response);
    const ceremony = await this.consumeCeremony(ceremonyId, 'signup');
    if (ceremony.kind !== 'signup') throw new PasskeyError('CHALLENGE_INVALID', 'This ceremony is not a signup request.');
    const registrationInfo = await this.verifyRegistration(response, ceremony.challenge);
    const user: User = {
      id: ceremony.userId,
      username: ceremony.username,
      displayName: ceremony.displayName,
      createdAt: new Date(this.now()).toISOString(),
    };
    const credential = this.credentialFromRegistration(registrationInfo, user.id, credentialName);
    if (this.#dependencies.registrationStore) {
      try {
        await this.#dependencies.registrationStore.createUserWithCredential(user, credential);
      } catch (error) {
        throw this.registrationError(error);
      }
    } else {
      try {
        await this.#dependencies.users.createUser(user);
      } catch (error) {
        throw this.registrationError(error);
      }
      try {
        await this.#dependencies.credentials.createCredential(credential);
      } catch (error) {
        try {
          await this.#dependencies.users.deleteUserById(user.id);
        } catch (cleanupError) {
          throw new AggregateError([error, cleanupError], 'Credential registration failed and the new user could not be removed.');
        }
        throw this.registrationError(error);
      }
    }
    return user;
  }

  async beginAddCredential(userId: string): Promise<RegistrationOptionsResult> {
    const user = await this.#dependencies.users.getUserById(userId);
    if (!user) throw new PasskeyError('USER_NOT_FOUND', 'The account does not exist.');
    const credentials = await this.#dependencies.credentials.listByUserId(user.id);
    const options = await this.generateRegistrationOptions(user.id, user.username, user.displayName, credentials);
    const ceremonyId = randomUUID();
    await this.saveCeremony(ceremonyId, {
      kind: 'add-credential',
      challenge: options.challenge,
      userId: user.id,
      expiresAt: this.now() + this.config.challengeTtlMs,
    });
    return { ceremonyId, options };
  }

  async finishAddCredential(
    userId: string,
    ceremonyId: string,
    response: RegistrationResponseJSON,
    credentialName = 'This device',
  ): Promise<PublicCredential> {
    this.validateCeremonyId(ceremonyId);
    this.validateRegistrationResponse(response);
    const ceremony = await this.consumeCeremony(ceremonyId, 'add-credential');
    if (ceremony.kind !== 'add-credential' || ceremony.userId !== userId) {
      throw new PasskeyError('CHALLENGE_INVALID', 'The passkey request does not belong to this account.');
    }
    if (!await this.#dependencies.users.getUserById(userId)) throw new PasskeyError('USER_NOT_FOUND', 'The account does not exist.');
    const registrationInfo = await this.verifyRegistration(response, ceremony.challenge);
    const credential = this.credentialFromRegistration(registrationInfo, userId, credentialName);
    try {
      await this.#dependencies.credentials.createCredential(credential);
    } catch (error) {
      throw this.registrationError(error);
    }
    return this.toPublicCredential(credential);
  }

  async beginAuthentication(username?: string): Promise<AuthenticationOptionsResult> {
    let user: User | undefined;
    let usernameHint: string | undefined;
    if (username !== undefined) {
      usernameHint = this.validateUsername(username);
      user = await this.#dependencies.users.getUserByUsername(usernameHint);
    }
    const credentials = user ? await this.#dependencies.credentials.listByUserId(user.id) : [];
    const options = await this.webauthn.generateAuthenticationOptions({
      rpID: this.config.rpID,
      userVerification: 'required',
      allowCredentials: credentials.map((credential) => ({
        id: credential.id,
        ...(credential.transports ? { transports: credential.transports } : {}),
      })),
    });
    const ceremonyId = randomUUID();
    await this.saveCeremony(ceremonyId, {
      kind: 'authentication',
      challenge: options.challenge,
      ...(user ? { userId: user.id } : {}),
      ...(usernameHint ? { username: usernameHint } : {}),
      expiresAt: this.now() + this.config.challengeTtlMs,
    });
    return { ceremonyId, options };
  }

  async finishAuthentication(ceremonyId: string, response: AuthenticationResponseJSON): Promise<{ user: User; session: SessionToken }> {
    this.validateCeremonyId(ceremonyId);
    this.validateAuthenticationResponse(response);
    const ceremony = await this.consumeCeremony(ceremonyId, 'authentication');
    if (ceremony.kind !== 'authentication') throw new PasskeyError('CHALLENGE_INVALID', 'This ceremony is not a login request.');

    const credential = await this.#dependencies.credentials.getCredentialById(response.id);
    if (!credential || (ceremony.userId && credential.userId !== ceremony.userId)) {
      throw new PasskeyError('INVALID_CREDENTIAL', 'The passkey is not registered for this account.');
    }
    const user = await this.#dependencies.users.getUserById(credential.userId);
    if (!user || (ceremony.username && user.username !== ceremony.username)) {
      throw new PasskeyError('INVALID_CREDENTIAL', 'The passkey is not registered for this account.');
    }

    let authenticationInfo: Awaited<ReturnType<WebAuthnPort['verifyAuthenticationResponse']>>['authenticationInfo'];
    try {
      const verification = await this.webauthn.verifyAuthenticationResponse({
        response,
        expectedChallenge: ceremony.challenge,
        expectedOrigin: this.config.expectedOrigins,
        expectedRPID: this.config.rpID,
        requireUserVerification: true,
        credential: {
          id: credential.id,
          publicKey: new Uint8Array(credential.publicKey),
          counter: credential.counter,
          ...(credential.transports ? { transports: credential.transports } : {}),
        },
      });
      if (!verification.verified) throw new PasskeyError('WEBAUTHN_VERIFICATION_FAILED', 'The passkey response could not be verified. Confirm the configured origin and RP ID, then try again.');
      authenticationInfo = verification.authenticationInfo;
    } catch (error) {
      if (error instanceof PasskeyError) throw error;
      throw asPasskeyError(error);
    }

    await this.#dependencies.credentials.updateCredentialCounter(credential.id, authenticationInfo.newCounter, new Date(this.now()).toISOString());
    const session = await this.sessionManager.create(user.id);
    return { user, session };
  }

  async authenticateSession(token: string | undefined): Promise<AuthenticatedSession> {
    const session = await this.sessionManager.require(token);
    const user = await this.#dependencies.users.getUserById(session.userId);
    if (!user) {
      if (token) await this.sessionManager.revoke(token);
      throw new PasskeyError('AUTH_REQUIRED', 'The account for this session no longer exists.');
    }
    return {
      user,
      session: {
        id: session.id,
        createdAt: session.createdAt,
        expiresAt: session.expiresAt,
        absoluteExpiresAt: session.absoluteExpiresAt,
      },
    };
  }

  async refreshSession(token: string | undefined): Promise<SessionToken> {
    const current = await this.sessionManager.require(token);
    if (!await this.#dependencies.users.getUserById(current.userId)) {
      if (token) await this.sessionManager.revoke(token);
      throw new PasskeyError('AUTH_REQUIRED', 'The account for this session no longer exists.');
    }
    return this.sessionManager.refresh(token);
  }

  async revokeSession(token: string | undefined): Promise<boolean> {
    return this.sessionManager.revoke(token);
  }

  async revokeAllSessions(userId: string): Promise<number> {
    return this.sessionManager.revokeAll(userId);
  }

  async listCredentials(userId: string): Promise<PublicCredential[]> {
    const credentials = await this.#dependencies.credentials.listByUserId(userId);
    return credentials.map((credential) => this.toPublicCredential(credential));
  }

  async deleteCredential(userId: string, credentialId: string): Promise<void> {
    const result = await this.#dependencies.credentials.deleteCredentialUnlessLast(userId, credentialId);
    if (result === 'not-found') throw new PasskeyError('CREDENTIAL_NOT_FOUND', 'The passkey was not found for this account.');
    if (result === 'last-credential') {
      throw new PasskeyError('LAST_CREDENTIAL', 'Add another passkey before removing the last passkey on this account.');
    }
  }

  private validateSignupInput(input: SignupInput): SignupInput {
    if (!input || typeof input !== 'object') throw new PasskeyError('INVALID_INPUT', 'A username and display name are required.');
    const username = this.validateUsername(input.username);
    if (typeof input.displayName !== 'string') throw new PasskeyError('INVALID_INPUT', 'Display name must be a string.');
    const displayName = input.displayName.trim();
    if (!displayName || displayName.length > 80) throw new PasskeyError('INVALID_INPUT', 'Display name must contain between 1 and 80 characters.');
    return { username, displayName };
  }

  private validateUsername(username: string): string {
    if (typeof username !== 'string') throw new PasskeyError('INVALID_INPUT', 'Username must be a string.');
    const normalized = username.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(normalized)) {
      throw new PasskeyError('INVALID_INPUT', 'Username must be 3 to 64 characters using letters, numbers, dots, underscores, or hyphens.');
    }
    return normalized;
  }

  private validateCredentialName(name: string): string {
    if (typeof name !== 'string') throw new PasskeyError('INVALID_INPUT', 'Passkey name must be a string.');
    const normalized = name.trim();
    if (!normalized || normalized.length > 80) throw new PasskeyError('INVALID_INPUT', 'Passkey name must contain between 1 and 80 characters.');
    return normalized;
  }

  private async generateRegistrationOptions(
    userId: string,
    username: string,
    displayName: string,
    exclude: CredentialRecord[],
  ): Promise<PublicKeyCredentialCreationOptionsJSON> {
    const options = await this.webauthn.generateRegistrationOptions({
      rpName: this.config.rpName,
      rpID: this.config.rpID,
      userID: new TextEncoder().encode(userId),
      userName: username,
      userDisplayName: displayName,
      attestationType: 'none',
      authenticatorSelection: {
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'required',
        ...(this.config.authenticatorAttachment ? { authenticatorAttachment: this.config.authenticatorAttachment } : {}),
      },
      excludeCredentials: exclude.map((credential) => ({
        id: credential.id,
        ...(credential.transports ? { transports: credential.transports } : {}),
      })),
    });
    return options;
  }

  private async verifyRegistration(response: RegistrationResponseJSON, challenge: string) {
    try {
      const result = await this.webauthn.verifyRegistrationResponse({
        response,
        expectedChallenge: challenge,
        expectedOrigin: this.config.expectedOrigins,
        expectedRPID: this.config.rpID,
        requireUserVerification: true,
      });
      if (!result.verified || !result.registrationInfo) {
        throw new PasskeyError('WEBAUTHN_VERIFICATION_FAILED', 'The passkey response could not be verified. Confirm the configured origin and RP ID, then try again.');
      }
      return result.registrationInfo;
    } catch (error) {
      if (error instanceof PasskeyError) throw error;
      throw asPasskeyError(error);
    }
  }

  private credentialFromRegistration(
    info: NonNullable<Awaited<ReturnType<WebAuthnPort['verifyRegistrationResponse']>>['registrationInfo']>,
    userId: string,
    credentialName: string,
  ): CredentialRecord {
    const name = this.validateCredentialName(credentialName);
    const credential = info.credential;
    return {
      id: credential.id,
      userId,
      publicKey: new Uint8Array(credential.publicKey),
      counter: credential.counter,
      ...(credential.transports ? { transports: [...credential.transports] } : {}),
      deviceType: info.credentialDeviceType,
      backedUp: info.credentialBackedUp,
      name,
      createdAt: new Date(this.now()).toISOString(),
    };
  }

  private async consumeCeremony(id: string, kind: Ceremony['kind']): Promise<Ceremony> {
    const result = await this.ceremonies.consume(id, this.now());
    if (result.status === 'expired') throw new PasskeyError('CHALLENGE_EXPIRED', 'The passkey request expired. Start again.');
    if (result.status === 'missing') throw new PasskeyError('CHALLENGE_INVALID', 'The passkey request is unknown or has already been used. Start again.');
    if (result.ceremony.kind !== kind) throw new PasskeyError('CHALLENGE_INVALID', 'The passkey request type does not match. Start again.');
    return result.ceremony;
  }

  private validateCeremonyId(id: string): void {
    if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/i.test(id)) throw new PasskeyError('INVALID_INPUT', 'A valid ceremonyId is required.');
  }

  private validateRegistrationResponse(response: RegistrationResponseJSON): void {
    if (!response || typeof response !== 'object' || response.type !== 'public-key' ||
      typeof response.id !== 'string' || typeof response.rawId !== 'string' ||
      response.id !== response.rawId ||
      !response.response || typeof response.response.clientDataJSON !== 'string' ||
      typeof response.response.attestationObject !== 'string') {
      throw new PasskeyError('INVALID_INPUT', 'The registration credential response is malformed.');
    }
  }

  private validateAuthenticationResponse(response: AuthenticationResponseJSON): void {
    if (!response || typeof response !== 'object' || response.type !== 'public-key' ||
      typeof response.id !== 'string' || typeof response.rawId !== 'string' ||
      response.id !== response.rawId ||
      !response.response || typeof response.response.clientDataJSON !== 'string' ||
      typeof response.response.authenticatorData !== 'string' ||
      typeof response.response.signature !== 'string') {
      throw new PasskeyError('INVALID_INPUT', 'The authentication credential response is malformed.');
    }
  }

  private toPublicCredential(credential: CredentialRecord): PublicCredential {
    const { publicKey: _publicKey, ...publicCredential } = credential;
    return { ...publicCredential, ...(credential.transports ? { transports: [...credential.transports] } : {}) };
  }

  private registrationError(error: unknown): unknown {
    if (error instanceof StoreConflictError && error.resource === 'user') {
      return new PasskeyError('USERNAME_TAKEN', 'That username is already registered.', { cause: error });
    }
    if (error instanceof StoreConflictError && error.resource === 'credential') {
      return new PasskeyError('CREDENTIAL_ALREADY_REGISTERED', 'This passkey is already registered.', { cause: error });
    }
    return error;
  }
}
