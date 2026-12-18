import {
  browserSupportsWebAuthn,
  platformAuthenticatorIsAvailable,
  startAuthentication,
  startRegistration,
} from '@simplewebauthn/browser';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { PublicCredential, User } from './types.js';

export type PasskeySupport = {
  webAuthn: boolean;
  platformAuthenticator: boolean;
};

export async function detectPasskeySupport(): Promise<PasskeySupport> {
  const webAuthn = browserSupportsWebAuthn();
  if (!webAuthn) return { webAuthn: false, platformAuthenticator: false };
  try {
    return { webAuthn, platformAuthenticator: await platformAuthenticatorIsAvailable() };
  } catch {
    return { webAuthn, platformAuthenticator: false };
  }
}

export function registerPasskey(options: PublicKeyCredentialCreationOptionsJSON): Promise<RegistrationResponseJSON> {
  return startRegistration({ optionsJSON: options });
}

export function authenticateWithPasskey(options: PublicKeyCredentialRequestOptionsJSON): Promise<AuthenticationResponseJSON> {
  return startAuthentication({ optionsJSON: options });
}

export class PasskeyApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = 'PasskeyApiError';
  }
}

export type PasskeyClientOptions = {
  baseUrl?: string;
  fetch?: typeof fetch;
};

export type PasskeySessionResponse = {
  user: User;
  session: { id: string; createdAt: number; expiresAt: number; absoluteExpiresAt: number };
};

export class PasskeyClient {
  private readonly baseUrl: string;
  private readonly fetcher: typeof fetch;

  constructor(options: PasskeyClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? '/api/passkeys').replace(/\/$/, '');
    this.fetcher = options.fetch ?? fetch.bind(globalThis);
  }

  async register(input: { username: string; displayName: string; credentialName?: string }): Promise<User> {
    const challenge = await this.request<{ ceremonyId: string; options: PublicKeyCredentialCreationOptionsJSON }>(
      '/register/options',
      'POST',
      { username: input.username, displayName: input.displayName },
    );
    const response = await registerPasskey(challenge.options);
    const result = await this.request<{ user: User }>('/register/verify', 'POST', {
      ceremonyId: challenge.ceremonyId,
      response,
      ...(input.credentialName ? { credentialName: input.credentialName } : {}),
    });
    return result.user;
  }

  async login(username?: string): Promise<User> {
    const challenge = await this.request<{ ceremonyId: string; options: PublicKeyCredentialRequestOptionsJSON }>(
      '/login/options',
      'POST',
      username ? { username } : {},
    );
    const response = await authenticateWithPasskey(challenge.options);
    const result = await this.request<{ user: User }>('/login/verify', 'POST', {
      ceremonyId: challenge.ceremonyId,
      response,
    });
    return result.user;
  }

  async addCredential(name?: string): Promise<PublicCredential> {
    const challenge = await this.request<{ ceremonyId: string; options: PublicKeyCredentialCreationOptionsJSON }>(
      '/credentials/options',
      'POST',
      {},
    );
    const response = await registerPasskey(challenge.options);
    const result = await this.request<{ credential: PublicCredential }>('/credentials/verify', 'POST', {
      ceremonyId: challenge.ceremonyId,
      response,
      ...(name ? { credentialName: name } : {}),
    });
    return result.credential;
  }

  async getSession(): Promise<PasskeySessionResponse> {
    return this.request('/session', 'GET');
  }

  async refreshSession(): Promise<PasskeySessionResponse['session']> {
    const result = await this.request<{ session: PasskeySessionResponse['session'] }>('/session/refresh', 'POST', {});
    return result.session;
  }

  async logout(): Promise<void> {
    await this.request('/session/revoke', 'POST', {});
  }

  async logoutAll(): Promise<number> {
    const result = await this.request<{ revoked: number }>('/session/revoke-all', 'POST', {});
    return result.revoked;
  }

  async listCredentials(): Promise<PublicCredential[]> {
    const result = await this.request<{ credentials: PublicCredential[] }>('/credentials', 'GET');
    return result.credentials;
  }

  async deleteCredential(id: string): Promise<void> {
    await this.request(`/credentials/${encodeURIComponent(id)}`, 'DELETE');
  }

  private async request<T>(path: string, method: 'GET' | 'POST' | 'DELETE', body?: unknown): Promise<T> {
    let response: Response;
    try {
      const init: RequestInit = {
        method,
        credentials: 'include',
        ...(body === undefined ? {} : {
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        }),
      };
      response = await this.fetcher(`${this.baseUrl}${path}`, init);
    } catch (error) {
      throw new PasskeyApiError('NETWORK_ERROR', 'Could not reach the passkey server. Check the connection and try again.', 0);
    }
    if (response.status === 204) return undefined as T;
    const payload: unknown = await response.json().catch(() => undefined);
    if (!response.ok) {
      const apiError = payload && typeof payload === 'object' && 'error' in payload
        ? (payload as { error?: { code?: unknown; message?: unknown } }).error
        : undefined;
      const code = typeof apiError?.code === 'string' ? apiError.code : 'REQUEST_FAILED';
      const message = typeof apiError?.message === 'string' ? apiError.message : `Passkey request failed with status ${response.status}.`;
      throw new PasskeyApiError(code, message, response.status);
    }
    if (payload === undefined) throw new PasskeyApiError('INVALID_SERVER_RESPONSE', 'The passkey server returned invalid JSON.', response.status);
    return payload as T;
  }
}
