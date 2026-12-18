import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { PasskeyService, type WebAuthnPort } from '../src/passkey-service.js';
import {
  InMemoryCeremonyStore,
  InMemoryCredentialStore,
  InMemorySessionStore,
  InMemoryUserStore,
} from '../src/stores.js';

export const config = {
  rpID: 'localhost',
  rpName: 'Passkey Tests',
  expectedOrigin: 'http://localhost:3000',
  sessionSecret: 'unit-test-secret-that-is-at-least-thirty-two-bytes',
  challengeTtlMs: 1_000,
  sessionTtlMs: 2_000,
  maxSessionLifetimeMs: 5_000,
  secureCookies: false,
};

export function registrationResponse(id: string): RegistrationResponseJSON {
  return {
    id,
    rawId: id,
    type: 'public-key',
    response: { clientDataJSON: 'client-data', attestationObject: 'attestation' },
    clientExtensionResults: {},
  } as RegistrationResponseJSON;
}

export function authenticationResponse(id: string): AuthenticationResponseJSON {
  return {
    id,
    rawId: id,
    type: 'public-key',
    response: { clientDataJSON: 'client-data', authenticatorData: 'auth-data', signature: 'signature' },
    clientExtensionResults: {},
  } as AuthenticationResponseJSON;
}

export function createHarness(startTime = 100_000) {
  let currentTime = startTime;
  let challengeNumber = 0;
  const calls: Array<Record<string, unknown>> = [];
  const users = new InMemoryUserStore();
  const credentials = new InMemoryCredentialStore();
  const sessions = new InMemorySessionStore();
  const ceremonies = new InMemoryCeremonyStore();

  const webauthn = {
    generateRegistrationOptions: async () => ({ challenge: `registration-challenge-${++challengeNumber}` }),
    generateAuthenticationOptions: async () => ({ challenge: `authentication-challenge-${++challengeNumber}` }),
    verifyRegistrationResponse: async (input: { expectedChallenge: string; response: RegistrationResponseJSON }) => {
      calls.push({ method: 'registration', ...input });
      return {
        verified: true,
        registrationInfo: {
          credential: {
            id: input.response.id,
            publicKey: new Uint8Array([1, 2, 3]),
            counter: 0,
            transports: ['internal'],
          },
          credentialDeviceType: 'singleDevice',
          credentialBackedUp: false,
        },
      };
    },
    verifyAuthenticationResponse: async (input: {
      expectedChallenge: string;
      expectedOrigin: string[];
      expectedRPID: string;
      requireUserVerification: boolean;
      response: AuthenticationResponseJSON;
      credential: { id: string; publicKey: Uint8Array; counter: number };
    }) => {
      calls.push({ method: 'authentication', ...input });
      return {
        verified: true,
        authenticationInfo: {
          newCounter: 1,
          credentialID: new Uint8Array([4]),
          userVerified: true,
          credentialDeviceType: 'singleDevice',
          credentialBackedUp: false,
        },
      };
    },
  } as unknown as WebAuthnPort;

  const service = new PasskeyService({
    config,
    users,
    credentials,
    sessions,
    ceremonies,
    webauthn,
    now: () => currentTime,
  });

  return {
    service,
    users,
    credentials,
    sessions,
    ceremonies,
    calls,
    setTime(time: number) { currentTime = time; },
    get time() { return currentTime; },
  };
}
