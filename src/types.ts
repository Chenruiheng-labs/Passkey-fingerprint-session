import type {
  CredentialDeviceType,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/server';

export type User = {
  id: string;
  username: string;
  displayName: string;
  createdAt: string;
};

export type CredentialRecord = {
  id: string;
  userId: string;
  publicKey: Uint8Array;
  counter: number;
  transports?: string[];
  deviceType: CredentialDeviceType;
  backedUp: boolean;
  name: string;
  createdAt: string;
  lastUsedAt?: string;
};

export type SessionRecord = {
  id: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  absoluteExpiresAt: number;
};

export type Ceremony =
  | {
      kind: 'signup';
      challenge: string;
      userId: string;
      username: string;
      displayName: string;
      expiresAt: number;
    }
  | {
      kind: 'add-credential';
      challenge: string;
      userId: string;
      expiresAt: number;
    }
  | {
      kind: 'authentication';
      challenge: string;
      userId?: string;
      username?: string;
      expiresAt: number;
    };

export type RegistrationOptionsResult = {
  ceremonyId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
};

export type AuthenticationOptionsResult = {
  ceremonyId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
};

export type PublicCredential = Omit<CredentialRecord, 'publicKey'>;

export type AuthenticatedSession = {
  user: User;
  session: Pick<SessionRecord, 'id' | 'createdAt' | 'expiresAt' | 'absoluteExpiresAt'>;
};

export type SessionToken = {
  token: string;
  session: SessionRecord;
};

