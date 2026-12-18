import type { Ceremony, CredentialRecord, SessionRecord, User } from './types.js';

export interface UserStore {
  getUserById(id: string): Promise<User | undefined>;
  getUserByUsername(username: string): Promise<User | undefined>;
  createUser(user: User): Promise<void>;
  deleteUserById(id: string): Promise<void>;
}

export type StoreConflictResource = 'user' | 'credential';

export class StoreConflictError extends Error {
  constructor(readonly resource: StoreConflictResource, options?: ErrorOptions) {
    super(`A ${resource} with the same identifier already exists.`, options);
    this.name = 'StoreConflictError';
  }
}

export interface AtomicRegistrationStore {
  createUserWithCredential(user: User, credential: CredentialRecord): Promise<void>;
}

export interface CredentialStore {
  getCredentialById(id: string): Promise<CredentialRecord | undefined>;
  listByUserId(userId: string): Promise<CredentialRecord[]>;
  createCredential(credential: CredentialRecord): Promise<void>;
  updateCredentialCounter(id: string, counter: number, lastUsedAt: string): Promise<void>;
  deleteCredentialById(id: string): Promise<boolean>;
  deleteCredentialUnlessLast(userId: string, id: string): Promise<'deleted' | 'not-found' | 'last-credential'>;
  countByUserId(userId: string): Promise<number>;
}

export interface SessionStore {
  createSession(tokenHash: string, session: SessionRecord): Promise<void>;
  getSession(tokenHash: string, now: number): Promise<SessionRecord | undefined>;
  revokeSession(tokenHash: string): Promise<boolean>;
  revokeAllSessions(userId: string): Promise<number>;
  rotateSession(oldTokenHash: string, newTokenHash: string, session: SessionRecord, now: number): Promise<boolean>;
}

export type ConsumeCeremonyResult =
  | { status: 'ok'; ceremony: Ceremony }
  | { status: 'expired' }
  | { status: 'missing' };

export interface CeremonyStore {
  put(id: string, ceremony: Ceremony): Promise<void>;
  consume(id: string, now: number): Promise<ConsumeCeremonyResult>;
  purgeExpired?(now: number): Promise<void>;
}

function cloneUser(user: User): User {
  return { ...user };
}

function cloneCredential(credential: CredentialRecord): CredentialRecord {
  return {
    ...credential,
    publicKey: new Uint8Array(credential.publicKey),
    ...(credential.transports ? { transports: [...credential.transports] } : {}),
  };
}

function cloneCeremony(ceremony: Ceremony): Ceremony {
  return { ...ceremony };
}

export class InMemoryUserStore implements UserStore {
  private readonly byId = new Map<string, User>();
  private readonly idByUsername = new Map<string, string>();

  async getUserById(id: string): Promise<User | undefined> {
    const user = this.byId.get(id);
    return user ? cloneUser(user) : undefined;
  }

  async getUserByUsername(username: string): Promise<User | undefined> {
    const id = this.idByUsername.get(username.toLowerCase());
    return id ? this.getUserById(id) : undefined;
  }

  async createUser(user: User): Promise<void> {
    const key = user.username.toLowerCase();
    if (this.byId.has(user.id) || this.idByUsername.has(key)) {
      throw new StoreConflictError('user');
    }
    this.byId.set(user.id, cloneUser(user));
    this.idByUsername.set(key, user.id);
  }

  async deleteUserById(id: string): Promise<void> {
    const user = this.byId.get(id);
    if (!user) return;
    this.byId.delete(id);
    this.idByUsername.delete(user.username.toLowerCase());
  }
}

export class InMemoryCredentialStore implements CredentialStore {
  private readonly credentials = new Map<string, CredentialRecord>();

  async getCredentialById(id: string): Promise<CredentialRecord | undefined> {
    const credential = this.credentials.get(id);
    return credential ? cloneCredential(credential) : undefined;
  }

  async listByUserId(userId: string): Promise<CredentialRecord[]> {
    return [...this.credentials.values()]
      .filter((credential) => credential.userId === userId)
      .map(cloneCredential);
  }

  async createCredential(credential: CredentialRecord): Promise<void> {
    if (this.credentials.has(credential.id)) throw new StoreConflictError('credential');
    this.credentials.set(credential.id, cloneCredential(credential));
  }

  async updateCredentialCounter(id: string, counter: number, lastUsedAt: string): Promise<void> {
    const credential = this.credentials.get(id);
    if (!credential) throw new Error('Credential does not exist');
    credential.counter = counter;
    credential.lastUsedAt = lastUsedAt;
  }

  async deleteCredentialById(id: string): Promise<boolean> {
    return this.credentials.delete(id);
  }

  async deleteCredentialUnlessLast(userId: string, id: string): Promise<'deleted' | 'not-found' | 'last-credential'> {
    const credential = this.credentials.get(id);
    if (!credential || credential.userId !== userId) return 'not-found';
    let count = 0;
    for (const candidate of this.credentials.values()) if (candidate.userId === userId) count += 1;
    if (count <= 1) return 'last-credential';
    this.credentials.delete(id);
    return 'deleted';
  }

  async countByUserId(userId: string): Promise<number> {
    let count = 0;
    for (const credential of this.credentials.values()) {
      if (credential.userId === userId) count += 1;
    }
    return count;
  }
}

export class InMemorySessionStore implements SessionStore {
  private readonly sessions = new Map<string, SessionRecord>();

  async createSession(tokenHash: string, session: SessionRecord): Promise<void> {
    if (this.sessions.has(tokenHash)) throw new Error('Session token collision');
    for (const [hash, candidate] of this.sessions) {
      if (candidate.expiresAt <= session.createdAt || candidate.absoluteExpiresAt <= session.createdAt) this.sessions.delete(hash);
    }
    this.sessions.set(tokenHash, { ...session });
  }

  async getSession(tokenHash: string, now: number): Promise<SessionRecord | undefined> {
    const session = this.sessions.get(tokenHash);
    if (!session) return undefined;
    if (session.expiresAt <= now || session.absoluteExpiresAt <= now) {
      this.sessions.delete(tokenHash);
      return undefined;
    }
    return { ...session };
  }

  async revokeSession(tokenHash: string): Promise<boolean> {
    return this.sessions.delete(tokenHash);
  }

  async revokeAllSessions(userId: string): Promise<number> {
    let removed = 0;
    for (const [hash, session] of this.sessions) {
      if (session.userId === userId) {
        this.sessions.delete(hash);
        removed += 1;
      }
    }
    return removed;
  }

  async rotateSession(oldTokenHash: string, newTokenHash: string, session: SessionRecord, now: number): Promise<boolean> {
    const current = this.sessions.get(oldTokenHash);
    if (!current || current.expiresAt <= now || current.absoluteExpiresAt <= now || this.sessions.has(newTokenHash)) {
      if (current && (current.expiresAt <= now || current.absoluteExpiresAt <= now)) this.sessions.delete(oldTokenHash);
      return false;
    }
    if (current.userId !== session.userId || current.absoluteExpiresAt !== session.absoluteExpiresAt ||
      session.expiresAt <= now || session.expiresAt > session.absoluteExpiresAt) return false;
    this.sessions.delete(oldTokenHash);
    this.sessions.set(newTokenHash, { ...session });
    return true;
  }
}

export class InMemoryCeremonyStore implements CeremonyStore {
  private readonly ceremonies = new Map<string, Ceremony>();

  async put(id: string, ceremony: Ceremony): Promise<void> {
    if (this.ceremonies.has(id)) throw new Error('Ceremony identifier already exists');
    this.ceremonies.set(id, cloneCeremony(ceremony));
  }

  async consume(id: string, now: number): Promise<ConsumeCeremonyResult> {
    const ceremony = this.ceremonies.get(id);
    if (!ceremony) return { status: 'missing' };
    this.ceremonies.delete(id);
    if (ceremony.expiresAt <= now) return { status: 'expired' };
    return { status: 'ok', ceremony: cloneCeremony(ceremony) };
  }

  async purgeExpired(now: number): Promise<void> {
    for (const [id, ceremony] of this.ceremonies) {
      if (ceremony.expiresAt <= now) this.ceremonies.delete(id);
    }
  }
}
