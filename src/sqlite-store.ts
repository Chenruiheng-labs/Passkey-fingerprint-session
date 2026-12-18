import { DatabaseSync } from 'node:sqlite';
import type { Ceremony, CredentialRecord, SessionRecord, User } from './types.js';
import {
  StoreConflictError,
  type AtomicRegistrationStore,
  type CeremonyStore,
  type ConsumeCeremonyResult,
  type CredentialStore,
  type SessionStore,
  type StoreConflictResource,
  type UserStore,
} from './stores.js';

type SQLiteRow = Record<string, string | number | bigint | Uint8Array | null>;

function parseCeremony(serialized: string): Ceremony {
  return JSON.parse(serialized) as Ceremony;
}

export class SQLiteStore implements UserStore, CredentialStore, SessionStore, CeremonyStore, AtomicRegistrationStore {
  private readonly db: DatabaseSync;

  constructor(filename: string) {
    this.db = new DatabaseSync(filename);
    this.db.exec('PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        display_name TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS credentials (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        public_key BLOB NOT NULL,
        counter INTEGER NOT NULL,
        transports TEXT,
        device_type TEXT NOT NULL,
        backed_up INTEGER NOT NULL,
        name TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_used_at TEXT
      );
      CREATE INDEX IF NOT EXISTS credentials_user_id_idx ON credentials(user_id);
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        id TEXT NOT NULL UNIQUE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        absolute_expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions(user_id);
      CREATE TABLE IF NOT EXISTS ceremonies (
        id TEXT PRIMARY KEY,
        payload TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS ceremonies_expiry_idx ON ceremonies(expires_at);
    `);
  }

  close(): void {
    this.db.close();
  }

  async getUserById(id: string): Promise<User | undefined> {
    const row = this.db.prepare('SELECT id, username, display_name, created_at FROM users WHERE id = ?').get(id) as SQLiteRow | undefined;
    return row ? { id: String(row.id), username: String(row.username), displayName: String(row.display_name), createdAt: String(row.created_at) } : undefined;
  }

  async getUserByUsername(username: string): Promise<User | undefined> {
    const row = this.db.prepare('SELECT id, username, display_name, created_at FROM users WHERE username = ?').get(username) as SQLiteRow | undefined;
    return row ? { id: String(row.id), username: String(row.username), displayName: String(row.display_name), createdAt: String(row.created_at) } : undefined;
  }

  async createUser(user: User): Promise<void> {
    this.insertUser(user);
  }

  async createUserWithCredential(user: User, credential: CredentialRecord): Promise<void> {
    if (credential.userId !== user.id) throw new Error('Credential userId must match the user id.');
    let transactionStarted = false;
    try {
      this.db.exec('BEGIN IMMEDIATE');
      transactionStarted = true;
      this.insertUser(user);
      this.insertCredential(credential);
      this.db.exec('COMMIT');
      transactionStarted = false;
    } catch (error) {
      if (transactionStarted) {
        try {
          this.db.exec('ROLLBACK');
        } catch (rollbackError) {
          throw new AggregateError([error, rollbackError], 'Account registration failed and the SQLite transaction could not be rolled back.');
        }
      }
      throw error;
    }
  }

  async deleteUserById(id: string): Promise<void> {
    this.db.prepare('DELETE FROM users WHERE id = ?').run(id);
  }

  async getCredentialById(id: string): Promise<CredentialRecord | undefined> {
    const row = this.db.prepare('SELECT * FROM credentials WHERE id = ?').get(id) as SQLiteRow | undefined;
    return row ? this.credentialFromRow(row) : undefined;
  }

  async listByUserId(userId: string): Promise<CredentialRecord[]> {
    const rows = this.db.prepare('SELECT * FROM credentials WHERE user_id = ? ORDER BY created_at, id').all(userId) as SQLiteRow[];
    return rows.map((row) => this.credentialFromRow(row));
  }

  async createCredential(credential: CredentialRecord): Promise<void> {
    this.insertCredential(credential);
  }

  private insertUser(user: User): void {
    try {
      this.db.prepare('INSERT INTO users (id, username, display_name, created_at) VALUES (?, ?, ?, ?)')
        .run(user.id, user.username, user.displayName, user.createdAt);
    } catch (error) {
      throw this.conflictError(error, 'user');
    }
  }

  private insertCredential(credential: CredentialRecord): void {
    try {
    this.db.prepare(`INSERT INTO credentials
      (id, user_id, public_key, counter, transports, device_type, backed_up, name, created_at, last_used_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(
        credential.id,
        credential.userId,
        credential.publicKey,
        credential.counter,
        credential.transports ? JSON.stringify(credential.transports) : null,
        credential.deviceType,
        credential.backedUp ? 1 : 0,
        credential.name,
        credential.createdAt,
        credential.lastUsedAt ?? null,
      );
    } catch (error) {
      throw this.conflictError(error, 'credential');
    }
  }

  private conflictError(error: unknown, resource: StoreConflictResource): unknown {
    if (error instanceof Error && 'code' in error && error.code === 'ERR_SQLITE_ERROR' && 'errcode' in error &&
      (error.errcode === 1555 || error.errcode === 2067)) {
      return new StoreConflictError(resource, { cause: error });
    }
    return error;
  }

  async updateCredentialCounter(id: string, counter: number, lastUsedAt: string): Promise<void> {
    this.db.prepare('UPDATE credentials SET counter = ?, last_used_at = ? WHERE id = ?').run(counter, lastUsedAt, id);
  }

  async deleteCredentialById(id: string): Promise<boolean> {
    return this.db.prepare('DELETE FROM credentials WHERE id = ?').run(id).changes > 0;
  }

  async deleteCredentialUnlessLast(userId: string, id: string): Promise<'deleted' | 'not-found' | 'last-credential'> {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const credential = this.db.prepare('SELECT user_id FROM credentials WHERE id = ?').get(id) as SQLiteRow | undefined;
      if (!credential || String(credential.user_id) !== userId) {
        this.db.exec('ROLLBACK');
        return 'not-found';
      }
      const countRow = this.db.prepare('SELECT COUNT(*) AS count FROM credentials WHERE user_id = ?').get(userId) as SQLiteRow;
      if (Number(countRow.count) <= 1) {
        this.db.exec('ROLLBACK');
        return 'last-credential';
      }
      this.db.prepare('DELETE FROM credentials WHERE id = ?').run(id);
      this.db.exec('COMMIT');
      return 'deleted';
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  async countByUserId(userId: string): Promise<number> {
    const row = this.db.prepare('SELECT COUNT(*) AS count FROM credentials WHERE user_id = ?').get(userId) as SQLiteRow;
    return Number(row.count);
  }

  async createSession(tokenHash: string, session: SessionRecord): Promise<void> {
    this.db.prepare(`INSERT INTO sessions (token_hash, id, user_id, created_at, expires_at, absolute_expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`)
      .run(tokenHash, session.id, session.userId, session.createdAt, session.expiresAt, session.absoluteExpiresAt);
  }

  async getSession(tokenHash: string, now: number): Promise<SessionRecord | undefined> {
    const row = this.db.prepare(`SELECT id, user_id, created_at, expires_at, absolute_expires_at
      FROM sessions WHERE token_hash = ?`).get(tokenHash) as SQLiteRow | undefined;
    if (!row) return undefined;
    const session = this.sessionFromRow(row);
    if (session.expiresAt <= now || session.absoluteExpiresAt <= now) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      return undefined;
    }
    return session;
  }

  async revokeSession(tokenHash: string): Promise<boolean> {
    return this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash).changes > 0;
  }

  async revokeAllSessions(userId: string): Promise<number> {
    return Number(this.db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId).changes);
  }

  async rotateSession(oldTokenHash: string, newTokenHash: string, session: SessionRecord, now: number): Promise<boolean> {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const old = this.db.prepare(`SELECT user_id, absolute_expires_at FROM sessions
        WHERE token_hash = ? AND expires_at > ? AND absolute_expires_at > ?`).get(oldTokenHash, now, now) as SQLiteRow | undefined;
      if (!old || String(old.user_id) !== session.userId ||
        Number(old.absolute_expires_at) !== session.absoluteExpiresAt ||
        session.expiresAt <= now || session.expiresAt > session.absoluteExpiresAt) {
        this.db.exec('ROLLBACK');
        return false;
      }
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(oldTokenHash);
      this.db.prepare(`INSERT INTO sessions (token_hash, id, user_id, created_at, expires_at, absolute_expires_at)
        VALUES (?, ?, ?, ?, ?, ?)`)
        .run(newTokenHash, session.id, session.userId, session.createdAt, session.expiresAt, session.absoluteExpiresAt);
      this.db.exec('COMMIT');
      return true;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  async put(id: string, ceremony: Ceremony): Promise<void> {
    this.db.prepare('INSERT INTO ceremonies (id, payload, expires_at) VALUES (?, ?, ?)')
      .run(id, JSON.stringify(ceremony), ceremony.expiresAt);
  }

  async consume(id: string, now: number): Promise<ConsumeCeremonyResult> {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db.prepare('SELECT payload, expires_at FROM ceremonies WHERE id = ?').get(id) as SQLiteRow | undefined;
      if (!row) {
        this.db.exec('COMMIT');
        return { status: 'missing' };
      }
      this.db.prepare('DELETE FROM ceremonies WHERE id = ?').run(id);
      this.db.exec('COMMIT');
      if (Number(row.expires_at) <= now) return { status: 'expired' };
      return { status: 'ok', ceremony: parseCeremony(String(row.payload)) };
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  private credentialFromRow(row: SQLiteRow): CredentialRecord {
    const credential: CredentialRecord = {
      id: String(row.id),
      userId: String(row.user_id),
      publicKey: new Uint8Array(row.public_key as Uint8Array),
      counter: Number(row.counter),
      deviceType: String(row.device_type) as CredentialRecord['deviceType'],
      backedUp: Number(row.backed_up) === 1,
      name: String(row.name),
      createdAt: String(row.created_at),
      ...(row.transports ? { transports: JSON.parse(String(row.transports)) as NonNullable<CredentialRecord['transports']> } : {}),
      ...(row.last_used_at ? { lastUsedAt: String(row.last_used_at) } : {}),
    };
    return credential;
  }

  private sessionFromRow(row: SQLiteRow): SessionRecord {
    return {
      id: String(row.id),
      userId: String(row.user_id),
      createdAt: Number(row.created_at),
      expiresAt: Number(row.expires_at),
      absoluteExpiresAt: Number(row.absolute_expires_at),
    };
  }
}
