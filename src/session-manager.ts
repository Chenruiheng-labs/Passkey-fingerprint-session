import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import type { ResolvedPasskeyConfig } from './config.js';
import { PasskeyError } from './errors.js';
import type { SessionStore } from './stores.js';
import type { SessionRecord, SessionToken } from './types.js';

const SESSION_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export class SessionManager {
  readonly #sessionSecret: string;
  private readonly sessionTtlMs: number;
  private readonly maxSessionLifetimeMs: number;

  constructor(
    private readonly store: SessionStore,
    config: ResolvedPasskeyConfig,
    private readonly now: () => number = Date.now,
  ) {
    this.#sessionSecret = config.sessionSecret;
    this.sessionTtlMs = config.sessionTtlMs;
    this.maxSessionLifetimeMs = config.maxSessionLifetimeMs;
  }

  async create(userId: string): Promise<SessionToken> {
    const createdAt = this.now();
    const session: SessionRecord = {
      id: randomUUID(),
      userId,
      createdAt,
      expiresAt: Math.min(createdAt + this.sessionTtlMs, createdAt + this.maxSessionLifetimeMs),
      absoluteExpiresAt: createdAt + this.maxSessionLifetimeMs,
    };
    const token = randomBytes(32).toString('base64url');
    await this.store.createSession(this.hashToken(token), session);
    return { token, session };
  }

  async verify(token: string | undefined): Promise<SessionRecord | undefined> {
    if (!token || !SESSION_TOKEN_PATTERN.test(token)) return undefined;
    const session = await this.store.getSession(this.hashToken(token), this.now());
    return session ? { ...session } : undefined;
  }

  async require(token: string | undefined): Promise<SessionRecord> {
    const session = await this.verify(token);
    if (!session) throw new PasskeyError('AUTH_REQUIRED', 'A valid session is required.');
    return session;
  }

  async refresh(token: string | undefined): Promise<SessionToken> {
    const previous = await this.verify(token);
    if (!previous || !token) throw new PasskeyError('SESSION_EXPIRED', 'The session is expired or invalid. Sign in again.');
    const now = this.now();
    if (previous.absoluteExpiresAt <= now) throw new PasskeyError('SESSION_EXPIRED', 'The maximum session lifetime has been reached. Sign in again.');
    const next: SessionRecord = {
      ...previous,
      id: randomUUID(),
      expiresAt: Math.min(now + this.sessionTtlMs, previous.absoluteExpiresAt),
    };
    const nextToken = randomBytes(32).toString('base64url');
    const rotated = await this.store.rotateSession(this.hashToken(token), this.hashToken(nextToken), next, now);
    if (!rotated) throw new PasskeyError('SESSION_INVALID', 'The session was already rotated or revoked. Sign in again.');
    return { token: nextToken, session: next };
  }

  async revoke(token: string | undefined): Promise<boolean> {
    if (!token || !SESSION_TOKEN_PATTERN.test(token)) return false;
    return this.store.revokeSession(this.hashToken(token));
  }

  async revokeAll(userId: string): Promise<number> {
    return this.store.revokeAllSessions(userId);
  }

  private hashToken(token: string): string {
    return createHmac('sha256', this.#sessionSecret).update(token).digest('hex');
  }
}
