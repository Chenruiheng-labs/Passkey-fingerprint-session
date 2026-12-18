import { PasskeyError } from './errors.js';

export type PasskeyConfig = {
  rpID: string;
  rpName: string;
  expectedOrigin: string | string[];
  sessionSecret: string;
  challengeTtlMs?: number;
  sessionTtlMs?: number;
  maxSessionLifetimeMs?: number;
  cookieName?: string;
  secureCookies?: boolean;
  cookieSameSite?: 'strict' | 'lax' | 'none';
  authenticatorAttachment?: 'platform' | 'cross-platform' | undefined;
};

export type ResolvedPasskeyConfig = {
  rpID: string;
  rpName: string;
  expectedOrigins: string[];
  sessionSecret: string;
  challengeTtlMs: number;
  sessionTtlMs: number;
  maxSessionLifetimeMs: number;
  cookieName: string;
  secureCookies: boolean;
  cookieSameSite: 'strict' | 'lax' | 'none';
  authenticatorAttachment: 'platform' | 'cross-platform' | undefined;
};

export type PasskeyServiceConfig = Omit<ResolvedPasskeyConfig, 'sessionSecret'>;

const DEFAULT_CHALLENGE_TTL_MS = 2 * 60 * 1000;
const DEFAULT_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_MAX_SESSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;

function validDuration(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value < 1000) {
    throw new PasskeyError('INVALID_CONFIG', `${name} must be an integer of at least 1000 milliseconds.`);
  }
}

function validateOrigin(origin: string, rpID: string): string {
  if (typeof origin !== 'string' || !origin.trim()) {
    throw new PasskeyError('INVALID_CONFIG', 'Expected origin must be a non-empty origin URL.');
  }
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new PasskeyError('INVALID_CONFIG', `Invalid expected origin: ${origin}`);
  }
  if (parsed.origin !== origin || (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')) {
    throw new PasskeyError('INVALID_CONFIG', `Expected origin must be an origin URL without a path: ${origin}`);
  }
  const host = parsed.hostname.toLowerCase();
  const rp = rpID.toLowerCase();
  const isLocalhostOrigin = parsed.protocol === 'http:' && (host === 'localhost' || host === '127.0.0.1' || host === '[::1]');
  const hostMatchesRp = host === rp || host.endsWith(`.${rp}`);
  if (!isLocalhostOrigin && !hostMatchesRp) {
    throw new PasskeyError('INVALID_CONFIG', `Expected origin host ${host} must match or be a subdomain of RP ID ${rpID}.`);
  }
  if (parsed.protocol === 'http:' && !isLocalhostOrigin) {
    throw new PasskeyError('INVALID_CONFIG', 'HTTP is permitted only for localhost origins.');
  }
  return parsed.origin;
}

export function resolvePasskeyConfig(config: PasskeyConfig): ResolvedPasskeyConfig {
  if (!config || typeof config !== 'object') {
    throw new PasskeyError('INVALID_CONFIG', 'Passkey configuration is required.');
  }
  if (typeof config.rpID !== 'string') {
    throw new PasskeyError('INVALID_CONFIG', 'RP ID must be a hostname without a scheme or port.');
  }
  const rpID = config.rpID.trim().toLowerCase();
  if (!/^(?:localhost|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?|\d{1,3}(?:\.\d{1,3}){3}|\[::1\])$/i.test(rpID)) {
    throw new PasskeyError('INVALID_CONFIG', 'RP ID must be a hostname without a scheme or port.');
  }
  if (typeof config.rpName !== 'string') {
    throw new PasskeyError('INVALID_CONFIG', 'RP name must be a string.');
  }
  const rpName = config.rpName.trim();
  const origins = Array.isArray(config.expectedOrigin) ? config.expectedOrigin : [config.expectedOrigin];
  if (!origins.every((origin) => typeof origin === 'string')) {
    throw new PasskeyError('INVALID_CONFIG', 'At least one expected origin URL is required.');
  }
  const expectedOrigins = origins.map((origin) => validateOrigin(origin.trim(), rpID));
  const sessionSecret = config.sessionSecret;
  const challengeTtlMs = config.challengeTtlMs ?? DEFAULT_CHALLENGE_TTL_MS;
  const sessionTtlMs = config.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  const maxSessionLifetimeMs = config.maxSessionLifetimeMs ?? DEFAULT_MAX_SESSION_LIFETIME_MS;

  if (!rpName || rpName.length > 128) {
    throw new PasskeyError('INVALID_CONFIG', 'RP name must contain between 1 and 128 characters.');
  }
  if (expectedOrigins.length === 0 || new Set(expectedOrigins).size !== expectedOrigins.length) {
    throw new PasskeyError('INVALID_CONFIG', 'At least one unique expected origin is required.');
  }
  if (typeof sessionSecret !== 'string' || Buffer.byteLength(sessionSecret, 'utf8') < 32) {
    throw new PasskeyError('INVALID_CONFIG', 'Session secret must contain at least 32 UTF-8 bytes.');
  }
  validDuration('challengeTtlMs', challengeTtlMs);
  validDuration('sessionTtlMs', sessionTtlMs);
  validDuration('maxSessionLifetimeMs', maxSessionLifetimeMs);
  if (maxSessionLifetimeMs < sessionTtlMs) {
    throw new PasskeyError('INVALID_CONFIG', 'maxSessionLifetimeMs must be at least sessionTtlMs.');
  }
  const cookieSameSite = config.cookieSameSite ?? 'lax';
  if (!['strict', 'lax', 'none'].includes(cookieSameSite)) {
    throw new PasskeyError('INVALID_CONFIG', 'cookieSameSite must be strict, lax, or none.');
  }
  const secureCookies = config.secureCookies ?? true;
  if (typeof secureCookies !== 'boolean') {
    throw new PasskeyError('INVALID_CONFIG', 'secureCookies must be a boolean.');
  }
  if (cookieSameSite === 'none' && !secureCookies) {
    throw new PasskeyError('INVALID_CONFIG', 'SameSite=None cookies require secureCookies=true.');
  }
  const cookieName = config.cookieName ?? 'pfs_session';
  if (typeof cookieName !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(cookieName)) {
    throw new PasskeyError('INVALID_CONFIG', 'Cookie name contains unsupported characters.');
  }
  const authenticatorAttachment = config.authenticatorAttachment ?? 'platform';
  if (authenticatorAttachment !== undefined && authenticatorAttachment !== 'platform' && authenticatorAttachment !== 'cross-platform') {
    throw new PasskeyError('INVALID_CONFIG', 'authenticatorAttachment must be platform or cross-platform.');
  }

  return {
    rpID,
    rpName,
    expectedOrigins,
    sessionSecret,
    challengeTtlMs,
    sessionTtlMs,
    maxSessionLifetimeMs,
    cookieName,
    secureCookies,
    cookieSameSite,
    authenticatorAttachment,
  };
}
