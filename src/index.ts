export { resolvePasskeyConfig } from './config.js';
export type { PasskeyConfig, PasskeyServiceConfig, ResolvedPasskeyConfig } from './config.js';
export { PasskeyError } from './errors.js';
export type { PasskeyErrorCode } from './errors.js';
export { PasskeyService } from './passkey-service.js';
export type { PasskeyServiceDependencies, SignupInput, WebAuthnPort } from './passkey-service.js';
export { SessionManager } from './session-manager.js';
export {
  InMemoryCeremonyStore,
  InMemoryCredentialStore,
  InMemorySessionStore,
  InMemoryUserStore,
} from './stores.js';
export type {
  AtomicRegistrationStore,
  CeremonyStore,
  ConsumeCeremonyResult,
  CredentialStore,
  SessionStore,
  UserStore,
} from './stores.js';
export { StoreConflictError } from './stores.js';
export type { StoreConflictResource } from './stores.js';
export type {
  AuthenticatedSession,
  AuthenticationOptionsResult,
  Ceremony,
  CredentialRecord,
  PublicCredential,
  RegistrationOptionsResult,
  SessionRecord,
  SessionToken,
  User,
} from './types.js';
