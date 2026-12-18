export type PasskeyErrorCode =
  | 'INVALID_CONFIG'
  | 'INVALID_INPUT'
  | 'USERNAME_TAKEN'
  | 'USER_NOT_FOUND'
  | 'CHALLENGE_EXPIRED'
  | 'CHALLENGE_INVALID'
  | 'INVALID_CREDENTIAL'
  | 'WEBAUTHN_VERIFICATION_FAILED'
  | 'AUTH_REQUIRED'
  | 'ORIGIN_MISMATCH'
  | 'CREDENTIAL_NOT_FOUND'
  | 'CREDENTIAL_ALREADY_REGISTERED'
  | 'LAST_CREDENTIAL'
  | 'SESSION_EXPIRED'
  | 'SESSION_INVALID';

const errorStatuses: Record<PasskeyErrorCode, number> = {
  INVALID_CONFIG: 500,
  INVALID_INPUT: 400,
  USERNAME_TAKEN: 409,
  USER_NOT_FOUND: 404,
  CHALLENGE_EXPIRED: 410,
  CHALLENGE_INVALID: 400,
  INVALID_CREDENTIAL: 401,
  WEBAUTHN_VERIFICATION_FAILED: 400,
  AUTH_REQUIRED: 401,
  ORIGIN_MISMATCH: 403,
  CREDENTIAL_NOT_FOUND: 404,
  CREDENTIAL_ALREADY_REGISTERED: 409,
  LAST_CREDENTIAL: 409,
  SESSION_EXPIRED: 401,
  SESSION_INVALID: 401,
};

export class PasskeyError extends Error {
  readonly status: number;

  constructor(
    readonly code: PasskeyErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = 'PasskeyError';
    this.status = errorStatuses[code];
  }
}

export function asPasskeyError(error: unknown): PasskeyError {
  if (error instanceof PasskeyError) return error;
  return new PasskeyError('WEBAUTHN_VERIFICATION_FAILED', 'The WebAuthn response could not be verified. Confirm the configured origin and RP ID, then start a new ceremony.', { cause: error });
}
