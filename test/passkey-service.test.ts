import assert from 'node:assert/strict';
import test from 'node:test';
import { PasskeyError } from '../src/errors.js';
import { createHarness, authenticationResponse, registrationResponse } from './helpers.js';

test('signup and discoverable passkey login verify one-time challenges and issue a session', async () => {
  const harness = createHarness();
  assert.equal('sessionSecret' in harness.service.config, false);
  const challenge = await harness.service.beginSignup({ username: 'alice_1', displayName: 'Alice Example' });
  assert.match(challenge.options.challenge, /^registration-challenge-/);

  const user = await harness.service.finishSignup(challenge.ceremonyId, registrationResponse('credential-1'));
  assert.equal(user.username, 'alice_1');
  assert.equal((await harness.credentials.getCredentialById('credential-1'))?.userId, user.id);
  assert.equal(harness.calls[0]?.expectedChallenge, challenge.options.challenge);

  const login = await harness.service.beginAuthentication();
  const result = await harness.service.finishAuthentication(login.ceremonyId, authenticationResponse('credential-1'));
  assert.equal(result.user.id, user.id);
  assert.equal(harness.calls[1]?.expectedChallenge, login.options.challenge);
  assert.deepEqual(harness.calls[1]?.expectedOrigin, ['http://localhost:3000']);
  assert.equal(harness.calls[1]?.expectedRPID, 'localhost');
  assert.equal(harness.calls[1]?.requireUserVerification, true);
  assert.equal((await harness.service.sessionManager.verify(result.session.token))?.userId, user.id);
});

test('registration supports additional credentials and prevents deleting the final credential', async () => {
  const harness = createHarness();
  const signup = await harness.service.beginSignup({ username: 'alice_2', displayName: 'Alice' });
  const user = await harness.service.finishSignup(signup.ceremonyId, registrationResponse('credential-a'));

  const addition = await harness.service.beginAddCredential(user.id);
  await harness.service.finishAddCredential(user.id, addition.ceremonyId, registrationResponse('credential-b'), 'Laptop');
  assert.deepEqual((await harness.service.listCredentials(user.id)).map((credential) => credential.name), ['This device', 'Laptop']);

  await harness.service.deleteCredential(user.id, 'credential-a');
  await assert.rejects(
    harness.service.deleteCredential(user.id, 'credential-b'),
    (error: unknown) => error instanceof PasskeyError && error.code === 'LAST_CREDENTIAL',
  );
  await assert.rejects(
    harness.service.deleteCredential('different-user', 'credential-b'),
    (error: unknown) => error instanceof PasskeyError && error.code === 'CREDENTIAL_NOT_FOUND',
  );
});

test('expired and consumed ceremonies are rejected', async () => {
  const expiredHarness = createHarness();
  const expired = await expiredHarness.service.beginSignup({ username: 'expired_1', displayName: 'Expired' });
  expiredHarness.setTime(expiredHarness.time + 1_000);
  await assert.rejects(
    expiredHarness.service.finishSignup(expired.ceremonyId, registrationResponse('expired-credential')),
    (error: unknown) => error instanceof PasskeyError && error.code === 'CHALLENGE_EXPIRED',
  );

  const replayHarness = createHarness();
  const ceremony = await replayHarness.service.beginSignup({ username: 'replay_1', displayName: 'Replay' });
  await replayHarness.service.finishSignup(ceremony.ceremonyId, registrationResponse('replay-credential'));
  await assert.rejects(
    replayHarness.service.finishSignup(ceremony.ceremonyId, registrationResponse('another-credential')),
    (error: unknown) => error instanceof PasskeyError && error.code === 'CHALLENGE_INVALID',
  );
});

test('invalid input and unknown credentials return typed errors', async () => {
  const harness = createHarness();
  await assert.rejects(
    harness.service.beginSignup({ username: '!', displayName: 'Name' }),
    (error: unknown) => error instanceof PasskeyError && error.code === 'INVALID_INPUT',
  );
  const login = await harness.service.beginAuthentication();
  await assert.rejects(
    harness.service.finishAuthentication(login.ceremonyId, authenticationResponse('unknown')),
    (error: unknown) => error instanceof PasskeyError && error.code === 'INVALID_CREDENTIAL',
  );

  const malformed = authenticationResponse('credential-id');
  malformed.rawId = 'different-credential-id';
  await assert.rejects(
    harness.service.finishAuthentication(login.ceremonyId, malformed),
    (error: unknown) => error instanceof PasskeyError && error.code === 'INVALID_INPUT',
  );
});

test('a username hint stays bound to that account even when the username is unknown', async () => {
  const harness = createHarness();
  const signup = await harness.service.beginSignup({ username: 'account_1', displayName: 'Account One' });
  await harness.service.finishSignup(signup.ceremonyId, registrationResponse('account-credential'));

  const hintedLogin = await harness.service.beginAuthentication('unknown_1');
  await assert.rejects(
    harness.service.finishAuthentication(hintedLogin.ceremonyId, authenticationResponse('account-credential')),
    (error: unknown) => error instanceof PasskeyError && error.code === 'INVALID_CREDENTIAL',
  );
});

test('WebAuthn verification errors are normalized without leaking verifier details', async () => {
  const harness = createHarness();
  const signup = await harness.service.beginSignup({ username: 'origin_1', displayName: 'Origin' });
  // A verifier rejection exercises the same failure boundary used for origin and RP ID mismatches.
  const rejectingWebAuthn = {
    generateRegistrationOptions: async () => ({ challenge: 'unused' }),
    generateAuthenticationOptions: async () => ({ challenge: 'unused' }),
    verifyRegistrationResponse: async () => { throw new Error('expected origin https://evil.example did not match'); },
    verifyAuthenticationResponse: async () => { throw new Error('unexpected RP ID'); },
  };
  const serviceWithRejectingVerifier = new (harness.service.constructor as typeof import('../src/passkey-service.js').PasskeyService)({
    config: {
      rpID: 'localhost',
      rpName: 'Passkey Tests',
      expectedOrigin: 'http://localhost:3000',
      sessionSecret: 'unit-test-secret-that-is-at-least-thirty-two-bytes',
      secureCookies: false,
    },
    users: harness.users,
    credentials: harness.credentials,
    sessions: harness.sessions,
    ceremonies: harness.ceremonies,
    webauthn: rejectingWebAuthn as never,
    now: () => harness.time,
  });

  await assert.rejects(
    serviceWithRejectingVerifier.finishSignup(signup.ceremonyId, registrationResponse('origin-credential')),
    (error: unknown) => error instanceof PasskeyError && error.code === 'WEBAUTHN_VERIFICATION_FAILED' && !error.message.includes('evil.example'),
  );
});
