import assert from 'node:assert/strict';
import test from 'node:test';
import express from 'express';
import { createExpressRouter } from '../src/express.js';
import { authenticationResponse, createHarness, registrationResponse } from './helpers.js';

test('Express adapter enforces browser origins and completes session and credential routes', async (t) => {
  const harness = createHarness();
  const app = express();
  app.use('/api/passkeys', createExpressRouter(harness.service));
  const server = app.listen(0, '127.0.0.1');
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('listening', resolve);
      server.once('error', reject);
    });
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'EPERM') {
      t.skip('The current environment does not permit opening a localhost listener.');
      return;
    }
    throw error;
  }
  t.after(async () => {
    const closed = new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
    server.closeAllConnections();
    await closed;
  });

  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}/api/passkeys`;

  async function send(
    path: string,
    options: { method?: string; body?: unknown; cookie?: string; includeOrigin?: boolean } = {},
  ): Promise<Response> {
    const headers = new Headers();
    if (options.includeOrigin !== false) headers.set('origin', 'http://localhost:3000');
    if (options.body !== undefined) headers.set('content-type', 'application/json');
    if (options.cookie) headers.set('cookie', options.cookie);
    return fetch(`${baseUrl}${path}`, {
      method: options.method ?? 'GET',
      headers,
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
    });
  }

  const rejectedOrigin = await send('/register/options', {
    method: 'POST',
    body: { username: 'adapter_1', displayName: 'Adapter User' },
    includeOrigin: false,
  });
  assert.equal(rejectedOrigin.status, 403);
  assert.equal((await rejectedOrigin.json() as { error: { code: string } }).error.code, 'ORIGIN_MISMATCH');

  const optionsResponse = await send('/register/options', {
    method: 'POST',
    body: { username: 'adapter_1', displayName: 'Adapter User' },
  });
  assert.equal(optionsResponse.status, 200);
  const registration = await optionsResponse.json() as { ceremonyId: string };

  const verification = await send('/register/verify', {
    method: 'POST',
    body: { ceremonyId: registration.ceremonyId, response: registrationResponse('adapter-credential-1') },
  });
  assert.equal(verification.status, 201);
  const firstSetCookie = verification.headers.get('set-cookie');
  assert.ok(firstSetCookie);
  const firstCookie = firstSetCookie.split(';', 1)[0];
  assert.ok(firstCookie);

  const currentSession = await send('/session', { cookie: firstCookie });
  assert.equal(currentSession.status, 200);
  assert.equal((await currentSession.json() as { user: { username: string } }).user.username, 'adapter_1');

  const addOptions = await send('/credentials/options', { method: 'POST', cookie: firstCookie });
  assert.equal(addOptions.status, 200);
  const addition = await addOptions.json() as { ceremonyId: string };
  const added = await send('/credentials/verify', {
    method: 'POST',
    cookie: firstCookie,
    body: { ceremonyId: addition.ceremonyId, response: registrationResponse('adapter-credential-2'), credentialName: 'Laptop' },
  });
  assert.equal(added.status, 201);

  const removed = await send('/credentials/adapter-credential-1', {
    method: 'DELETE',
    cookie: firstCookie,
  });
  assert.equal(removed.status, 204);
  const finalCredentialRemoval = await send('/credentials/adapter-credential-2', {
    method: 'DELETE',
    cookie: firstCookie,
  });
  assert.equal(finalCredentialRemoval.status, 409);

  const refresh = await send('/session/refresh', { method: 'POST', cookie: firstCookie });
  assert.equal(refresh.status, 200);
  const secondSetCookie = refresh.headers.get('set-cookie');
  assert.ok(secondSetCookie);
  const secondCookie = secondSetCookie.split(';', 1)[0];
  assert.ok(secondCookie);
  assert.notEqual(secondCookie, firstCookie);
  assert.equal((await send('/session', { cookie: firstCookie })).status, 401);

  const revokeAll = await send('/session/revoke-all', { method: 'POST', cookie: secondCookie });
  assert.equal(revokeAll.status, 200);
  assert.equal((await revokeAll.json() as { revoked: number }).revoked, 1);
  assert.equal((await send('/session', { cookie: secondCookie })).status, 401);

  const loginOptions = await send('/login/options', { method: 'POST', body: {} });
  assert.equal(loginOptions.status, 200);
  const login = await loginOptions.json() as { ceremonyId: string };
  const loginVerification = await send('/login/verify', {
    method: 'POST',
    body: { ceremonyId: login.ceremonyId, response: authenticationResponse('adapter-credential-2') },
  });
  assert.equal(loginVerification.status, 200);
});
