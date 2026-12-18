import assert from 'node:assert/strict';
import test from 'node:test';
import {
  InMemoryCeremonyStore,
  InMemoryCredentialStore,
  InMemorySessionStore,
  InMemoryUserStore,
} from '../src/stores.js';

test('in-memory user store supports lookup, uniqueness, and delete', async () => {
  const store = new InMemoryUserStore();
  const user = { id: 'user-1', username: 'alice', displayName: 'Alice', createdAt: '2026-01-01T00:00:00.000Z' };
  await store.createUser(user);
  assert.equal((await store.getUserById(user.id))?.username, 'alice');
  assert.equal((await store.getUserByUsername('ALICE'))?.id, user.id);
  await assert.rejects(store.createUser({ ...user, id: 'user-2' }));
  await store.deleteUserById(user.id);
  assert.equal(await store.getUserById(user.id), undefined);
});

test('in-memory credential store clones records and protects the final credential', async () => {
  const store = new InMemoryCredentialStore();
  const credential = {
    id: 'credential-1', userId: 'user-1', publicKey: new Uint8Array([1, 2]), counter: 0,
    deviceType: 'singleDevice' as const, backedUp: false, name: 'Phone', createdAt: '2026-01-01T00:00:00.000Z',
  };
  await store.createCredential(credential);
  const copy = await store.getCredentialById(credential.id);
  assert.ok(copy);
  copy.publicKey[0] = 99;
  assert.equal((await store.getCredentialById(credential.id))?.publicKey[0], 1);
  assert.equal(await store.deleteCredentialUnlessLast('user-1', credential.id), 'last-credential');
  await store.createCredential({ ...credential, id: 'credential-2' });
  assert.equal(await store.deleteCredentialUnlessLast('user-1', credential.id), 'deleted');
  assert.equal(await store.countByUserId('user-1'), 1);
});

test('in-memory session store rotates tokens atomically and removes expired records', async () => {
  const store = new InMemorySessionStore();
  const original = { id: 'session-1', userId: 'user-1', createdAt: 10, expiresAt: 50, absoluteExpiresAt: 100 };
  await store.createSession('old-hash', original);
  const rotated = { ...original, id: 'session-2', expiresAt: 80 };
  assert.equal(await store.rotateSession('old-hash', 'new-hash', rotated, 20), true);
  assert.equal(await store.getSession('old-hash', 20), undefined);
  assert.equal((await store.getSession('new-hash', 20))?.id, 'session-2');
  assert.equal(await store.getSession('new-hash', 80), undefined);
});

test('in-memory ceremony store consumes once and distinguishes expiry', async () => {
  const store = new InMemoryCeremonyStore();
  const ceremony = { kind: 'signup' as const, challenge: 'challenge', userId: 'user-1', username: 'alice', displayName: 'Alice', expiresAt: 100 };
  await store.put('valid', ceremony);
  assert.deepEqual(await store.consume('valid', 99), { status: 'ok', ceremony });
  assert.deepEqual(await store.consume('valid', 99), { status: 'missing' });
  await store.put('expired', { ...ceremony, expiresAt: 100 });
  assert.deepEqual(await store.consume('expired', 100), { status: 'expired' });
});
