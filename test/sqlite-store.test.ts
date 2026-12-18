import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { SQLiteStore } from '../src/sqlite-store.js';
import { StoreConflictError } from '../src/stores.js';

const directories: string[] = [];
after(() => {
  for (const directory of directories) rmSync(directory, { recursive: true, force: true });
});

test('SQLite store persists user, credentials, sessions, and one-time ceremonies', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'passkey-store-test-'));
  directories.push(directory);
  const store = new SQLiteStore(join(directory, 'passkeys.sqlite'));
  try {
    const user = { id: 'user-1', username: 'alice', displayName: 'Alice', createdAt: '2026-01-01T00:00:00.000Z' };
    await store.createUser(user);
    assert.deepEqual(await store.getUserByUsername('ALICE'), user);

    const credential = {
      id: 'credential-1', userId: user.id, publicKey: new Uint8Array([4, 5, 6]), counter: 1,
      transports: ['internal'], deviceType: 'singleDevice' as const, backedUp: false,
      name: 'Phone', createdAt: user.createdAt,
    };
    await store.createCredential(credential);
    assert.deepEqual(await store.getCredentialById(credential.id), credential);
    assert.equal(await store.deleteCredentialUnlessLast(user.id, credential.id), 'last-credential');

    const duplicateCredentialUser = {
      id: 'user-2', username: 'bob', displayName: 'Bob', createdAt: user.createdAt,
    };
    await assert.rejects(
      store.createUserWithCredential(duplicateCredentialUser, { ...credential, userId: duplicateCredentialUser.id }),
      (error: unknown) => error instanceof StoreConflictError && error.resource === 'credential',
    );
    assert.equal(await store.getUserById(duplicateCredentialUser.id), undefined);

    const session = { id: 'session-1', userId: user.id, createdAt: 10, expiresAt: 50, absoluteExpiresAt: 100 };
    await store.createSession('old-hash', session);
    assert.deepEqual(await store.getSession('old-hash', 20), session);
    assert.equal(await store.rotateSession('old-hash', 'new-hash', { ...session, id: 'session-2', expiresAt: 80 }, 20), true);
    assert.equal(await store.getSession('old-hash', 20), undefined);
    assert.equal((await store.getSession('new-hash', 20))?.id, 'session-2');

    const ceremony = { kind: 'signup' as const, challenge: 'challenge', userId: user.id, username: 'alice', displayName: 'Alice', expiresAt: 100 };
    await store.put('ceremony-1', ceremony);
    assert.deepEqual(await store.consume('ceremony-1', 99), { status: 'ok', ceremony });
    assert.deepEqual(await store.consume('ceremony-1', 99), { status: 'missing' });
  } finally {
    store.close();
  }
});
