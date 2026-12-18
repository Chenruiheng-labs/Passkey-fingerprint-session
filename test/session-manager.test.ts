import assert from 'node:assert/strict';
import test from 'node:test';
import { resolvePasskeyConfig } from '../src/config.js';
import { PasskeyError } from '../src/errors.js';
import { SessionManager } from '../src/session-manager.js';
import { InMemorySessionStore } from '../src/stores.js';
import { config } from './helpers.js';

test('session issue, verify, refresh rotation, revoke, and expiry', async () => {
  let now = 10_000;
  const store = new InMemorySessionStore();
  const manager = new SessionManager(store, resolvePasskeyConfig(config), () => now);
  const issued = await manager.create('user-1');
  assert.equal(issued.token.length, 43);
  assert.equal((await manager.verify(issued.token))?.userId, 'user-1');

  now += 500;
  const refreshed = await manager.refresh(issued.token);
  assert.notEqual(refreshed.token, issued.token);
  assert.equal(await manager.verify(issued.token), undefined);
  assert.equal((await manager.verify(refreshed.token))?.userId, 'user-1');

  assert.equal(await manager.revoke(refreshed.token), true);
  assert.equal(await manager.verify(refreshed.token), undefined);

  const expiring = await manager.create('user-2');
  now = expiring.session.expiresAt;
  assert.equal(await manager.verify(expiring.token), undefined);
  await assert.rejects(manager.refresh(expiring.token), (error: unknown) => error instanceof PasskeyError && error.code === 'SESSION_EXPIRED');
});

test('session refresh never exceeds the absolute session lifetime', async () => {
  let now = 50_000;
  const manager = new SessionManager(new InMemorySessionStore(), resolvePasskeyConfig(config), () => now);
  const issued = await manager.create('user-1');
  now = issued.session.expiresAt - 500;
  const firstRefresh = await manager.refresh(issued.token);
  now = firstRefresh.session.expiresAt - 500;
  const refreshed = await manager.refresh(firstRefresh.token);
  assert.equal(refreshed.session.expiresAt, issued.session.absoluteExpiresAt);
  now = issued.session.absoluteExpiresAt;
  await assert.rejects(manager.refresh(refreshed.token), (error: unknown) => error instanceof PasskeyError && error.code === 'SESSION_EXPIRED');
});
