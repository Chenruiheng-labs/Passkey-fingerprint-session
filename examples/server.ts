import express from 'express';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createExpressRouter } from '../src/express.js';
import { PasskeyService } from '../src/passkey-service.js';
import { SQLiteStore } from '../src/sqlite-store.js';

function requiredEnvironment(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing required environment variable ${name}. Copy .env.example to .env and configure it.`);
  return value;
}

const sessionSecret = requiredEnvironment('SESSION_SECRET');
if (sessionSecret.startsWith('replace-with-')) {
  throw new Error('Replace the sample SESSION_SECRET with a private random value before starting the server.');
}
const rawPort = process.env.PORT ?? '3000';
const port = Number(rawPort);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be an integer between 1 and 65535.');
const databasePath = resolve(process.env.DATABASE_PATH ?? 'examples/data/passkeys.sqlite');
mkdirSync(dirname(databasePath), { recursive: true });

const store = new SQLiteStore(databasePath);
const service = new PasskeyService({
  config: {
    rpID: requiredEnvironment('RP_ID'),
    rpName: requiredEnvironment('RP_NAME'),
    expectedOrigin: requiredEnvironment('ORIGIN'),
    sessionSecret,
    secureCookies: process.env.COOKIE_SECURE === 'true',
    cookieSameSite: 'lax',
    authenticatorAttachment: 'platform',
  },
  users: store,
  credentials: store,
  sessions: store,
  ceremonies: store,
  registrationStore: store,
});

if (process.env.NODE_ENV === 'production' && !service.config.secureCookies) {
  store.close();
  throw new Error('COOKIE_SECURE must be true in production.');
}

const app = express();
app.disable('x-powered-by');
app.use('/api/passkeys', createExpressRouter(service));
const currentDirectory = dirname(fileURLToPath(import.meta.url));
app.get('/client.js', (_request, response) => {
  response.sendFile(resolve(currentDirectory, '.build/client.js'));
});
app.use(express.static(resolve(currentDirectory, 'web'), { index: 'index.html', dotfiles: 'deny' }));
app.get('/healthz', (_request, response) => response.json({ status: 'ok' }));

const server = app.listen(port, () => {
  process.stdout.write(`Passkey demo listening at http://localhost:${port}\n`);
});

function shutdown(): void {
  server.close(() => {
    store.close();
    process.exit(0);
  });
}

process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
