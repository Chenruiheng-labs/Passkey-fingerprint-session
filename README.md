# Passkey Fingerprint Session

Framework-agnostic TypeScript passkey authentication with server-side sessions. WebAuthn asks the device's platform authenticator to verify the user with the method available on that device, such as a fingerprint, face recognition, or device PIN. The application receives a passkey assertion and never receives biometric data.

The repository includes a browser client, a core service, an Express adapter, in-memory stores, a SQLite store, and a local demo. The Express adapter uses an opaque random session token in an `HttpOnly` cookie. The token is stored as an HMAC-SHA-256 hash on the server, rotated when refreshed, and revocable. Cookies default to `Secure`, `SameSite=Lax`, and `Path=/` in the library configuration.

## Requirements

- Node.js 22.13 or newer. The SQLite example uses Node's built-in `node:sqlite` module.
- npm.
- A browser and device that support WebAuthn for real passkey enrollment and sign-in.

## Run the local demo

```sh
git clone https://github.com/Chenruiheng-labs/Passkey-fingerprint-session.git
cd Passkey-fingerprint-session
npm ci
cp .env.example .env
```

Generate a private session secret and copy the printed value into `.env` in place of the sample value.

```sh
node -e 'console.log(require("node:crypto").randomBytes(32).toString("base64url"))'
```

The checked-in `.env.example` contains no usable secret. Its local defaults configure the relying party as `localhost`, the browser origin as `http://localhost:3000`, and the demo cookie as non-secure for localhost HTTP. Keep those three values aligned when changing the local host or port. The demo refuses to start with the unchanged sample secret.

```sh
npm run example
```

Open `http://localhost:3000` in a WebAuthn-capable browser. Use a local device passkey to create an account, sign in, refresh or revoke sessions, and add or remove passkeys. The SQLite database is created at `examples/data/passkeys.sqlite`. Check `http://localhost:3000/healthz` for the demo server health response.

The sample uses `SQLiteStore` so demo accounts survive restarts. `npm run example` builds the server package and browser bundle before starting the server. Stop it with Ctrl-C.

## Use the package in an application

Build the checkout before installing it into another local project. The generated `dist` directory contains the package exports.

```sh
npm run build
cd ../your-app
npm install ../Passkey-fingerprint-session
```

The package is ESM and requires Node.js 22.13 or newer. Express is an optional peer dependency used only by the Express adapter. The server uses `@simplewebauthn/server` for WebAuthn option generation and verification. The browser helper uses `@simplewebauthn/browser` and should be imported through your frontend bundler, such as Vite.

### Configure the server

Install Express in the host application. TypeScript applications should also install its type definitions.

```sh
npm install express
npm install --save-dev @types/express
```

Create one `SQLiteStore` and pass it to each store interface. A production application can replace it with its own durable implementations of `UserStore`, `CredentialStore`, `SessionStore`, and `CeremonyStore`. Use `AtomicRegistrationStore` as well when your store can atomically create a user and the user's first credential.

```ts
import express from 'express';
import { createExpressRouter } from 'passkey-fingerprint-session/express';
import { PasskeyService } from 'passkey-fingerprint-session';
import { SQLiteStore } from 'passkey-fingerprint-session/sqlite';

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing environment variable ${name}`);
  return value;
}

const store = new SQLiteStore(requiredEnv('DATABASE_PATH'));
const service = new PasskeyService({
  config: {
    rpID: requiredEnv('RP_ID'),
    rpName: requiredEnv('RP_NAME'),
    expectedOrigin: requiredEnv('ORIGIN'),
    sessionSecret: requiredEnv('SESSION_SECRET'),
    secureCookies: process.env.COOKIE_SECURE !== 'false',
    cookieSameSite: 'lax',
    authenticatorAttachment: 'platform',
  },
  users: store,
  credentials: store,
  sessions: store,
  ceremonies: store,
  registrationStore: store,
});

const app = express();
app.use('/api/passkeys', createExpressRouter(service));
app.listen(Number(process.env.PORT ?? 3000));
```

`createExpressRouter` installs JSON parsing with a 64 KB request limit, writes and clears the session cookie, checks the `Origin` header against the configured origin on state-changing routes, and returns typed JSON errors. It does not install CORS policy. A same-origin frontend is the simplest setup. If the frontend and API use different origins, configure every allowed browser origin and a compatible cookie policy. `SameSite=None` requires secure cookies and HTTPS.

The example `.env.example` is suitable for localhost only. For deployment, use HTTPS, set `COOKIE_SECURE=true`, provide a new randomly generated `SESSION_SECRET` of at least 32 UTF-8 bytes, and protect the SQLite file and its backups. Do not commit `.env` or any real secret. Add rate limiting at the application or gateway for unauthenticated registration and login routes.

### Connect a browser frontend

```ts
import { detectPasskeySupport, PasskeyClient } from 'passkey-fingerprint-session/client';

const support = await detectPasskeySupport();
if (!support.webAuthn) {
  throw new Error('This browser does not support WebAuthn.');
}

const passkeys = new PasskeyClient({ baseUrl: '/api/passkeys' });
const user = await passkeys.register({ username: 'alice', displayName: 'Alice' });
// Later, sign in with a discoverable passkey or supply a username hint.
await passkeys.login();
```

The client sends same-origin requests with credentials included, invokes the browser's WebAuthn API through `@simplewebauthn/browser`, and exposes `PasskeyApiError` for server and network errors. `support.platformAuthenticator` reports whether a platform authenticator was detected. Device PIN or another OS verification method may be used when a fingerprint or face method is unavailable.

## API reference

Mounting `createExpressRouter(service)` at `/api/passkeys` provides these routes.

| Method | Path | Purpose | Authentication |
| --- | --- | --- | --- |
| `POST` | `/register/options` | Start account registration | No |
| `POST` | `/register/verify` | Verify a new passkey and create a session | No |
| `POST` | `/login/options` | Start authentication, optionally with a username hint | No |
| `POST` | `/login/verify` | Verify an assertion and create a session | No |
| `GET` | `/session` | Return the authenticated user and session metadata | Session cookie |
| `POST` | `/session/refresh` | Rotate the session token and extend its expiry | Session cookie |
| `POST` | `/session/revoke` | Revoke the current session and clear the cookie | No, idempotent |
| `POST` | `/session/revoke-all` | Revoke every session for the current user | Session cookie |
| `GET` | `/credentials` | List the current user's public passkeys | Session cookie |
| `POST` | `/credentials/options` | Start adding a passkey to the current account | Session cookie |
| `POST` | `/credentials/verify` | Verify and save the additional passkey | Session cookie |
| `DELETE` | `/credentials/:credentialId` | Remove a passkey, unless it is the last one | Session cookie |

Registration options accept `{ "username": "alice", "displayName": "Alice" }`. Login options accept an optional `{ "username": "alice" }`. Verification routes accept `{ "ceremonyId": "...", "response": <WebAuthn response> }`. Registration verification also accepts an optional `credentialName`.

Successful registration and login responses set the session cookie and return the user and session expiry metadata. Session tokens are not returned in JSON by the Express adapter. Session refresh rotates the token, invalidating the previous token. A session's rolling expiry cannot pass its absolute lifetime. Removing the final credential is rejected so the account does not become inaccessible.

Errors use this shape and an HTTP status appropriate to the error.

```json
{
  "error": {
    "code": "CHALLENGE_EXPIRED",
    "message": "The passkey request expired. Start again."
  }
}
```

The core service is framework-agnostic. Its main operations are `beginSignup` / `finishSignup`, `beginAuthentication` / `finishAuthentication`, `beginAddCredential` / `finishAddCredential`, `listCredentials`, and `deleteCredential`. `SessionManager` provides `create`, `verify`, `require`, `refresh`, `revoke`, and `revokeAll`. A custom HTTP adapter should preserve the one-time ceremony behavior, authenticate credential-management requests, set the opaque session token in an `HttpOnly` cookie, and enforce the configured browser origin on state-changing requests. `finishSignup` returns a user. The Express adapter then issues the initial session.

The package exports are `passkey-fingerprint-session`, `passkey-fingerprint-session/client`, `passkey-fingerprint-session/express`, and `passkey-fingerprint-session/sqlite`. The client export contains TypeScript helpers for a frontend bundler. The SQLite export requires Node's built-in `node:sqlite` support.

## Configuration and security

`PasskeyConfig` requires `rpID`, `rpName`, `expectedOrigin`, and `sessionSecret`.

| Setting | Meaning | Default |
| --- | --- | --- |
| `rpID` | WebAuthn relying-party host, without scheme or port | Required |
| `rpName` | Name shown in authenticator prompts | Required |
| `expectedOrigin` | Exact allowed browser origin, or an array of origins | Required |
| `sessionSecret` | Secret used to HMAC-hash opaque session tokens in storage | Required, at least 32 UTF-8 bytes |
| `challengeTtlMs` | Lifetime of a registration or login ceremony | 2 minutes |
| `sessionTtlMs` | Rolling session lifetime | 7 days |
| `maxSessionLifetimeMs` | Absolute session lifetime | 30 days |
| `cookieName` | Session cookie name | `pfs_session` |
| `secureCookies` | Set the cookie's `Secure` attribute | `true` |
| `cookieSameSite` | Cookie `SameSite` policy | `lax` |
| `authenticatorAttachment` | Prefer platform or cross-platform authenticators | `platform` |

The origin's host must match the RP ID or be its subdomain. HTTP origins are accepted only for localhost development. Production WebAuthn origins must use HTTPS. The browser page origin, `expectedOrigin`, and RP ID must agree with the domain used to open the application. Configure `expectedOrigin` as an array when the same relying party legitimately serves multiple frontend origins.

The Express adapter rejects state-changing requests without a configured `Origin` header. Its cookie-based session uses `HttpOnly` to prevent JavaScript from reading the token and `SameSite=Lax` by default. Keep applications protected against cross-site scripting, use HTTPS in production, and apply request rate limits at the app or gateway. The SQLite example is a small persistent store for the demo and single-process deployments. For concurrent multi-instance deployments, provide a shared transactional store implementation.

The library never reads or stores biometric samples. WebAuthn signatures and authenticator data are verified with `@simplewebauthn/server`. The automated core tests use a mock WebAuthn port to test challenge handling and service state transitions. They do not simulate a real browser, authenticator, or biometric check.

## Development checks

```sh
npm test
npm run typecheck
npm run build
```

The test suite covers signup and login service flows with mocked verification, challenge expiry and replay, credential CRUD and final-credential protection, session creation/verification/refresh/revocation/expiry, and SQLite persistence. `npm run build` compiles the package and bundles the browser client used by the demo.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
