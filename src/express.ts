import express, { type ErrorRequestHandler, type Request, type Response, Router } from 'express';
import { PasskeyError } from './errors.js';
import { PasskeyService } from './passkey-service.js';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';

type JsonObject = Record<string, unknown>;

function objectBody(body: unknown): JsonObject {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new PasskeyError('INVALID_INPUT', 'Request body must be a JSON object.');
  return body as JsonObject;
}

function requiredString(body: JsonObject, field: string): string {
  const value = body[field];
  if (typeof value !== 'string' || !value.trim()) throw new PasskeyError('INVALID_INPUT', `${field} is required.`);
  return value;
}

function optionalString(body: JsonObject, field: string): string | undefined {
  const value = body[field];
  if (value === undefined) return undefined;
  if (typeof value !== 'string') throw new PasskeyError('INVALID_INPUT', `${field} must be a string.`);
  return value;
}

function readSessionToken(request: Request, cookieName: string): string | undefined {
  const cookieHeader = request.get('cookie');
  if (!cookieHeader) return undefined;
  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== cookieName) continue;
    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function assertAllowedOrigin(request: Request, allowedOrigins: string[]): void {
  const origin = request.get('origin');
  if (!origin) throw new PasskeyError('ORIGIN_MISMATCH', 'A valid browser Origin header is required for this request.');
  let normalizedOrigin: string;
  try {
    normalizedOrigin = new URL(origin).origin;
  } catch {
    throw new PasskeyError('ORIGIN_MISMATCH', 'The request Origin is invalid.');
  }
  if (!allowedOrigins.includes(normalizedOrigin)) {
    throw new PasskeyError('ORIGIN_MISMATCH', 'The request Origin is not allowed by this passkey configuration.');
  }
}

export function createExpressRouter(service: PasskeyService): Router {
  const router = Router();
  const cookieName = service.config.cookieName;
  const cookieOptions = {
    httpOnly: true,
    secure: service.config.secureCookies,
    sameSite: service.config.cookieSameSite,
    path: '/',
  };

  router.use(express.json({ limit: '64kb', strict: true }));
  router.use((_request, response, next) => {
    response.setHeader('Cache-Control', 'no-store');
    next();
  });

  const originGuard = (request: Request): void => assertAllowedOrigin(request, service.config.expectedOrigins);
  const currentSession = async (request: Request) => service.authenticateSession(readSessionToken(request, cookieName));
  const setSessionCookie = (response: Response, token: string, expiresAt: number): void => {
    response.cookie(cookieName, token, { ...cookieOptions, maxAge: Math.max(0, expiresAt - Date.now()) });
  };
  const clearSessionCookie = (response: Response): void => {
    response.clearCookie(cookieName, cookieOptions);
  };

  router.post('/register/options', async (request, response) => {
    originGuard(request);
    const body = objectBody(request.body);
    const result = await service.beginSignup({
      username: requiredString(body, 'username'),
      displayName: requiredString(body, 'displayName'),
    });
    response.json(result);
  });

  router.post('/register/verify', async (request, response) => {
    originGuard(request);
    const body = objectBody(request.body);
    const credentialName = optionalString(body, 'credentialName');
    const user = await service.finishSignup(
      requiredString(body, 'ceremonyId'),
      body.response as RegistrationResponseJSON,
      credentialName,
    );
    const sessionToken = await service.sessionManager.create(user.id);
    setSessionCookie(response, sessionToken.token, sessionToken.session.expiresAt);
    response.status(201).json({ user, session: sessionToken.session });
  });

  router.post('/login/options', async (request, response) => {
    originGuard(request);
    const body = objectBody(request.body);
    const username = optionalString(body, 'username');
    response.json(await service.beginAuthentication(username));
  });

  router.post('/login/verify', async (request, response) => {
    originGuard(request);
    const body = objectBody(request.body);
    const result = await service.finishAuthentication(
      requiredString(body, 'ceremonyId'),
      body.response as AuthenticationResponseJSON,
    );
    setSessionCookie(response, result.session.token, result.session.session.expiresAt);
    response.json({ user: result.user, session: result.session.session });
  });

  router.get('/session', async (request, response) => {
    response.json(await currentSession(request));
  });

  router.post('/session/refresh', async (request, response) => {
    originGuard(request);
    const token = readSessionToken(request, cookieName);
    const refreshed = await service.refreshSession(token);
    setSessionCookie(response, refreshed.token, refreshed.session.expiresAt);
    response.json({ session: refreshed.session });
  });

  router.post('/session/revoke', async (request, response) => {
    originGuard(request);
    await service.revokeSession(readSessionToken(request, cookieName));
    clearSessionCookie(response);
    response.status(204).end();
  });

  router.post('/session/revoke-all', async (request, response) => {
    originGuard(request);
    const auth = await currentSession(request);
    const revoked = await service.revokeAllSessions(auth.user.id);
    clearSessionCookie(response);
    response.json({ revoked });
  });

  router.get('/credentials', async (request, response) => {
    const auth = await currentSession(request);
    response.json({ credentials: await service.listCredentials(auth.user.id) });
  });

  router.post('/credentials/options', async (request, response) => {
    originGuard(request);
    const auth = await currentSession(request);
    response.json(await service.beginAddCredential(auth.user.id));
  });

  router.post('/credentials/verify', async (request, response) => {
    originGuard(request);
    const auth = await currentSession(request);
    const body = objectBody(request.body);
    const credential = await service.finishAddCredential(
      auth.user.id,
      requiredString(body, 'ceremonyId'),
      body.response as RegistrationResponseJSON,
      optionalString(body, 'credentialName'),
    );
    response.status(201).json({ credential });
  });

  router.delete('/credentials/:credentialId', async (request, response) => {
    originGuard(request);
    const auth = await currentSession(request);
    await service.deleteCredential(auth.user.id, request.params.credentialId ?? '');
    response.status(204).end();
  });

  const errorHandler: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    if (error instanceof PasskeyError) {
      response.status(error.status).json({ error: { code: error.code, message: error.message } });
      return;
    }
    const status = error && typeof error === 'object' && 'status' in error && typeof error.status === 'number'
      ? error.status
      : 500;
    const code = status === 413 ? 'PAYLOAD_TOO_LARGE' : status === 400 ? 'INVALID_INPUT' : 'INTERNAL_ERROR';
    const message = status === 413 ? 'Request body exceeds the 64kb limit.' : status === 400 ? 'Request body is invalid JSON.' : 'An unexpected server error occurred.';
    response.status(status).json({ error: { code, message } });
  };
  router.use(errorHandler);
  return router;
}
