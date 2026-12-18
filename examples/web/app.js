import { detectPasskeySupport, PasskeyApiError, PasskeyClient } from '/client.js';

const client = new PasskeyClient({ baseUrl: '/api/passkeys' });
const statusElement = document.querySelector('#status');
const supportElement = document.querySelector('#support');
const accountElement = document.querySelector('#account');
const accountNameElement = document.querySelector('#account-name');
const expiryElement = document.querySelector('#session-expiry');
const credentialsSection = document.querySelector('#credentials-section');
const credentialList = document.querySelector('#credential-list');
let currentUser;

function showStatus(message) {
  statusElement.textContent = message;
}

function formatDate(timestamp) {
  return new Date(timestamp).toLocaleString();
}

function describeError(error) {
  if (error instanceof PasskeyApiError) return `${error.code}: ${error.message}`;
  if (error instanceof DOMException && error.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out.';
  return error instanceof Error ? error.message : 'An unexpected error occurred.';
}

async function refreshAccount() {
  const [session, credentials] = await Promise.all([client.getSession(), client.listCredentials()]);
  currentUser = session.user;
  accountElement.hidden = false;
  credentialsSection.hidden = false;
  accountNameElement.textContent = `Signed in as ${session.user.displayName} (${session.user.username})`;
  expiryElement.textContent = `Session expires ${formatDate(session.session.expiresAt)}. Absolute expiry ${formatDate(session.session.absoluteExpiresAt)}.`;
  credentialList.replaceChildren();
  for (const credential of credentials) {
    const row = document.createElement('div');
    row.className = 'credential';
    const detail = document.createElement('span');
    detail.textContent = `${credential.name} · ${credential.deviceType}${credential.backedUp ? ' · synced' : ''}`;
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.textContent = 'Remove';
    remove.disabled = credentials.length <= 1;
    remove.title = credentials.length <= 1 ? 'Add another passkey before removing the last one.' : 'Remove this passkey';
    remove.addEventListener('click', async () => {
      try {
        await client.deleteCredential(credential.id);
        showStatus('Passkey removed.');
        await refreshAccount();
      } catch (error) {
        showStatus(describeError(error));
      }
    });
    row.append(detail, remove);
    credentialList.append(row);
  }
}

document.querySelector('#register-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    const user = await client.register({ username: String(form.get('username')), displayName: String(form.get('displayName')) });
    showStatus(`Account created for ${user.username}. You are signed in.`);
    await refreshAccount();
  } catch (error) {
    showStatus(describeError(error));
  }
});

document.querySelector('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const username = String(form.get('username')).trim();
  try {
    const user = await client.login(username || undefined);
    showStatus(`Signed in as ${user.username}.`);
    await refreshAccount();
  } catch (error) {
    showStatus(describeError(error));
  }
});

document.querySelector('#refresh-session').addEventListener('click', async () => {
  try {
    await client.refreshSession();
    await refreshAccount();
    showStatus('Session refreshed. The previous session token was rotated.');
  } catch (error) {
    showStatus(describeError(error));
  }
});

document.querySelector('#logout').addEventListener('click', async () => {
  try {
    await client.logout();
    currentUser = undefined;
    accountElement.hidden = true;
    credentialsSection.hidden = true;
    showStatus('Signed out.');
  } catch (error) {
    showStatus(describeError(error));
  }
});

document.querySelector('#logout-all').addEventListener('click', async () => {
  try {
    const revoked = await client.logoutAll();
    currentUser = undefined;
    accountElement.hidden = true;
    credentialsSection.hidden = true;
    showStatus(`Signed out. Revoked ${revoked} session${revoked === 1 ? '' : 's'}.`);
  } catch (error) {
    showStatus(describeError(error));
  }
});

document.querySelector('#add-credential').addEventListener('click', async () => {
  try {
    const credential = await client.addCredential();
    showStatus(`Added ${credential.name}.`);
    await refreshAccount();
  } catch (error) {
    showStatus(describeError(error));
  }
});

const support = await detectPasskeySupport();
supportElement.textContent = support.platformAuthenticator
  ? 'Passkeys and a platform authenticator are available.'
  : support.webAuthn
    ? 'WebAuthn is available. A platform authenticator was not detected.'
    : 'This browser does not support WebAuthn passkeys.';
for (const button of document.querySelectorAll('#register-form button, #login-form button, #add-credential')) {
  button.disabled = !support.webAuthn;
}

try {
  await refreshAccount();
  showStatus(`Welcome back, ${currentUser.username}.`);
} catch (error) {
  if (!(error instanceof PasskeyApiError) || error.status !== 401) showStatus(describeError(error));
}
