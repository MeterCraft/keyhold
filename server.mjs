import express from 'express';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import {
  APP_ORIGIN,
  CERT_DIR,
  CHALLENGE_TTL_MS,
  DATA_DIR,
  HOST,
  HSTS_MAX_AGE,
  MAX_KEYS,
  PORT,
  PUBLIC_DIR,
  ROOT_DIR,
  RP_ID,
  RP_NAME,
  SESSION_TTL_MS,
  TLS_CERT_PATH,
  TLS_KEY_PATH,
} from './lib/config.mjs';
import { inspectYubiKey } from './lib/yubikey.mjs';
import { readTlsInfo } from './lib/tls-info.mjs';
import {
  deleteCertificate,
  getCaDownload,
  getCertificateDownload,
  getPkiOverview,
  issueSshCertificate,
  issueTlsCertificate,
} from './lib/pki.mjs';
import {
  addAudit,
  createSession,
  deleteSession,
  getSessionByToken,
  getState,
  newId,
  save,
  storePath,
} from './lib/store.mjs';

const COOKIE_NAME = '__Host-keyhold_session';
const USERNAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$/;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.expose = true;
  }
}

function fail(status, message) {
  throw new HttpError(status, message);
}

function cleanLine(value, maxLength) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

function safeError(error) {
  if (error instanceof HttpError) return error.message;
  if (error?.expose === true && typeof error.message === 'string') return error.message;
  return 'Something went wrong while talking to the security key service.';
}

// ---------------------------------------------------------------------------
// In-memory pending WebAuthn ceremonies (short lived, one-time use)
// ---------------------------------------------------------------------------
const pendingFlows = new Map();

function pruneFlows() {
  const now = Date.now();
  for (const [id, flow] of pendingFlows) {
    if (flow.expiresAt <= now) pendingFlows.delete(id);
  }
}

function createFlow(data) {
  pruneFlows();
  const flowId = randomBytes(18).toString('base64url');
  pendingFlows.set(flowId, {
    ...data,
    createdAt: Date.now(),
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });
  return flowId;
}

function consumeFlow(flowId, allowedTypes) {
  if (typeof flowId !== 'string' || !flowId) {
    fail(400, 'This security key request is missing its flow id. Please try again.');
  }
  const flow = pendingFlows.get(flowId);
  pendingFlows.delete(flowId);
  const types = Array.isArray(allowedTypes) ? allowedTypes : [allowedTypes];
  if (!flow || flow.expiresAt <= Date.now() || !types.includes(flow.type)) {
    fail(400, 'This security key request expired or was already used. Please try again.');
  }
  return flow;
}

// ---------------------------------------------------------------------------
// Cached read-only system probes
// ---------------------------------------------------------------------------
let yubiKeyCache = null;
let yubiKeyPending = null;

async function getYubiKeyInfo(force = false) {
  const fresh = yubiKeyCache && Date.now() - yubiKeyCache.at < 5000;
  if (!force && fresh) return yubiKeyCache.value;
  if (!force && yubiKeyPending) return yubiKeyPending;
  yubiKeyPending = inspectYubiKey()
    .then((value) => {
      yubiKeyCache = { at: Date.now(), value };
      return value;
    })
    .finally(() => {
      yubiKeyPending = null;
    });
  return yubiKeyPending;
}

// ---------------------------------------------------------------------------
// Session / auth helpers
// ---------------------------------------------------------------------------
function parseCookies(header) {
  const result = {};
  if (!header) return result;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (key) {
      try {
        result[key] = decodeURIComponent(value);
      } catch {
        result[key] = value;
      }
    }
  }
  return result;
}

function setSessionCookie(res, token, maxAgeSeconds) {
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${token}; Max-Age=${maxAgeSeconds}; Path=/; HttpOnly; Secure; SameSite=Strict`,
  );
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict`);
}

function getAuth(req) {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[COOKIE_NAME];
  if (!token) return null;
  const session = getSessionByToken(token);
  if (!session) return null;
  const state = getState();
  if (!state.user || session.userId !== state.user.id) return null;
  return { token, session, user: state.user };
}

function requireAuth(req, _res, next) {
  const auth = getAuth(req);
  if (!auth) return next(new HttpError(401, 'Sign in with your security key to continue.'));
  req.auth = auth;
  next();
}

function safeUser(user) {
  return {
    username: user.username,
    displayName: user.displayName,
    createdAt: user.createdAt,
  };
}

function publicCredential(credential, session = null) {
  return {
    id: credential.id,
    label: credential.label,
    transports: credential.transports || [],
    deviceType: credential.deviceType || 'singleDevice',
    backedUp: Boolean(credential.backedUp),
    counter: credential.counter,
    aaguid: credential.aaguid || null,
    createdAt: credential.createdAt,
    lastUsedAt: credential.lastUsedAt || credential.createdAt,
    current: Boolean(session && session.credentialId === credential.id),
  };
}

function credentialLabel(value, count) {
  const label = cleanLine(value, 40);
  return label || `Security key ${count + 1}`;
}

function normalizeTransports(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === 'string').slice(0, 6);
}

// ---------------------------------------------------------------------------
// App setup
// ---------------------------------------------------------------------------
const app = express();
app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "font-src 'self'",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join('; '),
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  // HSTS is opt-in: pinning "localhost" to HTTPS would also affect other local
  // dev servers on other ports. Enable with HSTS_MAX_AGE=31536000 if wanted.
  if (HSTS_MAX_AGE > 0) {
    res.setHeader('Strict-Transport-Security', `max-age=${HSTS_MAX_AGE}`);
  }
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
});

app.use(express.json({ limit: '32kb' }));

// Reject cross-site state changes. Cookies are SameSite=Strict as well.
app.use('/api', (req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const origin = req.get('origin');
  if (origin && origin !== APP_ORIGIN) {
    return next(new HttpError(403, 'Cross-origin request blocked.'));
  }
  if (req.get('sec-fetch-site') === 'cross-site') {
    return next(new HttpError(403, 'Cross-site request blocked.'));
  }
  next();
});

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, tls: true, time: new Date().toISOString() });
});

app.get('/api/info', async (_req, res) => {
  const state = getState();
  const tls = readTlsInfo();
  const yubikey = await getYubiKeyInfo();
  res.json({
    name: RP_NAME,
    origin: APP_ORIGIN,
    rpID: RP_ID,
    firstRun: !state.user,
    tls: {
      present: tls.present,
      source: tls.source,
      sourceLabel: tls.sourceLabel,
      daysRemaining: tls.daysRemaining,
      validTo: tls.validTo,
      caSubject: tls.caSubject,
      pivReason: tls.pivReason,
    },
    yubikey: {
      toolAvailable: yubikey.toolAvailable,
      detected: yubikey.detected,
      model: yubikey.model,
      firmware: yubikey.firmware,
      fido2: yubikey.fido2,
      pivAvailable: yubikey.pivAvailable,
    },
  });
});

// ---------------------------------------------------------------------------
// First-run registration
// ---------------------------------------------------------------------------
app.post('/api/auth/register/options', async (req, res) => {
  const state = getState();
  if (state.user) {
    fail(409, 'Setup is already complete. Sign in to add another security key.');
  }
  if (state.credentials.length > 0) {
    fail(409, 'Setup is already complete.');
  }

  const username = cleanLine(req.body?.username, 32);
  const displayName = cleanLine(req.body?.displayName, 48) || username;
  if (!USERNAME_RE.test(username)) {
    fail(400, 'Choose a username with 3–32 letters, numbers, dots, dashes or underscores.');
  }

  const userIdBytes = randomBytes(16);
  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userID: userIdBytes,
    userName: username,
    userDisplayName: displayName,
    timeout: 60_000,
    attestationType: 'none',
    excludeCredentials: [],
    authenticatorSelection: {
      authenticatorAttachment: 'cross-platform',
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
    supportedAlgorithmIDs: [-7, -257],
  });

  const flowId = createFlow({
    type: 'register-first',
    challenge: options.challenge,
    username,
    displayName,
    userId: userIdBytes.toString('base64url'),
  });
  res.json({ flowId, options });
});

app.post('/api/auth/register/verify', async (req, res) => {
  const state = getState();
  if (state.user) {
    fail(409, 'Setup is already complete. Sign in instead.');
  }

  const flow = consumeFlow(req.body?.flowId, 'register-first');
  const response = req.body?.response;
  if (!response || typeof response !== 'object') {
    fail(400, 'The security key response was incomplete. Please try again.');
  }

  try {
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: flow.challenge,
      expectedOrigin: APP_ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: false,
    });

    if (!verification.verified || !verification.registrationInfo) {
      throw new Error('Registration was not verified');
    }
    if (state.user) {
      fail(409, 'Setup is already complete. Sign in instead.');
    }

    const info = verification.registrationInfo;
    const now = new Date().toISOString();
    const credential = {
      id: info.credential.id,
      publicKey: Buffer.from(info.credential.publicKey).toString('base64url'),
      counter: info.credential.counter ?? 0,
      transports: normalizeTransports(
        info.credential.transports ?? response.response?.transports,
      ),
      label: 'Primary security key',
      deviceType: info.credentialDeviceType,
      backedUp: info.credentialBackedUp,
      aaguid: info.aaguid || null,
      createdAt: now,
      lastUsedAt: now,
    };

    state.user = {
      id: flow.userId,
      username: flow.username,
      usernameLower: flow.username.toLowerCase(),
      displayName: flow.displayName,
      createdAt: now,
    };
    state.credentials = [credential];

    addAudit('auth.register', `Account “${flow.username}” created; primary security key registered.`);
    addAudit('auth.login', 'Signed in with “Primary security key”.');
    save();

    const { token, maxAge } = createSession(state.user.id, credential.id, SESSION_TTL_MS);
    setSessionCookie(res, token, maxAge);
    res.status(201).json({ ok: true, user: safeUser(state.user) });
  } catch (error) {
    if (error instanceof HttpError) throw error;
    addAudit('auth.failure', 'First-run registration failed.', {
      reason: String(error?.message || error).slice(0, 160),
    });
    save();
    fail(400, 'Could not register that security key. Please try again.');
  }
});

// ---------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------
app.post('/api/auth/login/options', async (req, res) => {
  const state = getState();
  if (!state.user) {
    fail(404, 'No account exists yet. Register your security key first.');
  }

  const username = cleanLine(req.body?.username, 64);
  const allowCredentials = [];
  let discoverable = false;

  if (username) {
    if (state.user.username.toLowerCase() !== username.toLowerCase()) {
      addAudit('auth.failure', 'Sign-in failed: no account matches that username.');
      save();
      fail(401, 'No account matches that username.');
    }
    for (const credential of state.credentials) {
      allowCredentials.push({
        id: credential.id,
        transports: normalizeTransports(credential.transports),
      });
    }
  } else {
    discoverable = true;
  }

  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    timeout: 60_000,
    allowCredentials,
    userVerification: 'preferred',
  });

  const flowId = createFlow({
    type: 'login',
    challenge: options.challenge,
    userId: username ? state.user.id : null,
    discoverable,
  });
  res.json({ flowId, options });
});

app.post('/api/auth/login/verify', async (req, res) => {
  const state = getState();
  if (!state.user) fail(401, 'No account exists yet.');

  const flow = consumeFlow(req.body?.flowId, 'login');
  const response = req.body?.response;
  if (!response || typeof response.id !== 'string') {
    fail(400, 'The security key response was incomplete. Please try again.');
  }

  const credential = state.credentials.find((item) => item.id === response.id);
  if (!credential) {
    addAudit('auth.failure', 'Sign-in failed: that security key is not registered here.');
    save();
    fail(401, 'That security key is not registered with this console.');
  }
  if (flow.userId && flow.userId !== state.user.id) {
    fail(401, 'That security key does not belong to this account.');
  }

  try {
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: flow.challenge,
      expectedOrigin: APP_ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: credential.id,
        publicKey: Buffer.from(credential.publicKey, 'base64url'),
        counter: credential.counter,
        transports: normalizeTransports(credential.transports),
      },
      requireUserVerification: false,
    });

    if (!verification.verified) {
      throw new Error('Assertion was not verified');
    }

    const now = new Date().toISOString();
    credential.counter = verification.authenticationInfo.newCounter;
    credential.lastUsedAt = now;
    credential.deviceType = verification.authenticationInfo.credentialDeviceType;
    credential.backedUp = verification.authenticationInfo.credentialBackedUp;

    addAudit('auth.login', `Signed in with “${credential.label}”.`, {
      userVerified: verification.authenticationInfo.userVerified ? 'yes' : 'no',
    });
    save();

    const { token, maxAge } = createSession(state.user.id, credential.id, SESSION_TTL_MS);
    setSessionCookie(res, token, maxAge);
    res.json({ ok: true, user: safeUser(state.user) });
  } catch (error) {
    addAudit('auth.failure', 'Sign-in failed: the security key assertion was rejected.', {
      reason: String(error?.message || error).slice(0, 160),
    });
    save();
    fail(401, 'Security key verification failed. Please try again.');
  }
});

// ---------------------------------------------------------------------------
// Authenticated API
// ---------------------------------------------------------------------------
app.get('/api/me', (req, res, next) => {
  // Signed-out browsers get a normal 200 so the app shell can boot without a
  // scary 401 in the console. Every other authenticated endpoint still uses 401.
  if (!getAuth(req)) return res.json({ authenticated: false });
  next();
}, requireAuth, async (req, res) => {
  const state = getState();
  const yubikey = await getYubiKeyInfo(req.query.refresh === '1');
  const credentials = state.credentials.map((credential) =>
    publicCredential(credential, req.auth.session),
  );
  const currentKey = state.credentials.find((item) => item.id === req.auth.session.credentialId);
  const pki = await getPkiOverview(state.pki);

  res.json({
    authenticated: true,
    user: safeUser(state.user),
    credentials,
    currentKeyLabel: currentKey?.label || null,
    session: {
      createdAt: req.auth.session.createdAt,
      expiresAt: new Date(req.auth.session.expiresAt).toISOString(),
    },
    vault: state.vault,
    pki,
    audit: [...state.audit].reverse().slice(0, 80),
    auditTotal: state.audit.length,
    tls: readTlsInfo(),
    yubikey,
    server: {
      origin: APP_ORIGIN,
      rpID: RP_ID,
      binding: `${HOST}:${PORT}`,
      node: process.version,
      openssl: process.versions.openssl,
      dataDir: DATA_DIR,
      certDir: CERT_DIR,
    },
  });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  addAudit('auth.logout', 'Signed out.');
  save();
  deleteSession(req.auth.token);
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.post('/api/keys/options', requireAuth, async (req, res) => {
  const state = getState();
  if (state.credentials.length >= MAX_KEYS) {
    fail(409, `This console supports up to ${MAX_KEYS} registered security keys.`);
  }

  const label = credentialLabel(req.body?.label, state.credentials.length);
  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userID: Buffer.from(state.user.id, 'base64url'),
    userName: state.user.username,
    userDisplayName: state.user.displayName,
    timeout: 60_000,
    attestationType: 'none',
    excludeCredentials: state.credentials.map((credential) => ({
      id: credential.id,
      transports: normalizeTransports(credential.transports),
    })),
    authenticatorSelection: {
      authenticatorAttachment: 'cross-platform',
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
    supportedAlgorithmIDs: [-7, -257],
  });

  const flowId = createFlow({
    type: 'register-add',
    challenge: options.challenge,
    userId: state.user.id,
    label,
  });
  res.json({ flowId, options, label });
});

app.post('/api/keys/verify', requireAuth, async (req, res) => {
  const state = getState();
  const flow = consumeFlow(req.body?.flowId, 'register-add');
  if (flow.userId !== state.user.id) {
    fail(401, 'This registration does not belong to the signed-in account.');
  }
  if (state.credentials.length >= MAX_KEYS) {
    fail(409, `This console supports up to ${MAX_KEYS} registered security keys.`);
  }

  const response = req.body?.response;
  if (!response || typeof response !== 'object') {
    fail(400, 'The security key response was incomplete. Please try again.');
  }

  try {
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: flow.challenge,
      expectedOrigin: APP_ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: false,
    });

    if (!verification.verified || !verification.registrationInfo) {
      throw new Error('Registration was not verified');
    }

    const info = verification.registrationInfo;
    if (state.credentials.some((item) => item.id === info.credential.id)) {
      fail(409, 'That security key is already registered.');
    }

    const now = new Date().toISOString();
    const credential = {
      id: info.credential.id,
      publicKey: Buffer.from(info.credential.publicKey).toString('base64url'),
      counter: info.credential.counter ?? 0,
      transports: normalizeTransports(
        info.credential.transports ?? response.response?.transports,
      ),
      label: flow.label,
      deviceType: info.credentialDeviceType,
      backedUp: info.credentialBackedUp,
      aaguid: info.aaguid || null,
      createdAt: now,
      lastUsedAt: now,
    };
    state.credentials.push(credential);
    addAudit('key.added', `Registered additional security key “${credential.label}”.`);
    save();
    res.json({ ok: true, credential: publicCredential(credential, req.auth.session) });
  } catch (error) {
    if (error instanceof HttpError) throw error;
    addAudit('key.failure', 'Additional security key registration failed.', {
      reason: String(error?.message || error).slice(0, 160),
    });
    save();
    fail(400, 'Could not register that security key. Please try again.');
  }
});

app.delete('/api/keys/:id', requireAuth, (req, res) => {
  const state = getState();
  const index = state.credentials.findIndex((item) => item.id === req.params.id);
  if (index === -1) fail(404, 'That security key is not registered.');
  if (state.credentials.length <= 1) {
    fail(409, 'You cannot remove the only security key. Register a spare key first.');
  }
  const [removed] = state.credentials.splice(index, 1);
  addAudit('key.removed', `Removed security key “${removed.label}”.`);
  save();
  res.json({ ok: true, removedId: removed.id });
});

app.put('/api/vault', requireAuth, (req, res) => {
  const state = getState();
  if (typeof req.body?.note !== 'string') {
    fail(400, 'The note must be text.');
  }
  if (req.body.note.length > 4000) {
    fail(400, 'Keep the note under 4,000 characters.');
  }
  const note = req.body.note.replace(/\u0000/g, '');
  const now = new Date().toISOString();
  const changed = note !== state.vault.note;
  state.vault = { note, updatedAt: now };
  if (changed) addAudit('vault.updated', 'Protected note updated.');
  save();
  res.json({ ok: true, updatedAt: now, changed });
});

// ---------------------------------------------------------------------------
// Local PKI: SSH + TLS certificates (stored under data/pki/, never committed)
// ---------------------------------------------------------------------------
app.post('/api/pki/issue/ssh', requireAuth, async (req, res) => {
  const state = getState();
  const result = await issueSshCertificate(state.pki, req.body || {});
  if (result.caCreated) {
    addAudit('pki.ca', 'Created the local SSH certificate authority.');
  }
  const cert = result.certificate;
  addAudit(
    'pki.ssh.issued',
    `Issued SSH ${cert.certType} certificate “${cert.label}” (${cert.hashLabel}).`,
    {
      certificateId: cert.id,
      keyId: cert.keyId,
      principals: cert.principals.join(', '),
      signer: cert.signatureAlgorithm,
    },
  );
  save();
  res.status(201).json({ ok: true, ...result });
});

app.post('/api/pki/issue/tls', requireAuth, async (req, res) => {
  const state = getState();
  const result = await issueTlsCertificate(state.pki, req.body || {});
  if (result.caCreated) {
    addAudit('pki.ca', 'Created the local X.509 certificate authority.');
  }
  const cert = result.certificate;
  addAudit(
    'pki.tls.issued',
    `Issued TLS certificate “${cert.label}” (${cert.keyAlgorithm}, ${cert.hashLabel}).`,
    {
      certificateId: cert.id,
      commonName: cert.commonName,
      usage: cert.usageLabel,
      selfSigned: cert.selfSigned ? 'yes' : 'no',
    },
  );
  save();
  res.status(201).json({ ok: true, ...result });
});

app.delete('/api/pki/certificates/:id', requireAuth, (req, res) => {
  const state = getState();
  const removed = deleteCertificate(state.pki, req.params.id);
  addAudit('pki.removed', `Removed issued certificate “${removed.label}”.`, {
    certificateId: removed.id,
    kind: removed.kind,
  });
  save();
  res.json({ ok: true, removedId: removed.id });
});

app.get('/api/pki/certificates/:id/download/:file', requireAuth, (req, res) => {
  const state = getState();
  const download = getCertificateDownload(state.pki, req.params.id, req.params.file);
  const data = fs.readFileSync(download.filePath);
  res.setHeader('Content-Type', download.contentType);
  res.setHeader('Content-Disposition', `attachment; filename="${download.name.replace(/[^A-Za-z0-9._-]/g, '_')}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.send(data);
});

app.get('/api/pki/ca/:authority/download', requireAuth, async (req, res) => {
  const download = await getCaDownload(req.params.authority);
  const data = fs.readFileSync(download.filePath);
  res.setHeader('Content-Type', download.contentType);
  res.setHeader('Content-Disposition', `attachment; filename="${download.name.replace(/[^A-Za-z0-9._-]/g, '_')}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.send(data);
});

app.use('/api', (_req, _res, next) => {
  next(new HttpError(404, 'API endpoint not found.'));
});

// ---------------------------------------------------------------------------
// Static frontend
// ---------------------------------------------------------------------------
app.use(
  '/vendor/simplewebauthn',
  express.static(path.join(ROOT_DIR, 'node_modules/@simplewebauthn/browser/esm'), {
    maxAge: '1h',
  }),
);
app.use(express.static(PUBLIC_DIR, { index: 'index.html', maxAge: 0 }));

// ---------------------------------------------------------------------------
// Error handling
// ---------------------------------------------------------------------------
app.use((error, req, res, _next) => {
  let status = Number(error.status || error.statusCode) || 500;
  if (error.type === 'entity.too.large') status = 413;
  if (error.type === 'entity.parse.failed') status = 400;

  if (status >= 500) console.error('[server] Unhandled error:', error);
  if (res.headersSent) return;

  const message =
    status === 413
      ? 'That request is too large.'
      : status === 400 && error.type === 'entity.parse.failed'
        ? 'The request body was not valid JSON.'
        : safeError(error);

  if (req.path.startsWith('/api/')) {
    res.status(status).json({ error: message });
  } else {
    res.status(status).type('text/plain').send(message);
  }
});

// ---------------------------------------------------------------------------
// HTTPS server
// ---------------------------------------------------------------------------
function start() {
  let tls;
  try {
    tls = readTlsInfo();
  } catch {
    tls = { present: false };
  }
  if (!fs.existsSync(TLS_CERT_PATH) || !fs.existsSync(TLS_KEY_PATH) || !tls.present) {
    console.error('\nNo HTTPS certificate found in ./certs.');
    console.error('Run "npm run setup:https" first. It tries YubiKey PIV signing and falls back to mkcert.\n');
    process.exit(1);
  }
  if (tls.keyMatches === false) {
    console.error('\nThe TLS private key does not match the certificate. Run "npm run setup:https -- --force".\n');
    process.exit(1);
  }

  const server = https.createServer(
    {
      key: fs.readFileSync(TLS_KEY_PATH),
      cert: fs.readFileSync(TLS_CERT_PATH),
      minVersion: 'TLSv1.2',
    },
    app,
  );

  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 70_000;

  server.on('error', (error) => {
    if (error.code === 'EADDRINUSE') {
      console.error(`\nPort ${PORT} is already in use. Stop the other process or set PORT to a free port.\n`);
    } else {
      console.error('[server] Listen error:', error);
    }
    process.exit(1);
  });

  server.listen(PORT, HOST, async () => {
    const key = await getYubiKeyInfo().catch(() => null);
    console.log('\n  Keyhold is running');
    console.log(`  URL         ${APP_ORIGIN}`);
    console.log(`  Listening   ${HOST}:${PORT}`);
    console.log(`  Certificate ${tls.sourceLabel} · expires ${tls.validTo.slice(0, 10)} (${tls.daysRemaining} days)`);
    if (key?.detected) {
      console.log(
        `  Security key ${key.model} · firmware ${key.firmware || '?'} · FIDO2 ${key.fido2 ? 'yes' : 'no'} · PIV ${key.pivAvailable ? 'yes' : 'no'}`,
      );
    } else {
      console.log('  Security key none detected right now (plug in a FIDO2 key to register or sign in)');
    }
    console.log(`  Data        ${storePath()}`);
    console.log('  Press Ctrl+C to stop\n');
  });

  let closing = false;
  const shutdown = (signal) => {
    if (closing) return;
    closing = true;
    console.log(`\n[server] ${signal} received, shutting down...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

process.on('unhandledRejection', (error) => {
  console.error('[server] Unhandled promise rejection:', error);
});

start();
