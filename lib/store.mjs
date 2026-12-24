import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { DATA_DIR } from './config.mjs';

const STORE_PATH = path.join(DATA_DIR, 'store.json');
const MAX_AUDIT_ENTRIES = 250;
const MAX_AUDIT_META_LENGTH = 300;

function emptyState() {
  return {
    version: 1,
    createdAt: new Date().toISOString(),
    user: null,
    credentials: [],
    sessions: {},
    vault: { note: '', updatedAt: null },
    pki: { certificates: [] },
    audit: [],
  };
}

function loadState() {
  try {
    const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
    const base = emptyState();
    return {
      ...base,
      ...parsed,
      vault: { ...base.vault, ...(parsed.vault || {}) },
      pki: {
        ...base.pki,
        ...(parsed.pki || {}),
        certificates: Array.isArray(parsed.pki?.certificates) ? parsed.pki.certificates : [],
      },
      sessions: parsed.sessions || {},
      audit: Array.isArray(parsed.audit) ? parsed.audit : [],
    };
  } catch (error) {
    if (error.code !== 'ENOENT') {
      console.warn(`[store] Could not read ${STORE_PATH}; starting fresh (${error.message})`);
    }
    return emptyState();
  }
}

const state = loadState();

function pruneSessions() {
  const now = Date.now();
  let changed = false;
  for (const [hash, session] of Object.entries(state.sessions)) {
    if (session.expiresAt <= now) {
      delete state.sessions[hash];
      changed = true;
    }
  }
  return changed;
}

function persist() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = `${STORE_PATH}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, STORE_PATH);
}

export function getState() {
  pruneSessions();
  return state;
}

export function save() {
  pruneSessions();
  persist();
}

export function addAudit(type, message, meta = {}) {
  const entry = {
    id: randomUUID(),
    type,
    message: String(message).slice(0, 200),
    meta: Object.fromEntries(
      Object.entries(meta)
        .filter(([, value]) => value !== undefined && value !== null)
        .map(([key, value]) => [key, String(value).slice(0, MAX_AUDIT_META_LENGTH)]),
    ),
    at: new Date().toISOString(),
  };
  state.audit.push(entry);
  if (state.audit.length > MAX_AUDIT_ENTRIES) {
    state.audit.splice(0, state.audit.length - MAX_AUDIT_ENTRIES);
  }
  return entry;
}

export function hashToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

export function createSession(userId, credentialId, ttlMs = 7 * 24 * 60 * 60 * 1000) {
  const token = randomBytes(32).toString('base64url');
  const now = Date.now();
  state.sessions[hashToken(token)] = {
    userId,
    credentialId: credentialId || null,
    createdAt: new Date(now).toISOString(),
    expiresAt: now + ttlMs,
  };
  save();
  return { token, maxAge: Math.floor(ttlMs / 1000) };
}

export function getSessionByToken(token) {
  if (!token || typeof token !== 'string') return null;
  const hash = hashToken(token);
  const session = state.sessions[hash];
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    delete state.sessions[hash];
    save();
    return null;
  }
  return { hash, ...session };
}

export function deleteSession(token) {
  if (!token) return false;
  const hash = hashToken(token);
  if (!state.sessions[hash]) return false;
  delete state.sessions[hash];
  save();
  return true;
}

export function newId() {
  return randomUUID();
}

export function storePath() {
  return STORE_PATH;
}
