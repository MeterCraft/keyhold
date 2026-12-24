import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));

export const ROOT_DIR = path.resolve(here, '..');
export const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
export const CERT_DIR = path.resolve(ROOT_DIR, process.env.CERT_DIR || 'certs');
export const DATA_DIR = path.resolve(ROOT_DIR, process.env.DATA_DIR || 'data');

export const TLS_CERT_PATH = path.join(CERT_DIR, 'server.crt');
export const TLS_KEY_PATH = path.join(CERT_DIR, 'server.key');
export const CERT_META_PATH = path.join(CERT_DIR, 'cert-meta.json');

export const PORT = Number.parseInt(process.env.PORT || '3443', 10);
export const HOST = process.env.HOST || '127.0.0.1';
export const RP_ID = process.env.RP_ID || 'localhost';
export const RP_NAME = process.env.RP_NAME || 'Keyhold';
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const MAX_KEYS = 10;
// 0 disables HSTS. Pinning localhost to HTTPS would break other local dev servers.
export const HSTS_MAX_AGE = Number.parseInt(process.env.HSTS_MAX_AGE || '0', 10) || 0;

function normalizeOrigin(value) {
  return String(value).replace(/\/+$/, '');
}

export const APP_ORIGIN = normalizeOrigin(
  process.env.APP_ORIGIN ||
    `https://${RP_ID}${PORT === 443 ? '' : `:${PORT}`}`,
);
