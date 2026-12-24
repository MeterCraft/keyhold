import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { DATA_DIR } from './config.mjs';
import { formatDn } from './tls-info.mjs';

const execFileAsync = promisify(execFile);

export class PkiError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'PkiError';
    this.status = status;
    this.expose = true;
  }
}

const PKI_DIR = path.join(DATA_DIR, 'pki');
const X509_DIR = path.join(PKI_DIR, 'x509');
const X509_ISSUED_DIR = path.join(X509_DIR, 'issued');
const X509_CA_KEY = path.join(X509_DIR, 'ca.key');
const X509_CA_CERT = path.join(X509_DIR, 'ca.crt');
const SSH_DIR = path.join(PKI_DIR, 'ssh');
const SSH_ISSUED_DIR = path.join(SSH_DIR, 'issued');
const SSH_CA_KEY = path.join(SSH_DIR, 'ca');
const SSH_CA_PUB = path.join(SSH_DIR, 'ca.pub');

const TLS_HASHES = {
  sha256: { label: 'SHA-256', flag: '-sha256' },
  sha384: { label: 'SHA-384', flag: '-sha384' },
  sha512: { label: 'SHA-512', flag: '-sha512' },
  'sha3-256': { label: 'SHA3-256', flag: '-sha3-256' },
  'sha3-384': { label: 'SHA3-384', flag: '-sha3-384' },
  'sha3-512': { label: 'SHA3-512', flag: '-sha3-512' },
};

const SSH_HASHES = {
  sha512: { label: 'SHA-512 (RSA-SHA2-512)', shortLabel: 'SHA-512', alg: 'rsa-sha2-512' },
  sha256: { label: 'SHA-256 (RSA-SHA2-256)', shortLabel: 'SHA-256', alg: 'rsa-sha2-256' },
};

const TLS_KEY_TYPES = {
  'ec-p256': {
    label: 'ECDSA P-256',
    keyArgs: ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256'],
    keyUsage: 'digitalSignature',
  },
  'ec-p384': {
    label: 'ECDSA P-384',
    keyArgs: ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384'],
    keyUsage: 'digitalSignature',
  },
  'ec-p521': {
    label: 'ECDSA P-521',
    keyArgs: ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-521'],
    keyUsage: 'digitalSignature',
  },
  'ed25519': {
    label: 'Ed25519',
    keyArgs: ['-algorithm', 'ED25519'],
    keyUsage: 'digitalSignature',
    eddsa: true,
  },
  'rsa-2048': {
    label: 'RSA 2048',
    keyArgs: ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048'],
    keyUsage: 'digitalSignature,keyEncipherment',
  },
  'rsa-3072': {
    label: 'RSA 3072',
    keyArgs: ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072'],
    keyUsage: 'digitalSignature,keyEncipherment',
  },
  'rsa-4096': {
    label: 'RSA 4096',
    keyArgs: ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:4096'],
    keyUsage: 'digitalSignature,keyEncipherment',
  },
};

const SSH_KEY_TYPES = {
  ed25519: { label: 'Ed25519', args: ['-t', 'ed25519'] },
  'ecdsa-256': { label: 'ECDSA P-256', args: ['-t', 'ecdsa', '-b', '256'] },
  'ecdsa-384': { label: 'ECDSA P-384', args: ['-t', 'ecdsa', '-b', '384'] },
  'ecdsa-521': { label: 'ECDSA P-521', args: ['-t', 'ecdsa', '-b', '521'] },
  'rsa-3072': { label: 'RSA 3072', args: ['-t', 'rsa', '-b', '3072'] },
  'rsa-4096': { label: 'RSA 4096', args: ['-t', 'rsa', '-b', '4096'] },
};

const TLS_USAGES = {
  server: { label: 'TLS server', eku: 'serverAuth' },
  client: { label: 'TLS client', eku: 'clientAuth' },
  both: { label: 'TLS server + client', eku: 'serverAuth,clientAuth' },
};

const SSH_PUBLIC_KEY_TYPES = {
  'ssh-ed25519': 'Ed25519',
  'ssh-rsa': 'RSA',
  'ecdsa-sha2-nistp256': 'ECDSA P-256',
  'ecdsa-sha2-nistp384': 'ECDSA P-384',
  'ecdsa-sha2-nistp521': 'ECDSA P-521',
  'sk-ssh-ed25519@openssh.com': 'Ed25519-SK',
  'sk-ecdsa-sha2-nistp256@openssh.com': 'ECDSA-SK',
};

export const PKI_OPTIONS = {
  tlsHashes: Object.entries(TLS_HASHES).map(([value, item]) => ({ value, label: item.label })),
  sshHashes: Object.entries(SSH_HASHES).map(([value, item]) => ({
    value,
    label: item.label,
  })),
  tlsKeyTypes: Object.entries(TLS_KEY_TYPES).map(([value, item]) => ({
    value,
    label: item.label,
  })),
  sshKeyTypes: Object.entries(SSH_KEY_TYPES).map(([value, item]) => ({
    value,
    label: item.label,
  })),
  tlsUsages: Object.entries(TLS_USAGES).map(([value, item]) => ({
    value,
    label: item.label,
  })),
};

function ensurePrivateDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // best effort on filesystems without POSIX modes
  }
}

async function run(command, args, options = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(command, args, {
      encoding: 'utf8',
      timeout: options.timeout ?? 25_000,
      maxBuffer: 2 * 1024 * 1024,
      env: process.env,
    });
    return { ok: true, stdout, stderr };
  } catch (error) {
    return {
      ok: false,
      code: typeof error.code === 'number' ? error.code : null,
      stdout: error.stdout ? String(error.stdout) : '',
      stderr: error.stderr ? String(error.stderr) : '',
      notFound: error.code === 'ENOENT',
      message: error.message,
    };
  }
}

function commandFailure(result, prefix) {
  if (result.notFound) return `${prefix}: the required command is not installed.`;
  const text = `${result.stderr || ''}\n${result.stdout || ''}`
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .pop();
  const detail = (text || result.message || '').slice(0, 200);
  return detail ? `${prefix}: ${detail}` : prefix;
}

function cleanText(value, max = 64) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

function slugify(value, fallback = 'keyhold') {
  const slug = cleanText(value, 80)
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 42);
  return slug || fallback;
}

function chooseOption(value, options, fallback, field) {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value !== 'string' || !Object.hasOwn(options, value)) {
    throw new PkiError(`Unsupported ${field}. Choose one of the listed options.`);
  }
  return value;
}

function parseDays(value) {
  const days = Number.parseInt(String(value ?? '365'), 10);
  if (!Number.isFinite(days) || days < 1 || days > 3650) {
    throw new PkiError('Validity must be between 1 and 3,650 days.');
  }
  return days;
}

function validateCommonName(value) {
  const cn = cleanText(value, 64);
  if (!cn) throw new PkiError('Common Name (CN) is required.');
  if (!/^[A-Za-z0-9*][A-Za-z0-9*._@()+\- ]{0,63}$/.test(cn)) {
    throw new PkiError(
      'Common Name may use letters, numbers, spaces and . _ @ ( ) + - * only (max 64 characters).',
    );
  }
  return cn;
}

const DNS_NAME_RE =
  /^(\*\.)?([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

function parseSans(value, fallbackCn) {
  let tokens = [];
  if (Array.isArray(value)) tokens = value.map((item) => String(item));
  else if (typeof value === 'string') tokens = value.split(/[,\s]+/);

  const cleaned = tokens
    .map((item) => item.trim().replace(/^(DNS|IP):/i, ''))
    .filter(Boolean);
  if (cleaned.length === 0 && fallbackCn) cleaned.push(fallbackCn);

  if (cleaned.length === 0) {
    throw new PkiError('Add at least one DNS name or IP address for Subject Alternative Names.');
  }
  if (cleaned.length > 24) {
    throw new PkiError('Keep the Subject Alternative Names list to 24 entries or fewer.');
  }

  const seen = new Set();
  const entries = [];
  for (const raw of cleaned) {
    const value = raw.toLowerCase();
    if (value.length > 253) throw new PkiError('One of the Subject Alternative Names is too long.');
    if (net.isIP(raw)) {
      const type = 'IP';
      if (!seen.has(`${type}:${raw}`)) {
        seen.add(`${type}:${raw}`);
        entries.push({ type, value: raw });
      }
    } else if (DNS_NAME_RE.test(raw)) {
      const type = 'DNS';
      if (!seen.has(`${type}:${value}`)) {
        seen.add(`${type}:${value}`);
        entries.push({ type, value });
      }
    } else {
      throw new PkiError(
        `“${raw.slice(0, 60)}” is not a valid DNS name or IP address. Use names like keyhold.local or IPs like 127.0.0.1.`,
      );
    }
  }
  return entries;
}

function parsePrincipals(value) {
  const raw = Array.isArray(value) ? value.join(',') : String(value ?? '');
  const list = [...new Set(raw.split(/[,\s]+/).map((item) => item.trim()).filter(Boolean))];
  if (list.length === 0) {
    throw new PkiError(
      'Add at least one principal (a username for user certificates, or a hostname for host certificates).',
    );
  }
  if (list.length > 20) {
    throw new PkiError('Keep the principals list to 20 entries or fewer.');
  }
  for (const item of list) {
    if (item.length > 128 || !/^[A-Za-z0-9*][A-Za-z0-9._@:*-]{0,127}$/.test(item)) {
      throw new PkiError(`“${item.slice(0, 40)}” is not a valid SSH principal.`);
    }
  }
  return list;
}

function validateKeyId(value) {
  if (!value) throw new PkiError('Key ID cannot be empty.');
  if (value.length > 64 || !/^[A-Za-z0-9][A-Za-z0-9 ._@:-]{0,63}$/.test(value)) {
    throw new PkiError('Key ID may use letters, numbers, spaces and . _ @ : - only (max 64 characters).');
  }
  return value;
}

function cleanPublicKey(raw) {
  const text = String(raw ?? '').replace(/\r\n/g, '\n').trim();
  if (!text) throw new PkiError('Paste a public key, or leave the field empty to generate a new key pair.');
  if (text.length > 8192) throw new PkiError('That public key is too large.');
  if (/PRIVATE KEY/.test(text)) {
    throw new PkiError('Paste an OpenSSH public key, not a private key. Keyhold never asks for private keys.');
  }
  const lines = text.split('\n').map((line) => line.trim()).filter(Boolean);
  if (lines.length !== 1) throw new PkiError('Paste a single OpenSSH public key line.');
  const parts = lines[0].split(/\s+/);
  const type = parts[0];
  const data = parts[1];
  if (!SSH_PUBLIC_KEY_TYPES[type] || !/^[A-Za-z0-9+/=]+$/.test(data || '')) {
    throw new PkiError('That does not look like an OpenSSH public key (for example: ssh-ed25519 AAAA…).');
  }
  const comment = parts
    .slice(2)
    .join(' ')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .slice(0, 100)
    .trim();
  return { line: comment ? `${type} ${data} ${comment}` : `${type} ${data}`, type };
}

function parseFingerprint(output) {
  const match = String(output || '').match(/SHA256:[A-Za-z0-9+/=]+/);
  return match ? match[0] : null;
}

function randomSerial() {
  let value = randomBytes(8).readBigUInt64BE() & 0x7fffffffffffffffn;
  if (value === 0n) value = 1n;
  return value;
}

function describePublicKey(cert) {
  const type = cert.publicKey.asymmetricKeyType;
  const details = cert.publicKey.asymmetricKeyDetails || {};
  if (type === 'ec') {
    const curves = {
      prime256v1: 'P-256',
      secp256r1: 'P-256',
      secp384r1: 'P-384',
      secp521r1: 'P-521',
    };
    return `ECDSA ${curves[details.namedCurve] || details.namedCurve || 'unknown curve'}`;
  }
  if (type === 'rsa') return `RSA ${details.modulusLength || '?'}`;
  if (type === 'ed25519') return 'Ed25519';
  if (type === 'ed448') return 'Ed448';
  return String(type || 'Unknown');
}

function publicCertificate(record) {
  const { files, ...rest } = record;
  return {
    ...rest,
    files: files.map((file) => ({
      key: file.key,
      label: file.label,
      name: file.name,
      size: file.size,
    })),
  };
}

// ---------------------------------------------------------------------------
// Local certificate authorities (software keys stored under data/pki/)
// ---------------------------------------------------------------------------
export function readX509CaInfo() {
  const empty = {
    exists: false,
    subject: null,
    issuer: null,
    fingerprint: null,
    serialNumber: null,
    keyAlgorithm: null,
    validFrom: null,
    validTo: null,
    daysRemaining: null,
    createdAt: null,
  };
  if (!fs.existsSync(X509_CA_CERT)) return empty;
  try {
    const cert = new X509Certificate(fs.readFileSync(X509_CA_CERT, 'utf8'));
    const validTo = new Date(cert.validTo);
    return {
      exists: true,
      subject: formatDn(cert.subject),
      issuer: formatDn(cert.issuer),
      fingerprint: cert.fingerprint256,
      serialNumber: cert.serialNumber,
      keyAlgorithm: describePublicKey(cert),
      validFrom: new Date(cert.validFrom).toISOString(),
      validTo: validTo.toISOString(),
      daysRemaining: Math.max(0, Math.ceil((validTo.getTime() - Date.now()) / 86_400_000)),
      createdAt: fs.statSync(X509_CA_CERT).mtime.toISOString(),
    };
  } catch (error) {
    return { ...empty, error: error.message };
  }
}

export async function readSshCaInfo() {
  const empty = {
    exists: false,
    publicKey: null,
    fingerprint: null,
    keyAlgorithm: 'RSA 4096',
    createdAt: null,
  };
  if (!fs.existsSync(SSH_CA_PUB)) return empty;
  try {
    const publicKey = fs.readFileSync(SSH_CA_PUB, 'utf8').trim();
    const fp = await run('ssh-keygen', ['-lf', SSH_CA_PUB, '-E', 'sha256']);
    return {
      exists: true,
      publicKey,
      fingerprint: fp.ok ? parseFingerprint(fp.stdout) : null,
      keyAlgorithm: 'RSA 4096',
      createdAt: fs.statSync(SSH_CA_PUB).mtime.toISOString(),
    };
  } catch (error) {
    return { ...empty, error: error.message };
  }
}

let x509CaPromise = null;
let sshCaPromise = null;

async function createX509Ca() {
  ensurePrivateDir(X509_DIR);
  if (!fs.existsSync(X509_CA_KEY)) {
    const key = await run('openssl', [
      'genpkey',
      '-algorithm',
      'EC',
      '-pkeyopt',
      'ec_paramgen_curve:P-384',
      '-out',
      X509_CA_KEY,
    ]);
    if (!key.ok) {
      fs.rmSync(X509_CA_KEY, { force: true });
      throw new PkiError(commandFailure(key, 'Could not generate the X.509 CA key'));
    }
    fs.chmodSync(X509_CA_KEY, 0o600);
  }

  if (!fs.existsSync(X509_CA_CERT)) {
    const temp = `${X509_CA_CERT}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    const cert = await run('openssl', [
      'req',
      '-x509',
      '-new',
      '-key',
      X509_CA_KEY,
      '-out',
      temp,
      '-days',
      '3650',
      '-sha384',
      '-subj',
      '/O=Keyhold/CN=Keyhold Local X.509 CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
      '-addext',
      'subjectKeyIdentifier=hash',
      '-addext',
      'authorityKeyIdentifier=keyid:always',
    ]);
    if (!cert.ok) {
      fs.rmSync(temp, { force: true });
      throw new PkiError(commandFailure(cert, 'Could not create the X.509 CA certificate'));
    }
    fs.chmodSync(temp, 0o644);
    fs.renameSync(temp, X509_CA_CERT);
  }

  fs.chmodSync(X509_CA_KEY, 0o600);
  return readX509CaInfo();
}

export async function ensureX509Ca() {
  const existing = readX509CaInfo();
  if (existing.exists) return { info: existing, created: false };
  if (!x509CaPromise) {
    x509CaPromise = createX509Ca().finally(() => {
      x509CaPromise = null;
    });
  }
  const info = await x509CaPromise;
  return { info, created: true };
}

async function createSshCa() {
  ensurePrivateDir(SSH_DIR);
  if (!fs.existsSync(SSH_CA_KEY)) {
    fs.rmSync(SSH_CA_PUB, { force: true });
    const gen = await run('ssh-keygen', [
      '-t',
      'rsa',
      '-b',
      '4096',
      '-f',
      SSH_CA_KEY,
      '-N',
      '',
      '-C',
      'Keyhold SSH CA',
      '-q',
    ]);
    if (!gen.ok) {
      fs.rmSync(SSH_CA_KEY, { force: true });
      fs.rmSync(SSH_CA_PUB, { force: true });
      throw new PkiError(commandFailure(gen, 'Could not generate the SSH CA key'));
    }
    fs.chmodSync(SSH_CA_KEY, 0o600);
  }
  if (!fs.existsSync(SSH_CA_PUB)) {
    const pub = await run('ssh-keygen', ['-y', '-f', SSH_CA_KEY]);
    if (!pub.ok) {
      throw new PkiError(commandFailure(pub, 'Could not derive the SSH CA public key'));
    }
    fs.writeFileSync(SSH_CA_PUB, pub.stdout, { mode: 0o644 });
  }
  fs.chmodSync(SSH_CA_KEY, 0o600);
  return readSshCaInfo();
}

export async function ensureSshCa() {
  const existing = await readSshCaInfo();
  if (existing.exists) return { info: existing, created: false };
  if (!sshCaPromise) {
    sshCaPromise = createSshCa().finally(() => {
      sshCaPromise = null;
    });
  }
  const info = await sshCaPromise;
  return { info, created: true };
}

// ---------------------------------------------------------------------------
// X.509 / TLS certificates
// ---------------------------------------------------------------------------
export async function issueTlsCertificate(pkiState, input = {}) {
  if (!Array.isArray(pkiState.certificates)) pkiState.certificates = [];
  const commonName = validateCommonName(input.commonName ?? input.cn);
  const sans = parseSans(input.sans ?? input.subjectAltNames, commonName);
  const keyType = chooseOption(input.keyType, TLS_KEY_TYPES, 'ec-p256', 'key algorithm');
  const hash = chooseOption(input.hash, TLS_HASHES, 'sha256', 'signature hash');
  const usage = chooseOption(input.usage, TLS_USAGES, 'server', 'certificate purpose');
  const issuer = input.issuer === 'self' ? 'self' : 'ca';
  const days = parseDays(input.days);
  const label = cleanText(input.label, 64) || `${commonName} (${TLS_USAGES[usage].label})`;
  const slug = slugify(label, 'keyhold-cert');

  let ca = null;
  if (issuer === 'ca') ca = await ensureX509Ca();

  ensurePrivateDir(X509_ISSUED_DIR);
  const id = randomUUID();
  const dir = path.join(X509_ISSUED_DIR, id);
  fs.mkdirSync(dir, { mode: 0o700 });

  try {
    const keyPath = path.join(dir, 'key.pem');
    const csrPath = path.join(dir, 'req.csr');
    const extPath = path.join(dir, 'ext.cnf');
    const certPath = path.join(dir, 'cert.pem');
    const keySpec = TLS_KEY_TYPES[keyType];

    const gen = await run('openssl', ['genpkey', ...keySpec.keyArgs, '-out', keyPath]);
    if (!gen.ok) throw new PkiError(commandFailure(gen, 'Could not generate the leaf private key'));
    fs.chmodSync(keyPath, 0o600);

    const csr = await run('openssl', [
      'req',
      '-new',
      '-key',
      keyPath,
      '-subj',
      `/CN=${commonName}`,
      '-out',
      csrPath,
    ]);
    if (!csr.ok) throw new PkiError(commandFailure(csr, 'Could not create the certificate request'));

    const ext = [
      'basicConstraints=critical,CA:FALSE',
      `keyUsage=critical,${keySpec.keyUsage}`,
      `extendedKeyUsage=${TLS_USAGES[usage].eku}`,
      `subjectAltName=${sans.map((entry) => `${entry.type}:${entry.value}`).join(',')}`,
      'subjectKeyIdentifier=hash',
      issuer === 'ca' ? 'authorityKeyIdentifier=keyid,issuer' : 'authorityKeyIdentifier=keyid:always',
    ].join('\n');
    fs.writeFileSync(extPath, `${ext}\n`, { mode: 0o600 });

    let signed;
    if (issuer === 'ca') {
      signed = await run('openssl', [
        'x509',
        '-req',
        '-in',
        csrPath,
        '-CA',
        X509_CA_CERT,
        '-CAkey',
        X509_CA_KEY,
        '-set_serial',
        `0x${randomBytes(16).toString('hex')}`,
        '-out',
        certPath,
        '-days',
        String(days),
        TLS_HASHES[hash].flag,
        '-extfile',
        extPath,
      ]);
    } else {
      const args = [
        'x509',
        '-req',
        '-in',
        csrPath,
        '-signkey',
        keyPath,
        '-out',
        certPath,
        '-days',
        String(days),
      ];
      if (!keySpec.eddsa) args.push(TLS_HASHES[hash].flag);
      args.push('-extfile', extPath);
      signed = await run('openssl', args);
    }
    if (!signed.ok) throw new PkiError(commandFailure(signed, 'Could not sign the certificate'));

    fs.rmSync(csrPath, { force: true });
    fs.rmSync(extPath, { force: true });

    const certPem = fs.readFileSync(certPath, 'utf8');
    const cert = new X509Certificate(certPem);
    const chainPath = path.join(dir, 'chain.pem');
    if (issuer === 'ca') fs.copyFileSync(X509_CA_CERT, chainPath);

    const files = [
      { key: 'cert', stored: 'cert.pem', name: `${slug}-cert.pem`, label: 'Certificate (PEM)' },
      { key: 'key', stored: 'key.pem', name: `${slug}-key.pem`, label: 'Private key (PEM)' },
    ];
    if (issuer === 'ca') {
      files.push({
        key: 'chain',
        stored: 'chain.pem',
        name: `${slug}-chain.pem`,
        label: 'Issuer chain',
      });
    }
    for (const file of files) {
      file.size = fs.statSync(path.join(dir, file.stored)).size;
    }

    const record = {
      id,
      kind: 'tls',
      label,
      createdAt: new Date().toISOString(),
      hash,
      // Ed25519 signs with its built-in hash; a digest flag is not used.
      hashLabel: issuer === 'self' && keySpec.eddsa ? 'Ed25519 (built-in)' : TLS_HASHES[hash].label,
      keyType,
      keyAlgorithm: keySpec.label,
      usage,
      usageLabel: TLS_USAGES[usage].label,
      selfSigned: issuer === 'self',
      issuer: issuer === 'self' ? 'Self-signed' : formatDn(cert.issuer),
      subject: formatDn(cert.subject),
      commonName,
      sans,
      subjectAltName: sans.map((entry) => `${entry.type}:${entry.value}`).join(', '),
      serialNumber: cert.serialNumber,
      fingerprint: cert.fingerprint256,
      notBefore: new Date(cert.validFrom).toISOString(),
      notAfter: new Date(cert.validTo).toISOString(),
      days,
      hasPrivateKey: true,
      files,
    };
    pkiState.certificates.unshift(record);
    return { certificate: publicCertificate(record), caCreated: Boolean(ca?.created) };
  } catch (error) {
    fs.rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}

// ---------------------------------------------------------------------------
// SSH certificates
// ---------------------------------------------------------------------------
function parseSshCertOutput(output) {
  const valid = output.match(/^\s*Valid:\s+from\s+(\S+)\s+to\s+(\S+)\s*$/m);
  const signing = output.match(/using\s+([a-z0-9-]+)\)/i);
  const type = output.match(/Type:\s+(\S+)\s+(user|host)\s+certificate/i);
  return {
    notBefore: valid && !Number.isNaN(new Date(valid[1]).getTime()) ? new Date(valid[1]).toISOString() : null,
    notAfter: valid && !Number.isNaN(new Date(valid[2]).getTime()) ? new Date(valid[2]).toISOString() : null,
    signatureAlgorithm: signing ? signing[1] : null,
    certificateKeyType: type ? type[1] : null,
    certificateRole: type ? type[2] : null,
  };
}

export async function issueSshCertificate(pkiState, input = {}) {
  if (!Array.isArray(pkiState.certificates)) pkiState.certificates = [];
  const certType = input.certType === 'host' ? 'host' : 'user';
  if (input.certType !== undefined && input.certType !== 'user' && input.certType !== 'host') {
    throw new PkiError('Certificate type must be “user” or “host”.');
  }
  const hash = chooseOption(input.hash, SSH_HASHES, 'sha512', 'signature hash');
  const days = parseDays(input.days);
  const principals = parsePrincipals(input.principals);
  const label = cleanText(input.label, 64) || `SSH ${certType} certificate`;
  const slug = slugify(label, `keyhold-ssh-${certType}`);
  const explicitKeyId = cleanText(input.keyId, 64);
  const keyId = validateKeyId(explicitKeyId || (certType === 'host' ? principals[0] : slug));
  const importedRaw = typeof input.publicKey === 'string' ? input.publicKey.trim() : '';
  const imported = importedRaw.length > 0;
  const chosenKeyType = chooseOption(input.keyType, SSH_KEY_TYPES, 'ed25519', 'SSH key type');

  const ca = await ensureSshCa();
  ensurePrivateDir(SSH_ISSUED_DIR);
  const id = randomUUID();
  const dir = path.join(SSH_ISSUED_DIR, id);
  fs.mkdirSync(dir, { mode: 0o700 });

  try {
    const keyPath = path.join(dir, 'subject');
    const pubPath = path.join(dir, 'subject.pub');
    const certPath = path.join(dir, 'subject-cert.pub');
    let publicKeyFingerprint = null;
    let keyAlgorithm = SSH_KEY_TYPES[chosenKeyType].label;
    let keyType = chosenKeyType;
    let publicKeyType = null;

    if (imported) {
      const parsed = cleanPublicKey(importedRaw);
      publicKeyType = parsed.type;
      keyAlgorithm = SSH_PUBLIC_KEY_TYPES[parsed.type];
      keyType = 'imported';
      fs.writeFileSync(pubPath, `${parsed.line}\n`, { mode: 0o644 });
      const fp = await run('ssh-keygen', ['-lf', pubPath, '-E', 'sha256']);
      if (!fp.ok) {
        throw new PkiError('OpenSSH could not parse that public key. Paste a valid OpenSSH public key line.');
      }
      publicKeyFingerprint = parseFingerprint(fp.stdout);
    } else {
      const spec = SSH_KEY_TYPES[chosenKeyType];
      const gen = await run('ssh-keygen', [
        ...spec.args,
        '-f',
        keyPath,
        '-N',
        '',
        '-C',
        label.slice(0, 64),
        '-q',
      ]);
      if (!gen.ok) throw new PkiError(commandFailure(gen, 'Could not generate the SSH key pair'));
      fs.chmodSync(keyPath, 0o600);
      const fp = await run('ssh-keygen', ['-lf', pubPath, '-E', 'sha256']);
      publicKeyFingerprint = fp.ok ? parseFingerprint(fp.stdout) : null;
    }

    const serial = randomSerial();
    const signArgs = [
      '-s',
      SSH_CA_KEY,
      '-I',
      keyId,
      '-n',
      principals.join(','),
      '-V',
      `-5m:+${days}d`,
      '-z',
      serial.toString(),
      '-t',
      SSH_HASHES[hash].alg,
      '-q',
    ];
    if (certType === 'host') signArgs.push('-h');
    signArgs.push(pubPath);

    const signed = await run('ssh-keygen', signArgs);
    if (!signed.ok) throw new PkiError(commandFailure(signed, 'OpenSSH could not sign the certificate'));
    if (!fs.existsSync(certPath)) {
      throw new PkiError('OpenSSH did not produce a certificate file.');
    }

    const inspect = await run('ssh-keygen', ['-L', '-f', certPath]);
    if (!inspect.ok) throw new PkiError(commandFailure(inspect, 'Could not inspect the issued SSH certificate'));
    const details = parseSshCertOutput(inspect.stdout);
    const certFp = await run('ssh-keygen', ['-lf', certPath, '-E', 'sha256']);
    const certFingerprint = certFp.ok ? parseFingerprint(certFp.stdout) : null;

    const files = [
      {
        key: 'cert',
        stored: 'subject-cert.pub',
        name: `${slug}-cert.pub`,
        label: 'SSH certificate',
      },
      { key: 'pub', stored: 'subject.pub', name: `${slug}.pub`, label: 'Public key' },
    ];
    if (!imported) {
      files.push({ key: 'key', stored: 'subject', name: slug, label: 'Private key' });
    }
    for (const file of files) {
      file.size = fs.statSync(path.join(dir, file.stored)).size;
    }

    const now = Date.now();
    const record = {
      id,
      kind: 'ssh',
      label,
      createdAt: new Date(now).toISOString(),
      hash,
      hashLabel: SSH_HASHES[hash].label,
      signatureAlgorithm: details.signatureAlgorithm || SSH_HASHES[hash].alg,
      keyType,
      keyAlgorithm,
      keySource: imported ? 'imported' : 'generated',
      certType,
      principals,
      keyId,
      serial: serial.toString(),
      publicKeyType,
      subject: `${certType === 'host' ? 'Host' : 'User'} certificate · ${principals.join(', ')}`,
      issuer: 'Keyhold SSH CA',
      caFingerprint: ca.info.fingerprint,
      fingerprint: certFingerprint,
      publicKeyFingerprint,
      notBefore: details.notBefore || new Date(now - 5 * 60 * 1000).toISOString(),
      notAfter: details.notAfter || new Date(now + days * 86_400_000).toISOString(),
      days,
      hasPrivateKey: !imported,
      files,
    };
    pkiState.certificates.unshift(record);
    return { certificate: publicCertificate(record), caCreated: Boolean(ca.created) };
  } catch (error) {
    fs.rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Overview, downloads, deletion
// ---------------------------------------------------------------------------
export async function getPkiOverview(pkiState) {
  const [sshCa] = await Promise.all([readSshCaInfo()]);
  return {
    ca: {
      x509: readX509CaInfo(),
      ssh: sshCa,
    },
    options: PKI_OPTIONS,
    certificates: (pkiState?.certificates || []).map(publicCertificate),
  };
}

export function getCertificateDownload(pkiState, id, fileKey) {
  const record = (pkiState?.certificates || []).find((item) => item.id === id);
  if (!record) throw new PkiError('That certificate is not in the local catalog.', 404);
  const file = (record.files || []).find((item) => item.key === fileKey);
  if (!file) throw new PkiError('That file is not available for this certificate.', 404);
  const baseDir = record.kind === 'ssh' ? SSH_ISSUED_DIR : X509_ISSUED_DIR;
  const root = path.join(baseDir, record.id);
  const filePath = path.join(root, path.basename(file.stored));
  if (!filePath.startsWith(`${root}${path.sep}`) || !fs.existsSync(filePath)) {
    throw new PkiError('That file is missing on disk.', 404);
  }
  return {
    filePath,
    name: path.basename(file.name),
    key: file.key,
    kind: record.kind,
    contentType: file.key === 'key' ? 'application/octet-stream' : 'text/plain; charset=utf-8',
  };
}

export async function getCaDownload(authority) {
  if (authority === 'x509') {
    if (!fs.existsSync(X509_CA_CERT)) throw new PkiError('The X.509 CA has not been created yet.', 404);
    return { filePath: X509_CA_CERT, name: 'keyhold-x509-ca.crt', contentType: 'application/x-pem-file' };
  }
  if (authority === 'ssh') {
    if (!fs.existsSync(SSH_CA_PUB)) throw new PkiError('The SSH CA has not been created yet.', 404);
    return { filePath: SSH_CA_PUB, name: 'keyhold-ssh-ca.pub', contentType: 'text/plain; charset=utf-8' };
  }
  throw new PkiError('Unknown certificate authority.', 404);
}

export function deleteCertificate(pkiState, id) {
  const index = (pkiState?.certificates || []).findIndex((item) => item.id === id);
  if (index === -1) throw new PkiError('That certificate is not in the local catalog.', 404);
  const [record] = pkiState.certificates.splice(index, 1);
  const baseDir = record.kind === 'ssh' ? SSH_ISSUED_DIR : X509_ISSUED_DIR;
  const dir = path.join(baseDir, record.id);
  if (dir.startsWith(`${baseDir}${path.sep}`)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  return record;
}

export function pkiStoragePath() {
  return PKI_DIR;
}
