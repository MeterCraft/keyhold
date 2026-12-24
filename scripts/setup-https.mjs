#!/usr/bin/env node
/**
 * Provision the HTTPS certificate for Keyhold.
 *
 * Order of preference:
 *   1. An imported certificate (IMPORT_CERT_PATH + IMPORT_KEY_PATH), e.g. one
 *      already signed by a YubiKey PIV CA.
 *   2. A YubiKey PIV signer. Read-only probe only: we never overwrite PIV slots
 *      behind the user's back, so if PIV is present but no imported certificate
 *      was supplied, this step reports why it cannot sign and moves on.
 *   3. mkcert, which issues a locally trusted certificate.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import {
  CERT_DIR,
  CERT_META_PATH,
  TLS_CERT_PATH,
  TLS_KEY_PATH,
} from '../lib/config.mjs';
import { inspectYubiKey } from '../lib/yubikey.mjs';
import { formatDn } from '../lib/tls-info.mjs';

const execFileAsync = promisify(execFile);
const FORCE = process.argv.includes('--force');
const HOSTS = (process.env.HTTPS_HOSTS || 'localhost,127.0.0.1,::1')
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean);

const c = {
  dim: (s) => `\x1b[2m${s}\x1b[0m`,
  bold: (s) => `\x1b[1m${s}\x1b[0m`,
  green: (s) => `\x1b[32m${s}\x1b[0m`,
  yellow: (s) => `\x1b[33m${s}\x1b[0m`,
  red: (s) => `\x1b[31m${s}\x1b[0m`,
  cyan: (s) => `\x1b[36m${s}\x1b[0m`,
};

function log(icon, message) {
  console.log(`${icon}  ${message}`);
}

async function run(command, args, options = {}) {
  try {
    return await execFileAsync(command, args, {
      encoding: 'utf8',
      timeout: options.timeout ?? 30_000,
      maxBuffer: 1024 * 1024,
      env: process.env,
    });
  } catch (error) {
    error.stdout = error.stdout ? String(error.stdout) : '';
    error.stderr = error.stderr ? String(error.stderr) : '';
    throw error;
  }
}

async function commandExists(command) {
  try {
    await run('which', [command]);
    return true;
  } catch {
    return false;
  }
}

function inspectCertificatePair(certPath, keyPath) {
  try {
    const certPem = fs.readFileSync(certPath, 'utf8');
    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const cert = new X509Certificate(certPem);
    const key = createPrivateKey(keyPem);
    if (!cert.checkPrivateKey(key)) {
      return { valid: false, reason: 'the private key does not match the certificate' };
    }
    const notBefore = new Date(cert.validFrom).getTime();
    const notAfter = new Date(cert.validTo).getTime();
    const now = Date.now();
    if (Number.isNaN(notBefore) || Number.isNaN(notAfter)) {
      return { valid: false, reason: 'the certificate dates could not be parsed' };
    }
    if (notAfter <= now + 12 * 60 * 60 * 1000) {
      return { valid: false, reason: 'the certificate is expired or expires within 12 hours' };
    }
    if (notBefore > now + 5 * 60 * 1000) {
      return { valid: false, reason: 'the certificate is not valid yet' };
    }
    // localhost is the origin WebAuthn relies on. Other names in HTTPS_HOSTS
    // are optional; mkcert adds 127.0.0.1 and ::1 by default.
    const san = cert.subjectAltName || '';
    if (!san.includes('localhost')) {
      return { valid: false, reason: 'the certificate does not cover localhost' };
    }
    return { valid: true, cert };
  } catch (error) {
    if (error.code === 'ENOENT') {
      return { valid: false, reason: 'no certificate has been provisioned yet' };
    }
    return { valid: false, reason: error.message };
  }
}

async function probeYubiKeySigner() {
  const key = await inspectYubiKey();
  const probe = {
    detected: key.detected,
    model: key.model,
    firmware: key.firmware,
    pivAvailable: key.pivAvailable,
    available: false,
    reason: null,
  };

  if (!key.toolAvailable) {
    probe.reason = 'ykman is not installed, so the YubiKey could not be queried.';
    return probe;
  }
  if (!key.detected) {
    probe.reason = 'No YubiKey is connected.';
    return probe;
  }
  if (!key.pivAvailable) {
    probe.reason = `${key.model} is a FIDO2 security key without the PIV application, so it cannot sign X.509 certificates.`;
    return probe;
  }

  // PIV is present. Hardware signing needs ykcs11 and an explicitly enrolled CA
  // key; we do not write PIV slots automatically because they may already hold
  // the user's certificates or keys.
  let ykcs11Found = false;
  try {
    const { stdout } = await run('sh', [
      '-c',
      'ldconfig -p 2>/dev/null | grep -m1 libykcs11 || true',
    ]);
    ykcs11Found = stdout.trim().length > 0;
  } catch {
    ykcs11Found = false;
  }

  if (!ykcs11Found) {
    probe.reason =
      'YubiKey PIV is available, but libykcs11 (yubico-piv-tool) is not installed, so on-key signing cannot be used.';
    return probe;
  }

  probe.reason =
    'YubiKey PIV is available, but automatic enrollment is skipped to avoid overwriting existing PIV slots. Import a certificate with IMPORT_CERT_PATH / IMPORT_KEY_PATH to use one signed by your key.';
  return probe;
}

function writeMeta(meta) {
  fs.mkdirSync(CERT_DIR, { recursive: true });
  fs.writeFileSync(CERT_META_PATH, JSON.stringify(meta, null, 2), { mode: 0o644 });
}

function summarize(cert, sourceLabel) {
  const validTo = new Date(cert.validTo);
  const days = Math.max(0, Math.ceil((validTo.getTime() - Date.now()) / 86_400_000));
  console.log('');
  log(c.green('✓'), `${c.bold('HTTPS certificate ready')} ${c.dim(`(${sourceLabel})`)}`);
  console.log(`   ${c.dim('certificate')}  ${TLS_CERT_PATH}`);
  console.log(`   ${c.dim('private key')}  ${TLS_KEY_PATH} ${c.dim('(keep this file private)')}`);
  console.log(`   ${c.dim('issuer     ')}  ${formatDn(cert.issuer)}`);
  console.log(`   ${c.dim('expires    ')}  ${validTo.toISOString().slice(0, 10)} ${c.dim(`(${days} days)`)}`);
  console.log('');
}

async function importExternal(pivProbe) {
  const certSource = process.env.IMPORT_CERT_PATH;
  const keySource = process.env.IMPORT_KEY_PATH;
  if (!certSource && !keySource) return false;
  if (!certSource || !keySource) {
    throw new Error('Set both IMPORT_CERT_PATH and IMPORT_KEY_PATH when importing a certificate.');
  }
  const certPath = path.resolve(certSource);
  const keyPath = path.resolve(keySource);
  const check = inspectCertificatePair(certPath, keyPath);
  if (!check.valid) {
    throw new Error(`Imported certificate is not usable: ${check.reason}`);
  }

  fs.mkdirSync(CERT_DIR, { recursive: true });
  fs.copyFileSync(certPath, TLS_CERT_PATH);
  fs.copyFileSync(keyPath, TLS_KEY_PATH);
  fs.chmodSync(TLS_KEY_PATH, 0o600);
  fs.chmodSync(TLS_CERT_PATH, 0o644);

  const cert = new X509Certificate(fs.readFileSync(TLS_CERT_PATH, 'utf8'));
  const source = process.env.IMPORT_SOURCE === 'yubikey-piv' ? 'yubikey-piv' : 'external';
  writeMeta({
    source,
    generatedAt: new Date().toISOString(),
    hosts: HOSTS,
    certFingerprint256: cert.fingerprint256,
    caSubject: formatDn(cert.issuer),
    caFingerprint: cert.fingerprint256,
    importedFrom: { cert: certPath, key: path.basename(keyPath) },
    pivProbe,
  });
  log(c.green('✓'), `Imported certificate from ${certPath}`);
  summarize(cert, source === 'yubikey-piv' ? 'YubiKey PIV CA / imported' : 'imported');
  return true;
}

async function provisionWithMkcert(pivProbe) {
  if (!(await commandExists('mkcert'))) {
    throw new Error(
      'mkcert is not installed. Install it (https://github.com/FiloSottile/mkcert) or set IMPORT_CERT_PATH and IMPORT_KEY_PATH.',
    );
  }

  log(c.yellow('!'), `YubiKey PIV signing unavailable: ${pivProbe.reason}`);
  log(c.cyan('→'), 'Falling back to mkcert for the HTTPS certificate.');

  // Ensures the local CA exists and is in the system / NSS trust stores.
  try {
    await run('mkcert', ['-install'], { timeout: 30_000 });
    log(c.green('✓'), 'mkcert local CA is installed in the trust store.');
  } catch (error) {
    log(
      c.yellow('!'),
      `Could not run "mkcert -install" (${(error.stderr || error.message).trim().split('\n')[0]}). ` +
        'The certificate will still be created, but your browser may not trust it until the CA is installed.',
    );
  }

  fs.mkdirSync(CERT_DIR, { recursive: true });
  await run('mkcert', [
    '-cert-file',
    TLS_CERT_PATH,
    '-key-file',
    TLS_KEY_PATH,
    ...HOSTS,
  ]);
  fs.chmodSync(TLS_KEY_PATH, 0o600);
  fs.chmodSync(TLS_CERT_PATH, 0o644);

  const { stdout: caRootRaw } = await run('mkcert', ['-CAROOT']);
  const caRootDir = caRootRaw.trim();
  const caRootPath = path.join(caRootDir, 'rootCA.pem');
  const caCert = new X509Certificate(fs.readFileSync(caRootPath, 'utf8'));
  const cert = new X509Certificate(fs.readFileSync(TLS_CERT_PATH, 'utf8'));

  writeMeta({
    source: 'mkcert',
    generatedAt: new Date().toISOString(),
    hosts: HOSTS,
    certFingerprint256: cert.fingerprint256,
    caSubject: formatDn(caCert.subject),
    caFingerprint: caCert.fingerprint256,
    caRootPath,
    pivProbe,
  });

  summarize(cert, 'mkcert local CA');
  console.log(`   ${c.dim('local CA   ')}  ${caRootPath}`);
  console.log(
    `   ${c.dim('note       ')}  YubiKey still protects sign-in through WebAuthn; only certificate signing fell back to mkcert.`,
  );
  console.log('');
  return true;
}

async function main() {
  console.log(c.bold('\nKeyhold · HTTPS setup'));
  const pivProbe = await probeYubiKeySigner();
  if (pivProbe.detected) {
    console.log(
      `   ${c.dim('yubikey    ')}  ${pivProbe.model}${pivProbe.firmware ? ` (firmware ${pivProbe.firmware})` : ''} · PIV ${pivProbe.pivAvailable ? 'available' : 'not available'}`,
    );
  } else {
    console.log(`   ${c.dim('yubikey    ')}  ${pivProbe.reason}`);
  }

  if (process.env.IMPORT_CERT_PATH || process.env.IMPORT_KEY_PATH) {
    await importExternal(pivProbe);
    return;
  }

  if (!FORCE) {
    const existing = inspectCertificatePair(TLS_CERT_PATH, TLS_KEY_PATH);
    if (existing.valid) {
      let meta = {};
      try {
        meta = JSON.parse(fs.readFileSync(CERT_META_PATH, 'utf8'));
      } catch {
        // ignore missing metadata
      }
      const source = meta.source || (/mkcert/i.test(existing.cert.issuer) ? 'mkcert' : 'external');
      log(c.green('✓'), `Reusing valid certificate ${c.dim('(pass --force to reissue)')}`);
      summarize(existing.cert, source === 'mkcert' ? 'mkcert local CA' : source);
      return;
    }
    console.log(`   ${c.dim('existing   ')}  ${existing.reason}`);
  } else {
    console.log(`   ${c.dim('existing   ')}  reissuing because --force was passed`);
  }

  await provisionWithMkcert(pivProbe);
}

main().catch((error) => {
  console.error(`\n${c.red('✗')}  HTTPS setup failed: ${error.message}`);
  console.error(
    c.dim(
      '   Check that mkcert is installed and working, or import a certificate with IMPORT_CERT_PATH and IMPORT_KEY_PATH.',
    ),
  );
  process.exit(1);
});
