import fs from 'node:fs';
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { CERT_META_PATH, TLS_CERT_PATH, TLS_KEY_PATH } from './config.mjs';

export function formatDn(dn) {
  if (!dn) return 'Unknown';
  return String(dn)
    .split('\n')
    .map((part) => part.trim())
    .filter(Boolean)
    .join(' · ');
}

export function describeSource(source) {
  switch (source) {
    case 'mkcert':
      return 'mkcert local CA';
    case 'yubikey-piv':
      return 'YubiKey PIV CA';
    case 'external':
      return 'External certificate';
    default:
      return 'Local certificate';
  }
}

/**
 * Read the certificate that is actually configured for the HTTPS server.
 * Nothing here trusts cert-meta.json blindly: if it disagrees with the leaf,
 * the leaf wins and the mismatch is reported.
 */
export function readTlsInfo() {
  const empty = {
    present: false,
    error: null,
    source: 'unknown',
    sourceLabel: 'No certificate',
    subject: 'Not configured',
    issuer: 'Not configured',
    validFrom: null,
    validTo: null,
    daysRemaining: 0,
    lifetimeDays: 0,
    fingerprint256: null,
    serialNumber: null,
    subjectAltName: null,
    keyType: null,
    keyDescription: null,
    caSubject: null,
    caFingerprint: null,
    caRootPath: null,
    generatedAt: null,
    pivReason: null,
    metaMatches: true,
  };

  try {
    const certPem = fs.readFileSync(TLS_CERT_PATH, 'utf8');
    const keyPem = fs.readFileSync(TLS_KEY_PATH, 'utf8');
    const cert = new X509Certificate(certPem);
    const key = createPrivateKey(keyPem);
    const keyMatches = cert.checkPrivateKey(key);
    let meta = {};

    try {
      meta = JSON.parse(fs.readFileSync(CERT_META_PATH, 'utf8'));
    } catch {
      // A hand-placed certificate may not have metadata; derive what we can.
    }

    const validFrom = new Date(cert.validFrom);
    const validTo = new Date(cert.validTo);
    const now = Date.now();
    const lifetimeDays = Math.max(1, (validTo - validFrom) / 86_400_000);
    const daysRemaining = Math.max(0, Math.ceil((validTo - now) / 86_400_000));
    const issuer = formatDn(cert.issuer);

    let source = meta.source;
    if (!source) {
      source = /mkcert/i.test(issuer) ? 'mkcert' : 'external';
    }

    const keyType = cert.publicKey.asymmetricKeyType || null;
    const keyDetails = cert.publicKey.asymmetricKeyDetails || {};
    let keyDescription = keyType ? String(keyType).toUpperCase() : 'Unknown';
    if (keyType === 'ec') {
      const curveNames = {
        prime256v1: 'P-256',
        secp256r1: 'P-256',
        secp384r1: 'P-384',
        secp521r1: 'P-521',
      };
      keyDescription = `ECDSA · ${curveNames[keyDetails.namedCurve] || keyDetails.namedCurve || 'unknown curve'}`;
    } else if (keyType === 'rsa') {
      keyDescription = `RSA · ${keyDetails.modulusLength || '?'}-bit`;
    } else if (keyType === 'ed25519' || keyType === 'ed448') {
      keyDescription = keyType === 'ed25519' ? 'Ed25519' : 'Ed448';
    }

    const metaMatches =
      !meta.certFingerprint256 || meta.certFingerprint256 === cert.fingerprint256;

    return {
      ...empty,
      present: true,
      keyMatches,
      source,
      sourceLabel: describeSource(source),
      subject: formatDn(cert.subject),
      issuer,
      validFrom: validFrom.toISOString(),
      validTo: validTo.toISOString(),
      daysRemaining,
      lifetimeDays: Math.round(lifetimeDays),
      fingerprint256: cert.fingerprint256,
      serialNumber: cert.serialNumber,
      subjectAltName: cert.subjectAltName || null,
      keyType,
      keyDescription,
      caSubject: meta.caSubject || issuer,
      caFingerprint: meta.caFingerprint || null,
      caRootPath: meta.caRootPath || null,
      generatedAt: meta.generatedAt || null,
      pivReason: meta.pivProbe?.reason || null,
      metaMatches,
    };
  } catch (error) {
    return { ...empty, error: error.message };
  }
}
