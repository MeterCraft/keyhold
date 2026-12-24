import { execFile } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { promisify } from 'node:util';
import { formatDn } from './tls-info.mjs';

const execFileAsync = promisify(execFile);

async function run(command, args, options = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(command, args, {
      encoding: 'utf8',
      timeout: options.timeout ?? 5000,
      maxBuffer: 256 * 1024,
      env: process.env,
    });
    return { ok: true, code: 0, stdout, stderr };
  } catch (error) {
    return {
      ok: false,
      code: typeof error.code === 'number' ? error.code : null,
      stdout: error.stdout ? String(error.stdout) : '',
      stderr: error.stderr ? String(error.stderr) : '',
      notFound: error.code === 'ENOENT',
      timedOut: error.killed === true,
      message: error.message,
    };
  }
}

function field(output, label) {
  const line = output
    .split(/\r?\n/)
    .map((item) => item.trim())
    .find((item) => item.toLowerCase().startsWith(label.toLowerCase()));
  if (!line) return null;
  const separator = line.indexOf(':');
  return separator === -1 ? null : line.slice(separator + 1).trim() || null;
}

/**
 * Ask ykman what is plugged in. This is intentionally read-only: it never
 * generates keys, writes PIV slots, or changes the security key.
 */
export async function inspectYubiKey() {
  const result = {
    checkedAt: new Date().toISOString(),
    toolAvailable: true,
    detected: false,
    serial: null,
    model: null,
    firmware: null,
    formFactor: null,
    usbInterfaces: [],
    nfc: null,
    fido2: false,
    aaguid: null,
    fidoInfo: null,
    pivAvailable: false,
    pivError: null,
    canSignWithPiv: false,
    pivCertificates: [],
    error: null,
  };

  const info = await run('ykman', ['info']);
  if (info.notFound) {
    result.toolAvailable = false;
    result.error = 'ykman (YubiKey Manager) is not installed.';
    return result;
  }

  if (!info.ok) {
    result.error = 'No YubiKey is currently detected.';
    return result;
  }

  const infoOut = `${info.stdout}\n${info.stderr}`;
  const header = infoOut
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => /YubiKey|Security Key/i.test(line));

  result.detected = true;
  result.model = field(infoOut, 'Device type') || header?.replace(/\s*\[.*$/, '') || 'YubiKey';
  result.firmware = field(infoOut, 'Firmware version') || null;
  result.formFactor = field(infoOut, 'Form factor') || null;
  result.usbInterfaces = (field(infoOut, 'Enabled USB interfaces') || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

  const nfcLine = infoOut
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => /^NFC transport/i.test(line));
  if (nfcLine) {
    result.nfc = /enabled/i.test(nfcLine) && !/(not available|unavailable|disabled)/i.test(nfcLine);
  }

  // Optional: serial numbers help distinguish several inserted YubiKeys.
  // Some security-key models do not expose a serial over CCID.
  const serials = await run('ykman', ['list', '--serials'], { timeout: 3000 });
  if (serials.ok) {
    const first = serials.stdout.split(/\r?\n/).map((line) => line.trim()).find(Boolean);
    if (first) result.serial = first;
  }

  // FIDO2 is what the browser uses through WebAuthn. Extra fields below are
  // read-only inventory details (never a PIN, PUK or management key).
  const fido = await run('ykman', ['fido', 'info']);
  if (fido.ok) {
    result.fido2 = true;
    result.aaguid = field(fido.stdout, 'AAGUID');
    const pin = field(fido.stdout, 'PIN') || '';
    const pinMatch = pin.match(/(\d+)\s+attempt/i);
    const minPin = Number.parseInt(field(fido.stdout, 'Minimum PIN length') || '', 10);
    const alwaysUv = field(fido.stdout, 'Always Require UV');
    const storage = Number.parseInt(field(fido.stdout, 'Credential storage remaining') || '', 10);
    result.fidoInfo = {
      pinAttemptsRemaining: pinMatch ? Number(pinMatch[1]) : null,
      minPinLength: Number.isFinite(minPin) ? minPin : null,
      alwaysRequireUv: alwaysUv === null ? null : /on|true|yes/i.test(alwaysUv),
      credentialStorageRemaining: Number.isFinite(storage) ? storage : null,
    };
  }

  // PIV would be needed to sign X.509 certificates on the key itself. When a
  // key does have PIV, inspect common slots read-only so the inventory can show
  // existing certificates; Keyhold never imports, deletes or generates PIV data.
  const piv = await run('ykman', ['piv', 'info']);
  if (piv.ok) {
    result.pivAvailable = true;
    result.canSignWithPiv = true;
    for (const slot of ['9a', '9b', '9c', '9d', '9e']) {
      const exported = await run('ykman', ['piv', 'certificates', 'export', slot, '-'], {
        timeout: 2500,
      });
      if (!exported.ok || !exported.stdout.includes('BEGIN CERTIFICATE')) continue;
      try {
        const cert = new X509Certificate(exported.stdout);
        result.pivCertificates.push({
          slot,
          subject: formatDn(cert.subject),
          issuer: formatDn(cert.issuer),
          fingerprint: cert.fingerprint256,
          validFrom: new Date(cert.validFrom).toISOString(),
          validTo: new Date(cert.validTo).toISOString(),
        });
      } catch {
        // ignore unreadable certificates; the inventory still reports the slot list
      }
    }
  } else {
    result.pivAvailable = false;
    result.pivError = result.fido2
      ? 'This key exposes FIDO2 but not the PIV application, so it cannot sign X.509 certificates.'
      : 'The PIV application is not available on this key.';
  }

  return result;
}

export function describeKey(key) {
  if (!key?.detected) return key?.toolAvailable === false ? 'ykman not installed' : 'No YubiKey detected';
  const fw = key.firmware ? ` · firmware ${key.firmware}` : '';
  return `${key.model}${fw}`;
}
