#!/usr/bin/env node
/**
 * End-to-end test for Keyhold.
 *
 * - starts its own HTTPS server on port 3444 with a temporary data directory
 * - drives Chromium through WebAuthn using a CDP virtual authenticator
 * - verifies registration, sign-in (username + discoverable), note, key
 *   management, audit log, XSS escaping, session cookie flags and mobile layout
 *
 * It never touches ./data or the physical YubiKey (the virtual authenticator is
 * headless and automatic).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import { X509Certificate } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.E2E_PORT || 3444);
const ORIGIN = `https://localhost:${PORT}`;
const CHROMIUM = process.env.CHROMIUM_PATH || '/usr/bin/chromium-browser';
const DATA_DIR = path.join(ROOT, 'test', `.tmp-data-${process.pid}`);
const SCREENSHOT_DIR = process.env.E2E_SCREENSHOT_DIR || '/tmp';

const NOTE = 'Recovery phrase: correct horse battery staple\n<b>not html</b> & "quoted" <img src=x onerror=alert(1)>';
const KEY_LABEL = 'Backup <b>key</b>';

const serverLog = [];
let serverProcess = null;
let browser = null;
let passed = 0;

function step(name) {
  passed += 1;
  console.log(`  \x1b[32m✓\x1b[0m ${name}`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function rawRequest(method, requestPath, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(body);
    const req = https.request(
      {
        host: 'localhost',
        port: PORT,
        path: requestPath,
        method,
        rejectUnauthorized: false,
        headers: {
          Accept: 'application/json',
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-JSON response
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function browserFetch(page, url, options = {}) {
  return page.evaluate(
    async ({ url, method, body, headers }) => {
      const response = await fetch(url, {
        method: method || 'GET',
        credentials: 'same-origin',
        headers: headers || {},
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const text = await response.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        // binary or PEM download
      }
      return {
        status: response.status,
        text,
        json,
        disposition: response.headers.get('content-disposition'),
        contentType: response.headers.get('content-type'),
      };
    },
    { url, method: options.method, body: options.body, headers: options.headers },
  );
}

async function waitForServer() {
  const deadline = Date.now() + 15_000;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const response = await rawRequest('GET', '/api/health');
      if (response.status === 200 && response.json?.ok) return;
    } catch (error) {
      lastError = error;
    }
    await sleep(150);
  }
  throw new Error(`Server did not become ready: ${lastError?.message || 'timeout'}`);
}

const VIRTUAL_AUTHENTICATOR_OPTIONS = {
  protocol: 'ctap2',
  transport: 'usb',
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
  automaticPresenceSimulation: true,
};

async function newVirtualAuthenticator(client) {
  const { authenticatorId } = await client.send('WebAuthn.addVirtualAuthenticator', {
    options: VIRTUAL_AUTHENTICATOR_OPTIONS,
  });
  return authenticatorId;
}

async function addVirtualAuthenticator(context) {
  const client = await context.newCDPSession(await context.pages()[0]);
  await client.send('WebAuthn.enable');
  const authenticatorId = await newVirtualAuthenticator(client);
  return { client, authenticatorId };
}

async function main() {
  console.log('\nKeyhold · end-to-end test');

  fs.rmSync(DATA_DIR, { recursive: true, force: true });
  serverProcess = spawn(process.execPath, ['server.mjs'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(PORT), DATA_DIR, HOST: '127.0.0.1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  serverProcess.stdout.on('data', (chunk) => serverLog.push(String(chunk)));
  serverProcess.stderr.on('data', (chunk) => serverLog.push(String(chunk)));
  await waitForServer();

  // --- HTTP API hardening checks -------------------------------------------
  {
    const health = await rawRequest('GET', '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.tls, true);
    assert.equal(health.headers['strict-transport-security'], undefined, 'HSTS stays opt-in for localhost');
    assert.match(health.headers['content-security-policy'] || '', /default-src 'self'/);
    assert.equal(health.headers['x-content-type-options'], 'nosniff');
    assert.equal(health.headers['x-frame-options'], 'DENY');
    assert.match(health.headers['referrer-policy'] || '', /no-referrer/);

    const info = await rawRequest('GET', '/api/info');
    assert.equal(info.json.firstRun, true);
    assert.equal(info.json.tls.source, 'mkcert');
    assert.equal(info.json.yubikey.pivAvailable, false);

    const signedOutMe = await rawRequest('GET', '/api/me');
    assert.equal(signedOutMe.status, 200);
    assert.equal(signedOutMe.json.authenticated, false);

    const vault = await rawRequest('PUT', '/api/vault', {
      headers: { Origin: ORIGIN },
      body: JSON.stringify({ note: 'hack' }),
    });
    assert.equal(vault.status, 401);

    const addKey = await rawRequest('POST', '/api/keys/options', {
      headers: { Origin: ORIGIN },
      body: JSON.stringify({ label: 'x' }),
    });
    assert.equal(addKey.status, 401);

    const pkiSsh = await rawRequest('POST', '/api/pki/issue/ssh', {
      headers: { Origin: ORIGIN },
      body: JSON.stringify({ certType: 'user', principals: 'alice' }),
    });
    assert.equal(pkiSsh.status, 401);

    const pkiTls = await rawRequest('POST', '/api/pki/issue/tls', {
      headers: { Origin: ORIGIN },
      body: JSON.stringify({ commonName: 'localhost' }),
    });
    assert.equal(pkiTls.status, 401);

    const pkiDownload = await rawRequest('GET', '/api/pki/ca/x509/download');
    assert.equal(pkiDownload.status, 401);

    const pkiDelete = await rawRequest('DELETE', '/api/pki/certificates/missing', {
      headers: { Origin: ORIGIN },
    });
    assert.equal(pkiDelete.status, 401);

    const crossOrigin = await rawRequest('POST', '/api/auth/login/options', {
      headers: { Origin: 'https://evil.example' },
      body: JSON.stringify({ username: '' }),
    });
    assert.equal(crossOrigin.status, 403);
    step('HTTPS API, security headers, auth gate and CSRF origin check');
  }

  // --- Browser setup -------------------------------------------------------
  browser = await chromium.launch({
    executablePath: CHROMIUM,
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    deviceScaleFactor: 1,
    reducedMotion: 'reduce',
  });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);

  const consoleErrors = [];
  let expect401 = false;
  let expect400 = false;
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    const text = message.text();
    if (expect401 && text.includes('401')) return;
    if (expect400 && text.includes('400')) return;
    consoleErrors.push(text);
  });
  page.on('pageerror', (error) => consoleErrors.push(`PAGEERROR: ${error.message}`));
  page.on('dialog', async (dialog) => {
    consoleErrors.push(`UNEXPECTED DIALOG: ${dialog.message()}`);
    await dialog.dismiss();
  });

  const { client, authenticatorId: initialAuthenticatorId } = await addVirtualAuthenticator(context);
  let authenticatorId = initialAuthenticatorId;

  await page.goto(ORIGIN, { waitUntil: 'domcontentloaded' });
  await page.locator('.auth-card h2').waitFor();
  assert.equal(await page.title(), 'Keyhold · Christmas security console');
  assert.equal(await page.locator('.auth-card h2').innerText(), 'Register your security key');
  assert.match(await page.locator('.trust-row').innerText(), /HTTPS · mkcert local CA/);
  assert.match(await page.locator('.trust-row').innerText(), /Security Key C NFC/);
  assert.equal(await page.locator('.field #username').count(), 1);
  assert.equal(await page.locator('input[type="password"]').count(), 0);
  step('first-run landing page renders with mkcert TLS and YubiKey probe');

  // --- Christmas edition theme --------------------------------------------
  assert.match(await page.locator('.eyebrow').innerText(), /Christmas edition/i);
  assert.match(await page.locator('.brand-word').innerText(), /Christmas security console/i);
  assert.match(await page.locator('.hero-title').innerText(), /A merry little\s+fortress\./);
  assert.match(await page.locator('.auth-card .card-kicker').innerText(), /Christmas edition/i);
  assert.equal(await page.locator('.light-string i').count(), 16);
  assert.equal(await page.locator('.snow-layer').count(), 3);
  const themeVars = await page.evaluate(() => {
    const styles = getComputedStyle(document.documentElement);
    const hero = getComputedStyle(document.querySelector('.hero-title'));
    const auth = getComputedStyle(document.querySelector('.auth-card'));
    return {
      berry: styles.getPropertyValue('--berry').trim(),
      displayFont: hero.fontFamily,
      authBeforeHeight: getComputedStyle(document.querySelector('.auth-card'), '::before').height,
      authBg: auth.backgroundImage,
    };
  });
  assert.equal(themeVars.berry, '#c92a42');
  assert.match(themeVars.displayFont, /Georgia|serif|Palatino|Iowan/i);
  assert.equal(themeVars.authBeforeHeight, '5px');
  assert.match(themeVars.authBg, /radial-gradient/);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-01-first-run.png'), fullPage: true });
  step('Christmas theme renders with festive copy, snow, string lights and pine/cranberry palette');

  // --- Register the first security key ------------------------------------
  await page.locator('#username').fill('metercraft');
  await page.locator('#display-name').fill('Tom Metercraft');
  await page.getByRole('button', { name: /Create account & register key/ }).click();
  await page.locator('h1', { hasText: 'Welcome back, Tom.' }).waitFor();

  const cookies = await context.cookies(ORIGIN);
  const sessionCookie = cookies.find((cookie) => cookie.name === '__Host-keyhold_session');
  assert.ok(sessionCookie, 'session cookie was set');
  assert.equal(sessionCookie.httpOnly, true);
  assert.equal(sessionCookie.secure, true);
  assert.equal(sessionCookie.sameSite, 'Strict');
  assert.equal(await page.evaluate(() => document.cookie), '');
  step('registered primary key via WebAuthn and received an HttpOnly/Secure/Strict session cookie');

  // --- Overview assertions -------------------------------------------------
  const stats = await page.locator('.stat-card').allInnerTexts();
  assert.match(stats[0], /TLS certificate/i);
  assert.match(stats[0], /\d+ days left/);
  assert.match(stats[1], /Registered keys/i);
  assert.match(stats[1], /1 key/);
  assert.match(stats[2], /Session/i);
  assert.match(stats[2], /Active/);
  assert.match(await page.locator('.page-head .kicker').innerText(), /Overview\s+·\s+Christmas edition/i);
  assert.equal(await page.locator('.stat-icon.red').count(), 1);
  assert.match(await page.locator('.note-card').innerText(), /unwrap/i);

  const certText = await page.locator('.cert-card').innerText();
  assert.match(certText, /Live TLS certificate/);
  assert.match(certText, /mkcert local CA/);
  assert.match(certText, /Why mkcert\?/);
  assert.match(certText, /FIDO2 security key without the PIV application/);
  assert.match(certText, /DNS:localhost/);
  assert.match(await page.locator('.fingerprint code').innerText(), /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

  const hwText = await page.locator('.hw-card').innerText();
  assert.match(hwText, /Security Key C NFC/);
  assert.match(hwText, /FIDO2 \/ WebAuthn/);
  assert.match(hwText, /PIV unavailable/);
  assert.match(hwText, /FIDO2 only\./);
  assert.match(hwText, /AAGUID/);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-02-overview.png'), fullPage: true });
  step('overview shows live mkcert certificate, PIV fallback explanation and key hardware');

  // --- Protected note ------------------------------------------------------
  await page.locator('#note-input').fill(NOTE);
  assert.match(await page.locator('#note-saved').innerText(), /Unsaved changes/);
  assert.equal(await page.locator('#note-discard').isVisible(), true);
  await page.getByRole('button', { name: 'Save note' }).click();
  await page.getByText('Protected note saved.').waitFor();
  await page.locator('#note-saved.saved').waitFor();
  assert.equal(await page.locator('#note-input').inputValue(), NOTE);
  assert.equal(await page.locator('.note-card b').count(), 0, 'note HTML must stay text');
  assert.equal(await page.locator('.note-card img').count(), 0, 'note HTML must stay text');
  step('protected note saved, persisted and rendered as plain text');

  // --- Key management ------------------------------------------------------
  await page.getByRole('button', { name: 'Security keys', exact: true }).click();
  await page.locator('h1', { hasText: 'Keys you hold.' }).waitFor();
  assert.equal(await page.locator('.key-card').count(), 1);
  assert.match(await page.locator('.key-card').innerText(), /Primary security key/);
  assert.match(await page.locator('.key-card').innerText(), /This session/);
  assert.match(await page.locator('.key-card').innerText(), /Device-bound/);
  assert.equal(await page.getByRole('button', { name: 'Only key' }).isDisabled(), true);

  const inventoryText = await page.locator('#hw-inventory').innerText();
  assert.match(inventoryText, /Connected key inventory/);
  assert.match(inventoryText, /Security Key C NFC/);
  assert.match(inventoryText, /Firmware \d+\.\d+\.\d+/);
  assert.match(inventoryText, /FIDO2 \/ WebAuthn/);
  assert.match(inventoryText, /PIN attempts remaining/i);
  assert.match(inventoryText, /Credential storage free/i);
  assert.match(inventoryText, /slots remaining/i);
  assert.match(inventoryText, /FIDO2 only\./);
  assert.match(inventoryText, /NFC enabled/);
  assert.match(inventoryText, /AAGUID/i);
  const firstKeyText = await page.locator('.key-card').first().innerText();
  assert.match(firstKeyText, /AAGUID/i);
  assert.match(firstKeyText, /Device model/i);
  assert.match(firstKeyText, /Credential ID/i);
  assert.match(firstKeyText, /YubiKey Security Key C NFC|Unrecognised AAGUID/);
  step('keys page shows connected hardware inventory and registered key model metadata');

  // A real second key is a second physical authenticator. Chrome's virtual
  // authenticator refuses a second credential for the same RP when the existing
  // one is in excludeCredentials, so swap in a fresh authenticator for the
  // backup registration, then restore the primary credential afterwards.
  const primaryCredential = (await client.send('WebAuthn.getCredentials', { authenticatorId })).credentials[0];
  assert.ok(primaryCredential?.privateKey, 'primary credential exported from virtual authenticator');
  await client.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  const backupAuthenticatorId = await newVirtualAuthenticator(client);

  await page.locator('#key-label').fill(KEY_LABEL);
  await page.getByRole('button', { name: /Register security key/ }).click();
  await page.locator('.key-card').nth(1).waitFor();
  await page.getByText('Additional security key registered.').waitFor();
  assert.deepEqual(await page.locator('.key-card h3').allInnerTexts(), ['Primary security key', KEY_LABEL]);
  assert.equal(await page.locator('.key-card h3 b').count(), 0, 'key label HTML must stay text');
  assert.equal((await client.send('WebAuthn.getCredentials', { authenticatorId: backupAuthenticatorId })).credentials.length, 1);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-03-keys.png'), fullPage: true });
  step('second security key registered, label escaped safely');

  const backupCard = page.locator('.key-card').filter({ hasText: KEY_LABEL });
  await backupCard.getByRole('button', { name: 'Remove' }).click();
  await backupCard.getByRole('button', { name: 'Confirm removal' }).waitFor();
  await backupCard.getByRole('button', { name: 'Cancel' }).click();
  await backupCard.getByRole('button', { name: 'Remove' }).waitFor();
  await backupCard.getByRole('button', { name: 'Remove' }).click();
  await backupCard.getByRole('button', { name: 'Confirm removal' }).click();
  await page.locator('.toast', { hasText: 'Security key removed.' }).waitFor();
  await page.waitForFunction(() => document.querySelectorAll('.key-list .key-card').length === 1);
  assert.equal(await page.getByRole('button', { name: 'Only key' }).isDisabled(), true);
  step('key removal requires confirmation and the last key stays protected');

  // Restore the primary credential so the sign-in tests below have a key.
  await client.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: backupAuthenticatorId });
  authenticatorId = await newVirtualAuthenticator(client);
  await client.send('WebAuthn.addCredential', { authenticatorId, credential: primaryCredential });

  // --- Local PKI: certificates ---------------------------------------------
  await page.getByRole('button', { name: 'Certificates', exact: true }).click();
  await page.locator('h1', { hasText: 'Keys that sign, sealed locally.' }).waitFor();
  assert.match(await page.locator('.software-ca-callout').innerText(), /FIDO2-only/);
  assert.match(await page.locator('.software-ca-callout').innerText(), /data\/pki\//);
  assert.equal(await page.locator('.cert-item').count(), 0);
  assert.match(await page.locator('.cert-list .empty-state').innerText(), /No certificates issued yet/);
  assert.match(await page.locator('#ssh-cert-form').innerText(), /Issue SSH certificate/);
  assert.match(await page.locator('#tls-cert-form').innerText(), /Issue TLS certificate/);
  const sshHashes = await page.locator('#ssh-hash option').evaluateAll((els) => els.map((el) => el.value));
  assert.deepEqual(sshHashes, ['sha512', 'sha256']);
  const tlsHashes = await page.locator('#tls-hash option').evaluateAll((els) => els.map((el) => el.value));
  assert.deepEqual(tlsHashes, ['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512']);
  const tlsKeyTypes = await page.locator('#tls-key-type option').evaluateAll((els) => els.map((el) => el.value));
  assert.deepEqual(tlsKeyTypes, ['ec-p256', 'ec-p384', 'ec-p521', 'ed25519', 'rsa-2048', 'rsa-3072', 'rsa-4096']);
  assert.equal(tlsHashes.includes('sha1'), false, 'broken SHA-1 option must not be offered');
  step('certificates tab explains the software CAs, hardware limit and hash/key options');

  // 1. SSH user certificate with a generated Ed25519 key pair
  await page.locator('#ssh-label').fill('Alice deploy');
  await page.locator('#ssh-cert-type').selectOption('user');
  await page.locator('#ssh-key-type').selectOption('ed25519');
  await page.locator('#ssh-hash').selectOption('sha512');
  await page.locator('#ssh-days').fill('30');
  await page.locator('#ssh-principals').fill('alice, deploy');
  await page.locator('#ssh-key-id').fill('alice-deploy-1');
  await page.getByRole('button', { name: 'Issue SSH certificate' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.cert-item').length === 1);
  await page.locator('.toast', { hasText: 'SSH certificate issued' }).waitFor();
  const sshItem = page.locator('.cert-item').first();
  const sshText = await sshItem.innerText();
  assert.match(sshText, /Alice deploy/);
  assert.match(sshText, /SSH user/);
  assert.match(sshText, /SHA-512 \(RSA-SHA2-512\)/);
  assert.match(sshText, /Ed25519/);
  assert.match(sshText, /Includes private key/);
  assert.match(sshText, /alice-deploy-1/);
  assert.match(sshText, /alice, deploy/);
  assert.match(sshText, /Generated key pair/);
  assert.match(sshText, /rsa-sha2-512/);
  const sshId = await sshItem.getAttribute('data-cert-id');
  assert.ok(sshId, 'SSH certificate id present');
  const sshLinks = await sshItem
    .locator('a.cert-download')
    .evaluateAll((els) => els.map((el) => el.getAttribute('href')));
  assert.equal(sshLinks.length, 3);
  assert.deepEqual(
    sshLinks.map((href) => href.split('/').pop()).sort(),
    ['cert', 'key', 'pub'],
  );
  assert.equal(fs.statSync(path.join(DATA_DIR, 'pki/ssh/ca')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(DATA_DIR, 'pki/ssh/issued', sshId, 'subject')).mode & 0o777, 0o600);
  const sshCertFile = await browserFetch(page, sshLinks.find((href) => href.endsWith('/cert')));
  assert.equal(sshCertFile.status, 200);
  assert.match(sshCertFile.disposition || '', /attachment/);
  assert.match(sshCertFile.text, /^ssh-ed25519-cert-v01@openssh\.com /);
  const sshPubFile = await browserFetch(page, sshLinks.find((href) => href.endsWith('/pub')));
  assert.match(sshPubFile.text, /^ssh-ed25519 /);
  const sshKeyFile = await browserFetch(page, sshLinks.find((href) => href.endsWith('/key')));
  assert.match(sshKeyFile.text, /-----BEGIN OPENSSH PRIVATE KEY-----/);
  const sshCaLink = page.locator('.ca-card a[href="/api/pki/ca/ssh/download"]');
  assert.equal(await sshCaLink.count(), 1);
  const sshCaFile = await browserFetch(page, '/api/pki/ca/ssh/download');
  assert.equal(sshCaFile.status, 200);
  assert.match(sshCaFile.text, /^ssh-rsa /);
  const rawSshKeyDownload = await rawRequest('GET', sshLinks.find((href) => href.endsWith('/key')));
  assert.equal(rawSshKeyDownload.status, 401, 'certificate downloads require a session');
  step('SSH user certificate issued with generated key, downloads gated and private keys mode 0600');

  // 2. SSH host certificate for a pasted OpenSSH public key, SHA-256 signature
  await page.locator('#ssh-label').fill('Host <b>gateway</b>');
  await page.locator('#ssh-cert-type').selectOption('host');
  await page.locator('#ssh-hash').selectOption('sha256');
  await page.locator('#ssh-days').fill('10');
  await page.locator('#ssh-principals').fill('gateway.example.test');
  await page.locator('#ssh-key-id').fill('host-gw-1');
  await page.locator('#ssh-public-key').fill(sshPubFile.text.trim());
  await page.getByRole('button', { name: 'Issue SSH certificate' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.cert-item').length === 2);
  const hostItem = page.locator('.cert-item').filter({ hasText: 'gateway.example.test' });
  assert.equal(await hostItem.count(), 1);
  const hostCertId = await hostItem.getAttribute('data-cert-id');
  const hostText = await hostItem.innerText();
  assert.match(hostText, /Host <b>gateway<\/b>/);
  assert.equal(await hostItem.locator('b').count(), 0, 'certificate label HTML must stay text');
  assert.match(hostText, /SSH host/);
  assert.match(hostText, /SHA-256 \(RSA-SHA2-256\)/);
  assert.match(hostText, /Public key only/);
  assert.match(hostText, /Imported public key/);
  assert.match(hostText, /host-gw-1/);
  const hostLinks = await hostItem
    .locator('a.cert-download')
    .evaluateAll((els) => els.map((el) => el.getAttribute('href')));
  assert.equal(hostLinks.length, 2);
  assert.equal(hostLinks.some((href) => href.endsWith('/key')), false, 'imported keys have no private key bundle');
  const hostCertFile = await browserFetch(page, hostLinks.find((href) => href.endsWith('/cert')));
  assert.match(hostCertFile.text, /^ssh-ed25519-cert-v01@openssh\.com /);
  step('SSH host certificate issued for a pasted public key with SHA-256 and escaped label');

  // 3. CA-signed TLS certificate (ECDSA P-256, SHA-384)
  await page.locator('#tls-label').fill('Local web');
  await page.locator('#tls-cn').fill('keyhold.local');
  await page.locator('#tls-sans').fill('keyhold.local, 127.0.0.1, ::1');
  await page.locator('#tls-key-type').selectOption('ec-p256');
  await page.locator('#tls-usage').selectOption('server');
  await page.locator('#tls-issuer').selectOption('ca');
  await page.locator('#tls-hash').selectOption('sha384');
  await page.locator('#tls-days').fill('90');
  await page.getByRole('button', { name: 'Issue TLS certificate' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.cert-item').length === 3);
  const tlsItem = page.locator('.cert-item').filter({ hasText: 'Local web' });
  const tlsText = await tlsItem.innerText();
  assert.match(tlsText, /TLS via CA/);
  assert.match(tlsText, /ECDSA P-256/);
  assert.match(tlsText, /SHA-384/);
  assert.match(tlsText, /TLS server/);
  assert.match(tlsText, /Keyhold Local X\.509 CA/);
  assert.match(tlsText, /keyhold\.local/);
  assert.match(tlsText, /IP:127\.0\.0\.1/);
  assert.match(tlsText, /Includes private key/);
  const tlsLinks = await tlsItem
    .locator('a.cert-download')
    .evaluateAll((els) => els.map((el) => el.getAttribute('href')));
  assert.equal(tlsLinks.length, 3);
  const leafCert = await browserFetch(page, tlsLinks.find((href) => href.endsWith('/cert')));
  const chainCert = await browserFetch(page, tlsLinks.find((href) => href.endsWith('/chain')));
  const caCert = await browserFetch(page, '/api/pki/ca/x509/download');
  assert.equal(caCert.status, 200);
  assert.equal(chainCert.text, caCert.text);
  const leafX509 = new X509Certificate(leafCert.text);
  const caX509 = new X509Certificate(caCert.text);
  assert.equal(leafX509.checkIssued(caX509), true);
  assert.equal(leafX509.verify(caX509.publicKey), true);
  assert.match(leafX509.subjectAltName || '', /DNS:keyhold\.local/);
  assert.match(leafX509.subjectAltName || '', /IP Address:127\.0\.0\.1/);
  assert.equal(fs.statSync(path.join(DATA_DIR, 'pki/x509/ca.key')).mode & 0o777, 0o600);
  step('CA-signed TLS certificate verified against the local X.509 CA with selected hash and SANs');

  // 4. Self-signed RSA TLS certificate (SHA-512)
  await page.locator('#tls-label').fill('Self signed client');
  await page.locator('#tls-cn').fill('client.local');
  await page.locator('#tls-sans').fill('client.local');
  await page.locator('#tls-key-type').selectOption('rsa-2048');
  await page.locator('#tls-usage').selectOption('client');
  await page.locator('#tls-issuer').selectOption('self');
  await page.locator('#tls-hash').selectOption('sha512');
  await page.locator('#tls-days').fill('30');
  await page.getByRole('button', { name: 'Issue TLS certificate' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.cert-item').length === 4);
  const selfItem = page.locator('.cert-item').filter({ hasText: 'Self signed client' });
  const selfText = await selfItem.innerText();
  assert.match(selfText, /TLS self-signed/);
  assert.match(selfText, /RSA 2048/);
  assert.match(selfText, /SHA-512/);
  assert.match(selfText, /TLS client/);
  assert.match(selfText, /Self-signed/);
  const selfLinks = await selfItem
    .locator('a.cert-download')
    .evaluateAll((els) => els.map((el) => el.getAttribute('href')));
  assert.equal(selfLinks.length, 2);
  assert.equal(selfLinks.some((href) => href.endsWith('/chain')), false);
  const selfCert = new X509Certificate(
    (await browserFetch(page, selfLinks.find((href) => href.endsWith('/cert')))).text,
  );
  assert.equal(selfCert.subject, selfCert.issuer);
  assert.equal(selfCert.verify(selfCert.publicKey), true);
  step('self-signed RSA TLS certificate issued with SHA-512 and no issuer chain');

  // 5. CA-signed Ed25519 TLS certificate with a SHA3-256 signature
  await page.locator('#tls-label').fill('Ed25519 edge');
  await page.locator('#tls-cn').fill('edge.local');
  await page.locator('#tls-sans').fill('edge.local');
  await page.locator('#tls-key-type').selectOption('ed25519');
  await page.locator('#tls-usage').selectOption('server');
  await page.locator('#tls-issuer').selectOption('ca');
  await page.locator('#tls-hash').selectOption('sha3-256');
  await page.locator('#tls-days').fill('45');
  await page.getByRole('button', { name: 'Issue TLS certificate' }).click();
  await page.waitForFunction(() => document.querySelectorAll('.cert-item').length === 5);
  const edItem = page.locator('.cert-item').filter({ hasText: 'Ed25519 edge' });
  const edText = await edItem.innerText();
  assert.match(edText, /Ed25519/);
  assert.match(edText, /SHA3-256/);
  assert.match(edText, /TLS via CA/);
  const edCert = new X509Certificate(
    (await browserFetch(page, await edItem.locator('a.cert-download').first().getAttribute('href'))).text,
  );
  assert.equal(edCert.verify(caX509.publicKey), true);
  step('CA-signed Ed25519 TLS certificate issued with a SHA3-256 signature');

  await page.evaluate(() => document.getElementById('toast-region')?.replaceChildren());
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-07-certificates.png'), fullPage: true });
  assert.equal(await page.locator('.cert-item').count(), 5);
  step('certificates page lists issued SSH and TLS bundles');

  expect400 = true;
  const badTls = await browserFetch(page, '/api/pki/issue/tls', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: { commonName: 'ok.local', sans: 'bad name!' },
  });
  assert.equal(badTls.status, 400);
  assert.match(badTls.json?.error || '', /not a valid DNS name or IP address/);
  const badSsh = await browserFetch(page, '/api/pki/issue/ssh', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: {
      certType: 'user',
      principals: 'alice',
      publicKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----',
    },
  });
  assert.equal(badSsh.status, 400);
  assert.match(badSsh.json?.error || '', /public key, not a private key/);
  const badHash = await browserFetch(page, '/api/pki/issue/tls', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: { commonName: 'ok.local', hash: 'sha1' },
  });
  assert.equal(badHash.status, 400);
  assert.match(badHash.json?.error || '', /Unsupported signature hash/);
  expect400 = false;
  step('invalid PKI requests are rejected with clear messages');

  const meState = await browserFetch(page, '/api/me');
  assert.equal(meState.json.pki.certificates.length, 5);
  assert.equal(meState.json.pki.ca.x509.exists, true);
  assert.equal(meState.json.pki.ca.ssh.exists, true);
  assert.equal(
    /PRIVATE KEY/.test(JSON.stringify(meState.json)),
    false,
    'API catalog must not expose private key material',
  );
  step('PKI catalog exposes metadata only, never private key material');

  const gatewayItem = page.locator('.cert-item').filter({ hasText: 'gateway.example.test' });
  await gatewayItem.getByRole('button', { name: 'Remove', exact: true }).click();
  await gatewayItem.getByRole('button', { name: 'Confirm removal' }).waitFor();
  await gatewayItem.getByRole('button', { name: 'Cancel' }).click();
  await gatewayItem.getByRole('button', { name: 'Remove', exact: true }).waitFor();
  await gatewayItem.getByRole('button', { name: 'Remove', exact: true }).click();
  await gatewayItem.getByRole('button', { name: 'Confirm removal' }).click();
  await page.locator('.toast', { hasText: 'Certificate removed.' }).waitFor();
  await page.waitForFunction(() => document.querySelectorAll('.cert-item').length === 4);
  assert.equal(
    await page.locator('.cert-item').filter({ hasText: 'gateway.example.test' }).count(),
    0,
  );
  const afterDelete = await browserFetch(page, '/api/me');
  assert.equal(afterDelete.json.pki.certificates.length, 4);
  assert.equal(
    afterDelete.json.pki.certificates.some((cert) => cert.label.includes('gateway')),
    false,
  );
  assert.equal(
    fs.existsSync(path.join(DATA_DIR, 'pki/ssh/issued', hostCertId)),
    false,
    'deleted bundle is removed from disk',
  );
  step('certificate removal requires confirmation and deletes the local bundle');

  // --- Activity log --------------------------------------------------------
  await page.getByRole('button', { name: 'Activity', exact: true }).click();
  await page.locator('h1', { hasText: 'Every touch, recorded.' }).waitFor();
  const activityText = await page.locator('.activity-card').innerText();
  assert.match(activityText, /Account “metercraft” created; primary security key registered\./);
  assert.match(activityText, /Signed in with “Primary security key”\./);
  assert.match(activityText, /Registered additional security key “Backup <b>key<\/b>”\./);
  assert.match(activityText, /Removed security key “Backup <b>key<\/b>”\./);
  assert.match(activityText, /Protected note updated\./);
  assert.match(activityText, /Created the local SSH certificate authority\./);
  assert.match(activityText, /Issued SSH user certificate “Alice deploy” \(SHA-512 \(RSA-SHA2-512\)\)\./);
  assert.match(activityText, /Issued SSH host certificate “Host <b>gateway<\/b>” \(SHA-256 \(RSA-SHA2-256\)\)\./);
  assert.match(activityText, /Created the local X\.509 certificate authority\./);
  assert.match(activityText, /Issued TLS certificate “Local web” \(ECDSA P-256, SHA-384\)\./);
  assert.match(activityText, /Issued TLS certificate “Ed25519 edge” \(Ed25519, SHA3-256\)\./);
  assert.match(activityText, /Removed issued certificate “Host <b>gateway<\/b>”\./);
  assert.equal(await page.locator('.activity-body b').count(), 0, 'audit labels must stay text');
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-04-activity.png'), fullPage: true });
  step('audit trail records registration, sign-in, key changes, note updates and PKI events');

  // --- Reload persistence --------------------------------------------------
  await page.getByRole('button', { name: 'Overview', exact: true }).click();
  await page.locator('h1', { hasText: 'Welcome back, Tom.' }).waitFor();
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.locator('h1', { hasText: 'Welcome back, Tom.' }).waitFor();
  assert.equal(await page.locator('#note-input').inputValue(), NOTE);
  await page.getByRole('button', { name: 'Certificates', exact: true }).click();
  await page.locator('h1', { hasText: 'Keys that sign, sealed locally.' }).waitFor();
  assert.equal(await page.locator('.cert-item').count(), 4);
  await page.getByRole('button', { name: 'Overview', exact: true }).click();
  await page.locator('h1', { hasText: 'Welcome back, Tom.' }).waitFor();
  step('session, protected note and certificate catalog survive a full page reload');

  // --- Sign out / sign in --------------------------------------------------
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.locator('.auth-card h2', { hasText: 'Sign in with your security key' }).waitFor();
  assert.equal(await page.locator('.auth-card h2').innerText(), 'Sign in with your security key');
  assert.match(await page.locator('.auth-footnote').innerText(), /mkcert local CA/);
  assert.equal((await context.cookies(ORIGIN)).some((cookie) => cookie.name === '__Host-keyhold_session'), false);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-06-sign-in.png'), fullPage: true });

  expect401 = true;
  await page.locator('#username').fill('nobody');
  await page.getByRole('button', { name: 'Sign in with security key' }).click();
  await page.locator('.form-alert.error').waitFor();
  assert.match(await page.locator('.form-alert.error').innerText(), /No account matches that username\./);
  expect401 = false;
  step('sign out clears the session and unknown usernames are rejected cleanly');

  await page.locator('#username').fill('metercraft');
  await page.getByRole('button', { name: 'Sign in with security key' }).click();
  await page.locator('h1', { hasText: 'Welcome back, Tom.' }).waitFor();
  assert.equal(await page.locator('#note-input').inputValue(), NOTE);
  step('signed back in with username + security key');

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.locator('.auth-card h2', { hasText: 'Sign in with your security key' }).waitFor();
  await page.locator('#username').fill('');
  await page.getByRole('button', { name: 'Sign in with security key' }).click();
  await page.locator('h1', { hasText: 'Welcome back, Tom.' }).waitFor();
  step('username-less sign-in found the discoverable credential on the key');

  // --- Mobile layout -------------------------------------------------------
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(350);
  // Clear any still-visible toasts so the layout screenshot is not covered.
  await page.evaluate(() => document.getElementById('toast-region')?.replaceChildren());
  const overflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  assert.ok(overflow.scrollWidth <= overflow.innerWidth + 1, `horizontal overflow on mobile: ${JSON.stringify(overflow)}`);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-05-mobile.png'), fullPage: true });

  await page.getByRole('button', { name: 'Certificates', exact: true }).click();
  await page.locator('h1', { hasText: 'Keys that sign, sealed locally.' }).waitFor();
  await page.evaluate(() => document.getElementById('toast-region')?.replaceChildren());
  const certOverflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  assert.ok(
    certOverflow.scrollWidth <= certOverflow.innerWidth + 1,
    `horizontal overflow on mobile certificates: ${JSON.stringify(certOverflow)}`,
  );
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-08-certificates-mobile.png'), fullPage: true });

  await page.getByRole('button', { name: 'Security keys', exact: true }).click();
  await page.locator('h1', { hasText: 'Keys you hold.' }).waitFor();
  await page.evaluate(() => document.getElementById('toast-region')?.replaceChildren());
  const keysOverflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  assert.ok(
    keysOverflow.scrollWidth <= keysOverflow.innerWidth + 1,
    `horizontal overflow on mobile keys: ${JSON.stringify(keysOverflow)}`,
  );
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-09-keys-mobile.png'), fullPage: true });
  await page.setViewportSize({ width: 1440, height: 1000 });
  step('mobile layout has no horizontal overflow on overview, certificates or keys');

  // --- Final hygiene -------------------------------------------------------
  const creds = await client.send('WebAuthn.getCredentials', { authenticatorId });
  assert.ok(creds.credentials.length >= 1, 'virtual authenticator should hold the restored primary credential');
  assert.deepEqual(consoleErrors, [], `browser console stayed clean: ${consoleErrors.join(' | ')}`);
  step('no console errors, page errors or unexpected dialogs');
}

let failure = null;
try {
  await main();
} catch (error) {
  failure = error;
  console.error(`\n\x1b[31m✗ E2E failed:\x1b[0m ${error.message}`);
  if (error.stack) console.error(error.stack.split('\n').slice(1, 4).join('\n'));
  if (serverLog.length) {
    console.error('\n--- server log ---');
    console.error(serverLog.join('').trim());
  }
  if (browser) {
    try {
      const pages = browser.contexts().flatMap((ctx) => ctx.pages());
      if (pages[0]) {
        await pages[0].screenshot({ path: path.join(SCREENSHOT_DIR, 'keyhold-failure.png'), fullPage: true });
        console.error(`Failure screenshot: ${path.join(SCREENSHOT_DIR, 'keyhold-failure.png')}`);
      }
    } catch {
      // ignore screenshot errors
    }
  }
} finally {
  try {
    await browser?.close();
  } catch {
    // ignore
  }
  if (serverProcess) {
    serverProcess.kill('SIGTERM');
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        serverProcess.kill('SIGKILL');
        resolve();
      }, 2500);
      serverProcess.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
  fs.rmSync(DATA_DIR, { recursive: true, force: true });
}

if (failure) process.exit(1);
console.log(`\nKeyhold · ${passed} checks passed. Screenshots in ${SCREENSHOT_DIR}/keyhold-*.png\n`);
