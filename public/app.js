import {
  browserSupportsWebAuthn,
  startAuthentication,
  startRegistration,
} from '/vendor/simplewebauthn/index.js';

// ---------------------------------------------------------------------------
// Small DOM/format helpers
// ---------------------------------------------------------------------------
const ICON_PATHS = {
  brand:
    '<circle cx="12" cy="13" r="6.5"/><path d="M9.6 6.6h4.8"/><path d="M12 3.2v3.4"/><circle cx="12" cy="11.4" r="1.35"/><path d="M12 12.8v2.8"/>',
  lock:
    '<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/><path d="M12 14.6v2.2"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.2-8.2"/><path d="m15.8 7.2 3 3"/><path d="m13.4 9.6 2 2"/>',
  shield:
    '<path d="M12 3 19 6v5.8c0 4.5-2.8 7.9-7 9.6-4.2-1.7-7-5.1-7-9.6V6l7-3Z"/><path d="m9 11.8 2 2 4-4.2"/>',
  grid: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/>',
  activity: '<path d="M3 12h4l2.4-6 5.2 12 2.4-6h4"/>',
  logout:
    '<path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4"/><path d="m15 16 4-4-4-4"/><path d="M19 12H9"/>',
  refresh:
    '<path d="M20 11a8 8 0 0 0-14.6-3.4"/><path d="M4.5 4.5v3.8h3.8"/><path d="M4 13a8 8 0 0 0 14.6 3.4"/><path d="M19.5 19.5v-3.8h-3.8"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  check: '<path d="m5 12.5 4.2 4.2L19 7.2"/>',
  alert:
    '<path d="M10.3 3.8 2.7 17a2 2 0 0 0 1.7 3h15.2a2 2 0 0 0 1.7-3L13.7 3.8a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4.2"/><path d="M12 16.6h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
  trash:
    '<path d="M4 7h16"/><path d="M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/><path d="M6.2 7 7 19a2 2 0 0 0 2 1.8h6a2 2 0 0 0 2-1.8L17.8 7"/><path d="M10 11v5.5M14 11v5.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  note: '<path d="M6 3h8.5L19 7.5V21H6z"/><path d="M14.5 3v4.5H19"/><path d="M9 12h7M9 16h5"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5.2l3.2 2"/>',
  monitor:
    '<rect x="3" y="4" width="18" height="12.5" rx="2.2"/><path d="M8 20.5h8M12 16.5v4"/>',
  userPlus:
    '<circle cx="9" cy="8" r="3.4"/><path d="M2.7 20a6.3 6.3 0 0 1 12.6 0"/><path d="M19 8v6M16 11h6"/>',
  arrowRight: '<path d="M5 12h14"/><path d="m13 6 6 6-6 6"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  sparkle:
    '<path d="m12 3 2.2 6.8L21 12l-6.8 2.2L12 21l-2.2-6.8L3 12l6.8-2.2L12 3Z"/>',
  gift:
    '<rect x="3.5" y="9" width="17" height="11" rx="2"/><path d="M3.5 13h17M12 9v11"/><path d="M12 9c-1.2-3.4-5.5-4.2-5.5-1.5C6.5 9 9.5 9 12 9Zm0 0c1.2-3.4 5.5-4.2 5.5-1.5C17.5 9 14.5 9 12 9Z"/>',
  snowflake:
    '<path d="M12 2.5v19M3.8 7.2l16.4 9.6M20.2 7.2 3.8 16.8"/><path d="m9.4 4.4 2.6 2 2.6-2M9.4 19.6l2.6-2 2.6 2M4.4 11l2.9-.9-.9-2.9M19.6 13l-2.9.9.9 2.9M19.6 11l-2.9-.9.9-2.9M4.4 13l2.9.9-.9 2.9"/>',
  tree:
    '<path d="M12 3 8.3 8.8h2.3L6.9 13.8h2.5L5.6 19h12.8l-3.8-5.2h2.5l-3.7-5h2.3L12 3Z"/><path d="M12 19v2.2"/>',
  certificate:
    '<circle cx="12" cy="9" r="5.5"/><path d="M8.5 13.5 7 21l5-2.5 5 2.5-1.5-7.5"/><path d="m10.2 9.4 1.3 1.3 2.4-2.4"/>',
  terminal: '<path d="m4 7 5 5-5 5"/><path d="M11 17h9"/>',
  download: '<path d="M12 3v12"/><path d="m7 11 5 5 5-5"/><path d="M4 20h16"/>',
  server:
    '<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
};

const AAGUID_MODELS = {
  '0f083f18-4105-43a8-ad69-24e812e38141': 'YubiKey Security Key C NFC',
};

const CERT_DEFAULTS = {
  'ssh-label': '',
  'ssh-cert-type': 'user',
  'ssh-key-type': 'ed25519',
  'ssh-public-key': '',
  'ssh-principals': '',
  'ssh-key-id': '',
  'ssh-hash': 'sha512',
  'ssh-days': '365',
  'tls-label': '',
  'tls-cn': 'localhost',
  'tls-sans': 'localhost, 127.0.0.1, ::1',
  'tls-key-type': 'ec-p256',
  'tls-usage': 'server',
  'tls-issuer': 'ca',
  'tls-hash': 'sha256',
  'tls-days': '365',
};

function icon(name, size = 18, strokeWidth = 1.8) {
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${strokeWidth}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICON_PATHS[name] || ''}</svg>`;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => {
    switch (char) {
      case '&': return '&amp;';
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '"': return '&quot;';
      default: return '&#39;';
    }
  });
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

const relativeFormatter = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
const dateFormatter = new Intl.DateTimeFormat('en-US', {
  month: 'short',
  day: 'numeric',
  year: 'numeric',
});
const exactFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
});

function asDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function shortDate(value) {
  const date = asDate(value);
  return date ? dateFormatter.format(date) : '—';
}

function exactDate(value) {
  const date = asDate(value);
  return date ? exactFormatter.format(date) : 'Unknown time';
}

function timeAgo(value) {
  const date = asDate(value);
  if (!date) return '';
  const diffMs = date.getTime() - Date.now();
  const abs = Math.abs(diffMs);
  if (abs < 45_000) return diffMs <= 0 ? 'just now' : 'in a moment';
  const units = [
    ['year', 31_536_000_000],
    ['month', 2_592_000_000],
    ['day', 86_400_000],
    ['hour', 3_600_000],
    ['minute', 60_000],
  ];
  for (const [unit, ms] of units) {
    if (abs >= ms || unit === 'minute') {
      const amount = Math.round(diffMs / ms);
      return relativeFormatter.format(amount, unit);
    }
  }
  return 'just now';
}

function shortenMiddle(value, maxLength = 22) {
  const text = String(value || '');
  if (text.length <= maxLength) return text;
  const side = Math.floor((maxLength - 1) / 2);
  return `${text.slice(0, side)}…${text.slice(-side)}`;
}

function sourceBadgeClass(source) {
  if (source === 'yubikey-piv') return 'green';
  if (source === 'mkcert') return 'gold';
  return 'neutral';
}

function modelForAaguid(aaguid) {
  if (!aaguid) return null;
  return AAGUID_MODELS[String(aaguid).toLowerCase()] || null;
}

function friendlyError(error) {
  if (error?.status) return error.message || 'The request was rejected.';
  const webauthnNames = new Set([
    'NotAllowedError',
    'InvalidStateError',
    'NotSupportedError',
    'SecurityError',
    'ConstraintError',
    'TimeoutError',
    'UnknownError',
    'AbortError',
    'NotReadableError',
  ]);
  if (webauthnNames.has(error?.name)) {
    switch (error.name) {
      case 'NotAllowedError':
      case 'AbortError':
        return 'The security key prompt was cancelled or timed out. Try again and touch your key when prompted.';
      case 'InvalidStateError':
        return 'That security key is already registered. Use a different key or sign in instead.';
      case 'NotSupportedError':
        return 'This browser or security key does not support the requested WebAuthn options.';
      case 'SecurityError':
        return 'The security key request was blocked because the page origin does not match the configured RP ID. Open the exact HTTPS URL shown in the terminal.';
      case 'ConstraintError':
        return 'The security key could not satisfy the request. Check that it supports FIDO2 and try again.';
      case 'TimeoutError':
        return 'The security key prompt timed out. Please try again.';
      default:
        return 'The browser could not complete the security key request. Make sure the key is inserted and try again.';
    }
  }
  if (error instanceof TypeError) {
    return 'Could not reach the local Keyhold server. Is it still running?';
  }
  return error?.message || 'Something went wrong. Please try again.';
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
const state = {
  info: null,
  me: null,
  tab: 'overview',
  busy: null,
  loadError: null,
  authError: null,
  authNotice: null,
  authDraft: { username: '', displayName: '' },
  keyDraft: { label: '' },
  keyError: null,
  keyNotice: null,
  confirmRemoveId: null,
  noteDraft: null,
  certDraft: { ...CERT_DEFAULTS },
  pkiError: null,
  pkiNotice: null,
  confirmRemoveCertId: null,
  scrollTop: false,
};

const TABS = [
  { id: 'overview', label: 'Overview', icon: 'grid' },
  { id: 'keys', label: 'Security keys', icon: 'key' },
  { id: 'certificates', label: 'Certificates', icon: 'certificate' },
  { id: 'activity', label: 'Activity', icon: 'activity' },
];

// ---------------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------------
async function api(path, options = {}) {
  const { body, method = 'GET', ...rest } = options;
  const headers = { Accept: 'application/json', ...(rest.headers || {}) };
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let response;
  try {
    response = await fetch(path, {
      credentials: 'same-origin',
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      ...rest,
    });
  } catch {
    const error = new Error('Could not reach the local Keyhold server.');
    error.name = 'NetworkError';
    throw error;
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const error = new Error(data?.error || `Request failed (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function syncInfoFromMe() {
  if (!state.me || !state.info) return;
  state.info.firstRun = false;
  state.info.tls = { ...state.info.tls, ...state.me.tls };
  state.info.yubikey = { ...state.info.yubikey, ...state.me.yubikey };
}

async function refreshMe(force = false) {
  const data = await api(force ? '/api/me?refresh=1' : '/api/me');
  if (!data?.authenticated) {
    const error = new Error('Your session expired. Sign in again with your security key.');
    error.status = 401;
    throw error;
  }
  state.me = data;
  syncInfoFromMe();
  return data;
}

function sessionExpired(error) {
  if (error?.status === 401 && state.me) {
    state.me = null;
    state.tab = 'overview';
    state.busy = null;
    state.confirmRemoveId = null;
    state.noteDraft = null;
    state.keyError = null;
    state.keyNotice = null;
    state.pkiError = null;
    state.pkiNotice = null;
    state.confirmRemoveCertId = null;
    state.authError = 'Your session expired. Sign in again with your security key.';
    state.authNotice = null;
    state.scrollTop = true;
    render();
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------
function toast(message, type = 'success') {
  const region = document.getElementById('toast-region');
  if (!region) return;
  const element = document.createElement('div');
  element.className = `toast ${type}`;
  element.setAttribute('role', type === 'error' ? 'alert' : 'status');
  element.innerHTML = `${icon(type === 'error' ? 'alert' : 'check', 17)}<span></span>`;
  element.querySelector('span').textContent = message;
  region.append(element);
  window.setTimeout(() => {
    element.classList.add('leaving');
    window.setTimeout(() => element.remove(), 220);
  }, 3800);
}

// ---------------------------------------------------------------------------
// Rendering shared chrome
// ---------------------------------------------------------------------------
function brandHtml() {
  return `<button class="brand" type="button" data-action="home" aria-label="Keyhold home">
    <span class="brand-mark">${icon('brand', 23, 1.9)}</span>
    <span class="brand-word"><strong>KEYHOLD</strong><span>Christmas security console</span></span>
  </button>`;
}

function renderFooter() {
  const tls = state.info?.tls;
  return `<footer class="site-footer">
    <div class="footer-group"><span><b>Keyhold</b> · Christmas edition · local-first security console</span></div>
    <div class="footer-group">
      <span>HTTPS · ${esc(tls?.sourceLabel || 'TLS')}</span>
      <span>FIDO2 / WebAuthn</span>
      <span>No passwords stored</span>
    </div>
  </footer>`;
}

function renderTopbar() {
  const me = state.me;
  let actions;
  if (me) {
    const display = me.user.displayName || me.user.username;
    const initial = display.trim().charAt(0) || 'K';
    actions = `
      <div class="user-chip">
        <span class="avatar">${esc(initial)}</span>
        <span class="user-chip-text"><small>Signed in as</small><b>${esc(display)}</b></span>
      </div>
      <button class="btn btn-ghost btn-small" type="button" data-action="logout" ${state.busy === 'logout' ? 'disabled' : ''}>
        ${state.busy === 'logout' ? '<span class="btn-spinner"></span>' : icon('logout', 15)}<span>Sign out</span>
      </button>`;
  } else {
    const originText = (state.info?.origin || '').replace(/^https:\/\//, '');
    actions = `<div class="conn-chip">${icon('lock', 14)}<span>TLS secured · ${esc(originText)}</span></div>`;
  }

  const nav = me
    ? `<nav class="nav-tabs" aria-label="Console sections">
        ${TABS.map(
          (tab) => `<button class="nav-tab ${state.tab === tab.id ? 'active' : ''}" type="button" data-action="tab" data-tab="${tab.id}" aria-current="${state.tab === tab.id ? 'page' : 'false'}">
            ${icon(tab.icon, 16)}<span>${esc(tab.label)}</span>
          </button>`,
        ).join('')}
      </nav>`
    : '';

  return `<header class="topbar">
    ${brandHtml()}
    ${nav}
    <div class="top-actions">${actions}</div>
  </header>`;
}

function alertBox(kind, iconName, message, role = 'status') {
  return `<div class="form-alert ${kind}" role="${role}">${icon(iconName, 16)}<span>${esc(message)}</span></div>`;
}

// ---------------------------------------------------------------------------
// Auth / landing view
// ---------------------------------------------------------------------------
function renderAuth() {
  const info = state.info;
  const firstRun = Boolean(info.firstRun);
  const supported = browserSupportsWebAuthn() && window.isSecureContext;
  const tls = info.tls || {};
  const yk = info.yubikey || {};
  const busy = state.busy === 'register' || state.busy === 'login';

  const hwText = yk.detected
    ? `Hardware · ${yk.model}`
    : yk.toolAvailable === false
      ? 'Hardware · ykman not installed'
      : 'Hardware · no key detected';

  const fields = firstRun
    ? `<div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32" placeholder="e.g. metercraft" value="${esc(state.authDraft.username)}" required />
        <span class="field-hint">3–32 characters: letters, numbers, dots, dashes or underscores.</span>
      </div>
      <div class="field">
        <label for="display-name">Display name <em>optional</em></label>
        <input id="display-name" name="display-name" type="text" autocomplete="name" maxlength="48" placeholder="How should Keyhold greet you?" value="${esc(state.authDraft.displayName)}" />
      </div>`
    : `<div class="field">
        <label for="username">Username <em>optional</em></label>
        <input id="username" name="username" type="text" autocomplete="username webauthn" autocapitalize="none" spellcheck="false" maxlength="64" placeholder="Your username" value="${esc(state.authDraft.username)}" />
        <span class="field-hint">Leave blank to choose a discoverable credential stored on your key.</span>
      </div>`;

  let alert = '';
  if (!supported) {
    alert = alertBox(
      'error',
      'alert',
      'Security keys need a WebAuthn-capable browser on this exact HTTPS origin. Open the URL printed by the server.',
      'alert',
    );
  } else if (state.authError) {
    alert = alertBox('error', 'alert', state.authError, 'alert');
  } else if (state.authNotice) {
    alert = alertBox('success', 'check', state.authNotice);
  }

  const buttonLabel = firstRun
    ? busy
      ? 'Waiting for your security key…'
      : 'Create account & register key'
    : busy
      ? 'Touch your security key…'
      : 'Sign in with security key';

  return `<div class="shell">
    ${renderTopbar()}
    <main class="main">
      <section class="auth-layout">
        <div class="hero">
          <div class="eyebrow">${icon('sparkle', 13, 1.6)}<span>Christmas edition · Hardware-backed</span></div>
          <h1 class="hero-title">A merry little<br /><span class="text-gradient">fortress.</span></h1>
          <p class="hero-copy">
            Keyhold is a private HTTPS console that opens only for a <strong>security key you physically hold</strong>.
            No password to remember, nothing reusable to phish — just a little Christmas peace of mind.
          </p>
          <ul class="feature-list">
            <li class="feature">
              <span class="feature-icon">${icon('key', 18)}</span>
              <div>
                <strong>Signed on hardware, not a password</strong>
                <span>A one-time FIDO2 challenge is signed on your YubiKey. The private key stays tucked inside the hardware.</span>
              </div>
            </li>
            <li class="feature">
              <span class="feature-icon">${icon('gift', 18)}</span>
              <div>
                <strong>Spare keys under the tree</strong>
                <span>Register a backup security key, review every sign-in, and keep a protected note behind a touch or PIN.</span>
              </div>
            </li>
            <li class="feature">
              <span class="feature-icon">${icon('lock', 18)}</span>
              <div>
                <strong>A certificate checked twice</strong>
                <span>Inspect the live TLS certificate, its issuer and expiry. YubiKey PIV signs it when available; otherwise mkcert delivers it.</span>
              </div>
            </li>
          </ul>
          <div class="trust-row">
            <div class="trust-chip">
              ${icon('lock', 18)}
              <div><small>Transport</small><b>HTTPS · ${esc(tls.sourceLabel || 'TLS')}</b></div>
            </div>
            <div class="trust-chip">
              ${icon('key', 18)}
              <div><small>Security key</small><b>${esc(hwText)}</b></div>
            </div>
          </div>
        </div>

        <div class="auth-column">
          <form class="auth-card" id="auth-form" novalidate>
            <div class="auth-card-head">
              <span class="card-kicker">${icon('sparkle', 12, 1.7)}<span>${firstRun ? 'Christmas edition · First-run setup' : 'Christmas edition · Welcome back'}</span></span>
              <h2>${firstRun ? 'Register your security key' : 'Sign in with your security key'}</h2>
              <p>${
                firstRun
                  ? 'This is a fresh console. The first FIDO2 key you register becomes its admin key — your key to the gingerbread house.'
                  : 'Use the security key registered with this console. Touch it — or enter its PIN — when your browser asks.'
              }</p>
            </div>
            <div class="auth-form">
              ${fields}
              ${
                firstRun
                  ? `<div class="setup-callout">${icon('sparkle', 16)}<span>The key you register now is your <b>primary key</b>. You can hang a spare on the tree after signing in — before you ever need it.</span></div>`
                  : ''
              }
              ${alert}
              <button class="btn btn-primary btn-block" type="submit" ${!supported || busy ? 'disabled' : ''}>
                ${busy ? '<span class="btn-spinner"></span>' : icon(firstRun ? 'gift' : 'key', 18)}
                <span>${buttonLabel}</span>
              </button>
              <div class="auth-note">${icon('lock', 13)}<span>Your key signs a one-time challenge. No password is sent or stored.</span></div>
            </div>
          </form>
          <p class="auth-footnote">
            ${
              firstRun
                ? `Your browser will ask for <code>${esc(info.origin.replace(/^https:\/\//, ''))}</code> permission to use the key.`
                : `TLS via ${esc(tls.sourceLabel || 'local certificate')}${tls.pivReason ? ' · YubiKey PIV signing was unavailable, so mkcert issued the certificate.' : ''}`
            }
          </p>
        </div>
      </section>
    </main>
    ${renderFooter()}
  </div>`;
}

// ---------------------------------------------------------------------------
// Dashboard views
// ---------------------------------------------------------------------------
function renderOverview() {
  const me = state.me;
  const tls = me.tls || {};
  const yk = me.yubikey || {};
  const creds = me.credentials || [];
  const display = me.user.displayName || me.user.username;
  const firstName = display.trim().split(/\s+/)[0] || display;
  const current = creds.find((credential) => credential.current);

  const days = Number(tls.daysRemaining || 0);
  const lifetime = Math.max(1, Number(tls.lifetimeDays || 1));
  const pct = Math.max(1, Math.min(100, Math.round((days / lifetime) * 100)));
  const low = days <= 14;
  const badgeClass = sourceBadgeClass(tls.source);

  const certNote =
    tls.source === 'mkcert'
      ? `<div class="callout">${icon('info', 16)}<span><strong>Why mkcert?</strong> ${esc(
          tls.pivReason || 'YubiKey PIV signing was unavailable.',
        )} mkcert issued this certificate and installed its local CA in this machine's trust store.</span></div>`
      : tls.source === 'yubikey-piv'
        ? `<div class="callout">${icon('shield', 16)}<span><strong>Signed on hardware.</strong> This certificate was issued by your YubiKey PIV CA. The key stays in the security key.</span></div>`
        : `<div class="callout neutral">${icon('info', 16)}<span><strong>Custom certificate.</strong> This certificate was imported instead of using the local mkcert CA.</span></div>`;

  const metaWarning =
    tls.metaMatches === false
      ? `<div class="callout danger">${icon('alert', 16)}<span><strong>Metadata mismatch.</strong> The certificate metadata file does not match the live certificate. Re-run <code>npm run setup:https -- --force</code>.</span></div>`
      : '';

  const sanText = (tls.subjectAltName || 'None').split(/,\s*/).join(' · ');

  const usbChips = (yk.usbInterfaces || [])
    .map((item) => `<span class="chip">USB ${esc(item)}</span>`)
    .join('');
  const hardwareChips = yk.detected
    ? `<div class="chip-row">
        <span class="chip ${yk.fido2 ? 'green' : 'red'}">${yk.fido2 ? 'FIDO2 / WebAuthn' : 'FIDO2 unavailable'}</span>
        <span class="chip ${yk.pivAvailable ? 'green' : 'red'}">PIV ${yk.pivAvailable ? 'available' : 'unavailable'}</span>
        ${usbChips}
        ${yk.nfc ? '<span class="chip blue">NFC</span>' : ''}
      </div>`
    : '';

  const hardwareHero = yk.detected
    ? `<div class="hw-hero">
        <div class="hw-orb">${icon('key', 24)}</div>
        <div class="hw-hero-text">
          <strong>${esc(yk.model || 'YubiKey')}</strong>
          <span>Firmware ${esc(yk.firmware || 'unknown')} · read-only probe via ykman</span>
        </div>
      </div>
      ${hardwareChips}
      <div class="hw-foot">${yk.aaguid ? `<b>AAGUID</b> ${esc(yk.aaguid)}<br />` : ''}Checked ${esc(timeAgo(yk.checkedAt))}${yk.pivError ? ` · ${esc(yk.pivError)}` : ''}</div>`
    : `<div class="hw-hero">
        <div class="hw-orb offline">${icon('key', 24)}</div>
        <div class="hw-hero-text">
          <strong>No security key detected</strong>
          <span>${
            yk.toolAvailable === false
              ? 'Install ykman to let Keyhold inspect connected keys.'
              : 'Plug in your FIDO2 key and refresh to inspect it.'
          }</span>
        </div>
      </div>
      <div class="hw-foot">${
        yk.toolAvailable === false
          ? 'Hardware detection is optional — registered keys still work for signing in.'
          : 'Already registered a key? You can still sign in; the probe only reports what is plugged in right now.'
      }</div>`;

  const hardwareCallout = yk.detected
    ? yk.pivAvailable
      ? `<div class="callout">${icon('shield', 16)}<span><strong>PIV is available.</strong> Keyhold did not write to your PIV slots automatically, so existing certificates and keys stay untouched.</span></div>`
      : `<div class="callout">${icon('info', 16)}<span><strong>FIDO2 only.</strong> This key protects sign-in through WebAuthn but has no PIV application, so it cannot sign X.509 certificates. mkcert covers TLS instead.</span></div>`
    : `<div class="callout neutral">${icon('info', 16)}<span>Keyhold only reads key information. It never changes your key's configuration.</span></div>`;

  const noteValue = state.noteDraft ?? me.vault.note ?? '';
  const dirty = noteValue !== (me.vault.note ?? '');
  const savedHtml = dirty
    ? '<span id="note-saved" class="unsaved">Unsaved changes</span>'
    : me.vault.updatedAt
      ? `<span id="note-saved" class="saved">${icon('check', 13)}Saved ${esc(timeAgo(me.vault.updatedAt))}</span>`
      : '<span id="note-saved">Not saved yet</span>';
  const vaultBusy = state.busy === 'vault';
  const refreshBusy = state.busy === 'refresh';

  return `<section class="page">
    <div class="page-head">
      <div>
        <span class="kicker">${icon('sparkle', 14)} Overview <span class="kicker-dot">·</span> Christmas edition</span>
        <h1>Welcome back, ${esc(firstName)}.</h1>
        <p>Your session is tied to a hardware-backed credential. Here is what is keeping the console cozy and secure this Christmas.</p>
      </div>
      <div class="page-head-actions">
        <button class="btn btn-ghost btn-small" type="button" data-action="tab" data-tab="activity">${icon('activity', 15)} View activity</button>
      </div>
    </div>

    <div class="stat-grid">
      <article class="stat-card">
        <div class="stat-icon">${icon('lock', 20)}</div>
        <div class="stat-body">
          <span class="stat-label">TLS certificate</span>
          <strong class="stat-value">${plural(days, 'day')} left</strong>
          <span class="stat-meta">Valid until ${esc(shortDate(tls.validTo))}</span>
        </div>
      </article>
      <article class="stat-card">
        <div class="stat-icon green">${icon('key', 20)}</div>
        <div class="stat-body">
          <span class="stat-label">Registered keys</span>
          <strong class="stat-value">${plural(creds.length, 'key')}</strong>
          <span class="stat-meta">${current ? `This session: ${esc(current.label)}` : 'Add a spare key for recovery'}</span>
        </div>
      </article>
      <article class="stat-card">
        <div class="stat-icon red">${icon('shield', 20)}</div>
        <div class="stat-body">
          <span class="stat-label">Session</span>
          <strong class="stat-value">Active</strong>
          <span class="stat-meta">Started ${esc(timeAgo(me.session.createdAt))} · expires ${esc(shortDate(me.session.expiresAt))}</span>
        </div>
      </article>
    </div>

    <div class="dashboard-grid">
      <article class="card cert-card">
        <div class="card-head">
          <div class="card-title-group">
            <span class="card-icon">${icon('lock', 18)}</span>
            <div><h3>Live TLS certificate</h3><p>Served on this HTTPS connection</p></div>
          </div>
          <span class="badge ${badgeClass}">${esc(tls.sourceLabel || 'TLS')}</span>
        </div>

        <dl class="kv-grid">
          <div class="kv"><dt>Issuer</dt><dd>${esc(tls.caSubject || tls.issuer || 'Unknown')}</dd></div>
          <div class="kv"><dt>Leaf subject</dt><dd>${esc(tls.subject || 'Unknown')}</dd></div>
          <div class="kv"><dt>Valid until</dt><dd>${esc(shortDate(tls.validTo))} · ${plural(days, 'day')} remaining</dd></div>
          <div class="kv"><dt>Key</dt><dd>${esc(tls.keyDescription || tls.keyType || 'Unknown')}</dd></div>
          <div class="kv wide"><dt>Subject alternative names</dt><dd>${esc(sanText)}</dd></div>
        </dl>

        <div class="fingerprint-block">
          <div class="fingerprint-label"><span>SHA-256 fingerprint</span><span>leaf certificate</span></div>
          <div class="fingerprint">
            <code>${esc(tls.fingerprint256 || 'Unavailable')}</code>
            <button class="icon-btn" type="button" data-action="copy-fp" data-value="${esc(tls.fingerprint256 || '')}" aria-label="Copy certificate fingerprint" title="Copy fingerprint">${icon('copy', 15)}</button>
          </div>
        </div>

        <div class="cert-meter">
          <div class="cert-meter-row"><span>Certificate lifetime</span><b>${plural(days, 'day')} of ${plural(lifetime, 'day')} left</b></div>
          <progress class="meter ${low ? 'low' : ''}" value="${pct}" max="100" aria-label="Certificate lifetime remaining">${pct}%</progress>
        </div>

        ${certNote}
        ${metaWarning}
      </article>

      <article class="card hw-card">
        <div class="card-head">
          <div class="card-title-group">
            <span class="card-icon">${icon('key', 18)}</span>
            <div><h3>Security key</h3><p>Read-only hardware probe</p></div>
          </div>
          <div class="head-tools">
            <button class="btn btn-ghost btn-small" type="button" data-action="refresh" ${refreshBusy ? 'disabled' : ''}>
              ${refreshBusy ? '<span class="btn-spinner"></span>' : icon('refresh', 14)}<span>Refresh</span>
            </button>
            <span class="badge ${yk.detected ? 'green' : 'neutral'}">${yk.detected ? 'Connected' : 'Not detected'}</span>
          </div>
        </div>
        ${hardwareHero}
        ${hardwareCallout}
      </article>

      <article class="card note-card">
        <div class="note-intro">
          <span class="card-icon">${icon('note', 18)}</span>
          <h3>Protected note</h3>
          <p>A small secret kept on this machine. It is only returned after a valid security key assertion, and every change shows up in Activity — like a gift only your key can unwrap.</p>
          <span class="note-status">${icon('shield', 14)}<span>HTTPS in transit · stored locally</span></span>
        </div>
        <div class="note-editor">
          <textarea id="note-input" class="note-input" maxlength="4000" spellcheck="false" placeholder="Write a little Christmas secret only your key holder should see…" aria-label="Protected note">\n${esc(noteValue)}</textarea>
          <div class="note-foot">
            <div class="note-foot-meta">
              <span id="note-count">${noteValue.length} / 4000</span>
              ${savedHtml}
            </div>
            <div class="note-actions">
              <button class="btn btn-ghost btn-small" type="button" id="note-discard" data-action="reset-note" ${dirty ? '' : 'hidden'}>Discard</button>
              <button class="btn btn-primary btn-small" type="button" data-action="save-note" ${vaultBusy ? 'disabled' : ''}>
                ${vaultBusy ? '<span class="btn-spinner"></span><span>Saving…</span>' : `${icon('check', 15)}<span>Save note</span>`}
              </button>
            </div>
          </div>
        </div>
      </article>
    </div>
  </section>`;
}

function transportLabel(transport) {
  const labels = {
    usb: 'USB',
    nfc: 'NFC',
    ble: 'Bluetooth',
    hybrid: 'Hybrid',
    internal: 'Internal',
  };
  return labels[transport] || transport;
}

function transportClass(transport) {
  if (transport === 'nfc') return 'blue';
  if (transport === 'usb') return 'gold';
  return '';
}

function renderHardwareInventory() {
  const yk = state.me.yubikey || {};
  const refreshBusy = state.busy === 'refresh';
  const refreshButton = `<button class="btn btn-ghost btn-small" type="button" data-action="refresh" ${refreshBusy || state.busy ? 'disabled' : ''}>
    ${refreshBusy ? '<span class="btn-spinner"></span>' : icon('refresh', 14)}<span>Refresh probe</span>
  </button>`;

  if (!yk.detected) {
    return `<article class="card hw-inventory" id="hw-inventory">
      <div class="card-head">
        <div class="card-title-group">
          <span class="card-icon">${icon('key', 18)}</span>
          <div><h3>Connected key inventory</h3><p>Read-only hardware probe via ykman</p></div>
        </div>
        <div class="head-tools">${refreshButton}<span class="badge neutral">Not detected</span></div>
      </div>
      <p class="inventory-empty">${
        yk.toolAvailable === false
          ? 'ykman (YubiKey Manager) is not installed, so Keyhold cannot inspect the connected hardware. Registered keys still sign you in.'
          : 'No YubiKey is plugged in right now. Insert your key and refresh the probe — registered keys can still sign in.'
      }</p>
      <div class="callout neutral">${icon('info', 16)}<span><strong>Read-only by design.</strong> Keyhold never asks for your key PIN, generates on-hardware keys, or writes PIV slots.</span></div>
    </article>`;
  }

  const info = yk.fidoInfo || {};
  const usb = (yk.usbInterfaces || []).join(', ');
  const modelName = modelForAaguid(yk.aaguid);
  const chips = [
    `<span class="chip ${yk.fido2 ? 'green' : 'red'}">${yk.fido2 ? 'FIDO2 / WebAuthn' : 'FIDO2 unavailable'}</span>`,
    `<span class="chip ${yk.pivAvailable ? 'green' : 'red'}">PIV ${yk.pivAvailable ? 'available' : 'unavailable'}</span>`,
    yk.nfc ? '<span class="chip blue">NFC enabled</span>' : '',
    yk.formFactor ? `<span class="chip">${esc(yk.formFactor)}</span>` : '',
    usb ? `<span class="chip">USB ${esc(usb)}</span>` : '',
  ].join('');

  const fidoBlock = yk.fidoInfo
    ? `<div class="inventory-section">
        <h4>${icon('key', 14)}<span>FIDO2 application</span></h4>
        <dl class="kv-grid inventory-grid">
          <div class="kv"><dt>PIN attempts remaining</dt><dd>${info.pinAttemptsRemaining == null ? 'Unknown' : `${esc(info.pinAttemptsRemaining)} of 8`}</dd></div>
          <div class="kv"><dt>Minimum PIN length</dt><dd>${info.minPinLength == null ? 'Unknown' : `${esc(info.minPinLength)} characters`}</dd></div>
          <div class="kv"><dt>Always require UV</dt><dd>${info.alwaysRequireUv == null ? 'Unknown' : info.alwaysRequireUv ? 'On' : 'Off'}</dd></div>
          <div class="kv"><dt>Credential storage free</dt><dd>${info.credentialStorageRemaining == null ? 'Unknown' : `${esc(info.credentialStorageRemaining)} slots remaining`}</dd></div>
        </dl>
        <p class="inventory-note">${icon('info', 14)}<span>Resident FIDO2 credentials are only counted here. Listing individual credentials stored on the key requires its FIDO2 PIN, which Keyhold never asks for or stores.</span></p>
      </div>`
    : `<div class="callout neutral">${icon('info', 16)}<span>FIDO2 details were not reported by ykman for this key.</span></div>`;

  let pivBlock;
  if (yk.pivAvailable) {
    const pivCerts = yk.pivCertificates || [];
    const list = pivCerts.length
      ? `<ul class="piv-list">${pivCerts
          .map(
            (cert) =>
              `<li><b>Slot ${esc(cert.slot)}</b><span>${esc(cert.subject)}</span><span>valid until ${esc(shortDate(cert.validTo))}</span></li>`,
          )
          .join('')}</ul>`
      : '<p class="inventory-empty small">No certificates were found in PIV slots 9a–9e.</p>';
    pivBlock = `<div class="inventory-section">
        <h4>${icon('shield', 14)}<span>PIV application</span></h4>
        ${list}
        <div class="callout">${icon('shield', 16)}<span><strong>PIV is available.</strong> Keyhold only read these slots; it never imports, deletes or generates PIV keys automatically.</span></div>
      </div>`;
  } else {
    pivBlock = `<div class="callout">${icon('info', 16)}<span><strong>FIDO2 only.</strong> ${esc(
      yk.pivError || 'The PIV application is not available on this key, so it cannot sign X.509 certificates itself.',
    )} Use the <strong>Certificates</strong> tab for local software CA signing.</span></div>`;
  }

  return `<article class="card hw-inventory" id="hw-inventory">
    <div class="card-head">
      <div class="card-title-group">
        <span class="card-icon">${icon('key', 18)}</span>
        <div><h3>Connected key inventory</h3><p>Read-only probe · checked ${esc(timeAgo(yk.checkedAt))}</p></div>
      </div>
      <div class="head-tools">${refreshButton}<span class="badge green">Connected</span></div>
    </div>
    <div class="hw-hero inventory-hero">
      <div class="hw-orb">${icon('key', 24)}</div>
      <div class="hw-hero-text">
        <strong>${esc(yk.model || 'YubiKey')}</strong>
        <span>Firmware ${esc(yk.firmware || 'unknown')}${modelName ? ` · AAGUID maps to ${esc(modelName)}` : ''}</span>
      </div>
    </div>
    <div class="chip-row inventory-chips">${chips}</div>
    <dl class="kv-grid inventory-grid">
      <div class="kv"><dt>Model</dt><dd>${esc(yk.model || 'Unknown')}</dd></div>
      <div class="kv"><dt>Firmware</dt><dd>${esc(yk.firmware || 'Unknown')}</dd></div>
      <div class="kv"><dt>Serial</dt><dd>${esc(yk.serial || 'Not exposed over CCID')}</dd></div>
      <div class="kv"><dt>Form factor</dt><dd>${esc(yk.formFactor || 'Not reported')}</dd></div>
      <div class="kv"><dt>AAGUID</dt><dd class="mono">${esc(yk.aaguid || 'Not reported')}</dd></div>
      <div class="kv"><dt>NFC transport</dt><dd>${yk.nfc == null ? 'Not reported' : yk.nfc ? 'Enabled' : 'Disabled'}</dd></div>
    </dl>
    ${fidoBlock}
    ${pivBlock}
    <div class="callout neutral">${icon('lock', 16)}<span><strong>Protected inventory.</strong> The probe is local and read-only. Your key protects sign-in through WebAuthn; it does not sign the software-CA certificates issued in the Certificates tab.</span></div>
  </article>`;
}

function renderKeys() {
  const me = state.me;
  const creds = me.credentials || [];
  const addBusy = state.busy === 'add-key';
  const removeBusy = state.busy === 'revoke';

  const cards = creds
    .map((credential) => {
      const isLast = creds.length <= 1;
      const confirming = state.confirmRemoveId === credential.id;
      const modelName = modelForAaguid(credential.aaguid);
      const transportChips = (credential.transports || [])
        .map((transport) => `<span class="chip ${transportClass(transport)}">${esc(transportLabel(transport))}</span>`)
        .join('');

      let actions;
      if (isLast) {
        actions = `<button class="btn btn-ghost btn-small" type="button" disabled title="Keep at least one security key registered">${icon('trash', 14)}<span>Only key</span></button>`;
      } else if (confirming) {
        actions = `<button class="btn btn-danger btn-small" type="button" data-action="confirm-remove" data-id="${esc(credential.id)}" ${removeBusy ? 'disabled' : ''}>
            ${removeBusy ? '<span class="btn-spinner"></span>' : icon('trash', 14)}<span>Confirm removal</span>
          </button>
          <button class="btn btn-ghost btn-small" type="button" data-action="cancel-remove" ${removeBusy ? 'disabled' : ''}>Cancel</button>`;
      } else {
        actions = `<button class="btn btn-ghost btn-small" type="button" data-action="ask-remove" data-id="${esc(credential.id)}" ${state.busy ? 'disabled' : ''}>${icon('trash', 14)}<span>Remove</span></button>`;
      }

      return `<article class="key-card">
        <div class="key-card-head">
          <span class="key-avatar">${icon('key', 21)}</span>
          <div class="key-title">
            <h3>${esc(credential.label)}</h3>
            <div class="chip-row">
              ${credential.current ? '<span class="chip gold">This session</span>' : ''}
              ${modelName ? `<span class="chip gold">${esc(modelName)}</span>` : ''}
              <span class="chip green">${credential.deviceType === 'multiDevice' ? 'Synced passkey' : 'Device-bound'}</span>
              ${credential.backedUp ? '<span class="chip blue">Backed up</span>' : ''}
              ${transportChips}
            </div>
          </div>
          <div class="key-actions">${actions}</div>
        </div>
        <div class="key-meta">
          <div><span>Added</span><b>${esc(shortDate(credential.createdAt))}</b></div>
          <div><span>Last used</span><b>${esc(timeAgo(credential.lastUsedAt))}</b></div>
          <div><span>Signature counter</span><b>${esc(credential.counter)}</b></div>
          <div><span>Device model</span><b>${esc(modelName || 'Unrecognised AAGUID')}</b></div>
          <div><span>AAGUID</span><b class="mono">${esc(credential.aaguid || 'Not provided')}</b></div>
          <div><span>Credential ID</span><b class="mono" title="${esc(credential.id)}">${esc(shortenMiddle(credential.id, 20))}</b></div>
        </div>
      </article>`;
    })
    .join('');

  const alerts = [
    state.keyError ? alertBox('error', 'alert', state.keyError, 'alert') : '',
    state.keyNotice ? alertBox('success', 'check', state.keyNotice) : '',
  ].join('');

  return `<section class="page">
    <div class="page-head">
      <div>
        <span class="kicker">${icon('key', 14)} Security keys</span>
        <h1>Keys you hold.</h1>
        <p>Every credential listed here can unlock this console. The inventory shows what is plugged in right now — model, firmware, FIDO2 capacity and PIV status — while each registered key records the model behind its AAGUID.</p>
      </div>
      <div class="page-head-actions">
        <button class="btn btn-primary btn-small" type="button" data-action="focus-add">${icon('plus', 15)} Add key</button>
      </div>
    </div>

    ${renderHardwareInventory()}

    <div class="keys-layout keys-layout-spaced">
      <div class="key-list">
        ${cards || '<div class="card empty-state">No security keys registered yet.</div>'}
      </div>

      <aside class="card add-key-card">
        <div class="card-head">
          <div class="card-title-group">
            <span class="card-icon">${icon('plus', 18)}</span>
            <div><h3>Register a spare key</h3><p>Keep one with you, one in a safe.</p></div>
          </div>
        </div>
        <div class="field">
          <label for="key-label">Key label <em>optional</em></label>
          <input id="key-label" type="text" maxlength="40" autocomplete="off" placeholder="e.g. Backup YubiKey" value="${esc(state.keyDraft.label)}" ${addBusy ? 'disabled' : ''} />
          <span class="field-hint">A name to recognise this key later.</span>
        </div>
        ${alerts}
        <button class="btn btn-primary" type="button" data-action="add-key" ${addBusy || state.busy === 'revoke' ? 'disabled' : ''}>
          ${addBusy ? '<span class="btn-spinner"></span><span>Touch your security key…</span>' : `${icon('plus', 16)}<span>Register security key</span>`}
        </button>
        <ul class="mini-list">
          <li>${icon('check', 14)}<span>You'll touch or tap the key, and may be asked for its PIN.</span></li>
          <li>${icon('check', 14)}<span>The private secret never leaves the hardware; only a public credential is stored here.</span></li>
          <li>${icon('check', 14)}<span>A key that is already registered cannot be added twice.</span></li>
        </ul>
      </aside>
    </div>
  </section>`;
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return '';
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function certTypeLabel(cert) {
  if (cert.kind === 'ssh') return cert.certType === 'host' ? 'SSH host' : 'SSH user';
  return cert.selfSigned ? 'TLS self-signed' : 'TLS via CA';
}

function renderCertificates() {
  const pki = state.me.pki || {};
  const ca = pki.ca || {};
  const x509 = ca.x509 || {};
  const ssh = ca.ssh || {};
  const options = pki.options || {};
  const certificates = pki.certificates || [];
  const draft = state.certDraft;
  const busy = Boolean(state.busy);
  const sshBusy = state.busy === 'issue-ssh';
  const tlsBusy = state.busy === 'issue-tls';
  const removeBusy = state.busy === 'pki-remove';

  const optionTags = (list, selected) =>
    (list || [])
      .map(
        (item) =>
          `<option value="${esc(item.value)}" ${item.value === selected ? 'selected' : ''}>${esc(item.label)}</option>`,
      )
      .join('');

  const alerts = [
    state.pkiError ? alertBox('error', 'alert', state.pkiError, 'alert') : '',
    state.pkiNotice ? alertBox('success', 'check', state.pkiNotice) : '',
  ].join('');

  const fingerprintBlock = (value, label, right, copyText) => `
    <div class="fingerprint-block">
      <div class="fingerprint-label"><span>${esc(label)}</span><span>${esc(right)}</span></div>
      <div class="fingerprint">
        <code>${esc(value || 'Unavailable')}</code>
        <button class="icon-btn" type="button" data-action="copy-fp" data-value="${esc(value || '')}" aria-label="Copy ${esc(copyText)}" title="Copy ${esc(copyText)}">${icon('copy', 15)}</button>
      </div>
    </div>`;

  const x509Body = x509.exists
    ? `<dl class="kv-grid ca-kv">
        <div class="kv"><dt>Subject</dt><dd>${esc(x509.subject || 'Unknown')}</dd></div>
        <div class="kv"><dt>Key</dt><dd>${esc(x509.keyAlgorithm || 'Unknown')}</dd></div>
        <div class="kv"><dt>Valid until</dt><dd>${esc(shortDate(x509.validTo))} · ${plural(Number(x509.daysRemaining || 0), 'day')} left</dd></div>
        <div class="kv"><dt>Serial</dt><dd class="mono">${esc(x509.serialNumber || 'Unknown')}</dd></div>
      </dl>
      ${fingerprintBlock(x509.fingerprint, 'CA SHA-256 fingerprint', 'root certificate', 'CA fingerprint')}
      <div class="callout neutral">${icon('info', 16)}<span>Trust this CA only on machines where you install Keyhold's issued certificates. The CA private key stays in <code>data/pki/x509/</code> with mode <code>0600</code>.</span></div>`
    : `<p class="inventory-empty small">No X.509 CA yet. It is created automatically the first time you issue a CA-signed TLS certificate — ECDSA P-384, valid for 10 years.</p>`;

  const sshBody = ssh.exists
    ? `<dl class="kv-grid ca-kv">
        <div class="kv wide"><dt>Public key</dt><dd class="mono">${esc(ssh.publicKey || 'Unavailable')}</dd></div>
      </dl>
      ${fingerprintBlock(ssh.fingerprint, 'CA public key fingerprint', 'RSA 4096', 'CA fingerprint')}
      <div class="callout neutral">${icon('info', 16)}<span>Add this public key to <code>TrustedUserCAKeys</code> on your servers (user certs) or <code>@cert-authority</code> in <code>known_hosts</code> (host certs). The CA private key stays in <code>data/pki/ssh/</code> with mode <code>0600</code>.</span></div>`
    : `<p class="inventory-empty small">No SSH CA yet. A 4096-bit RSA CA key is generated automatically the first time you issue an SSH certificate.</p>`;

  const issued = certificates
    .map((cert) => {
      const isSsh = cert.kind === 'ssh';
      const removing = state.confirmRemoveCertId === cert.id;
      const chips = [
        `<span class="chip ${isSsh ? 'gold' : 'blue'}">${esc(certTypeLabel(cert))}</span>`,
        cert.hashLabel ? `<span class="chip green">${esc(cert.hashLabel)}</span>` : '',
        cert.keyAlgorithm ? `<span class="chip">${esc(cert.keyAlgorithm)}</span>` : '',
        cert.hasPrivateKey
          ? '<span class="chip red">Includes private key</span>'
          : '<span class="chip green">Public key only</span>',
      ].join('');

      const downloads = (cert.files || [])
        .map(
          (file) =>
            `<a class="btn btn-ghost btn-small cert-download" href="/api/pki/certificates/${encodeURIComponent(cert.id)}/download/${encodeURIComponent(file.key)}" download="${esc(file.name)}" title="Download ${esc(file.name)}${file.size ? ` (${esc(formatBytes(file.size))})` : ''}">${icon('download', 14)}<span>${esc(file.label)}</span></a>`,
        )
        .join('');

      let removal;
      if (removing) {
        removal = `<button class="btn btn-danger btn-small" type="button" data-action="confirm-remove-cert" data-id="${esc(cert.id)}" ${removeBusy ? 'disabled' : ''}>
            ${removeBusy ? '<span class="btn-spinner"></span>' : icon('trash', 14)}<span>Confirm removal</span>
          </button>
          <button class="btn btn-ghost btn-small" type="button" data-action="cancel-remove-cert" ${removeBusy ? 'disabled' : ''}>Cancel</button>`;
      } else {
        removal = `<button class="btn btn-ghost btn-small" type="button" data-action="ask-remove-cert" data-id="${esc(cert.id)}" ${busy ? 'disabled' : ''}>${icon('trash', 14)}<span>Remove</span></button>`;
      }

      const rows = isSsh
        ? [
            ['Key ID', cert.keyId],
            ['Principals', (cert.principals || []).join(', ')],
            ['Key source', cert.keySource === 'imported' ? 'Imported public key' : 'Generated key pair'],
            ['Signature', cert.signatureAlgorithm],
            ['Serial', cert.serial],
            ['Valid until', shortDate(cert.notAfter)],
          ]
        : [
            ['Common Name', cert.commonName],
            ['Purpose', cert.usageLabel],
            ['Issuer', cert.issuer],
            ['Key', cert.keyAlgorithm],
            ['Valid until', shortDate(cert.notAfter)],
            ['Serial', cert.serialNumber],
            ['Subject Alt Names', cert.subjectAltName, true],
          ];
      const kv = rows
        .map(
          ([label, value, wide]) =>
            `<div class="kv${wide ? ' wide' : ''}"><dt>${esc(label)}</dt><dd>${esc(value ?? '—')}</dd></div>`,
        )
        .join('');

      return `<article class="card cert-item" data-cert-id="${esc(cert.id)}" data-cert-kind="${esc(cert.kind)}">
        <div class="cert-item-head">
          <span class="cert-avatar">${icon(isSsh ? 'terminal' : 'lock', 20)}</span>
          <div class="cert-item-title">
            <h3>${esc(cert.label)}</h3>
            <div class="chip-row">${chips}</div>
          </div>
          <div class="cert-item-actions">
            ${downloads}
            ${removal}
          </div>
        </div>
        <dl class="kv-grid cert-kv">${kv}</dl>
        ${fingerprintBlock(cert.fingerprint, isSsh ? 'SSH certificate fingerprint (SHA-256)' : 'SHA-256 fingerprint', isSsh ? 'OpenSSH cert' : 'X.509 leaf', 'certificate fingerprint')}
        ${
          cert.hasPrivateKey
            ? `<div class="callout neutral">${icon('lock', 16)}<span><strong>Bundle includes a private key.</strong> Download it only over this authenticated HTTPS session and store it with mode <code>0600</code>. Anyone with the file can act as this certificate's holder.</span></div>`
            : `<div class="callout neutral">${icon('info', 16)}<span><strong>Public key only.</strong> The matching private key was never uploaded to Keyhold.</span></div>`
        }
        <p class="cert-foot">Issued ${esc(exactDate(cert.createdAt))} · ${esc(timeAgo(cert.createdAt))}</p>
      </article>`;
    })
    .join('');

  return `<section class="page">
    <div class="page-head">
      <div>
        <span class="kicker">${icon('certificate', 14)} Certificates</span>
        <h1>Keys that sign, sealed locally.</h1>
        <p>Issue OpenSSH user/host certificates and TLS/X.509 certificates with selectable keys and signature hashes. Two local software CAs live under <code>data/pki/</code>; the YubiKey guards access to this console through WebAuthn.</p>
      </div>
      <div class="page-head-actions">
        <button class="btn btn-ghost btn-small" type="button" data-action="focus-cert" data-target="ssh-cert-form">${icon('terminal', 15)} SSH certificate</button>
        <button class="btn btn-ghost btn-small" type="button" data-action="focus-cert" data-target="tls-cert-form">${icon('lock', 15)} TLS certificate</button>
      </div>
    </div>

    <div class="callout software-ca-callout">${icon('shield', 16)}<span><strong>Software CAs, hardware-protected console.</strong> A YubiKey Security Key C NFC is FIDO2-only and has no PIV application, so it cannot sign X.509 or SSH certificates itself. Keyhold therefore signs with local OpenSSL/OpenSSH CAs stored privately on this machine, while your key remains the only way to sign in and reach this page. Never commit <code>data/pki/</code>.</span></div>

    ${alerts ? `<div class="pki-alerts">${alerts}</div>` : ''}

    <div class="ca-grid">
      <article class="card ca-card">
        <div class="card-head">
          <div class="card-title-group">
            <span class="card-icon">${icon('shield', 18)}</span>
            <div><h3>X.509 CA</h3><p>Local software CA · ECDSA P-384</p></div>
          </div>
          <div class="head-tools">
            <span class="badge ${x509.exists ? 'green' : 'neutral'}">${x509.exists ? 'Ready' : 'On first issue'}</span>
            ${
              x509.exists
                ? `<a class="btn btn-ghost btn-small" href="/api/pki/ca/x509/download" download="keyhold-x509-ca.crt">${icon('download', 14)}<span>Download CA cert</span></a>`
                : ''
            }
          </div>
        </div>
        ${x509Body}
      </article>

      <article class="card ca-card">
        <div class="card-head">
          <div class="card-title-group">
            <span class="card-icon">${icon('terminal', 18)}</span>
            <div><h3>SSH CA</h3><p>Local software CA · RSA 4096</p></div>
          </div>
          <div class="head-tools">
            <span class="badge ${ssh.exists ? 'green' : 'neutral'}">${ssh.exists ? 'Ready' : 'On first issue'}</span>
            ${
              ssh.exists
                ? `<a class="btn btn-ghost btn-small" href="/api/pki/ca/ssh/download" download="keyhold-ssh-ca.pub">${icon('download', 14)}<span>Download CA public key</span></a>`
                : ''
            }
          </div>
        </div>
        ${sshBody}
      </article>
    </div>

    <div class="cert-forms">
      <form class="card cert-issue-card cert-form" id="ssh-cert-form">
        <div class="card-head">
          <div class="card-title-group">
            <span class="card-icon">${icon('terminal', 18)}</span>
            <div><h3>SSH certificate</h3><p>OpenSSH user or host certificate signed by the local SSH CA</p></div>
          </div>
          <span class="badge ${ssh.exists ? 'green' : 'gold'}">${ssh.exists ? 'CA ready' : 'CA created on first issue'}</span>
        </div>
        <div class="field">
          <label for="ssh-label">Label <em>optional</em></label>
          <input id="ssh-label" type="text" maxlength="64" autocomplete="off" placeholder="e.g. Alice laptop deploy" value="${esc(draft['ssh-label'])}" ${sshBusy ? 'disabled' : ''} />
        </div>
        <div class="cert-field-grid">
          <div class="field">
            <label for="ssh-cert-type">Certificate type</label>
            <select id="ssh-cert-type" ${sshBusy ? 'disabled' : ''}>
              <option value="user" ${draft['ssh-cert-type'] === 'user' ? 'selected' : ''}>User certificate</option>
              <option value="host" ${draft['ssh-cert-type'] === 'host' ? 'selected' : ''}>Host certificate</option>
            </select>
          </div>
          <div class="field">
            <label for="ssh-key-type">New key pair</label>
            <select id="ssh-key-type" ${sshBusy ? 'disabled' : ''}>${optionTags(options.sshKeyTypes, draft['ssh-key-type'])}</select>
          </div>
          <div class="field">
            <label for="ssh-hash">Signature hash</label>
            <select id="ssh-hash" ${sshBusy ? 'disabled' : ''}>${optionTags(options.sshHashes, draft['ssh-hash'])}</select>
          </div>
          <div class="field">
            <label for="ssh-days">Validity (days)</label>
            <input id="ssh-days" type="number" min="1" max="3650" step="1" required value="${esc(draft['ssh-days'])}" ${sshBusy ? 'disabled' : ''} />
          </div>
        </div>
        <div class="field">
          <label for="ssh-principals">Principals <em>comma separated</em></label>
          <input id="ssh-principals" type="text" required autocomplete="off" spellcheck="false" placeholder="alice, deploy" value="${esc(draft['ssh-principals'])}" ${sshBusy ? 'disabled' : ''} />
          <span class="field-hint">Usernames for a user certificate, or hostnames for a host certificate (for example <code>host.example.com</code>).</span>
        </div>
        <div class="field">
          <label for="ssh-key-id">Key ID <em>optional</em></label>
          <input id="ssh-key-id" type="text" maxlength="64" autocomplete="off" spellcheck="false" placeholder="e.g. alice-laptop-2026" value="${esc(draft['ssh-key-id'])}" ${sshBusy ? 'disabled' : ''} />
        </div>
        <div class="field">
          <label for="ssh-public-key">Existing public key <em>optional</em></label>
          <textarea id="ssh-public-key" class="mono" rows="3" spellcheck="false" placeholder="ssh-ed25519 AAAA… you@host" ${sshBusy ? 'disabled' : ''}>${esc(draft['ssh-public-key'])}</textarea>
          <span class="field-hint">Paste one OpenSSH public key line to certify it without sharing a private key. Leave blank to generate a new key pair under <code>data/pki/ssh/issued/</code>.</span>
        </div>
        <button class="btn btn-primary" type="submit" ${busy ? 'disabled' : ''}>
          ${sshBusy ? '<span class="btn-spinner"></span><span>Signing SSH certificate…</span>' : `${icon('certificate', 16)}<span>Issue SSH certificate</span>`}
        </button>
        <p class="cert-form-note">${icon('lock', 13)}<span>RSA-SHA2 signatures only — legacy SHA-1 <code>ssh-rsa</code> is not offered. Paste an existing public key or generate a fresh pair (Ed25519, ECDSA or RSA up to 4096).</span></p>
      </form>

      <form class="card cert-issue-card cert-form" id="tls-cert-form">
        <div class="card-head">
          <div class="card-title-group">
            <span class="card-icon">${icon('lock', 18)}</span>
            <div><h3>TLS / X.509 certificate</h3><p>Server, client or dual-use certificate; CA-signed or self-signed</p></div>
          </div>
          <span class="badge ${x509.exists ? 'green' : 'gold'}">${x509.exists ? 'CA ready' : 'CA created on first issue'}</span>
        </div>
        <div class="field">
          <label for="tls-label">Label <em>optional</em></label>
          <input id="tls-label" type="text" maxlength="64" autocomplete="off" placeholder="e.g. Local web server" value="${esc(draft['tls-label'])}" ${tlsBusy ? 'disabled' : ''} />
        </div>
        <div class="field">
          <label for="tls-cn">Common Name (CN)</label>
          <input id="tls-cn" type="text" required maxlength="64" autocomplete="off" spellcheck="false" placeholder="localhost" value="${esc(draft['tls-cn'])}" ${tlsBusy ? 'disabled' : ''} />
        </div>
        <div class="field">
          <label for="tls-sans">Subject Alternative Names <em>DNS names or IPs</em></label>
          <input id="tls-sans" type="text" required autocomplete="off" spellcheck="false" placeholder="localhost, 127.0.0.1, ::1" value="${esc(draft['tls-sans'])}" ${tlsBusy ? 'disabled' : ''} />
          <span class="field-hint">Comma or space separated. Wildcards like <code>*.example.test</code> are supported.</span>
        </div>
        <div class="cert-field-grid">
          <div class="field">
            <label for="tls-key-type">Key algorithm</label>
            <select id="tls-key-type" ${tlsBusy ? 'disabled' : ''}>${optionTags(options.tlsKeyTypes, draft['tls-key-type'])}</select>
          </div>
          <div class="field">
            <label for="tls-usage">Purpose</label>
            <select id="tls-usage" ${tlsBusy ? 'disabled' : ''}>${optionTags(options.tlsUsages, draft['tls-usage'])}</select>
          </div>
          <div class="field">
            <label for="tls-issuer">Signed by</label>
            <select id="tls-issuer" ${tlsBusy ? 'disabled' : ''}>
              <option value="ca" ${draft['tls-issuer'] === 'ca' ? 'selected' : ''}>Keyhold X.509 CA</option>
              <option value="self" ${draft['tls-issuer'] === 'self' ? 'selected' : ''}>Self-signed</option>
            </select>
          </div>
          <div class="field">
            <label for="tls-hash">Signature hash</label>
            <select id="tls-hash" ${tlsBusy ? 'disabled' : ''}>${optionTags(options.tlsHashes, draft['tls-hash'])}</select>
          </div>
        </div>
        <div class="field">
          <label for="tls-days">Validity (days)</label>
          <input id="tls-days" type="number" min="1" max="3650" step="1" required value="${esc(draft['tls-days'])}" ${tlsBusy ? 'disabled' : ''} />
        </div>
        <button class="btn btn-primary" type="submit" ${busy ? 'disabled' : ''}>
          ${tlsBusy ? '<span class="btn-spinner"></span><span>Signing TLS certificate…</span>' : `${icon('certificate', 16)}<span>Issue TLS certificate</span>`}
        </button>
        <p class="cert-form-note">${icon('lock', 13)}<span>SHA-2 and SHA-3 digests are supported; SHA-1 is not offered. A self-signed Ed25519 certificate always uses Ed25519's built-in hash.</span></p>
      </form>
    </div>

    <div class="cert-list-head">
      <div>
        <span class="kicker">${icon('certificate', 14)} Issued certificates</span>
        <h2>Signed and ready to use.</h2>
      </div>
      <span class="badge ${certificates.length ? 'gold' : 'neutral'}">${plural(certificates.length, 'certificate')}</span>
    </div>
    <div class="cert-list">
      ${issued || '<div class="card empty-state">No certificates issued yet. Create an SSH or TLS certificate above — downloads stay behind your security-key session.</div>'}
    </div>
  </section>`;
}

function auditStyle(type) {
  if (type === 'auth.failure' || type === 'key.failure') return { icon: 'alert', tone: 'red' };
  if (type === 'auth.register') return { icon: 'userPlus', tone: 'gold' };
  if (type === 'auth.login') return { icon: 'key', tone: 'green' };
  if (type === 'auth.logout') return { icon: 'logout', tone: '' };
  if (type === 'key.added') return { icon: 'plus', tone: 'blue' };
  if (type === 'key.removed') return { icon: 'trash', tone: 'red' };
  if (type === 'vault.updated') return { icon: 'note', tone: 'blue' };
  if (type === 'pki.ssh.issued' || type === 'pki.tls.issued') return { icon: 'certificate', tone: 'gold' };
  if (type === 'pki.ca') return { icon: 'shield', tone: 'blue' };
  if (type === 'pki.removed') return { icon: 'trash', tone: 'red' };
  return { icon: 'info', tone: '' };
}

function renderActivity() {
  const me = state.me;
  const audit = me.audit || [];
  const rows = audit
    .map((entry) => {
      const style = auditStyle(entry.type);
      const meta = Object.entries(entry.meta || {})
        .map(([key, value]) => `${key}: ${value}`)
        .join(' · ');
      return `<div class="activity-row">
        <span class="activity-icon ${style.tone}">${icon(style.icon, 17)}</span>
        <div class="activity-body">
          <strong>${esc(entry.message)}</strong>
          ${meta ? `<span>${esc(meta)}</span>` : ''}
        </div>
        <time datetime="${esc(entry.at)}" title="${esc(exactDate(entry.at))}">${esc(timeAgo(entry.at))}</time>
      </div>`;
    })
    .join('');

  return `<section class="page">
    <div class="page-head">
      <div>
        <span class="kicker">${icon('activity', 14)} Activity</span>
        <h1>Every touch, recorded.</h1>
        <p>Sign-ins, key changes and failed attempts are logged locally — a tidy record of who has been nice to this console. Newest first; the latest ${Math.min(80, audit.length)} of ${me.auditTotal} events are shown.</p>
      </div>
      <div class="page-head-actions">
        <button class="btn btn-ghost btn-small" type="button" data-action="tab" data-tab="overview">${icon('grid', 15)} Back to overview</button>
      </div>
    </div>
    <div class="card activity-card">
      ${rows || '<div class="empty-state">No activity has been recorded yet.</div>'}
    </div>
  </section>`;
}

function renderDashboard() {
  let content;
  if (state.tab === 'keys') content = renderKeys();
  else if (state.tab === 'certificates') content = renderCertificates();
  else if (state.tab === 'activity') content = renderActivity();
  else content = renderOverview();

  return `<div class="shell">
    ${renderTopbar()}
    <main class="main">${content}</main>
    ${renderFooter()}
  </div>`;
}

function renderLoadError() {
  return `<div class="shell">
    <header class="topbar">${brandHtml()}</header>
    <main class="main">
      <section class="boot">
        <div class="form-alert error" role="alert">${icon('alert', 16)}<span>${esc(state.loadError)}</span></div>
        <button class="btn btn-primary" type="button" data-action="reload">${icon('refresh', 16)}<span>Try again</span></button>
      </section>
    </main>
  </div>`;
}

function render() {
  const app = document.getElementById('app');
  if (!app) return;
  if (state.loadError) {
    app.innerHTML = renderLoadError();
    return;
  }
  if (!state.info) {
    app.innerHTML = '<div class="boot"><div class="boot-mark" aria-hidden="true"></div><p>Opening Keyhold…</p></div>';
    return;
  }
  app.innerHTML = state.me ? renderDashboard() : renderAuth();
  if (state.scrollTop) {
    state.scrollTop = false;
    window.scrollTo({ top: 0, behavior: 'auto' });
  }
}

// ---------------------------------------------------------------------------
// Note editor live sync (avoids re-rendering while typing)
// ---------------------------------------------------------------------------
function syncNoteUi() {
  const textarea = document.getElementById('note-input');
  if (!textarea || !state.me) return;
  const value = textarea.value;
  state.noteDraft = value;
  const serverNote = state.me.vault.note ?? '';
  const dirty = value !== serverNote;

  const count = document.getElementById('note-count');
  if (count) count.textContent = `${value.length} / 4000`;

  const saved = document.getElementById('note-saved');
  if (saved) {
    if (dirty) {
      saved.className = 'unsaved';
      saved.textContent = 'Unsaved changes';
    } else if (state.me.vault.updatedAt) {
      saved.className = 'saved';
      saved.innerHTML = `${icon('check', 13)}Saved ${esc(timeAgo(state.me.vault.updatedAt))}`;
    } else {
      saved.className = '';
      saved.textContent = 'Not saved yet';
    }
  }

  const discard = document.getElementById('note-discard');
  if (discard) discard.hidden = !dirty;
}

// ---------------------------------------------------------------------------
// Auth actions
// ---------------------------------------------------------------------------
function webauthnAvailable() {
  return browserSupportsWebAuthn() && window.isSecureContext;
}

async function registerFirst(values) {
  const username = values.username.trim();
  const displayName = values.displayName.trim();
  state.authError = null;
  state.authNotice = null;

  if (!webauthnAvailable()) {
    state.authError = 'This browser cannot use WebAuthn on this page. Open the exact HTTPS URL printed by the server.';
    render();
    return;
  }
  if (!username) {
    state.authError = 'Choose a username first.';
    render();
    return;
  }

  state.busy = 'register';
  render();
  try {
    const { flowId, options } = await api('/api/auth/register/options', {
      method: 'POST',
      body: { username, displayName },
    });
    const response = await startRegistration({ optionsJSON: options });
    await api('/api/auth/register/verify', {
      method: 'POST',
      body: { flowId, response },
    });

    state.busy = null;
    state.authDraft = { username: '', displayName: '' };
    state.tab = 'overview';
    state.noteDraft = null;
    await refreshMe();
    state.scrollTop = true;
    toast('Security key registered. Welcome to Keyhold.', 'success');
  } catch (error) {
    state.busy = null;
    if (error?.status === 409) state.info.firstRun = false;
    state.authError = friendlyError(error);
  }
  render();
}

async function login(values) {
  const username = values.username.trim();
  state.authError = null;
  state.authNotice = null;

  if (!webauthnAvailable()) {
    state.authError = 'This browser cannot use WebAuthn on this page. Open the exact HTTPS URL printed by the server.';
    render();
    return;
  }

  state.busy = 'login';
  render();
  try {
    const { flowId, options } = await api('/api/auth/login/options', {
      method: 'POST',
      body: { username },
    });
    const response = await startAuthentication({ optionsJSON: options });
    await api('/api/auth/login/verify', {
      method: 'POST',
      body: { flowId, response },
    });

    state.busy = null;
    state.tab = 'overview';
    state.noteDraft = null;
    state.keyError = null;
    state.keyNotice = null;
    state.confirmRemoveId = null;
    state.noteDraft = null;
    state.certDraft = { ...CERT_DEFAULTS };
    state.pkiError = null;
    state.pkiNotice = null;
    state.confirmRemoveCertId = null;
    await refreshMe();
    state.scrollTop = true;
    toast('Signed in with your security key.', 'success');
  } catch (error) {
    state.busy = null;
    state.authError = friendlyError(error);
  }
  render();
}

async function logout() {
  if (state.busy) return;
  state.busy = 'logout';
  render();
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch {
    // Even if the session already expired, clear the local view.
  }
  state.busy = null;
  state.me = null;
  state.tab = 'overview';
  state.noteDraft = null;
  state.keyDraft = { label: '' };
  state.keyError = null;
  state.keyNotice = null;
  state.confirmRemoveId = null;
  state.certDraft = { ...CERT_DEFAULTS };
  state.pkiError = null;
  state.pkiNotice = null;
  state.confirmRemoveCertId = null;
  state.authDraft = { username: '', displayName: '' };
  state.authError = null;
  state.authNotice = null;
  state.scrollTop = true;
  render();
  toast('Signed out. Your security key is needed to return.', 'success');
}

// ---------------------------------------------------------------------------
// Dashboard actions
// ---------------------------------------------------------------------------
async function refreshSystem() {
  if (state.busy) return;
  state.busy = 'refresh';
  render();
  try {
    await refreshMe(true);
    toast('Hardware probe refreshed.', 'success');
  } catch (error) {
    if (!sessionExpired(error)) toast(friendlyError(error), 'error');
  }
  state.busy = null;
  render();
}

async function saveNote() {
  if (state.busy) return;
  const textarea = document.getElementById('note-input');
  if (!textarea) return;
  const note = textarea.value;
  state.noteDraft = note;
  state.busy = 'vault';
  render();

  let changed = false;
  let errorMessage = null;
  try {
    const result = await api('/api/vault', { method: 'PUT', body: { note } });
    changed = Boolean(result.changed);
    state.noteDraft = null;
    state.me.vault = { note, updatedAt: result.updatedAt };
    await refreshMe();
  } catch (error) {
    if (sessionExpired(error)) return;
    errorMessage = friendlyError(error);
  }

  state.busy = null;
  if (errorMessage) {
    toast(errorMessage, 'error');
  } else {
    toast(changed ? 'Protected note saved.' : 'No changes to save.', changed ? 'success' : 'error');
  }
  render();
}

async function addKey() {
  if (state.busy) return;
  const input = document.getElementById('key-label');
  const label = (input ? input.value : state.keyDraft.label).trim();
  state.keyDraft.label = input ? input.value : state.keyDraft.label;
  state.keyError = null;
  state.keyNotice = null;

  if (!webauthnAvailable()) {
    state.keyError = 'This browser cannot use WebAuthn on this page. Open the exact HTTPS URL printed by the server.';
    render();
    return;
  }

  state.busy = 'add-key';
  render();

  let errorMessage = null;
  try {
    const { flowId, options } = await api('/api/keys/options', {
      method: 'POST',
      body: { label },
    });
    const response = await startRegistration({ optionsJSON: options });
    await api('/api/keys/verify', {
      method: 'POST',
      body: { flowId, response },
    });
    state.keyDraft.label = '';
    state.keyNotice = 'Additional security key registered.';
    await refreshMe();
  } catch (error) {
    if (sessionExpired(error)) return;
    errorMessage = friendlyError(error);
  }

  state.busy = null;
  if (errorMessage) {
    state.keyError = errorMessage;
  } else {
    toast('Spare security key registered.', 'success');
  }
  render();
}

async function removeKey(id) {
  if (state.busy || !id) return;
  state.busy = 'revoke';
  state.keyError = null;
  state.keyNotice = null;
  render();

  let errorMessage = null;
  try {
    await api(`/api/keys/${encodeURIComponent(id)}`, { method: 'DELETE' });
    state.confirmRemoveId = null;
    await refreshMe();
  } catch (error) {
    if (sessionExpired(error)) return;
    errorMessage = friendlyError(error);
    state.confirmRemoveId = null;
  }

  state.busy = null;
  if (errorMessage) {
    state.keyError = errorMessage;
  } else {
    toast('Security key removed.', 'success');
  }
  render();
}

// ---------------------------------------------------------------------------
// Local PKI actions
// ---------------------------------------------------------------------------
function syncCertDraft(form) {
  if (!form) return;
  for (const element of form.querySelectorAll('input[id], select[id], textarea[id]')) {
    if (Object.hasOwn(CERT_DEFAULTS, element.id)) {
      state.certDraft[element.id] = element.value;
    }
  }
}

async function issueSshCert() {
  if (state.busy) return;
  state.pkiError = null;
  state.pkiNotice = null;
  const draft = state.certDraft;
  const payload = {
    label: draft['ssh-label'],
    certType: draft['ssh-cert-type'],
    keyType: draft['ssh-key-type'],
    publicKey: draft['ssh-public-key'],
    principals: draft['ssh-principals'],
    keyId: draft['ssh-key-id'],
    hash: draft['ssh-hash'],
    days: draft['ssh-days'],
  };

  state.busy = 'issue-ssh';
  render();

  let issued = null;
  let errorMessage = null;
  try {
    const result = await api('/api/pki/issue/ssh', { method: 'POST', body: payload });
    issued = result.certificate;
    for (const key of Object.keys(CERT_DEFAULTS)) {
      if (key.startsWith('ssh-')) state.certDraft[key] = CERT_DEFAULTS[key];
    }
    state.pkiNotice = `Issued SSH ${issued.certType} certificate “${issued.label}” · ${issued.hashLabel}.`;
    await refreshMe();
  } catch (error) {
    if (sessionExpired(error)) return;
    errorMessage = friendlyError(error);
  }

  state.busy = null;
  if (errorMessage) {
    state.pkiError = errorMessage;
  } else {
    toast(`SSH certificate issued · ${issued.hashLabel}`, 'success');
  }
  render();
}

async function issueTlsCert() {
  if (state.busy) return;
  state.pkiError = null;
  state.pkiNotice = null;
  const draft = state.certDraft;
  const payload = {
    label: draft['tls-label'],
    commonName: draft['tls-cn'],
    sans: draft['tls-sans'],
    keyType: draft['tls-key-type'],
    usage: draft['tls-usage'],
    issuer: draft['tls-issuer'],
    hash: draft['tls-hash'],
    days: draft['tls-days'],
  };

  state.busy = 'issue-tls';
  render();

  let issued = null;
  let errorMessage = null;
  try {
    const result = await api('/api/pki/issue/tls', { method: 'POST', body: payload });
    issued = result.certificate;
    for (const key of Object.keys(CERT_DEFAULTS)) {
      if (key.startsWith('tls-')) state.certDraft[key] = CERT_DEFAULTS[key];
    }
    state.pkiNotice = `Issued TLS certificate “${issued.label}” · ${issued.keyAlgorithm} · ${issued.hashLabel}.`;
    await refreshMe();
  } catch (error) {
    if (sessionExpired(error)) return;
    errorMessage = friendlyError(error);
  }

  state.busy = null;
  if (errorMessage) {
    state.pkiError = errorMessage;
  } else {
    toast(`TLS certificate issued · ${issued.hashLabel}`, 'success');
  }
  render();
}

async function removeCertificate(id) {
  if (state.busy || !id) return;
  state.busy = 'pki-remove';
  state.pkiError = null;
  state.pkiNotice = null;
  render();

  let errorMessage = null;
  try {
    await api(`/api/pki/certificates/${encodeURIComponent(id)}`, { method: 'DELETE' });
    state.confirmRemoveCertId = null;
    await refreshMe();
  } catch (error) {
    if (sessionExpired(error)) return;
    errorMessage = friendlyError(error);
    state.confirmRemoveCertId = null;
  }

  state.busy = null;
  if (errorMessage) {
    state.pkiError = errorMessage;
  } else {
    toast('Certificate removed.', 'success');
  }
  render();
}

// ---------------------------------------------------------------------------
// Event wiring (delegated so full re-renders stay cheap)
// ---------------------------------------------------------------------------
async function handleClick(event) {
  const target = event.target.closest('[data-action]');
  if (!target || target.disabled) return;
  const action = target.dataset.action;

  switch (action) {
    case 'home': {
      if (state.me && state.tab !== 'overview' && !state.busy) {
        state.tab = 'overview';
        state.confirmRemoveId = null;
        state.scrollTop = true;
        render();
      } else if (!state.me) {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
      break;
    }
    case 'tab': {
      const tab = target.dataset.tab;
      if (!state.me || state.busy || !TABS.some((item) => item.id === tab)) return;
      if (tab !== state.tab) {
        state.tab = tab;
        state.keyError = null;
        state.keyNotice = null;
        state.confirmRemoveId = null;
        state.pkiError = null;
        state.pkiNotice = null;
        state.confirmRemoveCertId = null;
        state.scrollTop = true;
        render();
      }
      break;
    }
    case 'logout':
      await logout();
      break;
    case 'refresh':
      await refreshSystem();
      break;
    case 'copy-fp': {
      const value = target.dataset.value || '';
      if (!value) return;
      try {
        await navigator.clipboard.writeText(value);
        toast('Certificate fingerprint copied.', 'success');
      } catch {
        toast('Could not copy automatically. Select the fingerprint text instead.', 'error');
      }
      break;
    }
    case 'save-note':
      await saveNote();
      break;
    case 'reset-note':
      if (state.busy) return;
      state.noteDraft = null;
      render();
      break;
    case 'ask-remove': {
      if (state.busy) return;
      const id = target.dataset.id;
      if (!id) return;
      state.confirmRemoveId = id;
      state.keyError = null;
      state.keyNotice = null;
      render();
      break;
    }
    case 'cancel-remove':
      if (state.busy) return;
      state.confirmRemoveId = null;
      render();
      break;
    case 'confirm-remove':
      await removeKey(target.dataset.id);
      break;
    case 'add-key':
      await addKey();
      break;
    case 'focus-add': {
      const input = document.getElementById('key-label');
      if (input) {
        input.scrollIntoView({ block: 'center', behavior: 'smooth' });
        input.focus({ preventScroll: true });
      }
      break;
    }
    case 'focus-cert': {
      const form = document.getElementById(target.dataset.target || '');
      if (form) {
        form.scrollIntoView({ block: 'start', behavior: 'smooth' });
        const field = form.querySelector('input, select, textarea');
        if (field) field.focus({ preventScroll: true });
      }
      break;
    }
    case 'ask-remove-cert': {
      if (state.busy) return;
      const id = target.dataset.id;
      if (!id) return;
      state.confirmRemoveCertId = id;
      state.pkiError = null;
      state.pkiNotice = null;
      render();
      break;
    }
    case 'cancel-remove-cert':
      if (state.busy) return;
      state.confirmRemoveCertId = null;
      render();
      break;
    case 'confirm-remove-cert':
      await removeCertificate(target.dataset.id);
      break;
    case 'reload':
      window.location.reload();
      break;
    default:
      break;
  }
}

function handleInput(event) {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  if (target.closest('.cert-form') && Object.hasOwn(CERT_DEFAULTS, target.id)) {
    state.certDraft[target.id] = target.value;
    return;
  }
  switch (target.id) {
    case 'username':
      state.authDraft.username = target.value;
      break;
    case 'display-name':
      state.authDraft.displayName = target.value;
      break;
    case 'key-label':
      state.keyDraft.label = target.value;
      break;
    case 'note-input':
      syncNoteUi();
      break;
    default:
      break;
  }
}

async function handleSubmit(event) {
  const form = event.target.closest('form');
  if (!form) return;

  if (form.id === 'ssh-cert-form') {
    event.preventDefault();
    if (state.busy) return;
    syncCertDraft(form);
    await issueSshCert();
    return;
  }
  if (form.id === 'tls-cert-form') {
    event.preventDefault();
    if (state.busy) return;
    syncCertDraft(form);
    await issueTlsCert();
    return;
  }
  if (form.id !== 'auth-form') return;

  event.preventDefault();
  if (state.busy || state.me) return;

  const formData = new FormData(form);
  const values = {
    username: String(formData.get('username') || ''),
    displayName: String(formData.get('display-name') || ''),
  };
  state.authDraft = { ...state.authDraft, ...values };

  if (state.info.firstRun) await registerFirst(values);
  else await login(values);
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
async function boot() {
  const app = document.getElementById('app');
  app.addEventListener('click', handleClick);
  app.addEventListener('input', handleInput);
  app.addEventListener('change', handleInput);
  app.addEventListener('submit', handleSubmit);

  try {
    const [info, meResponse] = await Promise.all([
      api('/api/info'),
      fetch('/api/me', { credentials: 'same-origin', headers: { Accept: 'application/json' } }),
    ]);
    state.info = info;
    if (meResponse.ok) {
      const me = await meResponse.json();
      if (me?.authenticated) {
        state.me = me;
        syncInfoFromMe();
      }
    } else {
      throw new Error(`The server answered unexpectedly (${meResponse.status}).`);
    }
  } catch (error) {
    state.loadError = `Could not load Keyhold. ${friendlyError(error)}`;
  }
  render();
}

boot();
