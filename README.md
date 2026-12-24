# Keyhold · Christmas Edition 🎄

A festive, local-first HTTPS console that opens only for a **FIDO2 security key** you physically hold.

Keyhold does three security-key jobs:

1. **Sign-in** — your YubiKey (or any FIDO2/WebAuthn key) signs a one-time challenge in the browser. There are no passwords.
2. **HTTPS certificate** — setup first checks whether the connected YubiKey can sign X.509 certificates with **PIV**, and falls back to **mkcert** when it cannot. The app shows which one issued the live certificate.
3. **Certificate workshop** — the **Certificates** tab issues local **SSH user/host certificates** and **TLS/X.509 certificates** with selectable key algorithms and signature hashes. Two local software CAs (ECDSA P-384 for X.509, RSA 4096 for SSH) live under `data/pki/`; the security key guards access to them. The **Security keys** tab shows a read-only inventory of the connected hardware plus the model behind each registered credential.

The console is wrapped in a Christmas theme: midnight-pine and cranberry colours, a serif holiday headline, twinkling string lights, drifting snow, and a local-only bauble favicon. All decoration is CSS/SVG — there are no external fonts, images or trackers, and `prefers-reduced-motion` turns the animations off. Under the tinsel it is the same small operations console: live TLS/hardware probes, security-key management (add a spare, remove one safely), a local certificate workshop, an audit trail, and a protected note.

## What happened on this machine

The setup was run against the connected key and this is the actual recorded result:

| Check | Result |
| --- | --- |
| Connected key | **YubiKey Security Key C NFC**, firmware **5.8.0** |
| Applications | FIDO2 + CCID only — **PIV, OATH and OpenPGP are not available** |
| PIV certificate signing | **Unavailable** — this model cannot sign X.509 certificates |
| Fallback | **mkcert** issued `certs/server.crt` for `localhost`, `127.0.0.1`, `::1` |
| Local trust | mkcert local CA installed via `mkcert -install` (system trust + Firefox/Chromium NSS) |
| Key's role | Protects **sign-in** through WebAuthn (touch or PIN) |
| Certificates tab | Signs SSH/TLS certificates with **local software CAs** under `data/pki/` — this key has no PIV application |

The FIDO2-only limitation is expected for the YubiKey **Security Key** series. A YubiKey 5 series key adds PIV and could sign certificates, but Keyhold deliberately never writes to PIV slots automatically (see [HTTPS provisioning](#https-provisioning)). Because this key cannot sign certificates itself, the **Certificates** tab uses local software CAs ([Local PKI](#local-pki-ssh--tls-certificates)).

## Quick start

```bash
cd keyhold
./setup.sh     # first-time setup: checks tools, installs deps, probes key, provisions HTTPS
./start.sh     # starts the console (provisions HTTPS automatically if needed)
```

Open **https://localhost:3443**.

If the executable bit was lost (for example after copying the folder manually):

```bash
chmod +x setup.sh start.sh
```

### What the scripts do

| Script | What it does |
| --- | --- |
| `./setup.sh` | Checks Node.js 22+, npm, mkcert and optional ykman; installs dependencies with `npm ci` when missing/outdated; probes the YubiKey read-only; reuses a valid HTTPS certificate or provisions one via **mkcert**; warns if git is tracking certs, keys, data or env files. Safe to re-run. |
| `./setup.sh --force` | Same, but reissues the TLS certificate (re-runs `mkcert -install`). |
| `./start.sh` | Bootstraps with `./setup.sh` if dependencies are missing, then runs `npm start` (certificate reused or provisioned, then HTTPS server). `Ctrl+C` stops it. |
| `./setup.sh --help` · `./start.sh --help` | Usage notes. |

Both scripts work from any directory and respect environment variables such as `PORT=8443 ./start.sh` (see [Configuration](#configuration)).

On first launch:

1. Choose a username and optional display name.
2. Click **Create account & register key**.
3. Touch the security key (and enter its FIDO2 PIN if it asks for one).

The physical YubiKey was not touched during automated verification; **the test suite uses a virtual authenticator** (see [Testing](#testing)).

### npm equivalents

The shell scripts wrap the npm commands, so both paths work:

```bash
npm install
npm run setup:https          # add -- --force to reissue the certificate
npm start                    # = setup-https + node server.mjs
npm run dev                  # same, with Node --watch
npm run test:e2e             # full browser suite on port 3444
```

Useful commands:

| Command | Purpose |
| --- | --- |
| `npm run setup:https` | Probe the YubiKey, reuse or provision the certificate |
| `npm run setup:https -- --force` | Reissue the certificate |
| `npm run test:e2e` | Run the full browser test suite on port 3444 |
| `curl https://localhost:3443/api/health` | Check that the server is up and TLS works |
| `ykman info` · `ykman fido info` | Inspect the connected key |

### Reset

Account data lives in `data/store.json`; certificates live in `certs/`; local CA keys and issued SSH/TLS bundles live in `data/pki/`.

```bash
rm -f data/store.json
rm -rf data/pki
./start.sh
```

If you remove the store, the next launch is a fresh first-run setup. **Losing every registered key with no spare means losing access** — there is no password recovery by design; delete `data/store.json` to start over.

To rotate only the software certificate authorities, remove issued certificates in the **Certificates** tab, stop the server, delete `data/pki/`, and start again. New CAs are generated on the next issuance, so previously downloaded certificates will no longer chain to the new CA.

To replace the TLS certificate as well:

```bash
./setup.sh --force
```

`mkcert -install` changed your machine's trust stores when the certificate was issued. If you want to remove that local CA trust and do not use mkcert elsewhere, run `mkcert -uninstall`. The mkcert CA private key lives outside this project at `~/.local/share/mkcert/rootCA-key.pem`; keep it private.

## Features

- **Passwordless sign-in** using FIDO2 / WebAuthn, verified server-side with `@simplewebauthn/server`.
- **Works with or without a username** — the primary registration creates a discoverable credential, so you can leave the username blank and let the key identify itself.
- **Multiple keys** — register up to 10 spares; the last remaining key cannot be removed.
- **Certificate workshop** — issue OpenSSH **user/host certificates** (generated Ed25519/ECDSA/RSA key pairs or a pasted public key; RSA-SHA2-256/512 signatures) and **TLS/X.509 certificates** (server/client/dual-use; ECDSA P-256/384/521, Ed25519 or RSA 2048/3072/4096; CA-signed or self-signed; SHA-2 and SHA-3 digests). See [Local PKI](#local-pki-ssh--tls-certificates).
- **Local software CAs** — ECDSA P-384 X.509 CA and RSA 4096 SSH CA generated under `data/pki/` with `0600` private keys. Only public CA material and certificate downloads are offered, and every download is behind the authenticated session.
- **Live certificate panel** — issuer, leaf subject, SANs, key type, SHA-256 fingerprint, days remaining and source (`mkcert local CA`, `YubiKey PIV CA` or imported).
- **Security-key inventory** — read-only `ykman` probe showing model, firmware, serial (when exposed), form factor, AAGUID with known-model lookup, USB/NFC transports, FIDO2 PIN attempts, minimum PIN length, Always Require UV, remaining credential slots, and read-only PIV slot certificates when the key has PIV. It never configures the key.
- **Registered key details** — label, transports, device-bound/synced state, backup state, signature counter, AAGUID, mapped model, credential ID and last-used time for each credential.
- **Protected note** — returned only to an authenticated session; edits are audited.
- **Audit trail** — registration, sign-ins, failures, key additions/removals, CA creation, certificate issuance/removal, note changes and sign-outs.
- **Christmas edition UI** — festive copy, snow layers, string lights, bauble icons and favicon; all local assets, no external requests, CSP-compatible, and motion is reduced under `prefers-reduced-motion`.
- **Hardened defaults** — strict CSP, `X-Content-Type-Options`, frame denial, no-referrer, strict same-origin CSRF checks, no-store on API responses. HSTS is opt-in (`HSTS_MAX_AGE`) so Keyhold does not pin all of `localhost` to HTTPS and break your other dev servers.
- **No external assets** — fonts, CSS, JS and icons are all local; CSP is `default-src 'self'`.

## Architecture

```text
keyhold/
├── setup.sh                    one-command setup (checks, deps, key probe, HTTPS)
├── start.sh                    one-command start (bootstraps if needed, then npm start)
├── server.mjs                  Express + Node https server, WebAuthn, API, TLS
├── scripts/
│   └── setup-https.mjs         PIV probe → mkcert fallback / cert import
├── lib/
│   ├── config.mjs              env-driven paths, port, RP ID, origin
│   ├── yubikey.mjs             read-only ykman probes (hardware inventory)
│   ├── tls-info.mjs            reads the live leaf certificate + cert-meta.json
│   ├── pki.mjs                 local software CAs, OpenSSL/ssh-keygen issuance
│   └── store.mjs               atomic JSON persistence, sessions, audit
├── public/
│   ├── index.html              shell + local snow layers/string lights
│   ├── styles.css              Christmas edition theme (pine, berry, holly, gold)
│   ├── app.js                  vanilla ES modules, no build step
│   └── favicon.svg             local bauble favicon
├── test/
│   └── e2e.mjs                 Playwright + CDP virtual authenticator
├── docs/
│   └── PUSHING_TO_GIT.md       safe git workflow and secret checklist
├── LICENSE                     MIT license
├── certs/                      generated, gitignored (private key, cert, metadata)
└── data/                       generated, gitignored (account, sessions, note,
                                audit, and local PKI in data/pki/)
```

Runtime: Node.js 22+ (tested on Node 24), `mkcert`, `ykman` (optional but enables hardware detection), `openssl` and `ssh-keygen` for the certificate workshop, and Chromium/Firefox on the client.

The frontend imports `@simplewebauthn/browser` from `/vendor/simplewebauthn/`, served directly from `node_modules`; there is no bundler and no frontend build step.

## HTTPS provisioning

`./setup.sh` runs `node scripts/setup-https.mjs`, which follows this order:

1. **Imported certificate (optional)** — if `IMPORT_CERT_PATH` and `IMPORT_KEY_PATH` are both set, the pair is validated (matching key, current dates, covers `localhost`), copied into `certs/`, and recorded in `certs/cert-meta.json`. Use `IMPORT_SOURCE=yubikey-piv` to label it as issued by a YubiKey PIV CA.
2. **Existing certificate** — unless `--force` was passed, a still-valid certificate in `certs/` is reused instead of issuing a new one.
3. **YubiKey PIV probe** — `ykman info`, `ykman fido info` and `ykman piv info` are called read-only.
   - No key, missing `ykman`, or no PIV application → reports the exact reason and falls through to mkcert.
   - PIV available → still does **not** overwrite PIV slots, because slots such as `9a`/`9c` commonly hold existing keys/certificates. It reports the reason and falls through to mkcert unless you supplied an imported certificate.
4. **mkcert fallback** — runs `mkcert -install`, issues a leaf certificate for `HTTPS_HOSTS` (default `localhost,127.0.0.1,::1`) and stores the CA subject/fingerprint in `certs/cert-meta.json`.

Example: use a certificate you signed yourself with a PIV key:

```bash
IMPORT_CERT_PATH=~/certs/keyhold.crt \
IMPORT_KEY_PATH=~/certs/keyhold.key \
IMPORT_SOURCE=yubikey-piv \
./setup.sh
```

The imported TLS key still has to be readable as a PEM file by Node's HTTPS server; Keyhold does not terminate TLS with a PKCS#11-backed key on the YubiKey itself. For the FIDO2-only Security Key in this workspace that distinction does not matter — the card has no PIV application at all.

### Why the app still says "mkcert" even though the YubiKey is connected

Because a YubiKey **Security Key C NFC** has FIDO2/WebAuthn but no PIV application. X.509 certificate signing requires PIV (or another certificate-capable app); WebAuthn assertions cannot sign certificates. The TLS certificate is therefore issued by mkcert, while the YubiKey remains the sole factor protecting sign-in and the protected note.

## Local PKI: SSH & TLS certificates

The **Certificates** tab is a small local certificate-authority workshop. It is separate from the HTTPS certificate that serves Keyhold itself (`certs/`, provisioned by `scripts/setup-https.mjs`).

### Authorities

| Authority | Key | Storage | Notes |
| --- | --- | --- | --- |
| X.509 CA | ECDSA P-384, self-signed, valid 10 years, SHA-384 | `data/pki/x509/ca.key` (`0600`), `data/pki/x509/ca.crt` | Created on the first CA-signed TLS issuance |
| SSH CA | RSA 4096 | `data/pki/ssh/ca` (`0600`), `data/pki/ssh/ca.pub` (`0644`) | Created on the first SSH issuance; signs with `rsa-sha2-512` or `rsa-sha2-256` |

Both authorities are **software keys on this machine**, not hardware-backed keys. On the YubiKey Security Key C NFC there is no PIV application, so the key itself cannot sign X.509 or SSH certificates; it protects the console and all certificate endpoints through WebAuthn. Issued bundles and the catalog entry are stored under `data/pki/` and `data/store.json` (both gitignored).

### Supported options

**SSH certificates** (`POST /api/pki/issue/ssh`)

| Option | Choices |
| --- | --- |
| Certificate type | `user` (default) or `host` (`-h`) |
| Subject key | Generate a new pair: `ed25519`, `ecdsa-256`, `ecdsa-384`, `ecdsa-521`, `rsa-3072`, `rsa-4096`; or paste one OpenSSH public key line (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) |
| Signature hash | `sha512` → `rsa-sha2-512` (default) or `sha256` → `rsa-sha2-256` |
| Fields | Label, principals (comma separated), optional key ID, validity 1–3650 days, random 63-bit serial |
| Output files | `subject-cert.pub` (certificate), `subject.pub`, and `subject` (private key, only when Keyhold generated the pair) |

**TLS / X.509 certificates** (`POST /api/pki/issue/tls`)

| Option | Choices |
| --- | --- |
| Leaf key | `ec-p256`, `ec-p384`, `ec-p521`, `ed25519`, `rsa-2048`, `rsa-3072`, `rsa-4096` |
| Purpose | `server` (`serverAuth`), `client` (`clientAuth`) or `both` |
| Signed by | Keyhold X.509 CA (default, includes `chain.pem`) or self-signed |
| Signature hash | `sha256` (default), `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512` |
| Fields | Label, Common Name, comma/space-separated DNS names or IP addresses, validity 1–3650 days, random 128-bit positive serial |
| Output files | `cert.pem`, `key.pem`, and `chain.pem` for CA-signed certificates |

**Not offered:** SHA-1 digests. OpenSSL 4 rejects SHA-1 for these signatures (`invalid digest`), and SSH's legacy `ssh-rsa` (SHA-1) scheme is refused the same way. A self-signed Ed25519 certificate always signs with Ed25519's built-in hash regardless of the selected digest option; the UI labels it `Ed25519 (built-in)`.

### Handling and downloads

- **Catalog metadata only in JSON:** `/api/me` returns CA subjects/fingerprints and certificate metadata with file names and sizes, never PEM contents or private keys.
- **Authenticated downloads:** every file is fetched through `GET /api/pki/certificates/:id/download/:file` or `GET /api/pki/ca/:authority/download` with a valid session cookie; unauthenticated requests get `401`.
- **Private key handling:** generated private keys (`key.pem`, SSH `subject`, CA keys) are written with mode `0600` in `0700` directories. Generated bundles include the private key in downloads; imported SSH public keys produce public-only bundles. Store downloads with `0600` permissions and delete local copies you no longer need.
- **Removal:** deleting a certificate in the UI asks for confirmation, removes the catalog entry and deletes its directory under `data/pki/.../issued/<id>/`. Deleting a certificate cannot revoke it at clients or servers that already trust it.
- **Auditing:** CA creation, issuance and removal are recorded in the Activity log.
- **Trusting the CAs:**
  - X.509: download `keyhold-x509-ca.crt` from the X.509 CA card and install it only in the trust store of machines that should trust issued certificates.
  - SSH user certificates: add the CA public key (`keyhold-ssh-ca.pub`) to `TrustedUserCAKeys` on servers, and configure principals matching the certificate.
  - SSH host certificates: add `@cert-authority <host-pattern> <ca-public-key>` to clients' `known_hosts`.

### Limitations

- The CAs are local software keys, **not hardware-backed**. Anyone with read access to `data/pki/` and `data/store.json` can issue certificates, so protect your OS account and never commit `data/`.
- Keyhold does not request or store your YubiKey FIDO2 PIN. Listing individual resident credentials stored on a key would require that PIN, so the Security keys tab only reports the remaining credential slot count from `ykman fido info`.
- PIV slot certificates are shown read-only when a connected key exposes PIV; Keyhold never imports, deletes or generates PIV keys automatically.

## Security notes

- **WebAuthn is verified server-side** (`@simplewebauthn/server`): origin, RP ID, challenge, signature and credential counter. Supported algorithms are ES256 and RS256.
- **Challenges** are random, single-use and expire after 5 minutes. Pending ceremonies live in memory only.
- **Sessions** are 256-bit random tokens. Only their SHA-256 hashes are stored. The cookie is `__Host-keyhold_session` with `HttpOnly; Secure; SameSite=Strict; Path=/` and a 7-day lifetime.
- **CSRF**: state-changing API calls reject a mismatched `Origin` and any `Sec-Fetch-Site: cross-site` request. Cookies are also `SameSite=Strict`.
- **Origin binding**: the default origin is `https://localhost:3443` with RP ID `localhost`. Accessing via `127.0.0.1` will fail WebAuthn because the RP ID/origin would not match. Open the exact `APP_ORIGIN` printed at startup.
- **HSTS is off by default**: sending `Strict-Transport-Security` for `localhost` would also force HTTPS for every other local dev server on any port. Set `HSTS_MAX_AGE=31536000` if you want it.
- **Data at rest**: `data/store.json` is written atomically with mode `0600`. Credentials, session hashes, audit entries, the vault note and the PKI catalog are stored there. **The note is not encrypted at rest** — it is only gated by WebAuthn at the API layer; anyone with your OS account/file access can read the JSON. Don't store high-value secrets in it.
- **Local PKI private keys**: `data/pki/` holds the software CA private keys and issued leaf private keys (mode `0600` in `0700` directories), also **not encrypted at rest**. File-system access to this directory is equivalent to CA access: anyone who has it can sign certificates. Keep `data/` local, back it up only encrypted, and rotate the CAs if it leaks (see [Reset](#reset)).
- **No key recovery**: there is no password fallback. Register a spare key while you still have access.
- **Machine-local secrets**: `certs/` and `data/` are gitignored and must stay local. See [Pushing to Git safely](#pushing-to-git-safely).
- **Network exposure**: the server binds `127.0.0.1` by default. If you change `HOST`/`PORT` or expose it on a LAN, also change `APP_ORIGIN`/`RP_ID`, issue a certificate covering that hostname (`HTTPS_HOSTS`) and trust the CA on every client. Treat it as development/localhost tooling, not a multi-tenant production service.
- **User verification** is requested as `preferred`: a key with a PIN may ask for it, a key without one only needs a touch. The server accepts the assertion if the browser completes the WebAuthn ceremony.
- **Read-only hardware probes**: Keyhold never runs key generation, PIN changes, resets, PIV writes or credential listing that requires a PIN. It reads `ykman info`, `ykman fido info` and, only when PIV is available, exports public certificates from slots 9a–9e. `mkcert -install` is the only command that changes machine trust, and only while issuing/reissuing the live HTTPS certificate; issued local-PKI certificates are never auto-installed into trust stores.

## Pushing to Git safely

Detailed workflow, pre-push checks and recovery steps live in **[docs/PUSHING_TO_GIT.md](docs/PUSHING_TO_GIT.md)**. The short version:

- `.gitignore` excludes `certs/` (TLS private key, certificate, metadata), `data/` (account, credentials, session hashes, audit log, plaintext note and local PKI keys/certificates in `data/pki/`), `.env*`, `*.key`/`*.pem`/`*.crt`, `node_modules/`, logs and test scratch files.
- Running `./setup.sh` inside a git repository checks `git ls-files` and warns if any sensitive-looking paths are tracked.
- Before your first push:

```bash
cd keyhold
./setup.sh
git init -b main
git add .
git status --short          # should show only source, docs, scripts and config
git ls-files | grep -E '(^|/)(certs|data|node_modules)/|(^|/)\.env($|\.)|\.(key|pem|crt|p12|pfx|jks)$' || echo "Clean: no sensitive paths tracked"
git commit -m "Initial commit: Keyhold Christmas edition"
git remote add origin git@github.com:<your-user>/keyhold.git
git push -u origin main
```

Never use `git add -f` on ignored paths, and never copy `~/.local/share/mkcert/rootCA-key.pem` into the repository. Clones start with no account: run `./setup.sh` and `./start.sh` there to generate their own certificate and register a key.

## Configuration

All settings are environment variables read at startup (and by `setup.sh` / `setup:https` where relevant):

| Variable | Default | Notes |
| --- | --- | --- |
| `PORT` | `3443` | HTTPS port |
| `HOST` | `127.0.0.1` | Bind address |
| `RP_ID` | `localhost` | WebAuthn relying party ID; must match the hostname in the browser |
| `APP_ORIGIN` | `https://<RP_ID>:<PORT>` | Expected browser origin; 443 defaults to no port |
| `HTTPS_HOSTS` | `localhost,127.0.0.1,::1` | Comma-separated SANs passed to mkcert |
| `CERT_DIR` | `./certs` | Certificate + metadata directory |
| `DATA_DIR` | `./data` | Store directory |
| `HSTS_MAX_AGE` | `0` (off) | Optional HSTS max-age in seconds; leave off for localhost-only use |
| `IMPORT_CERT_PATH`, `IMPORT_KEY_PATH` | unset | Import an existing certificate/key pair |
| `IMPORT_SOURCE` | `external` | Set to `yubikey-piv` to label an imported pair |

Example: move to port 8443:

```bash
PORT=8443 ./start.sh
# open https://localhost:8443 — the existing localhost certificate stays valid
```

## API overview

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | none | Liveness + TLS flag |
| `GET` | `/api/info` | none | Branding, origin, first-run flag, TLS summary, key probe summary |
| `GET` | `/api/me` | optional | `{authenticated:false}` or the full console payload |
| `POST` | `/api/auth/register/options` · `/verify` | none (first run only) | First admin + primary key |
| `POST` | `/api/auth/login/options` · `/verify` | none | Sign in (username optional) |
| `POST` | `/api/auth/logout` | session | Sign out |
| `POST` | `/api/keys/options` · `/verify` | session | Register a spare key |
| `DELETE` | `/api/keys/:id` | session | Remove a key (never the last one) |
| `PUT` | `/api/vault` | session | Update the protected note |
| `POST` | `/api/pki/issue/ssh` | session | Issue an SSH user/host certificate |
| `POST` | `/api/pki/issue/tls` | session | Issue a TLS/X.509 certificate |
| `DELETE` | `/api/pki/certificates/:id` | session | Remove a catalog entry and its local bundle |
| `GET` | `/api/pki/certificates/:id/download/:file` | session | Download an issued cert, public key, private key or chain |
| `GET` | `/api/pki/ca/:authority/download` | session | Download public CA material (`x509` cert or `ssh` public key) |

`GET /api/me` also returns the sanitized `pki` overview (CA metadata, options and certificate metadata) and the enriched read-only `yubikey` inventory.

Errors are JSON: `{ "error": "..." }`.

## Testing

```bash
./setup.sh          # once, also installs the Playwright dev dependency
npm run test:e2e
```

The end-to-end test:

- starts its own HTTPS server on **port 3444** with a temporary data directory (`test/.tmp-data-<pid>`) and removes it afterwards;
- launches the local Chromium through `playwright-core` and registers a **CDP virtual authenticator** — your real YubiKey is not touched and `data/` is not modified;
- exercises the full flow: first-run registration, Christmas theme rendering (copy, snow layers, string lights, serif headings, pine/cranberry palette, ribbon-topped auth card), overview + certificate/hardware panels, protected note, spare-key registration, confirmation + removal, hardware inventory + registered-key metadata, certificate tab and option lists, SSH user/host issuance (generated key and imported public key), TLS CA-signed/self-signed/Ed25519-SHA3 issuance, authenticated downloads, private-key file modes, external X.509 verification, invalid-request errors, catalog privacy, confirmed certificate removal, activity log, reload persistence, sign-out, unknown username, username sign-in, username-less discoverable sign-in, mobile layout on overview/certificates/keys, and XSS escaping;
- checks session cookie flags, origin checks, auth gating on every certificate endpoint, security headers and a clean browser console;
- writes screenshots to `/tmp/keyhold-*.png` (override with `E2E_SCREENSHOT_DIR`).

Override the browser with `CHROMIUM_PATH=/path/to/chromium npm run test:e2e` if yours is elsewhere.

Latest run: **26 checks passed** (Node 24.23.0, Chromium 159, headless virtual authenticator).

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Permission denied` running `./setup.sh` or `./start.sh` | Run `chmod +x setup.sh start.sh` |
| `Node.js 22+ is required` | Install a current Node.js LTS release and re-run `./setup.sh` |
| `mkcert is required` | Install mkcert (https://github.com/FiloSottile/mkcert) or supply `IMPORT_CERT_PATH` and `IMPORT_KEY_PATH` |
| Browser says the certificate is not trusted | Re-run `./setup.sh --force` (it runs `mkcert -install`), restart the browser, and make sure you opened `https://localhost:3443` |
| WebAuthn prompt never appears | Open the exact `APP_ORIGIN` printed at startup (`https://localhost:3443`), not `127.0.0.1`; make sure no other server owns the port |
| "No security key detected" | Plug in the FIDO2 key, then press **Refresh** in the dashboard or reload. Detection is optional for sign-in |
| `That security key is already registered` | You used the same physical key while it is already registered; use a different key for the spare |
| `Port 3443 is already in use` | Stop the other process or run `PORT=8443 ./start.sh` |
| No PIV / still mkcert | Expected for Security Key C NFC. Check `ykman info`; PIV requires a YubiKey 5-series or similar key, and automatic PIV enrollment is intentionally not performed |
| Certificates tab says CA "On first issue" / CA not created | The software CA is generated the first time you issue a certificate of that kind; it is not created just by opening the tab |
| `Unsupported signature hash` or `invalid digest` | SHA-1 is not supported by these tools; choose SHA-256/384/512 or SHA3-256/384/512 for TLS, or SHA-256/SHA-512 RSA-SHA2 for SSH |
| `Paste an OpenSSH public key, not a private key` | Never paste private keys into Keyhold. Paste only a single `ssh-ed25519`/`ecdsa-sha2-…`/`ssh-rsa` public key line, or leave the field blank to generate a new pair |
| Issued certificate is not trusted by a client/server | Install the downloaded `keyhold-x509-ca.crt` in that machine's trust store, or add `keyhold-ssh-ca.pub` to `TrustedUserCAKeys` / `known_hosts` as appropriate |
| Want to rotate the local certificate authorities | Remove issued certificates in the UI, stop the server, delete `data/pki/`, and start again — new CAs are generated on the next issuance |
| `Permission denied` reading cert/key | Ensure `certs/server.key` is readable by your user (`chmod 600 certs/server.key`) |
| Snow/lights should not animate | They already stop under your OS "reduce motion" setting; the theme stays festive without motion |
| Unsure whether it is safe to push | Read [docs/PUSHING_TO_GIT.md](docs/PUSHING_TO_GIT.md) and run the pre-push check |

## License

[MIT](LICENSE) © 2026 Tom (MeterCraft).

