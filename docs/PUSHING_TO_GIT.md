# Pushing Keyhold to Git safely

Keyhold's repository is designed so **source and docs can be shared, while keys,
certificates and account data stay on the machine that created them**.

## What is safe to commit

Everything tracked by default is safe:

- `server.mjs`, `lib/`, `scripts/setup-https.mjs`
- `public/` (HTML, CSS, JS, favicon)
- `setup.sh`, `start.sh`, `package.json`, `package-lock.json`
- `.gitignore`, `README.md`, `docs/`
- `test/e2e.mjs` (uses localhost and a virtual authenticator; contains no real credentials)

## What must never be committed

| Path / pattern | Why it is sensitive |
| --- | --- |
| `certs/` | Contains `server.key` (TLS private key), `server.crt` and `cert-meta.json` |
| `data/` | Contains `store.json` (WebAuthn credential IDs/public keys, hashed session tokens, audit log, protected note **in plain text** and the certificate catalog) and `data/pki/` — the local software CA private keys plus every issued SSH/TLS certificate and private key bundle |
| `.env`, `.env.*` | Could hold tokens, paths or secrets |
| `*.key`, `*.pem`, `*.crt`, `*.p12`, `*.pfx`, `*.jks` | Private keys or certificates in any directory |
| `node_modules/` | Third-party dependencies; reinstall with `./setup.sh` |

Also never copy in the local mkcert CA private key from
`~/.local/share/mkcert/rootCA-key.pem`. It lives outside this project: anyone
who has it can mint certificates trusted by your machine while that CA is
installed.

`.gitignore` already excludes all of the above — including `data/pki/` via the
`data/` rule and its keys/certificates via `*.key`, `*.pem` and `*.crt`. Do not
use `git add -f` on these paths, and do not remove the ignore rules to "share
your setup" — `./setup.sh` recreates local certificates and a fresh store on
each machine, and the software CAs are regenerated on first issuance from the
Certificates tab.

## First push

From the `keyhold/` directory:

```bash
# 1. Confirm everything runs from a clean setup (optional but recommended)
./setup.sh
npm run test:e2e

# 2. Initialise the repository and stage the safe files
git init -b main
git add .
git status --short

# 3. Review the staged list before committing. You should see only source,
#    scripts, docs, tests and config — no certs/, data/, keys or .env files.
git diff --cached --stat

git commit -m "Initial commit: Keyhold Christmas edition"

# 4. Add your remote and push
git remote add origin git@github.com:<your-user>/keyhold.git
git push -u origin main
```

If you already have a GitHub repository, create an **empty** one (no README or
license) and point `origin` at it. Git over SSH is convenient; nothing in this
project stores a token.

## Pre-push safety check

Run these before every push if you have changed project files or config:

```bash
# Confirm generated secrets are ignored
git check-ignore -v certs/server.key data/store.json \
  data/pki/x509/ca.key data/pki/x509/ca.crt data/pki/ssh/ca data/pki/ssh/ca.pub

# List any tracked files that look sensitive (should print nothing)
git ls-files | grep -E '(^|/)(certs|data|node_modules)/|(^|/)\.env($|\.)|\.(key|pem|crt|p12|pfx|jks)$' || echo "Clean: no sensitive paths tracked"

# See exactly what will be pushed
git status --short
git diff --cached --stat
```

`./setup.sh` also runs the tracked-file check automatically whenever it is run
inside a git repository.

## If something sensitive was committed

1. **Do not push.** Remove it from the index and keep only the local copy:
   ```bash
   git rm --cached -r certs data
   git rm --cached .env .env.local 2>/dev/null || true
   git commit --amend
   ```
   Confirm with `git show --stat HEAD` that the files are gone before pushing.
2. **If it was already pushed**, treat the secret as leaked:
   - Delete `data/store.json` and `data/pki/`, re-register keys, and reissue any exposed certificates. Remove trust in the old `keyhold-x509-ca.crt` from machines that installed it.
   - Re-provision TLS with `./setup.sh --force`; if the mkcert CA private key
     was exposed, remove trust with `mkcert -uninstall`, delete
     `~/.local/share/mkcert/rootCA-key.pem` and `rootCA.pem`, then run
     `./setup.sh --force` to create a fresh local CA.
   - Rewrite history (`git filter-repo` / provider secret-removal tools) and
     force-push, or simply create a fresh repository from the clean working
     tree. Rotating is mandatory even if history is rewritten.

## Cloning on another machine

```bash
git clone <repository-url> keyhold
cd keyhold
./setup.sh     # installs dependencies, generates a local cert with mkcert, reads your key
./start.sh     # https://localhost:3443
```

A clone starts with **no account**: the first launch asks you to register a
security key. `certs/` and `data/` (including the local software CAs in
`data/pki/`) are machine-local by design. If you want to migrate the account and
protected note, copy `data/store.json` over a secure channel instead of
committing it, then delete or rotate it when done. Issued certificates and CA
keys are never needed on another machine unless you intend to trust them there.
