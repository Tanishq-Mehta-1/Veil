<p align="center"><img src="assets/Veil_logo.png" width="88" height="88" alt="Veil logo"></p>

# Veil

Veil is an experimental Chromium extension for exploring an encrypted vault with **synthetic credentials only**. It pairs a Manifest V3 extension with a Spring Boot API and PostgreSQL. The extension encrypts vault contents before upload; the API stores opaque ciphertext and enforces account ownership.

## What it demonstrates

- Separate account sign-in and vault unlocking, with short lived bearer sessions and an idle vault lock.
- Version 2 vault wrapping with a passphrase and a recovery code.
- Encrypted entry create, edit, delete, export, and restore flows.
- Exact origin matching and user confirmed fill and capture on a controlled local demo page.
- PostgreSQL migrations, CI checks, and a Render Blueprint for synthetic staging.

The API receives account credentials for registration and sign-in. It must not receive plaintext vault URLs, usernames, passwords, or notes. Veil is a prototype, **not a password manager for real accounts**. It has not had an independent security review.

## Architecture

| Part | Responsibility |
| --- | --- |
| Chromium extension | Encrypts and decrypts records, holds the unlocked vault state, and renders the popup. |
| Spring Boot API | Authenticates accounts, checks bearer sessions, scopes vault requests to an account, and stores ciphertext. |
| PostgreSQL | Stores account hashes, session token hashes, vault headers, and encrypted records. |

Vault data uses format v2 through `/api/vault`. The extension uses Argon2id for passphrase wrapping and XChaCha20-Poly1305 for authenticated encryption. A recovery code can unlock the same vault key. The API does not decrypt vault records.

## Run locally

Requirements: Java 17, Docker with Compose, Node.js 24, and Chromium.

1. Copy `.env.example` to `.env` and use **synthetic local values** for its PostgreSQL variables. Keep `.env` out of Git.
2. Start PostgreSQL from the repository root: `docker compose up -d db`.
3. Start the API from `backend/`: `./mvnw spring-boot:run`. Check `http://localhost:8080/api/health` for `{"status":"ok"}`.
4. From `extension/`, run `npm ci` and `npm run build`. In `chrome://extensions`, enable Developer mode and load `extension/` as an unpacked extension.
5. Use synthetic account and vault details. The controlled form is at `http://localhost:8080/demo-login.html`; it does not submit a real login.

## Hosted staging

The root [`render.yaml`](render.yaml) defines a free web service and a free PostgreSQL database. Build the extension against the assigned HTTPS API origin with `npm run build:hosted -- --api-origin=https://YOUR-API-HOST` from `extension/`, then load `extension/dist/hosted` unpacked. Set the web service's `VEIL_EXTENSION_ORIGIN` to `chrome-extension://` followed by that loaded extension's actual ID, and deploy the environment change.

Render's free web service sleeps when idle, and its free PostgreSQL database expires after 30 days. The staging deployment is for disposable synthetic data. See [Render's free plan limits](https://render.com/docs/free).

## Checks

From `backend/`, run `./mvnw verify`. From `extension/`, run `npm run typecheck`, `npm test`, and `npm run build`. CI runs these checks and a synthetic live API integration check with PostgreSQL.

## Limits

The API can observe account identity, request timing, and encrypted record metadata. The extension downloads a signed-in account's encrypted entries and matches origins locally. A compromised unlocked browser can access plaintext. Recovery depends on retaining the recovery code or vault passphrase and an encrypted backup. Do not enter real credentials without independent security review and tested recovery procedures.
