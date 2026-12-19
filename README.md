<p align="center"><img src="./assets/Veil_logo.png" width="100" height="100" alt="Veil logo"></p>

<h1 align="center">Veil</h1>

<p align="center">A browser extension for storing synthetic credentials in an encrypted vault.</p>

<p align="center">
  <a href="https://github.com/Tanishq-Mehta-1/Veil/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/Tanishq-Mehta-1/Veil/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Chromium Manifest V3" src="https://img.shields.io/badge/Chromium-Manifest%20V3-4285F4">
  <img alt="Java 17" src="https://img.shields.io/badge/Java-17-ED8B00">
  <img alt="PostgreSQL 18" src="https://img.shields.io/badge/PostgreSQL-18-4169E1">
</p>

Veil encrypts vault entries in the extension. The API handles sign-in and stores the encrypted data. **Use synthetic credentials only.** Veil has not had an independent security review.

## Features

- Sign in, then unlock the vault with a passphrase. The vault locks after two minutes of inactivity.
- Add, edit, and delete entries. URLs, usernames, passwords, and notes are encrypted before upload.
- Unlock with a recovery code, and export or restore an encrypted backup.
- Fill or capture entries on the included local demo page, with your confirmation.
- PostgreSQL migrations and CI checks for the API and extension.

## Architecture

![Veil architecture: the extension signs in through the API, encrypts vault entries locally, and sends ciphertext through the API to PostgreSQL](assets/veil-architecture.svg)

The extension handles vault unlock and encryption. The Spring Boot API handles sign-in and stores encrypted records in PostgreSQL through `/api/vault`. It cannot decrypt vault entries. Vault format **v2** uses Argon2id and XChaCha20-Poly1305.

## Run locally

Requirements: Java 17, Docker Compose, Node.js 24, and a Chromium browser.

1. Copy `.env.example` to `.env` and set synthetic PostgreSQL values. Do not commit `.env`.
2. In the repository root, start PostgreSQL:

   ```sh
   docker compose up -d db
   ```

3. In `backend/`, start the API:

   ```sh
   set -a
   . ../.env
   set +a
   ./mvnw spring-boot:run
   ```

   `http://localhost:8080/api/health` should return `{"status":"ok"}`.

4. In `extension/`, build the extension:

   ```sh
   npm ci
   npm run build
   ```

5. At `chrome://extensions`, enable Developer mode and load `extension/` unpacked. Create a synthetic account and vault. Try the form at `http://localhost:8080/demo-login.html`.

## Hosted demo setup

[`render.yaml`](render.yaml) defines the Render API service. The staging database is on Neon. In Render, set `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, and `DB_SSL_MODE` from your Neon connection details.

In `extension/`, build for your Render API:

```sh
npm ci
npm run build:hosted -- --api-origin=https://YOUR-API-HOST
```

Load `extension/dist/hosted` unpacked. In Render, set `VEIL_EXTENSION_ORIGIN` to `chrome-extension://` plus this extension's ID, then deploy. A mismatched ID causes a CORS error. The free Render service may take a moment to wake up.

## Verify

```sh
cd backend && ./mvnw verify
cd ../extension && npm ci && npm run typecheck && npm test && npm run build
```

[CI](.github/workflows/ci.yml) also runs a synthetic API flow against PostgreSQL.

## Limits

The API can see account identifiers, request times, and encrypted record metadata. An unlocked browser can show plaintext entries. Keep your recovery code or passphrase and an encrypted backup. Do not use real credentials without an independent security review.
