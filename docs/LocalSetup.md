# Local setup

Veil is an experimental Chromium extension prototype. Use synthetic credentials only. Do not enter real account passwords or store them in this project.

## Requirements

- Java 17
- Node.js 24 and npm
- Docker Engine with the `docker compose` command
- Chromium or another Chromium-based browser

## 1. Create local database settings

From the repository root, copy the example settings file:

```sh
cp .env.example .env
```

Edit `.env` and replace `POSTGRES_PASSWORD` with a value for your local development database. These settings are only for the local PostgreSQL container; they are not a Veil account password or vault passphrase. Keep `.env` on your computer and do not commit it.

`POSTGRES_PORT` is the port on your computer. The example uses `15432` to avoid the common local PostgreSQL port `5432`. If that port is already in use, choose another free port. The application reads the same setting when it connects to PostgreSQL.

## 2. Start PostgreSQL

Run these commands from the repository root:

```sh
docker compose up -d db
docker compose ps
```

Wait until the `db` service reports `healthy` before starting the API. Compose stores database files in a named volume so they persist when the container stops.

## 3. Start the API

Start the API from the `backend` directory. This working directory lets Spring Boot find the root `.env` file through the path configured in `application.properties`.

On Linux or macOS:

```sh
cd backend
./mvnw spring-boot:run
```

On Windows PowerShell:

```powershell
cd backend
.\mvnw.cmd spring-boot:run
```

Flyway applies the versioned SQL migration during startup. To check the API from another terminal, run:

```sh
curl http://localhost:8080/api/health
```

The expected response is:

```json
{"status":"ok"}
```

## 4. Load the extension

Build the popup from `extension/` with `npm ci && npm run build` before loading it. Rebuild and reload the unpacked extension after source changes.

1. Open `chrome://extensions` in Chromium.
2. Turn on **Developer mode**.
3. Choose **Load unpacked** and select this repository's `extension` directory.
4. Open the Veil popup. It should show the account sign-in form. The popup has no API health display; use the health request above to check the API.

## 5. Reproduce the synthetic demo

1. Open **Create account** in the popup and register a fresh synthetic username, `example.invalid` email, and account password. Expected: the popup returns to Sign in with the email filled in. Do not use the API guide's one-paste smoke check for this account: that check creates dummy verifier bytes that the extension cannot unlock.
2. Sign in with the email and synthetic account password. Create a vault with a separate synthetic passphrase. Close and reopen the popup, sign in again using the username, try a wrong vault passphrase, then unlock with the correct one. Expected: either identifier signs in; the wrong passphrase shows an error and no entries; the correct one opens the entry list.
3. Expand **Add or edit an entry**. Add an entry with URL `http://localhost:8080`, a synthetic username and password, and synthetic notes. Cancel Save once; expected: no new entry. Save and confirm; expected: one entry after refresh. The record request should contain only ciphertext, nonce, and format version, with no URL or credential fields.
4. Open `http://localhost:8080/demo-login.html` in the active browser tab, then reopen and unlock the popup. Expand **Local demo tools**, choose the matching entry, and select **Fill selected**. Expected: both form fields contain the selected synthetic values, the page remains in place, and no form submission occurs. An entry for a different origin must not appear as a match.
5. Change the demo form to different synthetic values. Choose **Read into editor**. Expected: the editor expands with a draft and no record is written. Cancel Save once, then confirm it; expected: only the confirmed write occurs and its request body remains encrypted.
6. Select **Lock**. Expected: the entry list and editor values disappear, and the unlock form returns. Reopen the popup to verify the account and vault must be unlocked again.

The owner reported on 2026-12-16 that the earlier popup demo flow worked with synthetic data. The revised registration, username sign-in, and screen layout above have not yet been checked in Chromium; detailed network captures were not supplied. The API guide also has a two-account isolation check. CI covers the backend and extension helper suites plus a live API check against an isolated PostgreSQL service. It does not drive Chromium.

For failure behavior, registration with mismatched passwords should stay on the form without an API request. A duplicate or invalid account should show an error and leave the user on Create account. A wrong account password should leave the user on Sign in. A wrong vault passphrase should keep the entry list hidden. The vault key and decrypted entries must still clear on Lock.

## Architecture and limits

The Chromium popup authenticates to the Spring Boot API with an account password, then derives a vault key locally from a separate passphrase. It encrypts the complete entry, including URL, username, password, and notes, before writing a record. The API obtains account ownership from the bearer session and stores opaque ciphertext in PostgreSQL. The popup decrypts records and matches origins locally. The controlled demo page is a synthetic form with no authentication or submission. [Design.svg](../Design.svg) is the design reference.

This prototype assumes the browser, extension package, and device are trusted while the vault is unlocked. It does not protect against a compromised browser, malicious extension, keylogger, or device memory inspection. The local API uses HTTP for loopback demonstration only. The service can see account identifiers, email and username, password hashes, session token hashes and expiry, public KDF settings, ciphertext sizes, nonces and versions, record IDs and counts, timestamps, and request timing. Record contents remain encrypted from the service.

The vault passphrase, derived key, and decrypted entries are kept in popup memory while unlocked. Closing or locking the popup clears that state; API session expiry is separate. There is no recovery: forgetting the vault passphrase loses access to the synthetic vault. The KDF settings remain provisional. Veil has not passed a real-credential security gate; that would require independent security review, security testing, tested backup and recovery, and an operational update plan. Do not use real credentials.

## Stop the local services

Stop the API with `Ctrl+C` in its terminal. From the repository root, stop the database container with:

```sh
docker compose down
```

The named database volume remains so the local data is available the next time you start PostgreSQL.
