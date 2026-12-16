# Development log

## 2026-12-11

### Completed today

- Added a local PostgreSQL 18 service in `compose.yaml`, with a persistent named volume, a readiness check, and a loopback-only host port.
- Added `.env.example` and narrowed the root ignore rules so `.env` remains local while `.env.example` can be committed.
- Added `docs/LocalSetup.md` with instructions for starting PostgreSQL and the API, checking the health endpoint, and loading the extension.
- Configured Spring Boot to read the local database settings, and added JDBC, PostgreSQL, Flyway, Spring Security, and validation dependencies.
- Added Flyway V1 tables for accounts, public vault key-derivation settings, and opaque encrypted records. Added a V2 migration for API sessions with token hash, account ID, creation time, and expiry time.
- Added `POST /api/auth/register`. It validates the request, hashes the account password with BCrypt, and inserts the account through `JdbcTemplate`.
- Configured public health, registration, and login routes; other routes require authentication. CSRF checks are skipped for the registration and login endpoints.
- Tidied the extension popup’s health-check script and confirmed it displayed `API Health: ok`.
- Updated the VS Code Java setting to disable null analysis.
- Confirmed Flyway V2 is applied by checking `flyway_schema_history` in PostgreSQL; versions 1 and 2 both succeeded.
- Added `POST /api/auth/login` with password verification, a random 32-byte opaque bearer token, a five-minute expiry, and SHA-256 token-hash storage. The raw token is returned once.
- Added a custom `OpaqueTokenIntrospector` that hashes presented tokens, checks the session and expiry, and creates an authenticated account principal.
- Added Spring Security's OAuth2 resource-server dependency and wired the introspector into the security filter chain. Health, registration, and login are public; login and registration skip CSRF checks.

### Checks reported

- PostgreSQL started and reported healthy on `127.0.0.1:15432`.
- Flyway history currently reports V1 and V2 as successful.
- The registration endpoint returned a created response. A database query showed the synthetic account and a 60-character BCrypt hash beginning with `$2a$`; the raw password was not stored.
- Registration initially returned 403 until the backend was restarted with the updated security configuration.
- Login, bearer-token introspection, and protected-route behavior have not been exercised at runtime; no tests were run during this work session.

### Decisions and remaining work

- The account password and vault passphrase are separate. The API stores an account-password hash; vault contents are intended to remain encrypted in the extension.
- API sessions use opaque bearer tokens rather than JWTs. Sessions are stored by SHA-256 token hash with account and expiry data.
- Login, token validation, and expiry checks are implemented. Logout/revocation is the next task.

## 2026-12-12

### Completed today

- Completed the opaque bearer-token flow: login creates a random token, stores its SHA-256 hash with account and expiry data, and returns the raw token once.
- Updated PostgreSQL `TIMESTAMPTZ` handling to use `OffsetDateTime`; the session insert relies on the database default for `created_at`.
- Added logout to delete the current token's session. Spring Security validates bearer tokens through the custom introspector before protected requests reach controllers.
- Updated invalid and expired token handling to throw `BadOpaqueTokenException` so Spring Security treats these as invalid bearer tokens.
- Added `docs/API-Curl-Examples.md` with per-endpoint curls and a one-paste synthetic smoke check.
- Added authenticated `POST /api/records`, `GET /api/records`, `PUT /api/records/{recordId}`, and `DELETE /api/records/{recordId}` operations. Record creation accepts ciphertext, nonce, and format version; account ownership comes from the authenticated principal. List, update, and delete queries are scoped to that account.
- Added update and delete row-count checks. A missing record or one owned by another account returns `404`; successful update and delete return `204`.
- Excluded the record API paths from CSRF checks while keeping them behind bearer-token authentication.
- Expanded the curl guide with record create/list/update/delete examples, a full CRUD smoke check, and a two-account ownership-isolation check. The examples use synthetic byte strings and do not send plaintext credentials.
- Added extension npm metadata and a lockfile for `@noble/hashes`, `@noble/ciphers`, and esbuild. Added a build script, ignored `node_modules`, generated `popup.bundle.js`, and pointed `popup.html` at the bundle.
- Recorded the initial client-side crypto format: Argon2id v19 with provisional `m=19,456 KiB`, `t=2`, `p=1`, a 16-byte salt, and a 32-byte key; UTF-8 JSON encrypted with XChaCha20-Poly1305 using a fresh 24-byte nonce. The AEAD output includes its 16-byte tag, and format version 1 identifies this envelope. These KDF settings still need browser performance evaluation before the format is frozen.

### Checks reported

- API startup connected to PostgreSQL; Flyway validated V1 and V2 and reported the schema up to date.
- Curl smoke flow: health `200`, registration `201`, login succeeded, logout `204`, and reuse of the logged-out token `401`.
- Invalid-password login returned `401` with a generic credentials response.
- The owner reported a successful records curl flow: create `201`, list `200`, update `204`, delete `204`, unauthenticated list `401`, logout `204`, and rejected reuse of the logged-out token `401`.
- The owner reported a successful ownership-isolation flow: account B listed no records and received `404` when updating or deleting account A's record; account A's record remained unchanged and account A cleaned it up with `204`.
- `./mvnw test` compiled the application and test source, but the existing `DemoApplicationTests` failed during Spring test initialization because it could not discover the application's `@SpringBootConfiguration` from package `com.example.demo`. Deferred for now.
- Curl checks created synthetic test accounts that remain in the local database.
- No automated tests were added or run for the records or extension-bundling changes. Extension crypto behavior has not yet been implemented or verified.

### Decisions and remaining work

- Continue using opaque bearer tokens, not JWTs. Account passwords use Spring's delegating password encoder; session tokens are stored as SHA-256 hashes.
- Keep account sign-in separate from the vault passphrase. The extension will use `@noble/hashes` for Argon2id and `@noble/ciphers` for XChaCha20-Poly1305; local bundling avoids a WebAssembly setup for these libraries.
- Authentication, token expiry enforcement, logout/revocation, and account-scoped encrypted-record CRUD are implemented. The API stores and returns opaque ciphertext and does not receive plaintext vault fields.
- The extension currently has npm dependencies and a local bundle path, but still needs the client-side key derivation/encryption flow, vault unlock/lock behavior, vault UI, and record sync integration.
- Next: begin Milestone 4 by implementing and manually validating the extension's client-side cryptographic foundation with the chosen Noble libraries. Keep the derived key and decrypted records in memory only while unlocked.

## 2026-12-13

### Completed and reviewed

- Migrated popup source from JavaScript to TypeScript, added strict browser/bundler TypeScript configuration and a `typecheck` npm script, and updated esbuild to consume `popup.ts`. The popup handles a missing health element and displays a string on health-request failure.
- Implemented and reviewed `extension/vault-crypto.ts`: random 16-byte vault salts; asynchronous Argon2id v19 derivation with provisional `m=19456` KiB, `t=2`, `p=1`, and a 32-byte output; UTF-8 record encryption/decryption with XChaCha20-Poly1305 and fresh 24-byte nonces; standard Base64 conversion; and versioned API envelopes.
- Envelope fields match the current Java request DTO: `ciphertextBase64`, `nonceBase64`, and `formatVersion`. Database column names use snake_case. Decryption rejects every version other than 1 and propagates decoding/authentication failures.
- Added `docs/Extension-Manual-Checks.md` with reproducible synthetic browser checks and expected results. These are documented procedures, not executed verification.

### Verification and limitations

- Source and configuration were reviewed during this session. The owner indicated completion after instructions to typecheck/build, but no command output was captured; successful execution is not independently established.
- No automated tests or browser crypto checks were run by the assistant. Browser round-trip behavior, failure handling, and KDF performance remain unverified.
- The popup still only performs the API health check; the crypto module is not imported into the popup workflow. Vault UI, account-session integration, vault settings persistence/retrieval, unlock/lock/idle lock, encrypted sync, and autofill remain outstanding.
- Argon2id parameters and format version 1 remain provisional pending browser performance evaluation. Application code must keep vault passphrases, keys, and plaintext out of persistent storage and API requests.

### Resume point

- Next owner task: add a temporary development-only “Benchmark KDF” popup button that generates a salt, derives a key using a synthetic passphrase, and displays elapsed milliseconds. Disable the button while running; do not display or log passphrases or keys. Review this integration before proceeding to browser crypto checks.
- After browser validation and benchmarking, continue Milestone 4's vault lifecycle and extension flows. Robust automated testing remains deferred until requested.

### Follow-up: owner-requested KDF benchmark

- At the owner's request, benchmarked the existing `deriveVaultKey` helper directly in an isolated headless Brave profile, using a temporary locally bundled copy and a synthetic passphrase. No application source was changed and no automated correctness tests were run.
- Environment: Brave 150.1.92.143, Chromium 150.0.7871.182, Linux x64, AMD Ryzen 5 5600H, 12 logical CPUs. Used real `performance.now()` timing, with no virtual clock, for Argon2id v19, `m=19456` KiB, `t=2`, `p=1`, and `dkLen=32`.
- Six sequential runs: 121.6 ms initially, then 88.1, 90.6, 104.4, 83.1, and 87.4 ms. Subsequent-run mean: 90.72 ms; median: 88.1 ms. Each derived key was overwritten after timing. The isolated profile was removed after browser shutdown; initial cleanup raced shutdown and was completed separately.
- These measurements establish local headless Chromium KDF timing only. They do not establish popup responsiveness, measured total memory use, crypto round-trip correctness, or performance on other devices. Keep parameters provisional pending the owner's decision.
- This supersedes the benchmark-button resume task above: a dedicated popup button is no longer necessary just to obtain a timing. Next: manually validate the crypto round trip and rejection behavior documented in `Extension-Manual-Checks.md`, when authorized, before integrating vault flows.

### Follow-up: owner-reported browser crypto checks

- The owner reported `true` for an encrypt/decrypt round trip using synthetic JSON containing Unicode, run through the temporary `crypto-check.js` module in the extension popup's console.
- The owner reported errors for all three rejection cases: a key derived from a different passphrase, a modified ciphertext byte, and envelope format version 2. These are owner-reported observations; exact exception output was not captured. Other documented checks remain unreported.
- The crypto foundation now has source review, local KDF timing, and the four reported browser behavior checks. This does not establish full vault integration or freeze the provisional format.
- Next implementation task: authenticated, account-scoped retrieval of public vault settings from the existing `vault_settings` table, needed to reuse the same salt when unlocking. Settings creation will follow. The temporary `extension/crypto-check.js` bundle should be removed before committing, and the popup/DevTools closed to release development-only references.

### Vault settings retrieval

- Implemented and reviewed authenticated `GET /api/vault-settings`. The query obtains `account_id` from the bearer principal, reads only that account's public KDF settings, and returns a settings object or 404 when absent.
- Response fields are `kdfAlgorithm`, `kdfSaltBase64`, `kdfOpslimit`, and `kdfMemlimitBytes`. Missing rows use `Optional.isEmpty()`; database failures are not converted to 404.
- Corrected the CSRF matcher syntax so `/api/records/**` is a separate pattern. Vault settings remain authenticated through the existing fallback rule. A separate CSRF exclusion for the settings path remains; GET itself does not require one.
- Added manual retrieval checks to `API-Curl-Examples.md`. Source review only: this endpoint has not been compiled or exercised by the assistant, and no runtime results have been reported yet. No automated tests were added or run.
- Next: owner checks unauthenticated 401 and authenticated 404 for a synthetic account without settings. A 200 response and two-account settings isolation remain to be exercised once settings creation is available.
- Follow-up verification reported by the owner: unauthenticated retrieval returned 401. After registering a fresh synthetic account and capturing a valid login token, retrieval returned 404 and logout returned 204. Earlier malformed-token responses followed failed login attempts with an example account; they were not authenticated retrieval checks.
- Next implementation task: create public vault settings once per authenticated account without overwriting an existing salt. Successful retrieval and settings isolation remain pending that creation path.

### Vault settings creation

- Implemented and reviewed authenticated `POST /api/vault-settings`. It validates the provisional algorithm, operation count, memory limit, standard Base64 decoding, and 16-byte salt length. Account ownership comes from the authenticated bearer principal.
- The insert uses `ON CONFLICT (account_id) DO NOTHING`, so the table primary key provides atomic duplicate protection. One inserted row returns `201`; a pre-existing/concurrently created row returns `409`; invalid settings return `400`. No passphrase or derived key is accepted.
- Added synthetic curl examples for creation, duplicate rejection, malformed settings, subsequent retrieval, and account isolation to `API-Curl-Examples.md`. The fixed example salt is explicitly smoke-check data; real vault creation must use a random extension-generated salt.
- Source review only. The owner has not yet reported runtime results for POST creation, duplicate conflict, or invalid-settings responses. No automated tests were added or run.
- Next: manually verify unauthenticated POST returns 401, valid creation returns 201, repeat returns 409 without changing the salt, and malformed Base64/wrong parameters return 400. Then verify GET returns the same settings. Continue with extension vault creation/unlock integration afterward.
- Follow-up: the owner ran the full one-paste API smoke check and provided its output. Reported results: health 200, registration 201, login succeeded, unauthenticated settings GET 401, settings POST 201, duplicate POST 409, malformed Base64 POST 400, settings GET 200 with the original salt and configured values intact, record CRUD succeeded (201/200/204/204), unauthenticated record list 401, logout 204, and revoked-token reuse 401. The raw bearer token was captured in a shell variable and was not printed. This was a manual runtime check using synthetic data, not an automated test.
- Next: connect extension vault creation to generate and submit a random salt, then retain the authenticated session and load these public settings during unlock. The API remains manually checked for the documented flow.

## 2026-12-14

### Completed and reviewed

- Connected popup sign-in to authenticated `GET /api/vault-settings`. The bearer token remains in popup memory; the UI distinguishes missing settings, existing settings, expired sessions, and request failures.
- Added a separate first-vault passphrase form that appears when settings are absent. The extension generates a random 16-byte salt and derives the vault key locally with the existing Argon2id helper.
- Added authenticated `POST /api/vault-settings` with the supported Argon2id-v19 parameters and Base64 salt. The request contains only public KDF settings; it does not send the passphrase or derived key.
- On `201`, the derived key is retained in memory for the popup lifetime and the passphrase field is cleared. On failure or a `409` conflict, the newly derived key is overwritten; a conflict triggers a reload of the existing settings.
- Refined popup form labels, status messages, and loading/error handling. Regenerated the bundled popup JavaScript.
- Added the first-vault browser procedure and expected request/failure behavior to `docs/Extension-Manual-Checks.md`.

### Verification and limitations

- `npm run typecheck` and `npm run build` completed successfully.
- No automated tests were added or run. The assistant did not run the browser vault-creation flow. The owner reports that the documented flow works; exact HTTP/network output was not provided. Earlier, the owner also confirmed extension login and the missing-settings `404` handling.
- Existing-vault unlock, encrypted record creation/sync, lock behavior, and the remainder of the demo flow are not implemented. The KDF parameters remain provisional.

### Design decision

- For wrong-passphrase detection, the owner chose an encrypted verification value stored with the vault settings. The API should store and return only its opaque ciphertext, nonce, and version; the passphrase and derived key remain in the extension.

### Resume point

- Next: extend the vault-settings schema and API to store and return the encrypted verification envelope, then update the synthetic curl examples and one-paste flow. After review, connect extension vault creation and existing-vault unlock to encrypt/check the verifier. Keep the derived key in memory only.

## 2026-12-15

### Completed and reviewed

- Added V3 migration columns for verifier ciphertext, nonce, and format version as `NOT NULL`. The migration clears existing rows from `records` and `vault_settings` first so accounts can create fresh vaults; accounts and sessions remain.
- Updated vault-settings API retrieval and creation to include the verifier envelope. Creation validates Base64 fields, the 16-byte KDF salt, minimum AEAD ciphertext length, 24-byte XChaCha nonce, and verifier format version 1. The API stores and returns opaque verifier bytes without decrypting them.
- Updated the extension response guard to require all verifier fields and regenerated `popup.bundle.js` from `popup.ts`.
- Added synthetic verifier success, retrieval, and invalid-input checks to the API curl guide's one-paste flow.

### Verification and limitations

- `npm run build` completed successfully; `git diff --check` reported no whitespace errors.
- No automated tests were added or run. The owner later reported a successful full API curl flow using synthetic data; the assistant did not run the flow independently.
- V3 is destructive to existing encrypted records and vault settings by design. If V3 has already been applied in a database, use a new migration version rather than editing the applied migration.

### Follow-up: owner-reported API smoke run

- The owner shared output from the updated one-paste flow. Health returned `200`, registration `201`, login succeeded with the token kept in a shell variable, and unauthenticated settings access returned `401`.
- Creating vault settings returned `500`, so `set -e` stopped the block at step 5. The remaining verifier validation/retrieval, record CRUD, logout, and revoked-token checks did not run.
- Follow-up startup output from the owner shows Flyway validated three migrations and found schema version 3 already up to date on `veil_dev`. This confirms V3 is applied for that backend startup; it does not establish the schema state of the earlier process that handled the failed request.
- The owner then provided the request stack trace: the INSERT SQL used `:verifier_cipher` while `JdbcClient` registered `verifier_ciphertext`, causing the missing-parameter exception. Updated the SQL placeholder to `:verifier_ciphertext` to match the binding.
- During follow-up review, corrected the GET query to select each vault-settings column separately; the current working copy had grouped the columns in parentheses, which would return a single composite value. This correction preceded the successful rerun below.
- Added verifier Base64 decoding and structural checks for the minimum AEAD ciphertext length and 24-byte nonce so POST behavior matches the documented invalid-input cases. The owner-reported rerun below covers these checks.
- After those corrections, the owner reported all 21 steps passed: health `200`, registration/login, unauthenticated settings `401`, settings creation `201`, duplicate `409`, invalid salt/verifier Base64, wrong nonce length, unsupported version, and missing verifier fields all `400`, verifier settings retrieved unchanged with `200`, record CRUD `201/200/204/204`, unauthenticated record list `401`, logout `204`, and revoked-token reuse `401`. The token was kept in a shell variable and not printed. This is owner-reported manual runtime verification.

### Resume point

- Next: add existing-vault unlock in the extension. Show a passphrase form when settings exist, derive the key locally from the stored salt, decrypt and compare the verifier, keep the key in memory only after success, and clear it on failure. Never send the passphrase or key to the API.

### Milestone 4 browser implementation follow-up

- Added existing-vault unlock against the encrypted verifier, a manual Lock action, and a two-minute popup idle lock. The key and decrypted entries remain in popup memory and are cleared on local lock or API session expiry.
- Connected the popup to encrypted record list, create, update, and delete routes. Entry JSON includes URL, username, password, and notes and is encrypted before API writes. Create and update require explicit confirmation.
- Added a public local synthetic demo form, narrowly scoped active-tab scripting, exact-origin matching in the popup, user-selected autofill without submission, and a separate capture-to-editor action that still requires save confirmation.
- Added `docs/Milestone4-Implementation.md` to explain the flow and updated `docs/Extension-Manual-Checks.md` with reproducible synthetic success and failure checks.
- `npm run typecheck`, `npm run build`, and backend `./mvnw -q -DskipTests compile` completed successfully. The first backend compile attempt was blocked by the sandbox's Maven-cache lock; a compile with cache access succeeded. Browser runtime checks and automated tests for these new flows were not run. The demo page and extension interactions still need the documented manual review.
- Next: manually exercise the synthetic browser flow in `docs/Extension-Manual-Checks.md`, report observed results, and correct any runtime issues before treating Milestone 4 acceptance as verified.
- Follow-up: after being asked to try a wrong vault passphrase followed by the correct one in Chromium, the owner reported that the unlock flow works. Detailed UI or network captures were not provided. Record CRUD, demo autofill/capture, and lock/idle behavior remain unreported.

### Milestone 5 automated test foundation

- Added backend API checks for health, registration validation and hashed password storage, login and generic failure behavior, hashed bearer-session creation/revocation, token introspection and expiry, vault-settings validation and account scoping, record validation, opaque ciphertext binding, CRUD status paths, and record ownership isolation. Added filter-chain checks for public and protected routes.
- Added extension checks for salt/KDF/envelope behavior, tamper and wrong-key rejection, verifier unlock, exact-origin matching, save/delete confirmation, key and plaintext clearing on lock, idle-lock scheduling, and controlled demo-form read/fill without submission. The popup uses the tested helpers for those existing decisions.
- Replaced the old `@SpringBootTest` context-load placeholder, which was in a package where it could not locate `@SpringBootConfiguration`, with API endpoint tests that do not require a live database.
- `npm run typecheck`, `npm run build`, and `npm run build:test` completed. Maven `-DskipTests test-compile` could not resolve the parent because the sandbox could not open the local Maven cache lock; a direct `javac` compile of the backend test sources against the existing application classes and cached dependency JARs completed. The test suites had not yet been executed at this point.
- Coverage is unit/controller level with mocked JDBC and extension helper tests; PostgreSQL-backed integration, browser-extension end-to-end, and CI workflow coverage remain outstanding.
- Both test suites have since been reported passing by the owner; no command output or case counts were supplied, so these remain owner-reported results. PostgreSQL-backed integration, browser-extension end-to-end, and CI workflow coverage remain outstanding.

### Backend test run follow-up

- The owner ran `./mvnw test`: test compilation succeeded and 44 test cases started; 16 errored with `UnfinishedStubbingException` from the shared JDBC test fixture, while the security-boundary tests passed. No assertion failures were reported.
- Corrected the fixture to resolve its `JdbcClient.StatementSpec` mock before beginning `doReturn(...).when(...)` stubbing. The owner subsequently reported that `./mvnw test` succeeded; no detailed output or test count was supplied, so this is owner-reported runtime verification.
- The owner also reported that `cd extension && npm test` succeeded, without detailed output or a case count. Both test-suite results are owner-reported; neither suite was rerun by the assistant.
- Next implementation task: settle and implement the extension API-session lifecycle. Decide whether the bearer token should survive popup closes, add explicit sign-out/revocation, and keep API-session expiry separate from local vault lock. Keep the vault key, passphrase, and decrypted records memory-only.

## 2026-12-16 — Milestone 5 handoff work

- Added a GitHub Actions workflow that builds and checks the backend with Maven, runs a live synthetic API/PostgreSQL isolation script, and checks the extension with npm, TypeScript, the existing helper suite, and a generated-bundle consistency check. The workflow has not run, so no CI result is claimed.
- Updated local setup with the actual popup sign-in flow and a reproducible synthetic browser demo check covering vault creation, wrong and correct unlock, save cancellation and confirmation, exact-origin fill without submission, capture-to-editor, and lock. The browser check has not been reported as run.
- Drafted `docs/Milestone5-Handoff.md` locally, but that file is ignored by Git. The tracked `docs/LocalSetup.md` now carries the architecture, threat assumptions, exposed metadata, limitations, no-recovery behavior, and real-credential security gate for new checkouts. This is documentation of the prototype, not a security review.
- Added `backend/src/test/api_integration_check.py` for live PostgreSQL-backed registration, login, settings, ciphertext record round trips, account isolation, and logout. It uses only synthetic values and does not print tokens. No application code or existing tests were changed.
- The assistant ran `./mvnw --batch-mode verify`: 44 backend tests passed and the jar built. `npm run typecheck`, `npm test` (three test files), and `npm run build` passed. The new live API check passed against a separate temporary PostgreSQL 18 container and packaged API with explicit synthetic settings; the repository `.env` was not imported. The first Maven attempt was blocked by the sandbox cache lock, and the first API startup by sandbox loopback restrictions; retries with the needed local access succeeded.
- The API was stopped and the temporary database container removed after the live check. The assistant's browser access host was unavailable, so the actual popup and demo page were not exercised in this pass.
- Remaining acceptance evidence: the controlled-page browser flow and an observed CI run. Next: run the synthetic browser procedure in `docs/LocalSetup.md` and report the observed fill, capture, confirmation, and lock results.

### Owner-reported browser acceptance follow-up

- The owner reported that all eight synthetic browser steps worked, including fresh account and vault setup, wrong and correct passphrase handling, cancelled and confirmed entry saves, controlled-page fill without submission, capture into the editor, and local lock. This is owner-reported runtime verification; the assistant did not observe the browser session or inspect network request bodies.
- Milestone 5 now has local backend, extension, live API, and owner-reported browser results. A remote CI run remains unobserved because the commit is local and has not been pushed in this session.
- Next: push the existing commit when ready and inspect both CI jobs. Do not treat a local passing run as a remote CI result.

### Popup UI and account access polish

- Reworked the popup into light blue and white sign-in, registration, vault gate, and entry views. The entry list appears only after the vault key is derived and the verifier has been checked. The entry editor and controlled demo tools are secondary expandable panels.
- Added in-popup account registration using the existing `POST /api/auth/register` route. It asks for username, email, account password, and confirmation, checks the password pair and UTF-8 byte limit, then returns to sign-in with the email filled in. Duplicate or invalid registration stays on the form with an error.
- Sign-in now accepts one email-or-username field and sends exactly one identifier field to the existing login route. Vault creation, unlock, encrypted record operations, explicit save confirmation, exact-origin demo fill, and local lock retain their existing security behavior.
- Added an extension test for the identifier request shape. `npm run typecheck`, `npm test` (four test files), and `npm run build` passed. The assistant could not inspect the rendered popup or exercise the revised browser flow because the browser access host was unavailable. The owner's earlier browser result predates this UI change.
- Updated `docs/LocalSetup.md` with synthetic registration, both sign-in paths, the new controls, and expected failure behavior. Next: reload the unpacked extension and verify registration, email and username sign-in, vault creation or unlock, entries, and the demo tools in Chromium with synthetic data.
- Simplified the popup copy after owner review: removed introductory and vault-gate paragraphs, the encryption explanation in the entry list, routine entry counts, and other nonessential status text. Restored a compact Veil/prototype header after further feedback. Kept short form labels, error feedback, an empty state, and a compact synthetic-data footer. This follow-up has not been visually checked in Chromium.
- Next planned feature: define browser-session persistence for account sign-in and vault unlock with explicit TTLs. Keep the API session lifetime separate from vault lock expiry and preserve the synthetic-only boundary.

### Browser-session persistence

- Added `chrome.storage.session` state for the bearer token and derived vault key, scoped together so a new sign-in cannot inherit an earlier vault unlock. The passphrase and decrypted entries are not stored. The API token remains limited to the backend's five minute lifetime; the vault key retains its two minute popup inactivity deadline across popup closes.
- Added an MV3 alarm worker to remove the stored key after idle expiry while the popup is closed. Reopening also checks both deadlines, so delayed alarms after browser sleep cannot restore an expired unlock. Manual Lock clears only the key; Sign out clears session storage and attempts API token revocation; `401` clears both.
- Added focused session-state tests for restoration, both deadlines, activity, alarm cleanup, lock, sign-out, account switching, and an activity/lock race. `npm run typecheck`, `npm test` (five test files), and `npm run build` passed after the API-deadline timer refinement. Browser runtime behavior has not been checked in Chromium; the synthetic procedure in `docs/LocalSetup.md` is the next acceptance task.
- Follow-up: owner reported that with the backend stopped, attempting sign-in did not show a useful error. The popup now translates unreachable requests and 5xx responses into a visible server-unavailable message on sign-in or saved-session restore; wrong credentials retain their separate message. Added a synthetic fetch-failure test and a backend-down browser check. The revised browser behavior has not yet been observed in Chromium.
