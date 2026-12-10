# Development log

## 2026-12-11

### Completed today

- Added a local PostgreSQL 18 service in `compose.yaml`, with a persistent named volume, a readiness check, and a loopback-only host port.
- Added `.env.example` and narrowed the root ignore rules so `.env` remains local while `.env.example` can be committed.
- Added `docs/LocalSetup.md` with instructions for starting PostgreSQL and the API, checking the health endpoint, and loading the extension.
- Configured Spring Boot to read the local database settings, and added JDBC, PostgreSQL, Flyway, Spring Security, and validation dependencies.
- Added Flyway V1 tables for accounts, public vault key-derivation settings, and opaque encrypted records. Added a V2 migration for API sessions with token hash, account ID, creation time, and expiry time.
- Added `POST /api/auth/register`. It validates the request, hashes the account password with BCrypt, and inserts the account through `JdbcTemplate`.
- Added request rules that allow the health and registration routes while requiring authentication for other routes. CSRF checks are skipped for registration only.
- Tidied the extension popup’s health-check script and confirmed it displayed `API Health: ok`.
- Updated the VS Code Java setting to disable null analysis.

### Checks reported

- PostgreSQL started and reported healthy on `127.0.0.1:15432`.
- Flyway successfully applied one migration (V1).
- The registration endpoint returned a created response. A database query showed the synthetic account and a 60-character BCrypt hash beginning with `$2a$`; the raw password was not stored.
- Registration initially returned 403 until the backend was restarted with the updated security configuration.
- V2 was edited to use the `expires_at` column name. The user reported completing the restart step, but the V2 Flyway success message was not captured here; confirm V2 is applied before relying on the sessions table.

### Decisions and remaining work

- The account password and vault passphrase are separate. The API stores an account-password hash; vault contents are intended to remain encrypted in the extension.
- The selected future API session approach is a bearer token. Login, token validation, expiry enforcement, and logout/revocation have not been implemented yet.
- Next: confirm Flyway applied V2, then implement `POST /api/auth/login` to verify the account password and issue a random bearer token while storing only its hash and expiry.
- No commit was made today.
