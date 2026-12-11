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
- No commit was made during this work session.
