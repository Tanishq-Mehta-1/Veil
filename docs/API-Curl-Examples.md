# API curl examples

These examples exercise the API using synthetic credentials only. Do not use real account passwords or credentials from other sites.

Start PostgreSQL and the API using [LocalSetup.md](LocalSetup.md). Run the shell examples from a POSIX-compatible shell such as Bash.

## One-paste smoke check

The owner reported a successful run of this complete block on 2026-12-13: health 200, registration 201, unauthenticated settings 401, settings create 201, duplicate 409, malformed Base64 400, settings retrieval 200 preserving the original salt, record CRUD success, unauthenticated records 401, logout 204, and revoked-token reuse 401.

Paste this whole block into a terminal while the API is running. It creates a fresh synthetic account, logs in, checks vault-settings authentication/creation/duplicate/validation/retrieval, creates/lists/updates/deletes a record, then logs out and checks that the token is rejected. It does not print the raw token. The salts and record bytes are dummy API-smoke-check values, not production vault material or encryption output from the extension.

```sh
set -eu

BASE_URL='http://localhost:8080'
TEST_ID="$(date +%s)_$$"
TEST_USERNAME="veil_test_$TEST_ID"
TEST_EMAIL="veil-test-$TEST_ID@example.invalid"
TEST_PASSWORD='Synthetic-Only-Example-42!'

echo '1/17 Health check (expect 200):'
curl --fail-with-body -i "$BASE_URL/api/health"

echo '2/17 Register synthetic account (expect 201):'
curl --fail-with-body -i -X POST "$BASE_URL/api/auth/register" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$TEST_USERNAME\",\"email\":\"$TEST_EMAIL\",\"password\":\"$TEST_PASSWORD\"}"

echo '3/17 Login (expect 200; token is captured, not printed):'
TOKEN="$(curl --fail --silent --show-error -X POST "$BASE_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$TEST_USERNAME\",\"password\":\"$TEST_PASSWORD\"}")"

echo '4/17 Unauthenticated vault-settings request (expect 401):'
UNAUTH_SETTINGS_STATUS="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  "$BASE_URL/api/vault-settings")"
printf 'HTTP %s\n' "$UNAUTH_SETTINGS_STATUS"
[ "$UNAUTH_SETTINGS_STATUS" = '401' ]

echo '5/17 Create vault settings with dummy salt (expect 201):'
curl --fail-with-body -i -X POST "$BASE_URL/api/vault-settings" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"kdfAlgorithm":"argon2id-v19","kdfSaltBase64":"AQEBAQEBAQEBAQEBAQEBAQ==","kdfOpslimit":2,"kdfMemlimitBytes":19922944}'

echo '6/17 Duplicate create with a different salt (expect 409; must not overwrite):'
DUPLICATE_SETTINGS_STATUS="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X POST "$BASE_URL/api/vault-settings" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"kdfAlgorithm":"argon2id-v19","kdfSaltBase64":"AgICAgICAgICAgICAgICAg==","kdfOpslimit":2,"kdfMemlimitBytes":19922944}')"
printf 'HTTP %s\n' "$DUPLICATE_SETTINGS_STATUS"
[ "$DUPLICATE_SETTINGS_STATUS" = '409' ]

echo '7/17 Malformed Base64 salt (expect 400):'
INVALID_SETTINGS_STATUS="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X POST "$BASE_URL/api/vault-settings" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"kdfAlgorithm":"argon2id-v19","kdfSaltBase64":"%%%invalid%%%","kdfOpslimit":2,"kdfMemlimitBytes":19922944}')"
printf 'HTTP %s\n' "$INVALID_SETTINGS_STATUS"
[ "$INVALID_SETTINGS_STATUS" = '400' ]

echo '8/17 Retrieve settings; original salt must remain stored (expect 200):'
SETTINGS="$(curl --fail --silent --show-error "$BASE_URL/api/vault-settings" \
  -H "Authorization: Bearer $TOKEN")"
printf '%s\n' "$SETTINGS"
case "$SETTINGS" in
  *'"kdfAlgorithm":"argon2id-v19"'*'"kdfSaltBase64":"AQEBAQEBAQEBAQEBAQEBAQ=="'*'"kdfOpslimit":2'*'"kdfMemlimitBytes":19922944'*) ;;
  *) echo 'Vault settings do not match the original submitted values.' >&2; exit 1 ;;
esac

echo '9/17 Create synthetic record (expect 201):'
curl --fail-with-body -i -X POST "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"ciphertextBase64":"AAECAwQFBgcICQoLDA0ODw==","nonceBase64":"AAECAwQFBgcICQoL","formatVersion":1}'

echo "10/17 List this account's records (expect 200 with one record):"
RECORDS="$(curl --fail --silent --show-error "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN")"
printf '%s\n' "$RECORDS"
case "$RECORDS" in
  *'"ciphertextBase64"'*'"nonceBase64"'*'"formatVersion"'*) ;;
  *) echo 'Record response is missing expected fields.' >&2; exit 1 ;;
esac
RECORD_ID="$(printf '%s\n' "$RECORDS" | sed -n 's/.*"recordId":\([0-9][0-9]*\).*/\1/p')"
[ -n "$RECORD_ID" ]

echo '11/17 Update the record (expect 204):'
curl --fail-with-body -i -X PUT "$BASE_URL/api/records/$RECORD_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"ciphertextBase64":"EBESExQVFhcYGRobDA0ODw==","nonceBase64":"EBESExQVFhcYGRob","formatVersion":1}'

echo "12/17 Confirm the update (expect the updated ciphertext):"
UPDATED_RECORDS="$(curl --fail --silent --show-error "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN")"
printf '%s\n' "$UPDATED_RECORDS"
case "$UPDATED_RECORDS" in
  *'"ciphertextBase64":"EBESExQVFhcYGRobDA0ODw=="'*) ;;
  *) echo 'Updated ciphertext was not returned.' >&2; exit 1 ;;
esac

echo '13/17 Delete the record (expect 204):'
curl --fail-with-body -i -X DELETE "$BASE_URL/api/records/$RECORD_ID" \
  -H "Authorization: Bearer $TOKEN"

echo '14/17 Confirm the record was deleted (expect an empty list):'
REMAINING_RECORDS="$(curl --fail --silent --show-error "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN")"
printf '%s\n' "$REMAINING_RECORDS"
[ "$REMAINING_RECORDS" = '[]' ]

echo '15/17 Unauthenticated record list (expect 401):'
UNAUTH_STATUS="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' "$BASE_URL/api/records")"
printf 'HTTP %s\n' "$UNAUTH_STATUS"
[ "$UNAUTH_STATUS" = '401' ]

echo '16/17 Logout (expect 204):'
curl --fail-with-body -i -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $TOKEN"

echo '17/17 Reuse logged-out token (expect 401):'
REVOKED_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $TOKEN")"
printf 'HTTP %s\n' "$REVOKED_STATUS"
[ "$REVOKED_STATUS" = '401' ]

unset TOKEN
```

If any step fails, stop there and use the individual examples below to inspect that endpoint's response.

## Cross-account ownership isolation smoke check

Paste this block into a terminal while the API is running. It creates two synthetic accounts, creates one dummy record for account A, and confirms account B cannot list, update, or delete it. The test deletes the record with account A's token on success. It does not print either bearer token.

```sh
set -eu

BASE_URL='http://localhost:8080'
TEST_ID="$(date +%s)_$$"
USERNAME_A="veil_owner_$TEST_ID"
EMAIL_A="veil-owner-$TEST_ID@example.invalid"
USERNAME_B="veil_other_$TEST_ID"
EMAIL_B="veil-other-$TEST_ID@example.invalid"
TEST_PASSWORD='Synthetic-Only-Example-42!'

register_status="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X POST "$BASE_URL/api/auth/register" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$USERNAME_A\",\"email\":\"$EMAIL_A\",\"password\":\"$TEST_PASSWORD\"}")"
printf 'register account A: HTTP %s\n' "$register_status"
[ "$register_status" = '201' ]

register_status="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X POST "$BASE_URL/api/auth/register" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$USERNAME_B\",\"email\":\"$EMAIL_B\",\"password\":\"$TEST_PASSWORD\"}")"
printf 'register account B: HTTP %s\n' "$register_status"
[ "$register_status" = '201' ]

TOKEN_A="$(curl --fail --silent --show-error -X POST "$BASE_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$USERNAME_A\",\"password\":\"$TEST_PASSWORD\"}")"
TOKEN_B="$(curl --fail --silent --show-error -X POST "$BASE_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$USERNAME_B\",\"password\":\"$TEST_PASSWORD\"}")"

create_status="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X POST "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN_A" \
  -H 'Content-Type: application/json' \
  --data '{"ciphertextBase64":"AAECAwQFBgcICQoLDA0ODw==","nonceBase64":"AAECAwQFBgcICQoL","formatVersion":1}')"
printf 'create account A record: HTTP %s\n' "$create_status"
[ "$create_status" = '201' ]

RECORDS_A="$(curl --fail --silent --show-error "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN_A")"
RECORD_ID="$(printf '%s\n' "$RECORDS_A" | sed -n 's/.*"recordId":\([0-9][0-9]*\).*/\1/p')"
[ -n "$RECORD_ID" ]
printf 'account A record ID: %s\n' "$RECORD_ID"

RECORDS_B="$(curl --fail --silent --show-error "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN_B")"
printf 'account B list: %s\n' "$RECORDS_B"
[ "$RECORDS_B" = '[]' ]

put_status="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X PUT "$BASE_URL/api/records/$RECORD_ID" \
  -H "Authorization: Bearer $TOKEN_B" \
  -H 'Content-Type: application/json' \
  --data '{"ciphertextBase64":"EBESExQVFhcYGRobDA0ODw==","nonceBase64":"EBESExQVFhcYGRob","formatVersion":1}')"
printf 'account B update A record: HTTP %s\n' "$put_status"
[ "$put_status" = '404' ]

delete_status="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X DELETE "$BASE_URL/api/records/$RECORD_ID" \
  -H "Authorization: Bearer $TOKEN_B")"
printf 'account B delete A record: HTTP %s\n' "$delete_status"
[ "$delete_status" = '404' ]

RECORDS_A_AFTER="$(curl --fail --silent --show-error "$BASE_URL/api/records" \
  -H "Authorization: Bearer $TOKEN_A")"
printf 'account A list after B attempts: %s\n' "$RECORDS_A_AFTER"
case "$RECORDS_A_AFTER" in
  *'"ciphertextBase64":"AAECAwQFBgcICQoLDA0ODw=="'*) ;;
  *) echo 'Account A record was changed or removed.' >&2; exit 1 ;;
esac

cleanup_status="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  -X DELETE "$BASE_URL/api/records/$RECORD_ID" \
  -H "Authorization: Bearer $TOKEN_A")"
printf 'account A cleanup: HTTP %s\n' "$cleanup_status"
[ "$cleanup_status" = '204' ]

curl --fail --silent --show-error -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $TOKEN_A" > /dev/null
curl --fail --silent --show-error -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $TOKEN_B" > /dev/null

unset TOKEN_A TOKEN_B
```

## Local values

Set these test-only values once in your terminal:

```sh
BASE_URL='http://localhost:8080'
VEIL_TEST_USERNAME='veil_test_01'
VEIL_TEST_EMAIL='veil-test-01@example.invalid'
VEIL_TEST_PASSWORD='Synthetic-Only-Example-42!'
```

If this account already exists, choose a different test username and email before registering.

## Health check

```sh
curl -i "$BASE_URL/api/health"
```

Expected: `200 OK` and `{"status":"ok"}`.

## Register

```sh
curl -i -X POST "$BASE_URL/api/auth/register" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$VEIL_TEST_USERNAME\",\"email\":\"$VEIL_TEST_EMAIL\",\"password\":\"$VEIL_TEST_PASSWORD\"}"
```

Expected for a new account: `201 Created`. Registration validates the username, email, and password. Repeat with an existing email to check the duplicate-account response (`400 Bad Request`).

Invalid registration example:

```sh
curl -i -X POST "$BASE_URL/api/auth/register" \
  -H 'Content-Type: application/json' \
  --data '{"username":"x","email":"not-an-email","password":"short"}'
```

Expected: `400 Bad Request` from validation.

## Login

Login accepts exactly one identifier: `username` or `email`. This example uses the username.

Capture the response body, which is the raw bearer token. Keep it in the shell variable; don’t paste it into logs or commit it.

```sh
VEIL_TOKEN="$(curl --fail --silent --show-error -X POST "$BASE_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$VEIL_TEST_USERNAME\",\"password\":\"$VEIL_TEST_PASSWORD\"}")"
```

Expected: the command succeeds and `VEIL_TOKEN` contains the token. To log in by email instead:

```sh
curl -i -X POST "$BASE_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "{\"email\":\"$VEIL_TEST_EMAIL\",\"password\":\"$VEIL_TEST_PASSWORD\"}"
```

Invalid credentials example:

```sh
curl -i -X POST "$BASE_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$VEIL_TEST_USERNAME\",\"password\":\"not-the-test-password-123\"}"
```

Expected: `401 Unauthorized` with a generic invalid-credentials response.

## Create and list encrypted records

Both record endpoints require `VEIL_TOKEN`. The API accepts and returns camel-case JSON fields. These example byte strings are synthetic placeholders for exercising API storage only; they are not output from the extension's encryption flow and must not be treated as encrypted credentials.

Create a record:

```sh
curl -i -X POST "$BASE_URL/api/records" \
  -H "Authorization: Bearer $VEIL_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"ciphertextBase64":"AAECAwQFBgcICQoLDA0ODw==","nonceBase64":"AAECAwQFBgcICQoL","formatVersion":1}'
```

Expected: `201 Created`.

List the authenticated account's records:

```sh
curl -i "$BASE_URL/api/records" \
  -H "Authorization: Bearer $VEIL_TOKEN"
```

Expected: `200 OK` and a JSON array. Each record includes `recordId`, `ciphertextBase64`, `nonceBase64`, `formatVersion`, and `createdAt`. An account with no records receives an empty array. A request without a valid bearer token should receive `401 Unauthorized`.

## Update a record

Set `VEIL_RECORD_ID` to a `recordId` returned by `GET /api/records`. The account ID is taken from the bearer token; do not send it in the request body.

```sh
VEIL_RECORD_ID='1' # replace with a recordId returned by GET /api/records
curl -i -X PUT "$BASE_URL/api/records/$VEIL_RECORD_ID" \
  -H "Authorization: Bearer $VEIL_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"ciphertextBase64":"EBESExQVFhcYGRobDA0ODw==","nonceBase64":"EBESExQVFhcYGRob","formatVersion":1}'
```

Expected: `204 No Content`. A missing record or a record belonging to another account should return `404 Not Found`.

## Delete a record

Use the record ID returned by the list endpoint:

```sh
curl -i -X DELETE "$BASE_URL/api/records/$VEIL_RECORD_ID" \
  -H "Authorization: Bearer $VEIL_TOKEN"
```

Expected: `204 No Content`. A missing record or a record belonging to another account should return `404 Not Found`.

## Logout

Logout requires the bearer token. The token is valid for five minutes unless logged out earlier.

```sh
curl -i -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $VEIL_TOKEN"
```

Expected: `204 No Content` with no response body.

Try the same request again to confirm the token has been revoked:

```sh
curl -i -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $VEIL_TOKEN"
```

Expected: `401 Unauthorized`, because the first logout removed the session. A logout request without an `Authorization` header should also return `401 Unauthorized`:

```sh
curl -i -X POST "$BASE_URL/api/auth/logout"
```

Clear the local shell variable when finished:

```sh
unset VEIL_TOKEN
```

The record endpoints store and return the supplied ciphertext without decrypting it. The API does not accept plaintext credentials, URLs, or notes.

## Vault settings retrieval

The owner reported unauthenticated 401, authenticated 404 for a newly registered synthetic account, and logout 204. Successful settings retrieval and two-account isolation remain unverified. Start the API and use a synthetic account. The route accepts no account ID or vault passphrase.

Without authentication, expect 401:

```sh
curl -i http://localhost:8080/api/vault-settings
```

Register a fresh synthetic account using the registration instructions in this guide, or use an existing synthetic account's matching login details. Capture a fresh bearer token in `VEIL_TOKEN` without printing it. If login fails or the variable is empty, stop and fix login before making authenticated requests. For an account with no `vault_settings` row, expect 404:

```sh
curl -i http://localhost:8080/api/vault-settings \
  -H "Authorization: Bearer $VEIL_TOKEN"
```

To create settings once for a fresh synthetic account, send a 16-byte sample salt encoded as standard Base64. The example salt is fixed dummy data for an API smoke check; the extension must generate a random salt for actual vaults. Expect 201:

```sh
curl -i -X POST http://localhost:8080/api/vault-settings \
  -H "Authorization: Bearer $VEIL_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"kdfAlgorithm":"argon2id-v19","kdfSaltBase64":"AQEBAQEBAQEBAQEBAQEBAQ==","kdfOpslimit":2,"kdfMemlimitBytes":19922944}'
```

Repeat the same POST for that account. Expect 409 and confirm the original salt remains unchanged. For malformed Base64, a decoded salt with a length other than 16, the wrong algorithm, or other parameter values, expect 400. The API implementation should return 200 from GET for this account with its public `kdfAlgorithm`, `kdfSaltBase64`, `kdfOpslimit`, and `kdfMemlimitBytes`; memory is reported in bytes. With a second account, expect only that account's settings, or 404 if it has none. Do not treat an expired token's 401 as evidence of missing settings. A database/mapping error must not be disguised as 404.

After checking, log out using the existing logout example and unset `VEIL_TOKEN`. Never paste tokens into source files, screenshots, or shared output.
