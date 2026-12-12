# API curl examples

These examples exercise the API using synthetic credentials only. Do not use real account passwords or credentials from other sites.

Start PostgreSQL and the API using [LocalSetup.md](LocalSetup.md). Run the shell examples from a POSIX-compatible shell such as Bash.

## One-paste smoke check

Paste this whole block into a terminal while the API is running. It creates a fresh synthetic account, logs in, logs out, then checks that the same token is rejected. It does not print the raw token.

```sh
set -eu

BASE_URL='http://localhost:8080'
TEST_ID="$(date +%s)_$$"
TEST_USERNAME="veil_test_$TEST_ID"
TEST_EMAIL="veil-test-$TEST_ID@example.invalid"
TEST_PASSWORD='Synthetic-Only-Example-42!'

echo '1/5 Health check (expect 200):'
curl --fail-with-body -i "$BASE_URL/api/health"

echo '2/5 Register synthetic account (expect 201):'
curl --fail-with-body -i -X POST "$BASE_URL/api/auth/register" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$TEST_USERNAME\",\"email\":\"$TEST_EMAIL\",\"password\":\"$TEST_PASSWORD\"}"

echo '3/5 Login (expect 200; token is captured, not printed):'
TOKEN="$(curl --fail --silent --show-error -X POST "$BASE_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "{\"username\":\"$TEST_USERNAME\",\"password\":\"$TEST_PASSWORD\"}")"

echo '4/5 Logout (expect 204):'
curl --fail-with-body -i -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $TOKEN"

echo '5/5 Reuse logged-out token (expect 401):'
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' -X POST "$BASE_URL/api/auth/logout" \
  -H "Authorization: Bearer $TOKEN"

unset TOKEN
```

If any step fails, stop there and use the individual examples below to inspect that endpoint's response.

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

The current API has no other protected business endpoints yet; logout is the protected route used here to exercise bearer-token authentication and revocation.
