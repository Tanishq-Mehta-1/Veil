"""Live API/PostgreSQL check with synthetic values only; requires a running API."""

import base64
import json
import os
import secrets
import urllib.error
import urllib.request


BASE_URL = os.environ.get("VEIL_TEST_BASE_URL", "http://localhost:8080").rstrip("/")
PASSWORD = "Synthetic-Only-Example-42!"


def encoded(data):
    return base64.b64encode(data).decode("ascii")


def request(method, path, payload=None, token=None):
    headers = {}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(BASE_URL + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8")


def expect(actual, expected, step):
    if actual != expected:
        raise AssertionError(f"{step}: expected {expected}, got {actual}")


def main():
    suffix = secrets.token_hex(6)
    users = [f"veil_m5_a_{suffix}", f"veil_m5_b_{suffix}"]
    tokens = []
    expect(request("GET", "/api/health")[0], 200, "health")

    for username in users:
        account = {
            "username": username,
            "email": f"{username}@example.invalid",
            "password": PASSWORD,
        }
        expect(request("POST", "/api/auth/register", account)[0], 201, "registration")
        expect(request("POST", "/api/auth/login", {"username": username, "password": "wrong-synthetic"})[0], 401, "wrong password")
        status, token = request("POST", "/api/auth/login", {"username": username, "password": PASSWORD})
        expect(status, 200, "login")
        if not token.strip():
            raise AssertionError("login returned an empty token")
        tokens.append(token.strip())

    token_a, token_b = tokens
    expect(request("GET", "/api/records")[0], 401, "unauthenticated records")
    expect(request("GET", "/api/vault-settings", token=token_a)[0], 404, "missing settings")
    settings = {
        "kdfAlgorithm": "argon2id-v19",
        "kdfSaltBase64": encoded(bytes(range(16))),
        "kdfOpslimit": 2,
        "kdfMemlimitBytes": 19922944,
        "verifierCiphertextBase64": encoded(bytes(range(32))),
        "verifierNonceBase64": encoded(bytes(range(24))),
        "verifierFormatVersion": 1,
    }
    expect(request("POST", "/api/vault-settings", settings, token_a)[0], 201, "create settings")
    expect(request("POST", "/api/vault-settings", settings, token_a)[0], 409, "duplicate settings")
    invalid = {**settings, "kdfSaltBase64": "%%%"}
    expect(request("POST", "/api/vault-settings", invalid, token_b)[0], 400, "invalid settings")
    status, result = request("GET", "/api/vault-settings", token=token_a)
    expect(status, 200, "get settings")
    expect(json.loads(result), settings, "settings round trip")
    expect(request("GET", "/api/vault-settings", token=token_b)[0], 404, "settings isolation")

    original = {"ciphertextBase64": encoded(bytes(range(16))), "nonceBase64": encoded(bytes(range(24))), "formatVersion": 1}
    updated = {"ciphertextBase64": encoded(bytes(range(16, 32))), "nonceBase64": encoded(bytes(range(24, 48))), "formatVersion": 1}
    expect(request("POST", "/api/records", original, token_a)[0], 201, "create record")
    status, result = request("GET", "/api/records", token=token_a)
    expect(status, 200, "list A records")
    records = json.loads(result)
    if len(records) != 1:
        raise AssertionError("account A should have exactly one record")
    record_id = records[0]["recordId"]
    for field, value in original.items():
        expect(records[0][field], value, f"record {field} round trip")
    status, result = request("GET", "/api/records", token=token_b)
    expect(status, 200, "list B records")
    expect(json.loads(result), [], "record list isolation")
    expect(request("PUT", f"/api/records/{record_id}", updated, token_b)[0], 404, "cross-account update")
    expect(request("DELETE", f"/api/records/{record_id}", token=token_b)[0], 404, "cross-account delete")
    status, result = request("GET", "/api/records", token=token_a)
    expect(status, 200, "list A after blocked writes")
    expect(json.loads(result)[0]["ciphertextBase64"], original["ciphertextBase64"], "blocked writes preserve A")
    expect(request("PUT", f"/api/records/{record_id}", updated, token_a)[0], 204, "owner update")
    status, result = request("GET", "/api/records", token=token_a)
    expect(status, 200, "list updated record")
    expect(json.loads(result)[0]["ciphertextBase64"], updated["ciphertextBase64"], "owner update persists")
    expect(request("DELETE", f"/api/records/{record_id}", token=token_a)[0], 204, "owner delete")
    status, result = request("GET", "/api/records", token=token_a)
    expect(status, 200, "list after delete")
    expect(json.loads(result), [], "owner delete persists")
    expect(request("POST", "/api/auth/logout", token=token_a)[0], 204, "logout")
    expect(request("GET", "/api/records", token=token_a)[0], 401, "revoked token")
    print("Synthetic live API check passed: auth, settings, encrypted records, isolation, logout")


if __name__ == "__main__":
    main()
