"""Live synthetic v2 API/PostgreSQL check; requires a running API."""

import base64
import json
import os
import secrets
import urllib.error
import urllib.request

BASE = os.environ.get("VEIL_TEST_BASE_URL", "http://localhost:8080").rstrip("/")
PASSWORD = "Synthetic-Only-Example-42!"


def field(length):
    return base64.urlsafe_b64encode(secrets.token_bytes(length)).decode().rstrip("=")


def request(method, path, payload=None, token=None):
    headers = {}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def check(actual, expected, step):
    if actual != expected:
        raise AssertionError(f"{step}: expected {expected}, got {actual}")


def read(path, token):
    status, body = request("GET", path, token=token)
    check(status, 200, path)
    return json.loads(body)


def header(vault_id):
    return {
        "formatVersion": 2, "vaultId": vault_id, "revision": 1,
        "passphraseWrap": {
            "algorithm": "xchacha20poly1305", "kdf": "argon2id-v19",
            "memoryKiB": 19456, "iterations": 2, "parallelism": 1,
            "salt": field(16), "nonce": field(24), "ciphertext": field(48),
        },
        "recoveryWrap": {
            "algorithm": "xchacha20poly1305", "kdf": "hkdf-sha256",
            "salt": field(32), "nonce": field(24), "ciphertext": field(48),
        },
    }


def record(record_id):
    return {"formatVersion": 2, "recordId": record_id, "nonce": field(24), "ciphertext": field(48)}


def main():
    suffix = secrets.token_hex(6)
    users = [f"veil_v2_a_{suffix}", f"veil_v2_b_{suffix}"]
    tokens = []
    check(request("GET", "/api/health")[0], 200, "health")
    for username in users:
        account = {"username": username, "email": f"{username}@example.invalid", "password": PASSWORD}
        check(request("POST", "/api/auth/register", account)[0], 201, "registration")
        check(request("POST", "/api/auth/login", {"username": username, "password": "wrong-synthetic"})[0], 401, "wrong password")
        status, token = request("POST", "/api/auth/login", {"username": username, "password": PASSWORD})
        check(status, 200, "login")
        if not token.strip():
            raise AssertionError("empty token")
        tokens.append(token.strip())
    token_a, token_b = tokens
    check(request("GET", "/api/vault/records")[0], 401, "unauthenticated records")
    check(request("GET", "/api/vault", token=token_a)[0], 404, "missing vault")
    vault_a, vault_b = header(field(16)), header(field(16))
    check(request("POST", "/api/vault", vault_a, token_a)[0], 201, "create A vault")
    check(request("POST", "/api/vault", vault_b, token_b)[0], 201, "create B vault")
    check(request("POST", "/api/vault", vault_a, token_a)[0], 409, "duplicate vault")
    check(read("/api/vault", token_a), vault_a, "header round trip")
    check(read("/api/vault", token_b), vault_b, "header isolation")
    record_id = field(16)
    first, updated = record(record_id), record(record_id)
    create_path = f"/api/vault/records?vaultId={vault_a['vaultId']}"
    write_path = f"/api/vault/records/{record_id}?vaultId={vault_a['vaultId']}&expectedRevision=1"
    check(request("POST", create_path, first, token_a)[0], 201, "create record")
    check(request("POST", create_path, first, token_a)[0], 409, "duplicate record")
    check(read("/api/vault", token_a)["revision"], 2, "create advances vault revision")
    records = read("/api/vault/records", token_a)
    check(len(records), 1, "A record count")
    for key, value in first.items():
        check(records[0][key], value, f"opaque {key}")
    check(read("/api/vault/records", token_b), [], "record isolation")
    check(request("PUT", write_path, updated, token_b)[0], 409, "cross-account update")
    check(request("DELETE", write_path, token=token_b)[0], 409, "cross-account delete")
    check(request("PUT", write_path, updated, token_a)[0], 204, "owner update")
    check(request("PUT", write_path, first, token_a)[0], 409, "stale record revision")
    check(read("/api/vault", token_a)["revision"], 3, "update advances vault revision")
    snapshot_a = read("/api/vault/export", token_a)
    check(snapshot_a["snapshotVersion"], 1, "export version")
    check(snapshot_a["records"][0]["ciphertext"], updated["ciphertext"], "export ciphertext")
    prior_b = read("/api/vault/export", token_b)
    check(prior_b["header"], vault_b, "prior copy")
    check(request("POST", "/api/vault/restore?expectedRevision=1", snapshot_a, token_b)[0], 204, "restore into B")
    restored = read("/api/vault/export", token_b)
    check(restored["header"]["vaultId"], vault_a["vaultId"], "restored vault ID")
    check(restored["header"]["revision"], 2, "destination revision")
    check(restored["records"][0]["ciphertext"], updated["ciphertext"], "restored ciphertext")
    check(request("POST", "/api/vault/restore?expectedRevision=1", prior_b, token_b)[0], 409, "stale restore")
    check(request("POST", "/api/vault/restore?expectedRevision=2", prior_b, token_b)[0], 204, "recover prior copy")
    check(read("/api/vault/records", token_b), [], "prior copy recovered")
    check(read("/api/vault/records", token_a)[0]["ciphertext"], updated["ciphertext"], "source unaffected")
    check(request("POST", "/api/auth/logout", token=token_a)[0], 204, "logout")
    check(request("GET", "/api/vault/records", token=token_a)[0], 401, "revoked token")
    print("Synthetic v2 live API check passed: auth, revisions, ownership, export, restore, prior copy")


if __name__ == "__main__":
    main()
