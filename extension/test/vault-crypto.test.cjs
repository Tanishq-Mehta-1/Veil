const assert = require("node:assert/strict");
const { test } = require("node:test");

const {
    base64ToBytes,
    bytesToBase64,
    decryptRecordEnvelope,
    deriveVaultKey,
    encryptRecordEnvelope,
    encryptVerifierEnvelope,
    generateVaultSalt,
    unlockVaultKey,
} = require("../node_modules/.cache/veil-test/vault-crypto.cjs");

test("vault salt generation returns fresh 16-byte salts", () => {
    const first = generateVaultSalt();
    const second = generateVaultSalt();

    assert.equal(first.length, 16);
    assert.equal(second.length, 16);
    assert.notDeepEqual(first, second);
});

test("record envelopes round-trip synthetic JSON and use a fresh XChaCha nonce", () => {
    const key = new Uint8Array(32).fill(23);
    try {
        const plaintext = JSON.stringify({
            url: "https://demo.example.test",
            username: "synthetic-user",
            password: "synthetic-password",
            notes: "test fixture only",
        });
        const first = encryptRecordEnvelope(key, plaintext);
        const second = encryptRecordEnvelope(key, plaintext);

        assert.equal(first.formatVersion, 1);
        assert.equal(base64ToBytes(first.nonceBase64).length, 24);
        assert.notEqual(first.nonceBase64, second.nonceBase64);
        assert.notEqual(first.ciphertextBase64, plaintext);
        assert.equal(decryptRecordEnvelope(key, first), plaintext);
        assert.deepEqual(base64ToBytes(bytesToBase64(new Uint8Array([0, 1, 127, 255]))), new Uint8Array([0, 1, 127, 255]));
    } finally {
        key.fill(0);
    }
});

test("record envelopes reject a wrong key and an unsupported format version", () => {
    const key = new Uint8Array(32).fill(31);
    const wrongKey = new Uint8Array(32).fill(32);
    const envelope = encryptRecordEnvelope(key, "synthetic payload");

    try {
        assert.throws(() => decryptRecordEnvelope(wrongKey, envelope));
        assert.throws(
            () => decryptRecordEnvelope(key, { ...envelope, formatVersion: 2 }),
            /invalid format version/,
        );
        const damaged = base64ToBytes(envelope.ciphertextBase64);
        damaged[0] ^= 1;
        assert.throws(() => decryptRecordEnvelope(key, {
            ...envelope,
            ciphertextBase64: bytesToBase64(damaged),
        }));
        assert.throws(() => decryptRecordEnvelope(key, {
            ...envelope,
            nonceBase64: bytesToBase64(new Uint8Array(23)),
        }), /invalid key or nonce length/);
    } finally {
        key.fill(0);
        wrongKey.fill(0);
    }
});

test("vault key derivation rejects salts that are not 16 bytes", async () => {
    await assert.rejects(
        deriveVaultKey("synthetic-passphrase", new Uint8Array(15)),
        /invalid salt length/,
    );
});

test("vault unlock accepts the verifier passphrase and rejects a wrong passphrase", async () => {
    const salt = new Uint8Array(16).fill(41);
    const verifierKey = await deriveVaultKey("synthetic-vault-passphrase", salt);
    const verifier = encryptVerifierEnvelope(verifierKey);
    verifierKey.fill(0);

    const unlockedKey = await unlockVaultKey("synthetic-vault-passphrase", salt, verifier);
    try {
        assert.equal(unlockedKey.length, 32);
        assert.equal(decryptRecordEnvelope(unlockedKey, verifier), "this is a verifier message");
    } finally {
        unlockedKey.fill(0);
    }

    await assert.rejects(
        unlockVaultKey("incorrect-synthetic-passphrase", salt, verifier),
    );
});
